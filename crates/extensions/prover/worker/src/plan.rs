//! Planning the block ranges ASM step proofs cover.
//!
//! Every committed block lands in exactly one batch: a range of consecutive
//! blocks that one ASM step proof covers and one Moho recursion consumes. The
//! planner seals each batch and enqueues its proofs.
//!
//! Committed blocks gather in an open batch, which is sealed when one of these
//! holds:
//!
//! - It reached the configured `max_blocks`.
//! - Its last block updates the ASM predicate. The recursion checks a step only against the
//!   predicate it starts under, so the batch guest refuses an update before the last block. The
//!   test is the guest's own: an `AsmStfUpdate` log, even one that sets the same key again.
//! - The program that proves it reads one block per step, as the guests for specs 0 to 2 do. Its
//!   batches end after one block.
//!
//! These rules depend only on where a batch starts and on its blocks. So the
//! same blocks, walked again from the same start, are cut the same way.
//!
//! Sealed batches live in memory, from the last proven block up. A Moho proof
//! is keyed by its block alone, so the scheduler looks up the batch it consumes
//! here. Below the last proven block nothing needs a batch again: every Moho
//! proof there already exists. The open batch lives only in memory too.
//!
//! The planner remembers the last block it planned. A commit that builds on it
//! is planned on the spot. Any other commit means the planner has nothing to
//! build on: it is the first one since startup, or L1 reorganized, or a
//! planning step failed. Then the planner walks back from the commit to the
//! last proven block, and plans every block it passed. The walk follows real
//! parents, so it picks up blocks the commit stream never delivered and drops
//! the batches of an abandoned branch.
//!
//! The walk cuts the blocks it passed again. Proofs are keyed by their range,
//! so a range that already has proving work, a stored ASM proof or a job in
//! flight, is kept as it is: the open batch seals right before it, and the cut
//! goes on after it. The proof DB already records those ranges, so nothing
//! else about a cut has to outlive a restart. A range with no work yet can be
//! cut again at no cost. Without a change to `max_blocks` the walk repeats the
//! old cut anyway, because the last proven block ends a batch.
//!
//! On a follower the last proven block can be the peer's, and it can fall
//! inside a range the follower already has work for. That range starts too low
//! to follow the peer's proof, so the walk ignores it and cuts from the proof
//! up. The new ranges can overlap it, so a reader of stored ASM proofs must not
//! assume that ranges on one chain are disjoint.
//!
//! A walk enqueues only the Moho proof at the highest batch end. The
//! scheduler's prerequisite cascade walks down from there, batch by batch, to
//! the last proven block, all in one tick.

use std::{
    collections::{BTreeMap, HashMap},
    num::NonZeroU32,
};

use async_trait::async_trait;
use strata_asm_proof_impl::{
    moho_program::extract_next_predicate_from_logs, program::AsmStepFormat,
};
use strata_asm_prover_types::{L1Range, ProofId};
use strata_identifiers::L1BlockCommitment;
use tracing::{debug, info};

use crate::{
    AsmHostRegistry, ProverContext,
    errors::{ProverError, ProverResult},
    input::parent_commitment,
    queue::PendingProofQueue,
};

/// What the planner reads.
///
/// Kept apart from [`ProverContext`] so planning can be unit-tested against an
/// in-memory chain.
#[async_trait]
pub(crate) trait PlanStore {
    /// Returns the block `block` builds on.
    async fn get_parent(&self, block: L1BlockCommitment) -> ProverResult<L1BlockCommitment>;

    /// Whether `block` has a Moho proof.
    async fn is_proven(&self, block: L1BlockCommitment) -> ProverResult<bool>;

    /// Reads what decides where `block`'s batch can end.
    async fn get_block_facts(&self, block: L1BlockCommitment) -> ProverResult<BlockFacts>;

    /// Returns the ranges of the stored ASM proofs that start at `block`.
    async fn get_proven_ranges_from(&self, block: L1BlockCommitment) -> ProverResult<Vec<L1Range>>;

    /// Returns the ranges of the ASM proof jobs in flight.
    async fn get_ranges_in_flight(&self) -> ProverResult<Vec<L1Range>>;
}

/// What decides where a committed block's batch can end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlockFacts {
    /// The block emits an ASM predicate update, so its batch ends at it.
    pub(crate) updates_predicate: bool,

    /// The program that proves the block reads batches.
    pub(crate) reads_batches: bool,
}

/// [`PlanStore`] backed by the prover context and the loaded ASM hosts.
pub(crate) struct ContextPlanStore<'a, C, H> {
    pub(crate) ctx: &'a C,
    pub(crate) asm: &'a AsmHostRegistry<H>,
}

#[async_trait]
impl<C, H> PlanStore for ContextPlanStore<'_, C, H>
where
    C: ProverContext + Send + Sync,
    H: Sync,
{
    async fn get_parent(&self, block: L1BlockCommitment) -> ProverResult<L1BlockCommitment> {
        parent_commitment(self.ctx, block).await
    }

    async fn is_proven(&self, block: L1BlockCommitment) -> ProverResult<bool> {
        Ok(self
            .ctx
            .get_moho_proof(block)
            .await
            .map_err(|e| ProverError::storage("failed to check Moho proof", e))?
            .is_some())
    }

    async fn get_block_facts(&self, block: L1BlockCommitment) -> ProverResult<BlockFacts> {
        let logs = self.ctx.get_asm_logs(&block)?;
        let updates_predicate = extract_next_predicate_from_logs(&logs).is_some();

        // The block's own Moho state names the predicate after it. That is the
        // one it ran under unless it updates the predicate, and then its batch
        // ends at it anyway. With no artifact for the predicate, proving stops
        // before any batch reaches a host, so one block per batch is as good as
        // any.
        let state = self
            .ctx
            .get_moho_state(block)
            .await
            .map_err(|e| ProverError::storage("failed to fetch moho state", e))?
            .ok_or(ProverError::NotFound("moho state not found for block"))?;
        let reads_batches = self
            .asm
            .get(state.next_predicate())
            .is_ok_and(|host| host.descriptor().step_format() == AsmStepFormat::Batch);

        Ok(BlockFacts {
            updates_predicate,
            reads_batches,
        })
    }

    async fn get_proven_ranges_from(&self, block: L1BlockCommitment) -> ProverResult<Vec<L1Range>> {
        self.ctx
            .get_asm_ranges_starting_at(block)
            .await
            .map_err(|e| ProverError::storage("failed to list ASM proofs", e))
    }

    async fn get_ranges_in_flight(&self) -> ProverResult<Vec<L1Range>> {
        let jobs = self
            .ctx
            .get_all_in_progress()
            .await
            .map_err(|e| ProverError::storage("failed to query in-progress proofs", e))?;
        let mut ranges = Vec::new();
        for (remote_id, _) in jobs {
            let proof_id = self
                .ctx
                .get_proof_id(&remote_id)
                .await
                .map_err(|e| ProverError::storage("failed to look up proof ID", e))?;
            if let Some(ProofId::Asm(range)) = proof_id {
                ranges.push(range);
            }
        }
        Ok(ranges)
    }
}

/// Blocks admitted to the batch being built, oldest first.
#[derive(Debug, Default)]
struct OpenBatch {
    blocks: Vec<L1BlockCommitment>,

    /// Most blocks this batch may hold, fixed by its first block.
    limit: usize,
}

impl OpenBatch {
    /// Admits `block`, which builds on the last block admitted, and returns
    /// the batch's range if `block` closes it.
    ///
    /// Every block of a batch runs under the predicate its first block ran
    /// under, because a predicate update closes the batch. So the first
    /// block's program sets the limit for all of them.
    fn admit(
        &mut self,
        block: L1BlockCommitment,
        facts: BlockFacts,
        max_blocks: NonZeroU32,
    ) -> Option<L1Range> {
        if self.blocks.is_empty() {
            self.limit = if facts.reads_batches {
                max_blocks.get() as usize
            } else {
                1
            };
        }
        self.blocks.push(block);
        if !facts.updates_predicate && self.blocks.len() < self.limit {
            return None;
        }
        let range = self
            .range()
            .expect("the batch holds the block just admitted");
        self.blocks.clear();
        Some(range)
    }

    /// Closes the batch where it stands and returns its range, or `None` if it
    /// is empty.
    fn take(&mut self) -> Option<L1Range> {
        let range = self.range()?;
        self.blocks.clear();
        Some(range)
    }

    /// Returns the range the batch covers so far, or `None` if it is empty.
    fn range(&self) -> Option<L1Range> {
        let (first, last) = (self.blocks.first()?, self.blocks.last()?);
        Some(L1Range::new(*first, *last).expect("admitted blocks ascend"))
    }
}

/// Seals committed blocks into batches and enqueues the proofs each batch needs.
#[derive(Debug)]
pub(crate) struct BatchPlanner {
    /// The block the recursive Moho chain is rooted at. Batches start above it.
    genesis: L1BlockCommitment,

    /// Most blocks one batch may hold.
    max_blocks: NonZeroU32,

    /// The last block planned, sealed or still open. `None` until the first
    /// walk, and again after a planning step fails, so that the next commit or
    /// tick walks again.
    tip: Option<L1BlockCommitment>,

    /// Sealed batches above the last proven block, keyed by their end block.
    ///
    /// The last walk rebuilt them on one chain, and commits since only
    /// extended it.
    sealed: BTreeMap<L1BlockCommitment, L1Range>,

    /// The batch being built.
    open: OpenBatch,
}

impl BatchPlanner {
    /// Creates a planner that has planned nothing yet.
    pub(crate) fn new(genesis: L1BlockCommitment, max_blocks: NonZeroU32) -> Self {
        Self {
            genesis,
            max_blocks,
            tip: None,
            sealed: BTreeMap::new(),
            open: OpenBatch::default(),
        }
    }

    /// Returns the range of the batch being built, or `None` if it holds no
    /// blocks.
    pub(crate) fn open_batch(&self) -> Option<L1Range> {
        self.open.range()
    }

    /// Returns the sealed batch that ends at `end`, if the planner holds one.
    pub(crate) fn batch_ending_at(&self, end: L1BlockCommitment) -> Option<L1Range> {
        self.sealed.get(&end).copied()
    }

    /// Drops the batches a new Moho proof at `block` makes unneeded.
    ///
    /// A Moho proof exists only once every Moho proof below it on its chain
    /// does. So if `block` ends a held batch, every held batch at or below it
    /// is proven. A proof at any other block, such as one on an abandoned
    /// branch, changes nothing.
    pub(crate) fn forget_proven(&mut self, block: L1BlockCommitment) {
        if self.sealed.contains_key(&block) {
            self.sealed.retain(|end, _| end.height() > block.height());
        }
    }

    /// Forgets every batch and the tip, so the next commit or
    /// [`recover`](Self::recover) walks again from the last proven block.
    pub(crate) fn reset(&mut self) {
        self.tip = None;
        self.sealed.clear();
        self.open = OpenBatch::default();
    }

    /// Plans `block`, which the Moho worker just committed.
    ///
    /// # Errors
    ///
    /// Fails if a read fails. The planner then forgets its tip, so the next
    /// commit or [`recover`](Self::recover) walks again.
    pub(crate) async fn plan_commit<S: PlanStore + Sync>(
        &mut self,
        store: &S,
        queue: &mut PendingProofQueue,
        block: L1BlockCommitment,
    ) -> ProverResult<()> {
        let result = self.try_plan_commit(store, queue, block).await;
        self.forget_tip_on_error(result)
    }

    async fn try_plan_commit<S: PlanStore + Sync>(
        &mut self,
        store: &S,
        queue: &mut PendingProofQueue,
        block: L1BlockCommitment,
    ) -> ProverResult<()> {
        match self.tip {
            Some(tip) if store.get_parent(block).await? == tip => {
                if let Some(range) = self.admit(store, block).await? {
                    queue.enqueue(ProofId::Asm(range));
                    queue.enqueue(ProofId::Moho(range.end()));
                }
                Ok(())
            }
            _ => self.replan(store, queue, block).await,
        }
    }

    /// Walks again from `last_committed` if the planner has no tip: at startup,
    /// or after a planning step failed.
    ///
    /// # Errors
    ///
    /// Same as [`plan_commit`](Self::plan_commit).
    pub(crate) async fn recover<S: PlanStore + Sync>(
        &mut self,
        store: &S,
        queue: &mut PendingProofQueue,
        last_committed: Option<L1BlockCommitment>,
    ) -> ProverResult<()> {
        let (None, Some(tip)) = (self.tip, last_committed) else {
            return Ok(());
        };
        let result = self.replan(store, queue, tip).await;
        self.forget_tip_on_error(result)
    }

    fn forget_tip_on_error(&mut self, result: ProverResult<()>) -> ProverResult<()> {
        if result.is_err() {
            // The next walk rebuilds the open batch. Until then it could name
            // blocks on an abandoned branch.
            self.tip = None;
            self.open = OpenBatch::default();
        }
        result
    }

    /// Plans every block between `tip` and the last proven block.
    ///
    /// The sealed batches and the open batch are rebuilt from scratch, so
    /// those of an abandoned branch are dropped. A range on the walked chain
    /// that already has proving work is kept. Of several from one block, the
    /// one that reaches highest is kept.
    ///
    /// Only the Moho proof at the highest batch end is enqueued. The cascade
    /// pulls in the rest.
    ///
    /// A `tip` at or below the genesis height needs no proofs, so nothing is
    /// planned. The Moho worker commits such blocks when the proving genesis is
    /// above the ASM genesis.
    async fn replan<S: PlanStore + Sync>(
        &mut self,
        store: &S,
        queue: &mut PendingProofQueue,
        tip: L1BlockCommitment,
    ) -> ProverResult<()> {
        if tip.height() <= self.genesis.height() {
            return Ok(());
        }
        let mut unplanned = Vec::new();
        let mut cursor = tip;
        while cursor != self.genesis && !store.is_proven(cursor).await? {
            if cursor.height() <= self.genesis.height() {
                return Err(ProverError::PassedGenesis(tip));
            }
            unplanned.push(cursor);
            cursor = store.get_parent(cursor).await?;
        }

        unplanned.reverse();

        info!(
            %tip,
            base = %cursor,
            unplanned = unplanned.len(),
            "planning the blocks above base into ASM batches"
        );
        let in_flight = store.get_ranges_in_flight().await?;
        let position: HashMap<_, _> = unplanned
            .iter()
            .enumerate()
            .map(|(index, block)| (*block, index))
            .collect();
        self.sealed.clear();
        self.open = OpenBatch::default();
        let mut top = None;
        let mut next = 0;
        while let Some(&block) = unplanned.get(next) {
            let reusable = store
                .get_proven_ranges_from(block)
                .await?
                .into_iter()
                .chain(
                    in_flight
                        .iter()
                        .copied()
                        .filter(|range| range.start() == block),
                )
                .filter(|range| position.contains_key(&range.end()))
                .max_by_key(|range| range.end().height());
            if let Some(range) = reusable {
                if let Some(open) = self.open.take() {
                    self.seal(open);
                }
                self.seal(range);
                top = Some(range.end());
                next = position[&range.end()] + 1;
                continue;
            }
            if let Some(range) = self.admit(store, block).await? {
                top = Some(range.end());
            }
            next += 1;
        }
        if let Some(end) = top {
            queue.enqueue(ProofId::Moho(end));
        }
        self.tip = Some(tip);
        Ok(())
    }

    /// Adds `block`, which builds on the tip, to the open batch. If `block`
    /// closes the batch, seals it and returns its range.
    async fn admit<S: PlanStore + Sync>(
        &mut self,
        store: &S,
        block: L1BlockCommitment,
    ) -> ProverResult<Option<L1Range>> {
        let facts = store.get_block_facts(block).await?;
        self.tip = Some(block);
        let Some(range) = self.open.admit(block, facts, self.max_blocks) else {
            return Ok(None);
        };
        self.seal(range);
        Ok(Some(range))
    }

    fn seal(&mut self, range: L1Range) {
        debug!(%range, "sealing ASM batch");
        self.sealed.insert(range.end(), range);
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{HashMap, HashSet},
        iter,
        sync::Mutex,
    };

    use strata_identifiers::{Buf32, L1BlockId};

    use super::*;

    /// Returns the block at `height` on the branch tagged `branch`. Each pair
    /// gets its own block id.
    fn blk(height: u32, branch: u8) -> L1BlockCommitment {
        let mut id = [branch; 32];
        id[..4].copy_from_slice(&height.to_be_bytes());
        L1BlockCommitment::new(height, L1BlockId::from(Buf32::from(id)))
    }

    const GENESIS: u32 = 100;

    /// An in-memory chain and proof store.
    #[derive(Default)]
    struct FakeStore {
        parents: HashMap<L1BlockCommitment, L1BlockCommitment>,
        proven: HashSet<L1BlockCommitment>,
        /// Facts for blocks that differ from [`ORDINARY`].
        facts: HashMap<L1BlockCommitment, BlockFacts>,
        /// Ranges with a stored ASM proof.
        proven_ranges: Vec<L1Range>,
        /// Ranges with an ASM proof job in flight.
        in_flight: Vec<L1Range>,
        /// Blocks whose parent the planner asked for, in order.
        parent_reads: Mutex<Vec<L1BlockCommitment>>,
        /// Fail every proof and facts read.
        fail_reads: bool,
    }

    impl FakeStore {
        /// Links `from..=to` on `branch` into a chain, with `from`'s parent at
        /// `parent`.
        fn chain(mut self, parent: L1BlockCommitment, branch: u8, from: u32, to: u32) -> Self {
            let mut prev = parent;
            for height in from..=to {
                self.parents.insert(blk(height, branch), prev);
                prev = blk(height, branch);
            }
            self
        }

        fn proven(mut self, block: L1BlockCommitment) -> Self {
            self.proven.insert(block);
            self
        }

        fn with_facts(mut self, block: L1BlockCommitment, facts: BlockFacts) -> Self {
            self.facts.insert(block, facts);
            self
        }

        fn with_proven_range(mut self, range: L1Range) -> Self {
            self.proven_ranges.push(range);
            self
        }

        fn with_range_in_flight(mut self, range: L1Range) -> Self {
            self.in_flight.push(range);
            self
        }

        fn parent_reads(&self) -> usize {
            self.parent_reads.lock().unwrap().len()
        }

        fn fail(&self) -> ProverResult<()> {
            if self.fail_reads {
                return Err(ProverError::NotFound("scripted read failure"));
            }
            Ok(())
        }
    }

    #[async_trait]
    impl PlanStore for FakeStore {
        async fn get_parent(&self, block: L1BlockCommitment) -> ProverResult<L1BlockCommitment> {
            self.parent_reads.lock().unwrap().push(block);
            self.parents
                .get(&block)
                .copied()
                .ok_or(ProverError::NotFound("no parent in fake chain"))
        }

        async fn is_proven(&self, block: L1BlockCommitment) -> ProverResult<bool> {
            self.fail()?;
            Ok(self.proven.contains(&block))
        }

        async fn get_block_facts(&self, block: L1BlockCommitment) -> ProverResult<BlockFacts> {
            self.fail()?;
            Ok(self.facts.get(&block).copied().unwrap_or(ORDINARY))
        }

        async fn get_proven_ranges_from(
            &self,
            block: L1BlockCommitment,
        ) -> ProverResult<Vec<L1Range>> {
            self.fail()?;
            Ok(self
                .proven_ranges
                .iter()
                .copied()
                .filter(|range| range.start() == block)
                .collect())
        }

        async fn get_ranges_in_flight(&self) -> ProverResult<Vec<L1Range>> {
            self.fail()?;
            Ok(self.in_flight.clone())
        }
    }

    /// A block that neither updates the predicate nor runs under a single-block
    /// program.
    const ORDINARY: BlockFacts = BlockFacts {
        updates_predicate: false,
        reads_batches: true,
    };

    const UPDATES_PREDICATE: BlockFacts = BlockFacts {
        updates_predicate: true,
        reads_batches: true,
    };

    const SINGLE_BLOCK_PROGRAM: BlockFacts = BlockFacts {
        updates_predicate: false,
        reads_batches: false,
    };

    fn single(height: u32, branch: u8) -> L1Range {
        L1Range::single(blk(height, branch))
    }

    fn range(start: u32, end: u32, branch: u8) -> L1Range {
        L1Range::new(blk(start, branch), blk(end, branch)).unwrap()
    }

    fn drain(queue: &mut PendingProofQueue) -> Vec<ProofId> {
        iter::from_fn(|| queue.dequeue_one()).collect()
    }

    fn planner() -> BatchPlanner {
        batch_planner(1)
    }

    fn batch_planner(max_blocks: u32) -> BatchPlanner {
        BatchPlanner::new(blk(GENESIS, 0), NonZeroU32::new(max_blocks).unwrap())
    }

    fn sealed(planner: &BatchPlanner) -> Vec<L1Range> {
        let mut ranges: Vec<_> = planner.sealed.values().copied().collect();
        ranges.sort();
        ranges
    }

    /// Commits `from..=to` on `branch` one at a time.
    async fn commit_all(
        planner: &mut BatchPlanner,
        store: &FakeStore,
        queue: &mut PendingProofQueue,
        branch: u8,
        from: u32,
        to: u32,
    ) {
        for height in from..=to {
            planner
                .plan_commit(store, queue, blk(height, branch))
                .await
                .unwrap();
        }
    }

    /// The first commit walks back to genesis and plans every block it passed.
    /// It enqueues only the top Moho proof, for the cascade.
    #[tokio::test]
    async fn first_commit_plans_back_to_genesis() {
        let store = FakeStore::default().chain(blk(GENESIS, 0), 1, 101, 103);
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();

        planner
            .plan_commit(&store, &mut queue, blk(103, 1))
            .await
            .unwrap();

        assert_eq!(
            sealed(&planner),
            vec![single(101, 1), single(102, 1), single(103, 1)]
        );
        assert_eq!(drain(&mut queue), vec![ProofId::Moho(blk(103, 1))]);
    }

    /// A commit that builds on the last planned block costs one parent read.
    #[tokio::test]
    async fn extending_commit_needs_no_walk() {
        let store = FakeStore::default().chain(blk(GENESIS, 0), 1, 101, 102);
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();
        planner
            .plan_commit(&store, &mut queue, blk(101, 1))
            .await
            .unwrap();
        let reads = store.parent_reads();

        planner
            .plan_commit(&store, &mut queue, blk(102, 1))
            .await
            .unwrap();

        assert_eq!(store.parent_reads(), reads + 1);
        assert_eq!(sealed(&planner), vec![single(101, 1), single(102, 1)]);
        assert_eq!(
            drain(&mut queue),
            vec![
                ProofId::Moho(blk(101, 1)),
                ProofId::Asm(single(102, 1)),
                ProofId::Moho(blk(102, 1)),
            ]
        );
    }

    /// At startup the walk stops at the last proven block and plans only the
    /// blocks above it.
    #[tokio::test]
    async fn startup_plans_above_the_last_proven_block() {
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 106)
            .proven(blk(102, 1));
        let mut planner = batch_planner(2);
        let mut queue = PendingProofQueue::new();

        planner
            .recover(&store, &mut queue, Some(blk(106, 1)))
            .await
            .unwrap();

        assert_eq!(
            sealed(&planner),
            vec![range(103, 104, 1), range(105, 106, 1)]
        );
        assert_eq!(drain(&mut queue), vec![ProofId::Moho(blk(106, 1))]);
    }

    /// Nothing to plan when the committed tip is already proven.
    #[tokio::test]
    async fn proven_tip_plans_nothing() {
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 101)
            .proven(blk(101, 1));
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();

        planner
            .recover(&store, &mut queue, Some(blk(101, 1)))
            .await
            .unwrap();

        assert!(sealed(&planner).is_empty());
        assert!(queue.is_empty());
    }

    /// A commit on another branch walks back and plans the new branch. The
    /// abandoned branch's batches are dropped, so a Moho proof left queued for
    /// them finds no batch.
    #[tokio::test]
    async fn reorg_drops_the_abandoned_branch() {
        let fork = blk(101, 1);
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 103)
            .chain(fork, 2, 102, 103);
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();
        planner
            .plan_commit(&store, &mut queue, blk(103, 1))
            .await
            .unwrap();
        drain(&mut queue);

        planner
            .plan_commit(&store, &mut queue, blk(103, 2))
            .await
            .unwrap();

        assert_eq!(drain(&mut queue), vec![ProofId::Moho(blk(103, 2))]);
        assert_eq!(
            sealed(&planner),
            vec![single(101, 1), single(102, 2), single(103, 2)]
        );
        assert_eq!(planner.batch_ending_at(blk(103, 1)), None);
    }

    /// A failed planning step leaves no tip, so the next tick walks again from
    /// the last committed block.
    #[tokio::test]
    async fn failed_commit_is_replanned_on_recover() {
        let mut store = FakeStore::default().chain(blk(GENESIS, 0), 1, 101, 101);
        store.fail_reads = true;
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();

        assert!(
            planner
                .plan_commit(&store, &mut queue, blk(101, 1))
                .await
                .is_err()
        );
        assert!(sealed(&planner).is_empty());

        store.fail_reads = false;
        planner
            .recover(&store, &mut queue, Some(blk(101, 1)))
            .await
            .unwrap();

        assert_eq!(sealed(&planner), vec![single(101, 1)]);
    }

    /// A failed step clears the open batch, and the next walk rebuilds it.
    #[tokio::test]
    async fn failed_step_clears_the_open_batch() {
        let mut store = FakeStore::default().chain(blk(GENESIS, 0), 1, 101, 103);
        let mut planner = batch_planner(3);
        let mut queue = PendingProofQueue::new();
        commit_all(&mut planner, &store, &mut queue, 1, 101, 102).await;

        store.fail_reads = true;
        assert!(
            planner
                .plan_commit(&store, &mut queue, blk(103, 1))
                .await
                .is_err()
        );
        assert_eq!(planner.open_batch(), None);

        store.fail_reads = false;
        planner
            .recover(&store, &mut queue, Some(blk(103, 1)))
            .await
            .unwrap();
        assert_eq!(sealed(&planner), vec![range(101, 103, 1)]);
    }

    /// Blocks up to the genesis are committed too when the proving genesis is
    /// above the ASM genesis. They are skipped, and planning starts with the
    /// first block above it.
    #[tokio::test]
    async fn blocks_up_to_genesis_are_not_planned() {
        let store = FakeStore::default()
            .chain(blk(GENESIS - 2, 0), 0, GENESIS - 1, GENESIS)
            .chain(blk(GENESIS, 0), 1, 101, 101);
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();

        for height in [GENESIS - 1, GENESIS] {
            let block = blk(height, 0);
            planner
                .plan_commit(&store, &mut queue, block)
                .await
                .unwrap();
            planner
                .recover(&store, &mut queue, Some(block))
                .await
                .unwrap();
        }
        assert!(queue.is_empty());
        assert!(sealed(&planner).is_empty());

        planner
            .plan_commit(&store, &mut queue, blk(101, 1))
            .await
            .unwrap();
        assert_eq!(sealed(&planner), vec![single(101, 1)]);
    }

    /// A walk that reaches the genesis height on another branch fails instead
    /// of walking on below genesis.
    #[tokio::test]
    async fn walk_does_not_pass_genesis() {
        let store = FakeStore::default().chain(blk(GENESIS - 1, 9), 9, GENESIS, 101);
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();

        assert!(matches!(
            planner.plan_commit(&store, &mut queue, blk(101, 9)).await,
            Err(ProverError::PassedGenesis(_))
        ));
        assert!(sealed(&planner).is_empty());
    }

    /// A Moho proof at a held batch end drops that batch and every one below
    /// it. A proof at a block the planner holds no batch for changes nothing.
    #[tokio::test]
    async fn moho_proof_at_a_batch_end_drops_the_batches_below() {
        let store = FakeStore::default().chain(blk(GENESIS, 0), 1, 101, 103);
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();
        planner
            .plan_commit(&store, &mut queue, blk(103, 1))
            .await
            .unwrap();

        planner.forget_proven(blk(103, 9));
        assert_eq!(sealed(&planner).len(), 3);

        planner.forget_proven(blk(102, 1));
        assert_eq!(sealed(&planner), vec![single(103, 1)]);
    }

    /// Blocks gather until the batch is full. The batch seals on the block
    /// that fills it, without waiting for the next one, and the next block
    /// opens a new batch.
    #[tokio::test]
    async fn blocks_gather_until_the_batch_is_full() {
        let store = FakeStore::default().chain(blk(GENESIS, 0), 1, 101, 104);
        let mut planner = batch_planner(3);
        let mut queue = PendingProofQueue::new();

        commit_all(&mut planner, &store, &mut queue, 1, 101, 102).await;
        assert!(sealed(&planner).is_empty());
        assert!(queue.is_empty());
        assert_eq!(planner.open_batch(), Some(range(101, 102, 1)));

        commit_all(&mut planner, &store, &mut queue, 1, 103, 104).await;
        assert_eq!(sealed(&planner), vec![range(101, 103, 1)]);
        assert_eq!(
            drain(&mut queue),
            vec![ProofId::Asm(range(101, 103, 1)), ProofId::Moho(blk(103, 1))]
        );
        assert_eq!(planner.open_batch(), Some(single(104, 1)));
    }

    /// A block that updates the predicate closes its batch, however short.
    #[tokio::test]
    async fn predicate_update_closes_the_batch() {
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 105)
            .with_facts(blk(102, 1), UPDATES_PREDICATE)
            .with_facts(blk(103, 1), UPDATES_PREDICATE);
        let mut planner = batch_planner(4);
        let mut queue = PendingProofQueue::new();

        commit_all(&mut planner, &store, &mut queue, 1, 101, 105).await;

        assert_eq!(sealed(&planner), vec![range(101, 102, 1), single(103, 1)]);
        assert_eq!(planner.open_batch(), Some(range(104, 105, 1)));
    }

    /// A program that reads one block per step gets one-block batches.
    #[tokio::test]
    async fn single_block_program_gets_one_block_batches() {
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 103)
            .with_facts(blk(101, 1), SINGLE_BLOCK_PROGRAM)
            .with_facts(blk(102, 1), SINGLE_BLOCK_PROGRAM);
        let mut planner = batch_planner(4);
        let mut queue = PendingProofQueue::new();

        commit_all(&mut planner, &store, &mut queue, 1, 101, 103).await;

        assert_eq!(sealed(&planner), vec![single(101, 1), single(102, 1)]);
        assert_eq!(planner.open_batch(), Some(single(103, 1)));
    }

    /// The walk feeds blocks through the same cut as commits, so a restart
    /// cuts a run of blocks as the commits before it did.
    #[tokio::test]
    async fn walk_and_commits_cut_alike() {
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 110)
            .with_facts(blk(104, 1), UPDATES_PREDICATE);
        let mut queue = PendingProofQueue::new();

        let mut by_commit = batch_planner(3);
        commit_all(&mut by_commit, &store, &mut queue, 1, 101, 110).await;

        let mut by_walk = batch_planner(3);
        by_walk
            .recover(&store, &mut queue, Some(blk(110, 1)))
            .await
            .unwrap();

        assert_eq!(
            sealed(&by_commit),
            vec![
                range(101, 103, 1),
                single(104, 1),
                range(105, 107, 1),
                range(108, 110, 1)
            ]
        );
        assert_eq!(sealed(&by_walk), sealed(&by_commit));
        assert_eq!(by_walk.open_batch(), by_commit.open_batch());
    }

    /// Regression test for blocks only the open batch held. A reorg drops the
    /// open batch. When L1 reorganizes back, the ASM worker does not commit
    /// the restored blocks again, so the next commit's walk has to find them.
    #[tokio::test]
    async fn reorg_back_recovers_blocks_the_open_batch_dropped() {
        let fork = blk(101, 1);
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 104)
            .chain(fork, 2, 102, 102);
        let mut planner = batch_planner(4);
        let mut queue = PendingProofQueue::new();

        commit_all(&mut planner, &store, &mut queue, 1, 101, 103).await;
        planner
            .plan_commit(&store, &mut queue, blk(102, 2))
            .await
            .unwrap();
        assert_eq!(
            planner.open_batch(),
            Some(L1Range::new(fork, blk(102, 2)).unwrap())
        );

        // Back on the first branch, 102 and 103 are never committed again.
        planner
            .plan_commit(&store, &mut queue, blk(104, 1))
            .await
            .unwrap();

        assert_eq!(sealed(&planner), vec![range(101, 104, 1)]);
        assert_eq!(drain(&mut queue), vec![ProofId::Moho(blk(104, 1))]);
    }

    /// A restart with a smaller `max_blocks` keeps a range that already has an
    /// ASM proof, and cuts the blocks above it by the new size.
    #[tokio::test]
    async fn walk_reuses_a_proven_range_from_an_old_cut() {
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 108)
            .with_proven_range(range(101, 104, 1));
        let mut planner = batch_planner(2);
        let mut queue = PendingProofQueue::new();

        planner
            .recover(&store, &mut queue, Some(blk(108, 1)))
            .await
            .unwrap();

        assert_eq!(
            sealed(&planner),
            vec![range(101, 104, 1), range(105, 106, 1), range(107, 108, 1)]
        );
        assert_eq!(drain(&mut queue), vec![ProofId::Moho(blk(108, 1))]);
    }

    /// A peer's proof landed inside a range this follower had proven. The range
    /// cannot follow that proof, so the walk cuts from the proof up.
    #[tokio::test]
    async fn walk_ignores_a_range_that_crosses_the_last_proven_block() {
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 108)
            .proven(blk(104, 1))
            .with_proven_range(range(101, 108, 1));
        let mut planner = batch_planner(2);
        let mut queue = PendingProofQueue::new();

        planner
            .recover(&store, &mut queue, Some(blk(108, 1)))
            .await
            .unwrap();

        assert_eq!(
            sealed(&planner),
            vec![range(105, 106, 1), range(107, 108, 1)]
        );
    }

    /// A range with a job in flight is kept too. The open batch seals right
    /// before it, however short, so the cut does not cross it.
    #[tokio::test]
    async fn walk_seals_the_open_batch_before_a_range_in_flight() {
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 108)
            .with_range_in_flight(range(103, 105, 1));
        let mut planner = batch_planner(3);
        let mut queue = PendingProofQueue::new();

        planner
            .recover(&store, &mut queue, Some(blk(108, 1)))
            .await
            .unwrap();

        assert_eq!(
            sealed(&planner),
            vec![range(101, 102, 1), range(103, 105, 1), range(106, 108, 1)]
        );
    }

    /// A range that ends on an abandoned branch is not reused, even though it
    /// starts on the walked chain. Of two ranges from one block, the one that
    /// reaches highest is kept.
    #[tokio::test]
    async fn walk_reuses_only_ranges_on_its_chain() {
        let fork = blk(101, 1);
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 104)
            .chain(fork, 2, 102, 104)
            .with_proven_range(L1Range::new(fork, blk(104, 2)).unwrap())
            .with_proven_range(range(101, 102, 1))
            .with_range_in_flight(range(101, 103, 1));
        let mut planner = batch_planner(4);
        let mut queue = PendingProofQueue::new();

        planner
            .recover(&store, &mut queue, Some(blk(104, 1)))
            .await
            .unwrap();

        assert_eq!(sealed(&planner), vec![range(101, 103, 1)]);
        assert_eq!(planner.open_batch(), Some(single(104, 1)));
        assert_eq!(drain(&mut queue), vec![ProofId::Moho(blk(103, 1))]);
    }
}
