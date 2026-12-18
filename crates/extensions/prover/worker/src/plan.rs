//! Planning the block ranges ASM step proofs cover.
//!
//! Every committed block lands in exactly one batch: a range of consecutive
//! blocks that one ASM step proof covers and one Moho recursion consumes. The
//! planner seals each batch, writes it to the plan table, and only then
//! enqueues its proofs. A crash between the two steps leaves a planned range
//! that the next walk picks up. The other order would leave queued work that no
//! restart can recover.
//!
//! A batch, once written, is never cut again. Proofs are keyed by their range,
//! so a second cut over the same blocks would make the first proof useless.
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
//! The open batch lives only in memory. Its blocks are not lost when it is
//! dropped: they are committed but not planned, so the next walk finds them
//! again.
//!
//! The planner remembers the last block it planned. A commit that builds on it
//! is planned on the spot. Any other commit means the planner has nothing to
//! build on: it is the first one since startup, or L1 reorganized, or a
//! planning step failed. Then the planner walks back from the commit to the
//! last block that is proven or that ends a planned batch, and plans every
//! block it passed. The walk follows real parents, so it picks up blocks the
//! commit stream never delivered and leaves an abandoned branch behind.
//!
//! A walk enqueues only the Moho proof at the highest batch end, whether it
//! sealed that batch or stopped at it. The scheduler's prerequisite cascade
//! walks down from there, batch by batch, to the last proven block, all in one
//! tick. A follower fetches just that one proof, which covers every block below
//! it.

use std::num::NonZeroU32;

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

/// What the planner reads and writes.
///
/// Kept apart from [`ProverContext`] so planning can be unit-tested against an
/// in-memory chain.
#[async_trait]
pub(crate) trait PlanStore {
    /// Returns the block `block` builds on.
    async fn get_parent(&self, block: L1BlockCommitment) -> ProverResult<L1BlockCommitment>;

    /// Whether `block` has a Moho proof.
    async fn is_proven(&self, block: L1BlockCommitment) -> ProverResult<bool>;

    /// Returns the planned batch that ends at `block`, if any.
    async fn get_batch_ending_at(&self, block: L1BlockCommitment) -> ProverResult<Option<L1Range>>;

    /// Writes `range` to the plan table.
    async fn put_batch(&self, range: L1Range) -> ProverResult<()>;

    /// Reads what decides where `block`'s batch can end.
    async fn get_block_facts(&self, block: L1BlockCommitment) -> ProverResult<BlockFacts>;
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

    async fn get_batch_ending_at(&self, block: L1BlockCommitment) -> ProverResult<Option<L1Range>> {
        self.ctx
            .get_batch_ending_at(block)
            .await
            .map_err(|e| ProverError::storage("failed to read planned batch", e))
    }

    async fn put_batch(&self, range: L1Range) -> ProverResult<()> {
        self.ctx
            .put_batch(range)
            .await
            .map_err(|e| ProverError::storage("failed to write planned batch", e))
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
            open: OpenBatch::default(),
        }
    }

    /// Returns the range of the batch being built, or `None` if it holds no
    /// blocks.
    pub(crate) fn open_batch(&self) -> Option<L1Range> {
        self.open.range()
    }

    /// Plans `block`, which the Moho worker just committed.
    ///
    /// # Errors
    ///
    /// Fails if a read or the plan write fails. The planner then forgets its
    /// tip, so the next commit or [`recover`](Self::recover) walks again.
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

    /// Plans every block between `tip` and the last block that is proven or
    /// that ends a planned batch.
    ///
    /// The open batch is rebuilt from scratch. Its blocks are not planned, so
    /// the walk passes them again if they are still on `tip`'s chain.
    ///
    /// Only the Moho proof at the highest batch end is enqueued. The cascade
    /// pulls in the rest.
    async fn replan<S: PlanStore + Sync>(
        &mut self,
        store: &S,
        queue: &mut PendingProofQueue,
        tip: L1BlockCommitment,
    ) -> ProverResult<()> {
        let mut unplanned = Vec::new();
        let mut top = None;
        let mut cursor = tip;
        loop {
            if cursor == self.genesis || store.is_proven(cursor).await? {
                break;
            }
            if store.get_batch_ending_at(cursor).await?.is_some() {
                top = Some(cursor);
                break;
            }
            if cursor.height() <= self.genesis.height() {
                return Err(ProverError::PassedGenesis(tip));
            }
            unplanned.push(cursor);
            cursor = store.get_parent(cursor).await?;
        }

        info!(
            %tip,
            base = %cursor,
            unplanned = unplanned.len(),
            "planning the blocks above base into ASM batches"
        );
        self.open = OpenBatch::default();
        for block in unplanned.into_iter().rev() {
            if let Some(range) = self.admit(store, block).await? {
                top = Some(range.end());
            }
        }
        if let Some(end) = top {
            queue.enqueue(ProofId::Moho(end));
        }
        self.tip = Some(tip);
        Ok(())
    }

    /// Adds `block`, which builds on the tip, to the open batch. If `block`
    /// closes the batch, writes the batch to the plan table and returns its
    /// range.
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
        debug!(%range, "sealing ASM batch");
        store.put_batch(range).await?;
        Ok(Some(range))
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

    /// Returns a block at `height` on the branch tagged `branch`.
    fn blk(height: u32, branch: u8) -> L1BlockCommitment {
        L1BlockCommitment::new(height, L1BlockId::from(Buf32::from([branch; 32])))
    }

    const GENESIS: u32 = 100;

    /// An in-memory chain, proof store, and plan table.
    #[derive(Default)]
    struct FakeStore {
        parents: HashMap<L1BlockCommitment, L1BlockCommitment>,
        proven: HashSet<L1BlockCommitment>,
        plan: Mutex<HashMap<L1BlockCommitment, L1Range>>,
        /// Facts for blocks that differ from [`ORDINARY`].
        facts: HashMap<L1BlockCommitment, BlockFacts>,
        /// Blocks whose parent the planner asked for, in order.
        parent_reads: Mutex<Vec<L1BlockCommitment>>,
        /// Fail every plan write.
        fail_writes: bool,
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

        fn planned(self, range: L1Range) -> Self {
            self.plan.lock().unwrap().insert(range.end(), range);
            self
        }

        fn with_facts(mut self, block: L1BlockCommitment, facts: BlockFacts) -> Self {
            self.facts.insert(block, facts);
            self
        }

        fn plan(&self) -> Vec<L1Range> {
            let mut ranges: Vec<_> = self.plan.lock().unwrap().values().copied().collect();
            ranges.sort();
            ranges
        }

        fn parent_reads(&self) -> usize {
            self.parent_reads.lock().unwrap().len()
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
            Ok(self.proven.contains(&block))
        }

        async fn get_batch_ending_at(
            &self,
            block: L1BlockCommitment,
        ) -> ProverResult<Option<L1Range>> {
            Ok(self.plan.lock().unwrap().get(&block).copied())
        }

        async fn put_batch(&self, range: L1Range) -> ProverResult<()> {
            if self.fail_writes {
                return Err(ProverError::NotFound("scripted write failure"));
            }
            self.plan.lock().unwrap().insert(range.end(), range);
            Ok(())
        }

        async fn get_block_facts(&self, block: L1BlockCommitment) -> ProverResult<BlockFacts> {
            Ok(self.facts.get(&block).copied().unwrap_or(ORDINARY))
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

    fn drain(queue: &mut PendingProofQueue) -> Vec<ProofId> {
        iter::from_fn(|| queue.dequeue_one()).collect()
    }

    fn range(start: u32, end: u32, branch: u8) -> L1Range {
        L1Range::new(blk(start, branch), blk(end, branch)).unwrap()
    }

    fn planner() -> BatchPlanner {
        batch_planner(1)
    }

    fn batch_planner(max_blocks: u32) -> BatchPlanner {
        BatchPlanner::new(blk(GENESIS, 0), NonZeroU32::new(max_blocks).unwrap())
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
            store.plan(),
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
        assert_eq!(store.plan(), vec![single(101, 1), single(102, 1)]);
        assert_eq!(
            drain(&mut queue),
            vec![
                ProofId::Moho(blk(101, 1)),
                ProofId::Asm(single(102, 1)),
                ProofId::Moho(blk(102, 1)),
            ]
        );
    }

    /// At startup, planned batches above the proven frontier are not planned
    /// again. The walk stops at the highest one and plans only the blocks above
    /// it.
    #[tokio::test]
    async fn startup_adopts_the_existing_plan() {
        let frontier = blk(102, 1);
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 106)
            .proven(frontier)
            .planned(L1Range::new(blk(103, 1), blk(104, 1)).unwrap());
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();

        planner
            .recover(&store, &mut queue, Some(blk(106, 1)))
            .await
            .unwrap();

        assert_eq!(
            store.plan(),
            vec![
                L1Range::new(blk(103, 1), blk(104, 1)).unwrap(),
                single(105, 1),
                single(106, 1),
            ]
        );
        assert_eq!(drain(&mut queue), vec![ProofId::Moho(blk(106, 1))]);
    }

    /// A walk that seals no batch enqueues the Moho proof of the planned batch
    /// it stopped at.
    #[tokio::test]
    async fn walk_that_seals_nothing_enqueues_the_planned_batch() {
        let store = FakeStore::default()
            .chain(blk(GENESIS, 0), 1, 101, 105)
            .planned(range(101, 104, 1));
        let mut planner = batch_planner(4);
        let mut queue = PendingProofQueue::new();

        planner
            .recover(&store, &mut queue, Some(blk(105, 1)))
            .await
            .unwrap();

        assert_eq!(store.plan(), vec![range(101, 104, 1)]);
        assert_eq!(drain(&mut queue), vec![ProofId::Moho(blk(104, 1))]);
        assert_eq!(planner.open_batch(), Some(single(105, 1)));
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

        assert!(store.plan().is_empty());
        assert!(queue.is_empty());
    }

    /// A commit on another branch walks back to the fork point and plans the
    /// new branch. The abandoned branch's batches stay in the table, inert.
    #[tokio::test]
    async fn reorg_plans_the_new_branch_from_the_fork() {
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
            store.plan(),
            vec![
                single(101, 1),
                single(102, 1),
                single(102, 2),
                single(103, 1),
                single(103, 2),
            ]
        );
    }

    /// A failed planning step leaves no tip, so the next tick walks again from
    /// the last committed block.
    #[tokio::test]
    async fn failed_commit_is_replanned_on_recover() {
        let mut store = FakeStore::default().chain(blk(GENESIS, 0), 1, 101, 101);
        store.fail_writes = true;
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();

        assert!(
            planner
                .plan_commit(&store, &mut queue, blk(101, 1))
                .await
                .is_err()
        );
        assert!(store.plan().is_empty());

        store.fail_writes = false;
        planner
            .recover(&store, &mut queue, Some(blk(101, 1)))
            .await
            .unwrap();

        assert_eq!(store.plan(), vec![single(101, 1)]);
    }

    /// A failed step clears the open batch, and the next walk rebuilds it.
    #[tokio::test]
    async fn failed_step_clears_the_open_batch() {
        let mut store = FakeStore::default().chain(blk(GENESIS, 0), 1, 101, 103);
        let mut planner = batch_planner(3);
        let mut queue = PendingProofQueue::new();
        commit_all(&mut planner, &store, &mut queue, 1, 101, 102).await;

        store.fail_writes = true;
        assert!(
            planner
                .plan_commit(&store, &mut queue, blk(103, 1))
                .await
                .is_err()
        );
        assert_eq!(planner.open_batch(), None);

        store.fail_writes = false;
        planner
            .recover(&store, &mut queue, Some(blk(103, 1)))
            .await
            .unwrap();
        assert_eq!(store.plan(), vec![range(101, 103, 1)]);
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
        assert!(store.plan().is_empty());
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
        assert!(store.plan().is_empty());
        assert!(queue.is_empty());
        assert_eq!(planner.open_batch(), Some(range(101, 102, 1)));

        commit_all(&mut planner, &store, &mut queue, 1, 103, 104).await;
        assert_eq!(store.plan(), vec![range(101, 103, 1)]);
        assert_eq!(
            drain(&mut queue),
            vec![ProofId::Asm(range(101, 103, 1)), ProofId::Moho(blk(103, 1)),]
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

        assert_eq!(store.plan(), vec![range(101, 102, 1), single(103, 1)]);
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

        assert_eq!(store.plan(), vec![single(101, 1), single(102, 1)]);
        assert_eq!(planner.open_batch(), Some(single(103, 1)));
    }

    /// The walk feeds blocks through the same cut as commits, so both plan a
    /// run of blocks alike.
    #[tokio::test]
    async fn walk_and_commits_cut_alike() {
        let store = || {
            FakeStore::default()
                .chain(blk(GENESIS, 0), 1, 101, 110)
                .with_facts(blk(104, 1), UPDATES_PREDICATE)
        };
        let mut queue = PendingProofQueue::new();

        let committed = store();
        let mut by_commit = batch_planner(3);
        commit_all(&mut by_commit, &committed, &mut queue, 1, 101, 110).await;

        let walked = store();
        let mut by_walk = batch_planner(3);
        by_walk
            .recover(&walked, &mut queue, Some(blk(110, 1)))
            .await
            .unwrap();

        assert_eq!(
            committed.plan(),
            vec![
                range(101, 103, 1),
                single(104, 1),
                range(105, 107, 1),
                range(108, 110, 1)
            ]
        );
        assert_eq!(walked.plan(), committed.plan());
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

        assert_eq!(store.plan(), vec![range(101, 104, 1)]);
        assert_eq!(drain(&mut queue), vec![ProofId::Moho(blk(104, 1))]);
    }
}
