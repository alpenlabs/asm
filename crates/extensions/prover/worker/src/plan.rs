//! Planning the block ranges ASM step proofs cover.
//!
//! Every committed block lands in exactly one batch: a range of consecutive
//! blocks that one ASM step proof covers and one Moho recursion consumes. The
//! planner seals each batch and enqueues its proofs.
//!
//! Sealed batches live in memory, from the last proven block up. A Moho proof
//! is keyed by its block alone, so the scheduler looks up the batch it consumes
//! here. Below the last proven block nothing needs a batch again: every Moho
//! proof there already exists.
//!
//! The planner remembers the last block it planned. A commit that builds on it
//! is planned on the spot. Any other commit means the planner has nothing to
//! build on: it is the first one since startup, or L1 reorganized, or a
//! planning step failed. Then the planner walks back from the commit to the
//! last proven block, and plans every block it passed. The walk follows real
//! parents, so it picks up blocks the commit stream never delivered and drops
//! the batches of an abandoned branch.
//!
//! A walk enqueues only the Moho proof at the highest batch end. The
//! scheduler's prerequisite cascade walks down from there, batch by batch, to
//! the last proven block, all in one tick.

use std::collections::BTreeMap;

use async_trait::async_trait;
use strata_asm_prover_types::{L1Range, ProofId};
use strata_identifiers::L1BlockCommitment;
use tracing::{debug, info};

use crate::{
    ProverContext,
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
}

/// [`PlanStore`] backed by the prover context.
pub(crate) struct ContextPlanStore<'a, C> {
    pub(crate) ctx: &'a C,
}

#[async_trait]
impl<C> PlanStore for ContextPlanStore<'_, C>
where
    C: ProverContext + Send + Sync,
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
}

/// Seals committed blocks into batches and enqueues the proofs each batch needs.
#[derive(Debug)]
pub(crate) struct BatchPlanner {
    /// The block the recursive Moho chain is rooted at. Batches start above it.
    genesis: L1BlockCommitment,

    /// The last block planned. `None` until the first walk, and again after a
    /// planning step fails, so that the next commit or tick walks again.
    tip: Option<L1BlockCommitment>,

    /// Sealed batches above the last proven block, keyed by their end block.
    ///
    /// The last walk rebuilt them on one chain, and commits since only
    /// extended it.
    sealed: BTreeMap<L1BlockCommitment, L1Range>,
}

impl BatchPlanner {
    /// Creates a planner that has planned nothing yet.
    pub(crate) fn new(genesis: L1BlockCommitment) -> Self {
        Self {
            genesis,
            tip: None,
            sealed: BTreeMap::new(),
        }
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
                let range = self.admit(block);
                queue.enqueue(ProofId::Asm(range));
                queue.enqueue(ProofId::Moho(range.end()));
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
            self.tip = None;
        }
        result
    }

    /// Plans every block between `tip` and the last proven block.
    ///
    /// The sealed batches are rebuilt from scratch, so those of an abandoned
    /// branch are dropped.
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
        let mut cursor = tip;
        while cursor != self.genesis && !store.is_proven(cursor).await? {
            if cursor.height() <= self.genesis.height() {
                return Err(ProverError::PassedGenesis(tip));
            }
            unplanned.push(cursor);
            cursor = store.get_parent(cursor).await?;
        }

        info!(%tip, base = %cursor, unplanned = unplanned.len(), "planning the blocks above base into ASM batches");
        self.sealed.clear();
        let mut top = None;
        for block in unplanned.into_iter().rev() {
            top = Some(self.admit(block).end());
        }
        if let Some(end) = top {
            queue.enqueue(ProofId::Moho(end));
        }
        self.tip = Some(tip);
        Ok(())
    }

    /// Seals `block`'s batch and returns it.
    fn admit(&mut self, block: L1BlockCommitment) -> L1Range {
        let range = L1Range::single(block);
        debug!(%range, "sealing ASM batch");
        self.sealed.insert(range.end(), range);
        self.tip = Some(block);
        range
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
        /// Blocks whose parent the planner asked for, in order.
        parent_reads: Mutex<Vec<L1BlockCommitment>>,
        /// Fail every proof read.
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
            if self.fail_reads {
                return Err(ProverError::NotFound("scripted read failure"));
            }
            Ok(self.proven.contains(&block))
        }
    }

    fn single(height: u32, branch: u8) -> L1Range {
        L1Range::single(blk(height, branch))
    }

    fn drain(queue: &mut PendingProofQueue) -> Vec<ProofId> {
        iter::from_fn(|| queue.dequeue_one()).collect()
    }

    fn planner() -> BatchPlanner {
        BatchPlanner::new(blk(GENESIS, 0))
    }

    fn sealed(planner: &BatchPlanner) -> Vec<L1Range> {
        let mut ranges: Vec<_> = planner.sealed.values().copied().collect();
        ranges.sort();
        ranges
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
            .chain(blk(GENESIS, 0), 1, 101, 104)
            .proven(blk(102, 1));
        let mut planner = planner();
        let mut queue = PendingProofQueue::new();

        planner
            .recover(&store, &mut queue, Some(blk(104, 1)))
            .await
            .unwrap();

        assert_eq!(sealed(&planner), vec![single(103, 1), single(104, 1)]);
        assert_eq!(drain(&mut queue), vec![ProofId::Moho(blk(104, 1))]);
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
}
