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
}

/// Seals committed blocks into batches and enqueues the proofs each batch needs.
#[derive(Debug)]
pub(crate) struct BatchPlanner {
    /// The block the recursive Moho chain is rooted at. Batches start above it.
    genesis: L1BlockCommitment,

    /// The last block planned. `None` until the first walk, and again after a
    /// planning step fails, so that the next commit or tick walks again.
    tip: Option<L1BlockCommitment>,
}

impl BatchPlanner {
    /// Creates a planner that has planned nothing yet.
    pub(crate) fn new(genesis: L1BlockCommitment) -> Self {
        Self { genesis, tip: None }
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
                let range = self.admit(store, block).await?;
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

    /// Plans every block between `tip` and the last block that is proven or
    /// that ends a planned batch.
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

        info!(%tip, base = %cursor, unplanned = unplanned.len(), "planning the blocks above base into ASM batches");
        for block in unplanned.into_iter().rev() {
            top = Some(self.admit(store, block).await?.end());
        }
        if let Some(end) = top {
            queue.enqueue(ProofId::Moho(end));
        }
        self.tip = Some(tip);
        Ok(())
    }

    /// Writes `block`'s batch to the plan table and returns it.
    async fn admit<S: PlanStore + Sync>(
        &mut self,
        store: &S,
        block: L1BlockCommitment,
    ) -> ProverResult<L1Range> {
        let range = L1Range::single(block);
        debug!(%range, "sealing ASM batch");
        store.put_batch(range).await?;
        self.tip = Some(block);
        Ok(range)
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
}
