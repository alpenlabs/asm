//! Storage trait for the block ranges of sealed ASM batches.

use std::fmt::Debug;

use strata_asm_prover_types::L1Range;
use strata_identifiers::L1BlockCommitment;

/// Persistence for sealed ASM batches.
///
/// A batch is the run of blocks that one ASM step proof covers. Recording a
/// range before its proofs are queued keeps it fixed across restarts and
/// changes to the batch size. Proofs are keyed by range, so a sealed range is
/// never cut again: a second cut over the same blocks would leave the first
/// proof unused. Batches are keyed by their end block, and storing a different
/// range that ends at the same block fails.
///
/// That is the only overlap the store refuses. Ranges that overlap with
/// different ends may be cuts of one chain or batches on two branches that
/// share a start block, and the store cannot tell which. Keeping the ranges on
/// one chain apart is the caller's job.
pub trait AsmBatchDb {
    /// The error type returned by database operations.
    type Error: Debug;

    /// Records `range` as a sealed batch.
    ///
    /// Storing the same range again does nothing. Storing a different range
    /// that ends at the same block fails.
    fn store_asm_batch(
        &self,
        range: L1Range,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Returns the sealed batch that ends at `end`, if any.
    fn get_asm_batch_ending_at(
        &self,
        end: L1BlockCommitment,
    ) -> impl Future<Output = Result<Option<L1Range>, Self::Error>> + Send;
}
