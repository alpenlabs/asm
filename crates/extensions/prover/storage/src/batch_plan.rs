//! Storage trait for the block ranges ASM step proofs are planned over.

use std::fmt::Debug;

use strata_asm_prover_types::L1Range;
use strata_identifiers::L1BlockCommitment;

/// Persistence for planned ASM batches.
///
/// A batch is the range of blocks one ASM step proof covers. Proofs are keyed
/// by their range, so a range is written once, when the prover seals it, and
/// is never derived again from configuration. Changing the batch size then
/// moves only the boundaries still to be planned, not those of proofs already
/// paid for.
pub trait BatchPlanDb {
    /// The error type returned by database operations.
    type Error: Debug;

    /// Records `range` as a planned batch, replacing any batch that ends at
    /// the same block.
    fn put_batch(&self, range: L1Range) -> impl Future<Output = Result<(), Self::Error>> + Send;

    /// Returns the planned batch that ends at `end`, if any.
    fn get_batch_ending_at(
        &self,
        end: L1BlockCommitment,
    ) -> impl Future<Output = Result<Option<L1Range>, Self::Error>> + Send;
}
