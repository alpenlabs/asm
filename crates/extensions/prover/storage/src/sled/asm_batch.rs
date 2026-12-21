//! [`AsmBatchDb`] implementation for [`SledProofDb`].
//!
//! Each row is one sealed batch, keyed by its end block. The value is a CBOR
//! record holding the start block. CBOR lets the record grow: a field added
//! later with `#[serde(default)]` still reads from older rows, and an older
//! binary skips fields it does not know.

use serde::{Deserialize, Serialize};
use sled::CompareAndSwapError;
use strata_asm_prover_types::L1Range;
use strata_identifiers::L1BlockCommitment;
use thiserror::Error;

use super::{
    SledProofDb, decode_block_commitment, decode_cbor, encode_block_commitment, encode_cbor,
    prune_tree_before,
};
use crate::AsmBatchDb;

/// Errors returned by the sled-backed [`AsmBatchDb`] implementation.
#[derive(Debug, Error)]
pub enum AsmBatchError {
    /// The underlying sled database returned an error.
    #[error("sled: {0}")]
    Db(#[from] sled::Error),

    /// A batch with a different start already ends at `end`.
    #[error(
        "a batch from {stored_start} already ends at {end}, cannot store one from {attempted_start}"
    )]
    ConflictingBatch {
        /// The end block both batches share.
        end: L1BlockCommitment,
        /// The start of the batch already stored.
        stored_start: L1BlockCommitment,
        /// The start of the batch that was refused.
        attempted_start: L1BlockCommitment,
    },
}

/// A sealed batch as stored. The end block is the row's key.
#[derive(Debug, Serialize, Deserialize)]
struct BatchRecord {
    start: L1BlockCommitment,
}

/// Synchronous batch accessors.
///
/// The [`AsmBatchDb`] async trait below delegates to `store_batch` and
/// `get_batch`. `list_batches`, `delete_batch`, and `prune_batches_before`
/// have no async-trait counterpart and exist for the dbtool.
impl SledProofDb {
    /// Records `range` as a sealed batch, keyed by its end block.
    ///
    /// Storing the same range again does nothing.
    ///
    /// # Errors
    ///
    /// [`AsmBatchError::ConflictingBatch`] if a different range already ends at
    /// the same block. The stored batch is left as it was.
    pub fn store_batch(&self, range: &L1Range) -> Result<(), AsmBatchError> {
        let end = range.end();
        let record = encode_cbor(&BatchRecord {
            start: range.start(),
        })?;
        let swap = self.asm_batches.compare_and_swap(
            encode_block_commitment(&end),
            None::<&[u8]>,
            Some(record),
        )?;
        let Err(CompareAndSwapError { current, .. }) = swap else {
            return Ok(());
        };
        let current = current.expect("a swap from no value fails only when a value exists");
        let stored = decode_batch(&end, &current)?;
        if stored != *range {
            return Err(AsmBatchError::ConflictingBatch {
                end,
                stored_start: stored.start(),
                attempted_start: range.start(),
            });
        }
        Ok(())
    }

    /// Returns the sealed batch that ends at `end`, if any.
    pub fn get_batch(&self, end: &L1BlockCommitment) -> Result<Option<L1Range>, sled::Error> {
        self.asm_batches
            .get(encode_block_commitment(end))?
            .map(|record| decode_batch(end, &record))
            .transpose()
    }

    /// Lists every sealed batch, in ascending order of end block.
    ///
    /// # Panics
    ///
    /// On a key that is not a 36-byte block commitment. Only this store writes
    /// the keys.
    pub fn list_batches(&self) -> Result<Vec<L1Range>, sled::Error> {
        self.asm_batches
            .iter()
            .map(|entry| {
                let (key, record) = entry?;
                decode_batch(&decode_block_commitment(&key), &record)
            })
            .collect()
    }

    /// Removes the batch that ends at `end`, returning whether one was present.
    pub fn delete_batch(&self, end: &L1BlockCommitment) -> Result<bool, sled::Error> {
        Ok(self
            .asm_batches
            .remove(encode_block_commitment(end))?
            .is_some())
    }

    /// Removes the batches that end below `before_height`.
    pub fn prune_batches_before(&self, before_height: u32) -> Result<(), sled::Error> {
        prune_tree_before(&self.asm_batches, before_height)
    }
}

/// Rebuilds the batch that ends at `end` from its stored record.
fn decode_batch(end: &L1BlockCommitment, record: &[u8]) -> Result<L1Range, sled::Error> {
    let BatchRecord { start } = decode_cbor(record)?;
    L1Range::new(start, *end).ok_or_else(|| {
        sled::Error::Unsupported(format!(
            "stored batch ending at {end} starts above it, at {start}"
        ))
    })
}

impl AsmBatchDb for SledProofDb {
    type Error = AsmBatchError;

    async fn store_asm_batch(&self, range: L1Range) -> Result<(), Self::Error> {
        self.store_batch(&range)
    }

    async fn get_asm_batch_ending_at(
        &self,
        end: L1BlockCommitment,
    ) -> Result<Option<L1Range>, Self::Error> {
        Ok(self.get_batch(&end)?)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use tokio::runtime::Runtime;

    use super::*;
    use crate::sled::test_util::{arb_l1_range, block, temp_db};

    fn range(start: L1BlockCommitment, end: L1BlockCommitment) -> L1Range {
        L1Range::new(start, end).expect("test ranges ascend")
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(50))]

        /// Property: a stored batch is found by its end block.
        #[test]
        fn batch_roundtrip(stored in arb_l1_range()) {
            let (db, _dir) = temp_db();

            Runtime::new().unwrap().block_on(async {
                db.store_asm_batch(stored).await.unwrap();
                let found = db.get_asm_batch_ending_at(stored.end()).await.unwrap();
                prop_assert_eq!(found, Some(stored));
                Ok(())
            })?;
        }
    }

    /// The end block is the key. Its start, or a block at the same height on
    /// another branch, finds nothing.
    #[test]
    fn batch_is_found_only_by_its_end() {
        let (db, _dir) = temp_db();
        let stored = range(block(5, 1), block(8, 1));
        db.store_batch(&stored).unwrap();

        assert_eq!(db.get_batch(&block(8, 1)).unwrap(), Some(stored));
        assert_eq!(db.get_batch(&block(8, 2)).unwrap(), None);
        assert_eq!(db.get_batch(&block(5, 1)).unwrap(), None);
    }

    #[test]
    fn storing_the_same_batch_again_does_nothing() {
        let (db, _dir) = temp_db();
        let stored = range(block(5, 1), block(8, 1));
        db.store_batch(&stored).unwrap();

        db.store_batch(&stored).unwrap();

        assert_eq!(db.list_batches().unwrap(), vec![stored]);
    }

    /// A sealed range is never cut again, so a second range that ends at the
    /// same block is refused and the first one stays.
    #[test]
    fn a_different_batch_with_the_same_end_is_refused() {
        let (db, _dir) = temp_db();
        let first = range(block(5, 1), block(8, 1));
        let second = range(block(7, 1), block(8, 1));
        db.store_batch(&first).unwrap();

        let err = db.store_batch(&second).unwrap_err();

        assert!(
            matches!(
                err,
                AsmBatchError::ConflictingBatch { end, stored_start, attempted_start }
                    if end == block(8, 1)
                        && stored_start == first.start()
                        && attempted_start == second.start()
            ),
            "unexpected error: {err}"
        );
        assert_eq!(db.get_batch(&block(8, 1)).unwrap(), Some(first));
    }

    /// A record written by a later version, with a field this one does not
    /// know, still reads.
    #[test]
    fn a_record_with_an_unknown_field_still_reads() {
        #[derive(Serialize)]
        struct LaterRecord {
            start: L1BlockCommitment,
            sealed_by: u8,
        }

        let (db, _dir) = temp_db();
        let record = encode_cbor(&LaterRecord {
            start: block(5, 1),
            sealed_by: 3,
        })
        .unwrap();
        db.asm_batches
            .insert(encode_block_commitment(&block(8, 1)), record)
            .unwrap();

        assert_eq!(
            db.get_batch(&block(8, 1)).unwrap(),
            Some(range(block(5, 1), block(8, 1)))
        );
    }

    #[test]
    fn list_delete_and_prune() {
        let (db, _dir) = temp_db();
        let early = range(block(3, 1), block(4, 1));
        let middle = range(block(5, 1), block(9, 1));
        let late = range(block(10, 1), block(12, 1));
        for stored in [late, early, middle] {
            db.store_batch(&stored).unwrap();
        }
        assert_eq!(db.list_batches().unwrap(), vec![early, middle, late]);

        assert!(db.delete_batch(&late.end()).unwrap());
        assert!(!db.delete_batch(&late.end()).unwrap());
        assert_eq!(db.list_batches().unwrap(), vec![early, middle]);

        // Pruning goes by end height and keeps a batch that ends at the cutoff.
        db.prune_batches_before(9).unwrap();
        assert_eq!(db.list_batches().unwrap(), vec![middle]);
    }
}
