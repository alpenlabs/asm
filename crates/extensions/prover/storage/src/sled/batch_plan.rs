//! [`BatchPlanDb`] implementation for [`SledProofDb`].

use strata_asm_prover_types::L1Range;
use strata_identifiers::L1BlockCommitment;

use super::{SledProofDb, decode_block_commitment, encode_block_commitment};
use crate::BatchPlanDb;

/// Synchronous batch plan accessors.
///
/// The [`BatchPlanDb`] async trait below delegates to these.
impl SledProofDb {
    /// Records `range` as a planned batch, keyed by its end block.
    pub fn put_batch_range(&self, range: &L1Range) -> Result<(), sled::Error> {
        self.asm_batch_plan.insert(
            encode_block_commitment(&range.end()),
            &encode_block_commitment(&range.start())[..],
        )?;
        Ok(())
    }

    /// Returns the planned batch that ends at `end`, if any.
    pub fn get_batch_range(&self, end: &L1BlockCommitment) -> Result<Option<L1Range>, sled::Error> {
        self.asm_batch_plan
            .get(encode_block_commitment(end))?
            .map(|start| {
                let start = decode_block_commitment(&start);
                L1Range::new(start, *end).ok_or_else(|| {
                    sled::Error::Unsupported(format!(
                        "planned batch ending at {end} starts above it, at {start}"
                    ))
                })
            })
            .transpose()
    }
}

impl BatchPlanDb for SledProofDb {
    type Error = sled::Error;

    async fn put_batch(&self, range: L1Range) -> Result<(), Self::Error> {
        self.put_batch_range(&range)
    }

    async fn get_batch_ending_at(
        &self,
        end: L1BlockCommitment,
    ) -> Result<Option<L1Range>, Self::Error> {
        self.get_batch_range(&end)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use strata_identifiers::{Buf32, L1BlockId};
    use tokio::runtime::Runtime;

    use super::*;
    use crate::sled::test_util::{arb_l1_range, temp_db};

    fn block(height: u32, id: u8) -> L1BlockCommitment {
        L1BlockCommitment::new(height, L1BlockId::from(Buf32::from([id; 32])))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(50))]

        /// Property: a stored batch is found by its end block.
        #[test]
        fn batch_roundtrip(range in arb_l1_range()) {
            let (db, _dir) = temp_db();

            Runtime::new().unwrap().block_on(async {
                db.put_batch(range).await.unwrap();
                prop_assert_eq!(db.get_batch_ending_at(range.end()).await.unwrap(), Some(range));
                Ok(())
            })?;
        }
    }

    /// The end block is the key, so a block at the same height on another
    /// branch, or the start of the batch, finds nothing.
    #[test]
    fn batch_is_found_only_by_its_end() {
        let (db, _dir) = temp_db();
        let range = L1Range::new(block(5, 1), block(8, 1)).unwrap();
        db.put_batch_range(&range).unwrap();

        assert_eq!(db.get_batch_range(&block(8, 1)).unwrap(), Some(range));
        assert_eq!(db.get_batch_range(&block(8, 2)).unwrap(), None);
        assert_eq!(db.get_batch_range(&block(5, 1)).unwrap(), None);
    }

    #[test]
    fn batch_ending_at_the_same_block_is_replaced() {
        let (db, _dir) = temp_db();
        let first = L1Range::new(block(5, 1), block(8, 1)).unwrap();
        let second = L1Range::new(block(7, 1), block(8, 1)).unwrap();
        db.put_batch_range(&first).unwrap();
        db.put_batch_range(&second).unwrap();

        assert_eq!(db.get_batch_range(&block(8, 1)).unwrap(), Some(second));
    }
}
