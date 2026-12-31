//! Bridge deposits and the table that tracks them.

use std::cmp;

use arbitrary::Arbitrary;
use serde::{Deserialize, Serialize};
use ssz::{Decode as SszDecode, DecodeError, Encode as SszEncode};
use ssz_derive::{Decode, Encode};
use strata_asm_common::sorted_vec::SortedVec;
use strata_btc_types::BitcoinAmount;

use crate::{covenant::CovenantIdx, errors::DepositValidationError};

/// A Bitcoin UTXO locked to an N/N multisig of bridge operators.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Encode, Decode)]
pub struct DepositEntry {
    /// Unique identifier assigned by the bridge and carried in the deposit transaction.
    deposit_idx: u32,

    /// The covenant that locked this deposit.
    ///
    /// The active operator set may change later, so each deposit records its own. It stores an
    /// index into the table's covenants rather than a copy of the operator bitmap.
    covenant_idx: CovenantIdx,

    amt: BitcoinAmount,
}

impl PartialOrd for DepositEntry {
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DepositEntry {
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        self.idx().cmp(&other.idx())
    }
}

impl DepositEntry {
    /// Creates a deposit entry.
    pub fn new(idx: u32, covenant_idx: CovenantIdx, amt: BitcoinAmount) -> Self {
        Self {
            deposit_idx: idx,
            covenant_idx,
            amt,
        }
    }

    /// Returns the unique deposit identifier.
    pub fn idx(&self) -> u32 {
        self.deposit_idx
    }

    /// Returns the index of the covenant that controls this deposit.
    ///
    /// Resolve it with [`OperatorTable::covenant`](crate::operator::OperatorTable::covenant).
    pub fn covenant_idx(&self) -> CovenantIdx {
        self.covenant_idx
    }

    /// Returns the amount of Bitcoin locked in this deposit.
    pub fn amt(&self) -> BitcoinAmount {
        self.amt
    }
}

impl<'a> Arbitrary<'a> for DepositEntry {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let deposit_idx: u32 = u.arbitrary()?;
        let covenant_idx: CovenantIdx = u.arbitrary()?;
        let amount: BitcoinAmount = u.arbitrary()?;

        Ok(Self::new(deposit_idx, covenant_idx, amount))
    }
}

/// Deposits not yet assigned to a withdrawal, sorted by deposit index.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnassignedDepositTable {
    deposits: SortedVec<DepositEntry>,
}

#[derive(Debug, Encode, Decode)]
struct UnassignedDepositTableSsz {
    deposits: Vec<DepositEntry>,
}

impl From<&UnassignedDepositTable> for UnassignedDepositTableSsz {
    fn from(value: &UnassignedDepositTable) -> Self {
        Self {
            deposits: value.deposits.to_vec(),
        }
    }
}

impl SszEncode for UnassignedDepositTable {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        UnassignedDepositTableSsz::from(self).ssz_append(buf);
    }

    fn ssz_bytes_len(&self) -> usize {
        UnassignedDepositTableSsz::from(self).ssz_bytes_len()
    }
}

impl SszDecode for UnassignedDepositTable {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let payload = UnassignedDepositTableSsz::from_ssz_bytes(bytes)?;
        let deposits = SortedVec::try_from(payload.deposits).map_err(|_| {
            DecodeError::BytesInvalid("unassigned deposit table entries must stay sorted".into())
        })?;
        Ok(Self { deposits })
    }
}

impl UnassignedDepositTable {
    /// Creates an empty table.
    pub fn new_empty() -> Self {
        Self {
            deposits: SortedVec::new_empty(),
        }
    }

    /// Returns the number of deposits in the table.
    pub fn len(&self) -> u32 {
        self.deposits.len() as u32
    }

    /// Returns whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the deposit with the given index, or `None` if there is none.
    pub fn get(&self, deposit_idx: u32) -> Option<&DepositEntry> {
        self.deposits
            .as_slice()
            .binary_search_by_key(&deposit_idx, |entry| entry.deposit_idx)
            .ok()
            .map(|pos| &self.deposits.as_slice()[pos])
    }

    /// Returns an iterator over all deposits, in index order.
    pub fn deposits(&self) -> impl Iterator<Item = &DepositEntry> {
        self.deposits.iter()
    }

    /// Inserts a deposit. Indices may arrive out of order.
    ///
    /// # Errors
    ///
    /// Returns [`DepositValidationError::DepositIdxAlreadyExists`] if the index is already in the
    /// table.
    pub fn insert(&mut self, entry: DepositEntry) -> Result<(), DepositValidationError> {
        let idx = entry.deposit_idx;
        match self.get(idx) {
            Some(_) => Err(DepositValidationError::DepositIdxAlreadyExists(idx)),
            None => {
                // SortedVec handles insertion and maintains sorted order
                self.deposits.insert(entry);
                Ok(())
            }
        }
    }

    /// Returns the deposit with the smallest index, or `None` if the table is empty.
    pub fn oldest(&self) -> Option<&DepositEntry> {
        self.deposits.as_slice().first()
    }

    /// Removes and returns the deposit with the given index, or `None` if there is none.
    pub fn remove(&mut self, deposit_idx: u32) -> Option<DepositEntry> {
        let entry = self.get(deposit_idx)?.clone();
        self.deposits.remove(&entry);
        Some(entry)
    }
}

#[cfg(test)]
mod tests {
    use proptest::{collection, prelude::*, prop_assert, prop_assert_eq, proptest};
    use strata_btc_types::BitcoinAmount;
    use strata_test_utils_arb::ArbitraryGenerator;

    use super::*;

    #[test]
    fn test_deposit_table_insert_single() {
        let mut table = UnassignedDepositTable::new_empty();
        let entry: DepositEntry = ArbitraryGenerator::new().generate();

        let result = table.insert(entry.clone());
        assert!(result.is_ok());

        assert_eq!(table.len(), 1);
        assert!(!table.is_empty());

        let retrieved = table.get(entry.idx()).expect("must find inserted deposit");
        assert_eq!(&entry, retrieved);
    }

    #[test]
    fn test_deposit_table_insert_duplicate_idx() {
        let mut table = UnassignedDepositTable::new_empty();

        let entry1: DepositEntry = ArbitraryGenerator::new().generate();
        let deposit_idx = entry1.deposit_idx;
        assert!(table.insert(entry1).is_ok());

        let mut entry2: DepositEntry = ArbitraryGenerator::new().generate();
        entry2.deposit_idx = deposit_idx; // Force duplicate index

        let result = table.insert(entry2.clone());
        assert!(matches!(
            result,
            Err(DepositValidationError::DepositIdxAlreadyExists(idx)) if idx == deposit_idx
        ));
    }

    /// Strategy for generating a `Vec` of [`DepositEntry`] with unique indices.
    fn unique_deposit_entries_strategy(count: usize) -> impl Strategy<Value = Vec<DepositEntry>> {
        collection::hash_set(any::<u32>(), count).prop_flat_map(move |indices| {
            let entry_strategies: Vec<_> = indices
                .into_iter()
                .map(|idx| {
                    (any::<u32>(), 1u64..=2_100_000_000_000).prop_map(
                        move |(covenant_idx, sats)| {
                            DepositEntry::new(
                                idx,
                                covenant_idx,
                                BitcoinAmount::try_from(sats).expect(
                                    "generated amount must be within the Bitcoin money supply",
                                ),
                            )
                        },
                    )
                })
                .collect();
            entry_strategies
        })
    }

    proptest! {
        #[test]
        fn test_deposit_table_inserts_and_removals(
            entries in unique_deposit_entries_strategy(10),
        ) {
            let mut table = UnassignedDepositTable::new_empty();
            let len = entries.len() as u32;

            prop_assert_eq!(table.len(), 0);
            prop_assert!(table.is_empty());

            for entry in entries {
                prop_assert!(table.insert(entry).is_ok());
            }
            prop_assert_eq!(table.len(), len);

            // Verify they are stored in sorted order.
            let deposit_indices: Vec<_> = table.deposits().map(|e| e.deposit_idx).collect();
            prop_assert!(deposit_indices.is_sorted());

            let mut removed_indices = Vec::new();
            for i in 0..len {
                let oldest_idx = table.oldest().map(|e| e.idx());
                prop_assert!(oldest_idx.is_some());
                let idx = oldest_idx.unwrap();
                let removed = table.remove(idx);
                prop_assert_eq!(removed.map(|e| e.idx()), Some(idx));
                removed_indices.push(idx);
                prop_assert!(table.len() == (len - i - 1));
            }
            prop_assert!(table.oldest().is_none());

            prop_assert!(removed_indices.is_sorted());
        }
    }
}
