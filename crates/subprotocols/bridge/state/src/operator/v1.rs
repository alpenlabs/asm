//! First layout of the operator table.
//!
//! Deployed chains commit to this encoding, so it **MUST NOT** change. Put a new layout in a
//! module of its own.

use std::cmp;

use bitcoin::secp256k1::XOnlyPublicKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser};
use ssz::{Decode as SszDecode, DecodeError, Encode as SszEncode};
use ssz_derive::{Decode, Encode};
use strata_asm_bridge_types::{OperatorBitmap, OperatorIdx};
use strata_asm_common::{SectionStateVersion, sorted_vec::SortedVec};
use strata_btc_types::BitcoinXOnlyPublicKey;
use strata_crypto::EvenPublicKey;
use strata_identifiers::Buf32;

use super::{OperatorTable, store::OperatorStore};
use crate::{
    covenant::{Covenant, CovenantHistory, CovenantIdx},
    selection::AssignmentPolicy,
};

/// A registered bridge operator.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, Encode, Decode)]
struct OperatorEntry {
    idx: OperatorIdx,

    /// Key this operator contributes to the MuSig2 aggregated key.
    ///
    /// Stored as the x-only bytes, which is how the key encodes in SSZ anyway. Decoding the state
    /// then skips lifting every key to a curve point, so it does not check that the bytes are a
    /// valid point. New keys only enter through `OperatorTable::apply_membership_changes`, which
    /// takes [`EvenPublicKey`]s. The proof chain binds any state we decode to one built that
    /// way.
    ///
    /// Serde goes through [`EvenPublicKey`], so it still rejects bytes that are not a valid key.
    #[serde(
        serialize_with = "serialize_musig2_pk",
        deserialize_with = "deserialize_musig2_pk"
    )]
    musig2_pk: Buf32,
}

fn serialize_musig2_pk<S: Serializer>(key: &Buf32, serializer: S) -> Result<S::Ok, S::Error> {
    EvenPublicKey::try_from(*key)
        .map_err(ser::Error::custom)?
        .serialize(serializer)
}

fn deserialize_musig2_pk<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Buf32, D::Error> {
    EvenPublicKey::deserialize(deserializer).map(Buf32::from)
}

impl PartialOrd for OperatorEntry {
    fn partial_cmp(&self, other: &Self) -> Option<cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OperatorEntry {
    fn cmp(&self, other: &Self) -> cmp::Ordering {
        self.idx.cmp(&other.idx)
    }
}

/// [`OperatorTable`] that stores each operator's index next to its key, sorted by index.
///
/// It does not track stakes per covenant, so every exit is a full one. An operator that leaves the
/// current covenant for any reason gets no more withdrawals, even from older covenants.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperatorTableV1 {
    /// Index the next new operator will get.
    next_idx: OperatorIdx,

    /// Every operator ever registered, active or not.
    operators: SortedVec<OperatorEntry>,

    /// MuSig2 aggregated key of the active operators.
    ///
    /// Always matches the last entry of `covenant_history`. Stored as bytes, so decoding the state
    /// does not lift it to a curve point.
    agg_key: BitcoinXOnlyPublicKey,

    /// Covenants across membership changes. The last entry holds the active operator set.
    covenant_history: CovenantHistory,
}

#[derive(Debug, Encode, Decode)]
struct OperatorTableV1Ssz {
    next_idx: OperatorIdx,
    operators: Vec<OperatorEntry>,
    agg_key: BitcoinXOnlyPublicKey,
    covenant_history: CovenantHistory,
}

impl From<&OperatorTableV1> for OperatorTableV1Ssz {
    fn from(value: &OperatorTableV1) -> Self {
        Self {
            next_idx: value.next_idx,
            operators: value.operators.to_vec(),
            agg_key: value.agg_key,
            covenant_history: value.covenant_history.clone(),
        }
    }
}

impl SszEncode for OperatorTableV1 {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        OperatorTableV1Ssz::from(self).ssz_append(buf);
    }

    fn ssz_bytes_len(&self) -> usize {
        OperatorTableV1Ssz::from(self).ssz_bytes_len()
    }
}

impl SszDecode for OperatorTableV1 {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let payload = OperatorTableV1Ssz::from_ssz_bytes(bytes)?;
        let operators = SortedVec::try_from(payload.operators).map_err(|_| {
            DecodeError::BytesInvalid("operator table entries must stay sorted".into())
        })?;
        Ok(Self {
            next_idx: payload.next_idx,
            operators,
            agg_key: payload.agg_key,
            covenant_history: payload.covenant_history,
        })
    }
}

impl OperatorStore for OperatorTableV1 {
    fn new_empty() -> Self {
        Self {
            next_idx: 0,
            operators: SortedVec::new_empty(),
            agg_key: BitcoinXOnlyPublicKey::new([1u8; 32].into())
                .expect("placeholder is a valid x-only key"),
            covenant_history: CovenantHistory::new_empty(),
        }
    }

    fn next_idx(&self) -> OperatorIdx {
        self.next_idx
    }

    fn push_operator(&mut self, musig2_pk: Buf32) {
        self.operators.insert(OperatorEntry {
            idx: self.next_idx,
            musig2_pk,
        });
        self.next_idx += 1;
    }

    fn push_covenant(&mut self, agg_key: XOnlyPublicKey, covenant: Covenant) {
        self.agg_key = agg_key.into();
        self.covenant_history.push(covenant);
    }
}

impl OperatorTable for OperatorTableV1 {
    const SECTION_VERSION: SectionStateVersion = 0;

    const ASSIGNMENT_POLICY: AssignmentPolicy = AssignmentPolicy::DepositFirst;

    fn len(&self) -> u32 {
        self.operators.len() as u32
    }

    fn musig2_pk_bytes(&self, idx: OperatorIdx) -> Option<&Buf32> {
        let operators = self.operators.as_slice();
        operators
            .binary_search_by_key(&idx, |entry| entry.idx)
            .ok()
            .map(|pos| &operators[pos].musig2_pk)
    }

    fn musig2_pks_bytes(&self) -> impl Iterator<Item = &Buf32> {
        self.operators.iter().map(|entry| &entry.musig2_pk)
    }

    fn current_agg_key(&self) -> XOnlyPublicKey {
        self.agg_key.to_xonly_public_key()
    }

    fn covenants(&self) -> impl DoubleEndedIterator<Item = &Covenant> + ExactSizeIterator {
        self.covenant_history.iter()
    }

    fn assignable_operators(&self, idx: CovenantIdx) -> Option<&OperatorBitmap> {
        self.covenant(idx).map(|_| self.active_operators())
    }

    fn slash_operator(&mut self, idx: OperatorIdx) {
        self.apply_membership_changes(&[], &[idx]);
    }

    fn unstake_operator(&mut self, _covenant_idx: CovenantIdx, idx: OperatorIdx) {
        self.apply_membership_changes(&[], &[idx]);
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        hex::DisplayHex,
        secp256k1::{SECP256K1, SecretKey},
    };
    use serde_json::{from_value, json, to_value};

    use super::*;

    /// Builds a table from fixed keys, with operator 1 of 3 removed.
    fn create_fixed_operator_table() -> OperatorTableV1 {
        let keys: Vec<_> = (1..=3u8)
            .map(|byte| {
                let sk = SecretKey::from_slice(&[byte; 32]).unwrap();
                EvenPublicKey::from(sk.public_key(SECP256K1))
            })
            .collect();
        let mut table = OperatorTableV1::from_operator_list(&keys);
        table.apply_membership_changes(&[], &[1]);
        table
    }

    #[test]
    fn test_operator_entry_ssz_layout() {
        // The generator point: secret key 1. Its y coordinate is even.
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = 1;
        let sk = SecretKey::from_slice(&sk_bytes).unwrap();
        let table = OperatorTableV1::from_operator_list(&[sk.public_key(SECP256K1).into()]);
        let entry = &table.operators.as_slice()[0];

        // Layout: the `u32` index in little-endian, then the 32-byte x-only key.
        let expected = hex::decode(concat!(
            "00000000",
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        ))
        .unwrap();
        assert_eq!(entry.as_ssz_bytes(), expected);
        assert_eq!(&OperatorEntry::from_ssz_bytes(&expected).unwrap(), entry);
    }

    /// Pins the consensus encoding of the whole table, after a removal and a later addition.
    #[test]
    fn test_operator_table_ssz_layout() {
        let mut table = create_fixed_operator_table();
        let sk = SecretKey::from_slice(&[4; 32]).unwrap();
        table.apply_membership_changes(&[sk.public_key(SECP256K1).into()], &[]);

        let expected = concat!(
            // Next index, then the offset of the operators.
            "04000000",
            "2c000000",
            // Aggregated key, then the offset of the covenant history.
            "70ff3d5d0d83a449ec72fda23a591cede3b3ad3baecace1e8c69356993e0998a",
            "bc000000",
            // Operators: index and x-only key.
            "00000000",
            "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
            "01000000",
            "4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766",
            "02000000",
            "531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337",
            "03000000",
            "462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b",
            // Covenant history: offset of the list, then the offset of each covenant.
            "04000000",
            "0c0000003f00000072000000",
            // Covenants: field offsets, script, operator bitmap.
            "080000002a000000",
            "5120c2b426d796f74a27104fcaaf8e56e73733d3b0a5a00e599ad771083780d11dc1",
            "030000000800000007",
            "080000002a000000",
            "5120590820c9e669a3366582c39d4e77da7123479f48ac0bd6e41bfaf2a47aeffdc3",
            "030000000800000005",
            "080000002a000000",
            "51204600cf0119cdef0cf4a5f05ea109e7c975d922346c676cd0608ea2dce32e3325",
            "04000000080000000d",
        );
        let bytes = table.as_ssz_bytes();
        assert_eq!(bytes.to_lower_hex_string(), expected);
        assert_eq!(OperatorTableV1::from_ssz_bytes(&bytes).unwrap(), table);
    }

    #[test]
    fn test_operator_table_json() {
        let table = create_fixed_operator_table();
        let expected = json!({
            "next_idx": 3,
            "operators": [
                {"idx": 0, "musig2_pk": "021b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f"},
                {"idx": 1, "musig2_pk": "024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766"},
                {"idx": 2, "musig2_pk": "02531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337"},
            ],
            "agg_key": "a4b847409384f1e26d761fb12cea544407f016d27329bd95b748f2c9e9aa8eba",
            "covenant_history": {"covenants": [
                {"script": "5120c2b426d796f74a27104fcaaf8e56e73733d3b0a5a00e599ad771083780d11dc1", "operators": {"len": 3, "active": [0, 1, 2]}},
                {"script": "5120590820c9e669a3366582c39d4e77da7123479f48ac0bd6e41bfaf2a47aeffdc3", "operators": {"len": 3, "active": [0, 2]}},
            ]},
        });
        assert_eq!(to_value(&table).unwrap(), expected);
        assert_eq!(from_value::<OperatorTableV1>(expected).unwrap(), table);
    }

    #[test]
    fn test_operator_entry_json_matches_even_public_key() {
        let sk = SecretKey::from_slice(&[1; 32]).unwrap();
        let key = EvenPublicKey::from(sk.public_key(SECP256K1));
        let table = OperatorTableV1::from_operator_list(&[key]);
        let entry = &table.operators.as_slice()[0];

        let expected = json!({ "idx": 0, "musig2_pk": key });
        assert_eq!(to_value(entry).unwrap(), expected);
        assert_eq!(&from_value::<OperatorEntry>(expected).unwrap(), entry);
    }
}
