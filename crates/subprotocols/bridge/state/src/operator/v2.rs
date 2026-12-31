//! Second layout of the operator table, which tracks each operator's stake per covenant.

use bitcoin::secp256k1::XOnlyPublicKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser};
use ssz_derive::{Decode, Encode};
use strata_asm_bridge_types::{OperatorBitmap, OperatorIdx};
use strata_asm_common::SectionStateVersion;
use strata_crypto::EvenPublicKey;
use strata_identifiers::Buf32;

use super::{OperatorTable, OperatorTableV1, store::OperatorStore};
use crate::{
    covenant::{Covenant, CovenantIdx},
    selection::AssignmentPolicy,
};

/// A covenant and the operators whose stake in it still counts.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Encode, Decode)]
struct StakedCovenant {
    covenant: Covenant,

    /// Signers of `covenant` that have neither unstaked from it nor been slashed.
    ///
    /// Starts as all the signers and only ever loses operators. It has the same length as the
    /// covenant's own bitmap.
    active: OperatorBitmap,
}

impl StakedCovenant {
    fn deactivate(&mut self, idx: OperatorIdx) {
        // Setting a bit past the end would grow the bitmap, so skip operators that are not in it.
        if self.active.is_active(idx) {
            self.active
                .try_set(idx, false)
                .expect("an active index is within the bitmap");
        }
    }
}

/// [`OperatorTable`] that tracks stakes per covenant.
///
/// Operators put up a separate stake for every covenant they sign for. A covenant's signers never
/// change: when an operator leaves the current one, the others form a new covenant with a new key,
/// so the bridge address changes. What the operator keeps depends on how it leaves:
///
/// - **Unstake** ends its part in the covenant that held the stake. It stays in all the others, so
///   unstaking from an old covenant does not affect the current one.
/// - **Slash** ends its part in every covenant.
/// - **Admin removal** only keeps it out of new covenants. It is still assigned withdrawals from
///   every covenant it signed for, since its stakes there are untouched.
///
/// Two effects of these rules need care outside the ASM:
///
/// - If every signer leaves a covenant that still has deposits, nobody can be assigned them.
///   Withdrawals use other deposits instead, but the funds are stuck. The chain halts once a
///   withdrawal finds no deposit that anyone can serve. The last signer of a covenant must keep its
///   stake until its deposits are gone.
/// - The covenant can change while an unstake is waiting to confirm. The unstake then ends a stake
///   in an old covenant, and the operator stays in the current one. To leave that too, it needs a
///   stake there to unstake, or the admin has to remove it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Encode, Decode)]
pub struct OperatorTableV2 {
    /// MuSig2 keys of every operator ever registered, active or not. The position is the
    /// operator's index, so entries are **never removed or reordered**.
    ///
    /// Stored as the x-only bytes, so decoding the state does not lift every key to a curve
    /// point. Serde does check that each key is valid.
    #[serde(
        serialize_with = "serialize_musig2_pks",
        deserialize_with = "deserialize_musig2_pks"
    )]
    operators: Vec<Buf32>,

    /// MuSig2 aggregated key of the current covenant, the last entry of `covenants`.
    ///
    /// Stored as the x-only bytes, like `operators`.
    current_agg_key: Buf32,

    /// Every covenant, oldest first. The last one is current. Deposits refer to them by position,
    /// so entries are **never removed or reordered**.
    covenants: Vec<StakedCovenant>,
}

fn serialize_musig2_pks<S: Serializer>(keys: &[Buf32], serializer: S) -> Result<S::Ok, S::Error> {
    keys.iter()
        .map(|key| EvenPublicKey::try_from(*key).map_err(ser::Error::custom))
        .collect::<Result<Vec<_>, _>>()?
        .serialize(serializer)
}

fn deserialize_musig2_pks<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<Buf32>, D::Error> {
    let keys = Vec::<EvenPublicKey>::deserialize(deserializer)?;
    Ok(keys.into_iter().map(Buf32::from).collect())
}

impl OperatorStore for OperatorTableV2 {
    fn new_empty() -> Self {
        Self {
            operators: Vec::new(),
            current_agg_key: Buf32::zero(),
            covenants: Vec::new(),
        }
    }

    fn next_idx(&self) -> OperatorIdx {
        self.len()
    }

    fn push_operator(&mut self, musig2_pk: Buf32) {
        self.operators.push(musig2_pk);
    }

    fn push_covenant(&mut self, agg_key: XOnlyPublicKey, covenant: Covenant) {
        self.current_agg_key = agg_key.serialize().into();
        let active = covenant.operators().clone();
        self.covenants.push(StakedCovenant { covenant, active });
    }
}

impl OperatorTable for OperatorTableV2 {
    const SECTION_VERSION: SectionStateVersion = 1;

    const ASSIGNMENT_POLICY: AssignmentPolicy = AssignmentPolicy::OperatorFirst;

    fn len(&self) -> u32 {
        self.operators.len() as u32
    }

    fn musig2_pk_bytes(&self, idx: OperatorIdx) -> Option<&Buf32> {
        self.operators.get(idx as usize)
    }

    fn musig2_pks_bytes(&self) -> impl Iterator<Item = &Buf32> {
        self.operators.iter()
    }

    fn current_agg_key(&self) -> XOnlyPublicKey {
        XOnlyPublicKey::from_slice(self.current_agg_key.as_slice())
            .expect("stored from a valid XOnlyPublicKey")
    }

    fn covenants(&self) -> impl DoubleEndedIterator<Item = &Covenant> + ExactSizeIterator {
        self.covenants.iter().map(|entry| &entry.covenant)
    }

    fn assignable_operators(&self, idx: CovenantIdx) -> Option<&OperatorBitmap> {
        self.covenants.get(idx as usize).map(|entry| &entry.active)
    }

    fn slash_operator(&mut self, idx: OperatorIdx) {
        for entry in &mut self.covenants {
            entry.deactivate(idx);
        }
        self.apply_membership_changes(&[], &[idx]);
    }

    fn unstake_operator(&mut self, covenant_idx: CovenantIdx, idx: OperatorIdx) {
        let is_current = covenant_idx == self.current_covenant_idx();
        self.covenants
            .get_mut(covenant_idx as usize)
            .expect("the caller names a known covenant")
            .deactivate(idx);
        if is_current {
            self.apply_membership_changes(&[], &[idx]);
        }
    }
}

/// Migrates the table.
///
/// Every exit was a full one under [`OperatorTableV1`], so an operator still counts in an old
/// covenant only if it is in the current one too. The old table does not record why an operator
/// left, so one that the admin removed does not get its older covenants back.
///
/// # Panics
///
/// Panics if the operator indices are not `0..next_idx`. They are assigned in order and never
/// removed, so this marks a broken invariant.
impl From<OperatorTableV1> for OperatorTableV2 {
    fn from(table: OperatorTableV1) -> Self {
        assert_eq!(
            table.next_idx(),
            table.len(),
            "operator indices must have no gaps"
        );
        let operators = (0..table.len())
            .map(|idx| {
                *table
                    .musig2_pk_bytes(idx)
                    .expect("operator indices must have no gaps")
            })
            .collect();

        let current = table.active_operators();
        let covenants = table
            .covenants()
            .map(|covenant| {
                let mut entry = StakedCovenant {
                    covenant: covenant.clone(),
                    active: covenant.operators().clone(),
                };
                for idx in covenant.operators().active_indices() {
                    if !current.is_active(idx) {
                        entry.deactivate(idx);
                    }
                }
                entry
            })
            .collect();

        Self {
            operators,
            current_agg_key: table.current_agg_key().serialize().into(),
            covenants,
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        hex::DisplayHex,
        secp256k1::{SECP256K1, SecretKey},
    };
    use serde_json::{from_value, json, to_value};
    use ssz::{Decode, Encode};

    use super::*;

    /// Returns the public key of the secret key that repeats `byte`.
    fn key(byte: u8) -> EvenPublicKey {
        let sk = SecretKey::from_slice(&[byte; 32]).unwrap();
        EvenPublicKey::from(sk.public_key(SECP256K1))
    }

    /// Builds a table with two covenants: operators 0 to 2, then 0 to 3.
    fn create_two_covenant_table() -> OperatorTableV2 {
        let mut table = OperatorTableV2::from_operator_list(&[key(1), key(2), key(3)]);
        table.apply_membership_changes(&[key(4)], &[]);
        table
    }

    /// Returns the operators still active in each covenant, oldest first.
    fn active(table: &OperatorTableV2) -> Vec<Vec<OperatorIdx>> {
        let bitmaps = table.covenants.iter().map(|entry| &entry.active);
        bitmaps.map(|b| b.active_indices().collect()).collect()
    }

    #[test]
    fn unstake_from_old_covenant_only_leaves_that_covenant() {
        let mut table = create_two_covenant_table();
        let current = table.current_covenant().clone();

        table.unstake_operator(0, 1);

        assert_eq!(active(&table), [vec![0, 2], vec![0, 1, 2, 3]]);
        assert_eq!(table.current_covenant(), &current);

        // Repeating it changes nothing.
        let before = table.clone();
        table.unstake_operator(0, 1);
        assert_eq!(table, before);
    }

    #[test]
    fn unstake_from_current_covenant_keeps_older_ones() {
        let mut table = create_two_covenant_table();

        table.unstake_operator(1, 1);

        assert_eq!(
            active(&table),
            [vec![0, 1, 2], vec![0, 2, 3], vec![0, 2, 3]]
        );
        assert!(!table.is_active(1));
    }

    #[test]
    fn slash_leaves_every_covenant() {
        let mut table = create_two_covenant_table();
        table.slash_operator(1);
        assert_eq!(active(&table), [vec![0, 2], vec![0, 2, 3], vec![0, 2, 3]]);

        // Operator 3 never signed for the first covenant.
        table.slash_operator(3);
        assert_eq!(
            active(&table),
            [vec![0, 2], vec![0, 2], vec![0, 2], vec![0, 2]]
        );
    }

    /// The operator is out of the current covenant, but its older stakes can still be slashed.
    #[test]
    fn slash_after_admin_removal_leaves_older_covenants() {
        let mut table = create_two_covenant_table();
        table.apply_membership_changes(&[], &[1]);
        let covenant_count = table.covenants().len();

        table.slash_operator(1);

        assert_eq!(active(&table), [vec![0, 2], vec![0, 2, 3], vec![0, 2, 3]]);
        assert_eq!(table.covenants().len(), covenant_count);
    }

    #[test]
    fn admin_removal_keeps_older_covenants_until_unstake() {
        let mut table = create_two_covenant_table();

        table.apply_membership_changes(&[], &[1]);
        assert_eq!(
            active(&table),
            [vec![0, 1, 2], vec![0, 1, 2, 3], vec![0, 2, 3]]
        );

        table.unstake_operator(1, 1);
        assert_eq!(
            active(&table),
            [vec![0, 1, 2], vec![0, 2, 3], vec![0, 2, 3]]
        );
    }

    #[test]
    #[should_panic(expected = "Cannot have empty multisig")]
    fn unstake_of_last_operator_panics() {
        OperatorTableV2::from_operator_list(&[key(1)]).unstake_operator(0, 0);
    }

    #[test]
    fn migration_keeps_operators_and_covenants() {
        let mut old = OperatorTableV1::from_operator_list(&[key(1), key(2), key(3)]);
        old.unstake_operator(0, 1);
        old.apply_membership_changes(&[key(4)], &[]);

        let new = OperatorTableV2::from(old.clone());

        assert!(new.musig2_pks_bytes().eq(old.musig2_pks_bytes()));
        assert!(new.covenants().eq(old.covenants()));
        assert_eq!(new.next_idx(), old.next_idx());
        assert_eq!(new.current_agg_key(), old.current_agg_key());
        // Operator 1 had already left everything.
        assert_eq!(active(&new), [vec![0, 2], vec![0, 2], vec![0, 2, 3]]);
    }

    /// Both layouts treat additions and slashes the same, so the order of migrating and applying
    /// one must not matter.
    #[test]
    fn migration_commutes_with_additions_and_slashes() {
        let old = OperatorTableV1::from_operator_list(&[key(1), key(2), key(3)]);

        let mut updated_first = old.clone();
        updated_first.apply_membership_changes(&[key(4)], &[]);
        updated_first.slash_operator(1);

        let mut migrated_first = OperatorTableV2::from(old);
        migrated_first.apply_membership_changes(&[key(4)], &[]);
        migrated_first.slash_operator(1);

        assert_eq!(OperatorTableV2::from(updated_first), migrated_first);
    }

    /// Pins the consensus encoding, with an operator that left only the older covenant.
    #[test]
    fn ssz_layout() {
        let mut table = create_two_covenant_table();
        table.unstake_operator(0, 1);

        let expected = concat!(
            // Offset of the operators, aggregated key, offset of the covenants.
            "28000000",
            "b5f2be8bd886124a8af1e3cb52a209ecbb9b5307f77696fa775aeb7a0f4e3bee",
            "a8000000",
            // Operators: x-only keys.
            "1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f",
            "4d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766",
            "531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337",
            "462779ad4aad39514614751a71085f2f10e1c7a593e4e030efb5b8721ce55b0b",
            // Offset of each entry in the covenant list.
            "080000004c000000",
            // Entries: field offsets, covenant (field offsets, script, signers), active operators.
            "080000003b000000",
            "080000002a000000",
            "5120c2b426d796f74a27104fcaaf8e56e73733d3b0a5a00e599ad771083780d11dc1",
            "030000000800000007",
            "030000000800000005",
            "080000003b000000",
            "080000002a000000",
            "51209373b82caafd908933d2f74ab117da4e2b155c972f353b260ac75caea58236f3",
            "04000000080000000f",
            "04000000080000000f",
        );
        let bytes = table.as_ssz_bytes();
        assert_eq!(bytes.to_lower_hex_string(), expected);
        assert_eq!(OperatorTableV2::from_ssz_bytes(&bytes).unwrap(), table);
    }

    #[test]
    fn json() {
        let mut table = OperatorTableV2::from_operator_list(&[key(1), key(2), key(3)]);
        table.unstake_operator(0, 1);
        let expected = json!({
            "operators": [key(1), key(2), key(3)],
            "current_agg_key": "a4b847409384f1e26d761fb12cea544407f016d27329bd95b748f2c9e9aa8eba",
            "covenants": [
                {
                    "covenant": {
                        "script": "5120c2b426d796f74a27104fcaaf8e56e73733d3b0a5a00e599ad771083780d11dc1",
                        "operators": {"len": 3, "active": [0, 1, 2]},
                    },
                    "active": {"len": 3, "active": [0, 2]},
                },
                {
                    "covenant": {
                        "script": "5120590820c9e669a3366582c39d4e77da7123479f48ac0bd6e41bfaf2a47aeffdc3",
                        "operators": {"len": 3, "active": [0, 2]},
                    },
                    "active": {"len": 3, "active": [0, 2]},
                },
            ],
        });
        assert_eq!(to_value(&table).unwrap(), expected);
        assert_eq!(from_value::<OperatorTableV2>(expected).unwrap(), table);
    }
}
