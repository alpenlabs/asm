//! Second layout of the operator table, which tracks each operator's stake per covenant.

use bitcoin::secp256k1::XOnlyPublicKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser};
use ssz_derive::{Decode, Encode};
use strata_asm_bridge_types::{OperatorBitmap, OperatorIdx};
use strata_asm_common::SectionStateVersion;
use strata_crypto::EvenPublicKey;
use strata_identifiers::Buf32;

use super::{OperatorTable, OperatorTableV1, store::OperatorStore};
use crate::covenant::{Covenant, CovenantIdx};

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
/// - If every signer leaves a covenant that still has deposits, nobody can be assigned them, and
///   the next withdrawal they back halts the chain. The current covenant being healthy does not
///   help. The last signer of a covenant must keep its stake until its deposits are gone.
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
