//! Bridge operators and the history of their covenants.

use std::cmp;

use bitcoin::{
    ScriptBuf,
    secp256k1::{PublicKey, SECP256K1, XOnlyPublicKey},
};
use musig2::KeyAggContext;
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser};
use ssz::{Decode as SszDecode, DecodeError, Encode as SszEncode};
use ssz_derive::{Decode, Encode};
use strata_asm_bridge_types::{OperatorBitmap, OperatorIdx};
use strata_asm_common::{
    logging::{debug, info, warn},
    sorted_vec::SortedVec,
};
use strata_btc_types::BitcoinXOnlyPublicKey;
use strata_crypto::EvenPublicKey;
use strata_identifiers::Buf32;
use thiserror::Error;

/// A registered bridge operator.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, Encode, Decode)]
pub struct OperatorEntry {
    idx: OperatorIdx,

    /// Key this operator contributes to the MuSig2 aggregated key.
    ///
    /// Stored as the x-only bytes, which is how the key encodes in SSZ anyway. Decoding the state
    /// then skips lifting every key to a curve point, so it does not check that the bytes are a
    /// valid point. New keys only enter through `OperatorTable::add_operators`, which takes an
    /// [`EvenPublicKey`]. The proof chain binds any state we decode to one built that way.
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
        self.idx().cmp(&other.idx())
    }
}

impl OperatorEntry {
    /// Returns the unique operator index.
    pub fn idx(&self) -> OperatorIdx {
        self.idx
    }

    /// Returns the key this operator contributes to the MuSig2 aggregated key.
    ///
    /// Use [`Self::musig2_pk_bytes`] when the x-only bytes are enough, since this lifts the key
    /// to a curve point.
    ///
    /// # Panics
    ///
    /// Panics if the stored bytes are not a valid x-only key. Keys only enter the table as an
    /// [`EvenPublicKey`], so this marks a broken invariant.
    pub fn musig2_pk(&self) -> EvenPublicKey {
        EvenPublicKey::try_from(self.musig2_pk).expect("stored from a valid EvenPublicKey")
    }

    /// Returns the MuSig2 public key as its x-only bytes, without lifting it to a curve point.
    pub fn musig2_pk_bytes(&self) -> &Buf32 {
        &self.musig2_pk
    }
}

/// Builds a key-path-only P2TR script for the provided aggregated operator key.
pub fn build_nn_script(agg_key: XOnlyPublicKey) -> ScriptBuf {
    ScriptBuf::new_p2tr(SECP256K1, agg_key, None)
}

/// Script that locks a covenant's deposits, restricted to P2TR.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ScriptBuf")]
pub(crate) struct CovenantScript(ScriptBuf);

/// Error returned when a [`CovenantScript`] is built from a script that is not P2TR.
#[derive(Debug, Error)]
#[error("covenant script must be P2TR")]
pub(crate) struct NotP2trScript;

impl CovenantScript {
    /// Builds the key-path-only script for `agg_key`.
    pub(crate) fn from_agg_key(agg_key: XOnlyPublicKey) -> Self {
        Self(build_nn_script(agg_key))
    }
}

impl TryFrom<ScriptBuf> for CovenantScript {
    type Error = NotP2trScript;

    fn try_from(script: ScriptBuf) -> Result<Self, Self::Error> {
        if script.is_p2tr() {
            Ok(Self(script))
        } else {
            Err(NotP2trScript)
        }
    }
}

// The length is fixed, but existing state encodes the script as a variable-length list.
impl SszEncode for CovenantScript {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(self.0.as_bytes());
    }

    fn ssz_bytes_len(&self) -> usize {
        self.0.len()
    }
}

impl SszDecode for CovenantScript {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::try_from(ScriptBuf::from(bytes.to_vec()))
            .map_err(|err| DecodeError::BytesInvalid(err.to_string()))
    }
}

/// Position of a [`Covenant`] within [`CovenantHistory`].
///
/// The history is append-only, so the position never changes. Deposits store it to identify
/// their covenant without copying the operator bitmap.
///
/// This is not the bridge node's `CovenantId`, which identifies a covenant by its aggregated key
/// and activation height.
pub type CovenantIdx = u32;

/// A covenant of the bridge: one N/N multisig configuration, current or past.
///
/// # Coherence Invariant
///
/// `script` **MUST** be the key-path-only P2TR derived from the MuSig2 aggregation of exactly the
/// operators set in `operators`. Validation relies on both fields describing the same operator set.
///
/// The constructor cannot check this, since it does not have the operator public keys.
/// `OperatorTable::record_covenant`, the only production caller, derives the script from the same
/// bitmap it stores.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Encode, Decode)]
pub struct Covenant {
    /// Key-path-only P2TR script (no merkle root) for the aggregated key of `operators`.
    script: CovenantScript,

    /// Operators that were active when `script` was current.
    operators: OperatorBitmap,
}

impl Covenant {
    /// Pairs a `script` with its active `operators`, without validation.
    ///
    /// The caller **MUST** uphold the coherence invariant documented on [`Covenant`].
    pub(crate) fn new(script: CovenantScript, operators: OperatorBitmap) -> Self {
        Self { script, operators }
    }

    /// Returns the key-path-only P2TR script for this configuration.
    pub fn script(&self) -> &ScriptBuf {
        &self.script.0
    }

    /// Returns the bitmap of operators that were active in this configuration.
    pub fn operators(&self) -> &OperatorBitmap {
        &self.operators
    }
}

/// Append-only history of the bridge's covenants, oldest first.
///
/// The last entry is the current operator set. Entries are **never removed or reordered**, because
/// deposits refer to them by position (see [`CovenantIdx`]).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Encode, Decode)]
pub struct CovenantHistory {
    covenants: Vec<Covenant>,
}

impl CovenantHistory {
    /// Creates an empty history. Only used during bootstrap, before the first set is recorded.
    pub(crate) fn new_empty() -> Self {
        Self {
            covenants: Vec::new(),
        }
    }

    /// Appends a configuration and returns its stable index.
    pub(crate) fn push(&mut self, entry: Covenant) -> CovenantIdx {
        self.covenants.push(entry);
        (self.covenants.len() - 1) as CovenantIdx
    }

    /// Returns the configuration at `idx`, or `None` if it is out of range.
    pub fn get(&self, idx: CovenantIdx) -> Option<&Covenant> {
        self.covenants.get(idx as usize)
    }

    /// Returns the index of the current (most recent) configuration.
    ///
    /// # Panics
    ///
    /// Panics if the history is empty, which can only happen before bootstrap completes.
    pub fn current_idx(&self) -> CovenantIdx {
        assert!(
            !self.covenants.is_empty(),
            "covenant history should never be empty"
        );
        (self.covenants.len() - 1) as CovenantIdx
    }

    /// Returns the current (most recent) configuration.
    ///
    /// # Panics
    ///
    /// Panics if the history is empty, which can only happen before bootstrap completes.
    pub fn current(&self) -> &Covenant {
        self.covenants
            .last()
            .expect("covenant history should never be empty")
    }

    /// Returns an iterator over all configurations in chronological order.
    pub fn iter(&self) -> impl Iterator<Item = &Covenant> {
        self.covenants.iter()
    }
}

#[cfg(test)]
impl CovenantHistory {
    /// Builds a history with a single configuration holding `operators` (index 0).
    ///
    /// The script is derived from a placeholder key, since tests resolving a notary set only care
    /// about the recorded operator bitmap.
    pub(crate) fn single_for_test(operators: OperatorBitmap) -> Self {
        let placeholder_agg_key = BitcoinXOnlyPublicKey::new([1u8; 32].into()).unwrap();
        let mut history = Self::new_empty();
        history.push(Covenant::new(
            CovenantScript::from_agg_key(placeholder_agg_key.to_xonly_public_key()),
            operators,
        ));
        history
    }
}

/// Registered bridge operators, sorted by index.
///
/// Indices are assigned sequentially from 0 and never reused, even after an operator is removed.
/// Index `u32::MAX` is never assigned: withdrawals use it to mean "no selected operator".
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OperatorTable {
    /// Index the next new operator will get.
    next_idx: OperatorIdx,

    /// Every operator ever registered, active or not.
    operators: SortedVec<OperatorEntry>,

    /// MuSig2 aggregated key of the active operators.
    ///
    /// Always matches the last entry of `covenant_history`.
    agg_key: BitcoinXOnlyPublicKey,

    /// Covenants across membership changes. The last entry holds the active operator set.
    covenant_history: CovenantHistory,
}

#[derive(Debug, Encode, Decode)]
struct OperatorTableSsz {
    next_idx: OperatorIdx,
    operators: Vec<OperatorEntry>,
    agg_key: BitcoinXOnlyPublicKey,
    covenant_history: CovenantHistory,
}

impl From<&OperatorTable> for OperatorTableSsz {
    fn from(value: &OperatorTable) -> Self {
        Self {
            next_idx: value.next_idx,
            operators: value.operators.to_vec(),
            agg_key: value.agg_key,
            covenant_history: value.covenant_history.clone(),
        }
    }
}

impl SszEncode for OperatorTable {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        OperatorTableSsz::from(self).ssz_append(buf);
    }

    fn ssz_bytes_len(&self) -> usize {
        OperatorTableSsz::from(self).ssz_bytes_len()
    }
}

impl SszDecode for OperatorTable {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let payload = OperatorTableSsz::from_ssz_bytes(bytes)?;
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

impl OperatorTable {
    /// Creates a table with `operators` as the initial active set, skipping duplicate keys.
    ///
    /// # Panics
    ///
    /// Panics if `operators` is empty.
    pub fn from_operator_list(operators: &[EvenPublicKey]) -> Self {
        if operators.is_empty() {
            panic!(
                "Cannot create operator table with empty entries - at least one operator is required"
            );
        }

        // Placeholder so the table is fully initialized before we compute the real aggregated key.
        let placeholder_agg_key = BitcoinXOnlyPublicKey::new([1u8; 32].into()).unwrap();

        let mut table = Self {
            next_idx: 0,
            operators: SortedVec::new_empty(),
            agg_key: placeholder_agg_key,
            covenant_history: CovenantHistory::new_empty(),
        };

        // Reuse membership change flow to handle deduplication and seed script history.
        table.apply_membership_changes(operators, &[]);

        table
    }

    /// Returns the number of registered operators, including inactive ones.
    pub fn len(&self) -> u32 {
        self.operators.len() as u32
    }

    /// Returns whether the operator table is empty.
    pub fn is_empty(&self) -> bool {
        self.operators.is_empty()
    }

    /// Returns all registered operators, including inactive ones.
    pub fn operators(&self) -> &[OperatorEntry] {
        self.operators.as_slice()
    }

    /// Returns the MuSig2 aggregated key of the active operators.
    pub fn agg_key(&self) -> &BitcoinXOnlyPublicKey {
        &self.agg_key
    }

    /// Returns the covenant history, oldest first.
    ///
    /// Slash and unstake validation uses these, since a stake connector may belong to an earlier
    /// operator set.
    pub fn covenant_history(&self) -> &CovenantHistory {
        &self.covenant_history
    }

    /// Returns the configuration at `idx`, or `None` if it is out of range.
    pub fn covenant(&self, idx: CovenantIdx) -> Option<&Covenant> {
        self.covenant_history.get(idx)
    }

    /// Returns the index of the current covenant.
    pub fn current_covenant_idx(&self) -> CovenantIdx {
        self.covenant_history.current_idx()
    }

    /// Returns the current covenant.
    pub fn current_covenant(&self) -> &Covenant {
        self.covenant_history.current()
    }

    /// Returns the operator with the given index, or `None` if there is none.
    pub fn get(&self, idx: OperatorIdx) -> Option<&OperatorEntry> {
        self.operators
            .as_slice()
            .binary_search_by_key(&idx, |e| e.idx)
            .ok()
            .map(|i| &self.operators.as_slice()[i])
    }

    /// Returns whether the operator is active in the current N/N multisig.
    ///
    /// Returns `false` for an unknown index.
    pub fn is_active(&self, idx: OperatorIdx) -> bool {
        self.active_operators().is_active(idx)
    }

    /// Returns the bitmap of currently active operators.
    pub fn active_operators(&self) -> &OperatorBitmap {
        self.current_covenant().operators()
    }

    /// Adds and removes operators. If the active set changed, also updates the aggregated key and
    /// records the new covenant.
    ///
    /// A key that is already registered is skipped, even if its operator is inactive. A removed
    /// operator therefore cannot rejoin with the same key.
    ///
    /// Additions are processed before removals, so a removal wins if it names an index that was
    /// just added.
    ///
    /// # Panics
    ///
    /// Panics if:
    /// - The changes would leave no active operators
    /// - `next_idx` reaches `u32::MAX`, which is reserved
    pub fn apply_membership_changes(
        &mut self,
        add_members: &[EvenPublicKey],
        remove_members: &[OperatorIdx],
    ) {
        // Start from the current active set and mutate a copy. The set is empty only while
        // bootstrapping, before the first covenant is recorded.
        let initial_active = self
            .covenant_history
            .iter()
            .last()
            .map(|h| h.operators().clone())
            .unwrap_or_else(OperatorBitmap::new_empty);

        let mut active = initial_active.clone();
        self.add_operators(&mut active, add_members);
        self.remove_operators(&mut active, remove_members);

        // Record a new configuration only if the resolved set actually changed.
        if active != initial_active {
            self.record_covenant(active);
        }
    }

    /// Recomputes the aggregated key for `active` and records the resulting N/N configuration.
    ///
    /// # Panics
    ///
    /// Panics if `active` has no active operators.
    fn record_covenant(&mut self, active: OperatorBitmap) {
        let agg_key = self.calculate_aggregated_key(&active);
        self.agg_key = agg_key.into();
        // The recomputed aggregated key changes the N/N deposit lock script, so surface it.
        info!(
            active_operators = active.active_indices().count(),
            agg_key = ?self.agg_key,
            "Recomputed N/N aggregated key after membership change"
        );
        self.covenant_history
            .push(Covenant::new(CovenantScript::from_agg_key(agg_key), active));
    }

    /// Registers new operators and marks them active in `active`, skipping known keys.
    ///
    /// # Panics
    ///
    /// Panics if `next_idx` reaches `u32::MAX`.
    fn add_operators(&mut self, active: &mut OperatorBitmap, operators: &[EvenPublicKey]) {
        for musig2_pk in operators {
            let musig2_pk_bytes = Buf32::from(*musig2_pk);

            // Check if it already exists in the table (which handles both existing operators
            // and internal duplicates in the input list, as the first occurrence is added)
            if self
                .operators
                .iter()
                .any(|op| op.musig2_pk_bytes() == &musig2_pk_bytes)
            {
                warn!(?musig2_pk, "Skipping duplicate operator");
                continue;
            }

            if self.next_idx == u32::MAX {
                panic!("Operator index space exhausted: u32::MAX is reserved as a sentinel");
            }

            let idx = self.next_idx;
            let entry = OperatorEntry {
                idx,
                musig2_pk: musig2_pk_bytes,
            };

            // SortedVec handles insertion and maintains sorted order
            self.operators.insert(entry);

            // Set new operator as active in bitmap
            active
                .try_set(idx, true)
                .expect("Sequential operator insertion should always succeed");

            debug!(operator_idx = idx, "Added operator");
            self.next_idx += 1;
        }
    }

    /// Marks operators inactive in `active`, skipping unknown indices.
    fn remove_operators(&mut self, active: &mut OperatorBitmap, indices: &[OperatorIdx]) {
        for &idx in indices {
            // Only update if the operator exists
            if self
                .operators
                .as_slice()
                .binary_search_by_key(&idx, |e| e.idx)
                .is_ok()
            {
                // For existing operators, we can set their status directly
                if (idx as usize) < active.len() {
                    active
                        .try_set(idx, false)
                        .expect("Setting existing operator status should succeed");
                    debug!(operator_idx = idx, "Deactivated operator");
                }
            } else {
                warn!(operator_idx = idx, "Skipping removal of unknown operator");
            }
        }
    }

    /// Computes the aggregated MuSig2 key for the given active operator set.
    ///
    /// This is a pure calculation: it does not mutate the table. The sole writer of `self.agg_key`
    /// is `Self::record_covenant`, which pairs the key with the configuration it records.
    ///
    /// # Panics
    ///
    /// Panics if there are no active operators.
    fn calculate_aggregated_key(&self, active: &OperatorBitmap) -> XOnlyPublicKey {
        let active_keys: Vec<PublicKey> = active
            .active_indices()
            .filter_map(|op| self.get(op).map(|entry| *entry.musig2_pk()))
            .collect();

        if active_keys.is_empty() {
            panic!("Cannot have empty multisig - at least one operator must be active");
        }

        KeyAggContext::new(active_keys)
            .expect("Failed to generate aggregated key")
            .aggregated_pubkey::<PublicKey>()
            .x_only_public_key()
            .0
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

    /// Creates test operator MuSig2 public keys with randomly generated valid secp256k1 keys
    fn create_test_operator_pubkeys(count: usize) -> Vec<EvenPublicKey> {
        use bitcoin::secp256k1::rand;
        let mut keys = Vec::with_capacity(count);

        for _ in 0..count {
            // Generate random MuSig2 key
            let sk = SecretKey::new(&mut rand::thread_rng());
            let pk = sk.public_key(SECP256K1);
            keys.push(EvenPublicKey::from(pk));
        }

        keys
    }

    /// Builds a table from fixed keys, with operator 1 of 3 removed.
    fn create_fixed_operator_table() -> OperatorTable {
        let keys: Vec<_> = (1..=3u8)
            .map(|byte| {
                let sk = SecretKey::from_slice(&[byte; 32]).unwrap();
                EvenPublicKey::from(sk.public_key(SECP256K1))
            })
            .collect();
        let mut table = OperatorTable::from_operator_list(&keys);
        table.apply_membership_changes(&[], &[1]);
        table
    }

    /// Pins the consensus encoding of a covenant. The script is a variable-length byte list, even
    /// though it is always 34 bytes long.
    #[test]
    fn test_covenant_ssz_layout() {
        let table = create_fixed_operator_table();
        let covenant = table.current_covenant();
        let bytes = covenant.as_ssz_bytes();

        let expected = concat!(
            // Offsets of the script and the operator bitmap.
            "08000000",
            "2a000000",
            // Script.
            "5120590820c9e669a3366582c39d4e77da7123479f48ac0bd6e41bfaf2a47aeffdc3",
            // Bitmap: length, offset of the bytes, bytes.
            "03000000",
            "08000000",
            "05",
        );
        assert_eq!(bytes.to_lower_hex_string(), expected);
        assert_eq!(&Covenant::from_ssz_bytes(&bytes).unwrap(), covenant);
    }

    #[test]
    fn test_covenant_json() {
        let table = create_fixed_operator_table();
        let covenant = table.current_covenant();
        let expected = json!({
            "script": "5120590820c9e669a3366582c39d4e77da7123479f48ac0bd6e41bfaf2a47aeffdc3",
            "operators": {"len": 3, "active": [0, 2]},
        });

        assert_eq!(to_value(covenant).unwrap(), expected);
        assert_eq!(&from_value::<Covenant>(expected).unwrap(), covenant);
    }

    #[test]
    fn test_covenant_script_rejects_non_p2tr() {
        let p2wsh = ScriptBuf::new_p2wsh(&ScriptBuf::new().wscript_hash());

        assert!(CovenantScript::try_from(p2wsh.clone()).is_err());
        assert!(CovenantScript::from_ssz_bytes(p2wsh.as_bytes()).is_err());
        assert!(from_value::<CovenantScript>(to_value(&p2wsh).unwrap()).is_err());
    }

    #[test]
    #[should_panic(
        expected = "Cannot create operator table with empty entries - at least one operator is required"
    )]
    fn test_operator_table_empty_entries_panics() {
        OperatorTable::from_operator_list(&[]);
    }

    #[test]
    fn test_operator_table_from_operator_list() {
        let operators = create_test_operator_pubkeys(3);
        let table = OperatorTable::from_operator_list(&operators);

        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());
        assert_eq!(table.next_idx, 3);

        // Verify all operators are present in the table
        for op_pk in &operators {
            let found = table
                .operators()
                .iter()
                .any(|entry| entry.musig2_pk() == *op_pk);
            assert!(found, "Operator {:?} not found in table", op_pk);
        }

        // Verify all operators start active
        for entry in table.operators() {
            assert!(table.is_active(entry.idx()));
        }
    }

    #[test]
    fn test_operator_table_insert() {
        let initial_operators = create_test_operator_pubkeys(1);
        let mut table = OperatorTable::from_operator_list(&initial_operators);

        let new_operators = create_test_operator_pubkeys(2);
        table.apply_membership_changes(&new_operators, &[]);

        assert_eq!(table.len(), 3);
        assert_eq!(table.next_idx, 3);

        // Verify inserted operators are correctly stored and active
        for (i, op_pk) in new_operators.iter().enumerate() {
            let idx = (i + 1) as u32;
            let entry = table.get(idx).unwrap();
            assert_eq!(entry.idx(), idx);
            assert_eq!(entry.musig2_pk(), *op_pk);
            assert!(table.is_active(idx));
        }
    }

    #[test]
    fn test_operator_table_insert_duplicate() {
        let initial_operators = create_test_operator_pubkeys(1);
        let mut table = OperatorTable::from_operator_list(&initial_operators);

        // Try to add the same operator again - should be silently ignored
        table.apply_membership_changes(&initial_operators, &[]);

        // Check that state hasn't changed (still 1 operator)
        assert_eq!(table.len(), 1);
        assert_eq!(table.next_idx, 1);
    }

    #[test]
    fn test_operator_table_create_with_duplicate_deduplicates() {
        let mut operators = create_test_operator_pubkeys(2);
        operators[1] = operators[0]; // Duplicate key

        let table = OperatorTable::from_operator_list(&operators);

        // Should have deduplicated to just 1 operator
        assert_eq!(table.len(), 1);
        assert_eq!(table.next_idx, 1);
        assert_eq!(table.get(0).unwrap().musig2_pk(), operators[0]);
    }

    #[test]
    fn test_operator_table_add_internal_duplicates() {
        let initial_operators = create_test_operator_pubkeys(1);
        let mut table = OperatorTable::from_operator_list(&initial_operators);

        let new_operators = create_test_operator_pubkeys(1);
        // Try to add the same new operator twice in the same batch
        let duplicates = vec![new_operators[0], new_operators[0]];

        table.apply_membership_changes(&duplicates, &[]);

        // Should have only added one new operator
        assert_eq!(table.len(), 2);
        assert_eq!(table.next_idx, 2);
    }

    #[test]
    fn test_operator_table_update_active_status() {
        let operators = create_test_operator_pubkeys(3);
        let mut table = OperatorTable::from_operator_list(&operators);

        // Initially all operators should be active
        assert!(table.is_active(0));
        assert!(table.is_active(1));
        assert!(table.is_active(2));

        // Update multiple operators at once
        let removals = vec![0, 2];
        table.apply_membership_changes(&[], &removals);
        assert!(!table.is_active(0));
        assert!(table.is_active(1)); // unchanged
        assert!(!table.is_active(2));

        // Test re-adding operator 0
        let additions = vec![0];
        table.apply_membership_changes(&[], &additions);

        // Operator 0 should remain inactive (it was already added)
        assert!(!table.is_active(0));
    }

    #[test]
    fn test_active_operators_indices() {
        let operators = create_test_operator_pubkeys(3);
        let mut table = OperatorTable::from_operator_list(&operators);

        // Initially, all operators should be active
        let active_indices: Vec<_> = table.active_operators().active_indices().collect();
        assert_eq!(active_indices, vec![0, 1, 2]);

        // Mark operator 1 as inactive
        table.apply_membership_changes(&[], &[1]);

        // Now only operators 0 and 2 should be active
        let active_indices: Vec<_> = table.active_operators().active_indices().collect();
        assert_eq!(active_indices, vec![0, 2]);
    }

    #[test]
    fn test_covenant_history_tracking() {
        let operators = create_test_operator_pubkeys(3);
        let mut table = OperatorTable::from_operator_list(&operators);

        let history: Vec<_> = table.covenant_history().iter().collect();
        assert_eq!(history.len(), 1);
        let initial_script = table.current_covenant().script().clone();
        assert_eq!(history[0].script(), &initial_script);

        table.apply_membership_changes(&[], &[0]);

        let second_script = table.current_covenant().script().clone();
        assert_ne!(second_script, initial_script);

        let history: Vec<_> = table.covenant_history().iter().collect();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].script(), &initial_script);
        assert_eq!(history[1].script(), &second_script);

        table.apply_membership_changes(&[], &[1]);

        let third_script = table.current_covenant().script().clone();
        assert_ne!(third_script, second_script);

        let history: Vec<_> = table.covenant_history().iter().collect();
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].script(), &initial_script);
        assert_eq!(history[1].script(), &second_script);
        assert_eq!(history[2].script(), &third_script);

        assert_ne!(initial_script, second_script);
        assert_ne!(second_script, third_script);
        assert_ne!(initial_script, third_script);
    }

    #[test]
    fn test_no_op_membership_change_does_not_grow_history() {
        let operators = create_test_operator_pubkeys(3);
        let mut table = OperatorTable::from_operator_list(&operators);
        assert_eq!(table.covenant_history().iter().count(), 1);

        // Removing an operator that isn't registered resolves to the same active set.
        table.apply_membership_changes(&[], &[99]);
        assert_eq!(table.covenant_history().iter().count(), 1);

        // Re-adding an operator that is already active is deduplicated away.
        table.apply_membership_changes(&[operators[0]], &[]);
        assert_eq!(table.covenant_history().iter().count(), 1);

        // Removing an operator that is already inactive is also a no-op.
        table.apply_membership_changes(&[], &[0]);
        assert_eq!(table.covenant_history().iter().count(), 2);
        table.apply_membership_changes(&[], &[0]);
        assert_eq!(table.covenant_history().iter().count(), 2);
    }

    #[test]
    fn test_covenant_history_on_additions() {
        let operators = create_test_operator_pubkeys(3);
        let mut table = OperatorTable::from_operator_list(&operators);

        let history: Vec<_> = table.covenant_history().iter().collect();
        assert_eq!(history.len(), 1);
        let initial_script = table.current_covenant().script().clone();

        let new_operators = create_test_operator_pubkeys(2);
        table.apply_membership_changes(&new_operators, &[]);

        let new_script = table.current_covenant().script().clone();
        assert_ne!(new_script, initial_script);

        let history: Vec<_> = table.covenant_history().iter().collect();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].script(), &initial_script);
        assert_eq!(history[1].script(), &new_script);
    }

    #[test]
    fn test_operator_entry_ssz_layout() {
        // The generator point: secret key 1. Its y coordinate is even.
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = 1;
        let sk = SecretKey::from_slice(&sk_bytes).unwrap();
        let table = OperatorTable::from_operator_list(&[sk.public_key(SECP256K1).into()]);
        let entry = table.get(0).unwrap();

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
        assert_eq!(OperatorTable::from_ssz_bytes(&bytes).unwrap(), table);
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
        assert_eq!(from_value::<OperatorTable>(expected).unwrap(), table);
    }

    #[test]
    fn test_operator_entry_json_matches_even_public_key() {
        let key = create_test_operator_pubkeys(1)[0];
        let entry = OperatorTable::from_operator_list(&[key])
            .get(0)
            .unwrap()
            .clone();

        let expected = json!({ "idx": 0, "musig2_pk": key });
        assert_eq!(to_value(&entry).unwrap(), expected);
        assert_eq!(from_value::<OperatorEntry>(expected).unwrap(), entry);
    }
}
