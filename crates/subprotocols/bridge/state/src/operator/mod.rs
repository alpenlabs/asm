//! Bridge operators.
//!
//! [`OperatorTable`] holds the membership rules that all layouts share. Each layout decides how
//! the table is stored and encoded, and what an operator loses when it is slashed or unstakes.

use bitcoin::{
    ScriptBuf,
    secp256k1::{PublicKey, XOnlyPublicKey},
};
use musig2::KeyAggContext;
use ssz::{Decode, Encode};
use strata_asm_bridge_types::{OperatorBitmap, OperatorIdx};
use strata_asm_common::{
    SectionStateVersion,
    logging::{debug, info, warn},
};
use strata_crypto::EvenPublicKey;
use strata_identifiers::Buf32;

use crate::{
    covenant::{Covenant, CovenantIdx, CovenantScript},
    selection::AssignmentPolicy,
};

mod store;
mod v1;
mod v2;

use store::OperatorStore;
pub use v1::OperatorTableV1;
pub use v2::OperatorTableV2;

/// Registered bridge operators.
///
/// Indices are assigned sequentially from 0 and never reused, even after an operator is removed.
/// Index `u32::MAX` is never assigned: withdrawals use it to mean "no selected operator".
///
/// The provided methods are consensus rules that every layout shares, so a layout must not override
/// them.
pub trait OperatorTable: OperatorStore + Encode + Decode + 'static {
    /// Version of the bridge section that stores this layout.
    const SECTION_VERSION: SectionStateVersion;

    /// How withdrawals are assigned in a bridge that uses this layout.
    const ASSIGNMENT_POLICY: AssignmentPolicy;

    /// Returns the number of registered operators, including inactive ones.
    fn len(&self) -> u32;

    /// Returns the MuSig2 key of the operator at `idx` as its x-only bytes, or `None` if there is
    /// no such operator.
    fn musig2_pk_bytes(&self, idx: OperatorIdx) -> Option<&Buf32>;

    /// Returns the x-only bytes of every registered operator's MuSig2 key, in index order,
    /// including inactive operators.
    fn musig2_pks_bytes(&self) -> impl Iterator<Item = &Buf32>;

    /// Returns the MuSig2 aggregated key of the current covenant.
    ///
    /// # Panics
    ///
    /// Panics if the stored bytes are not a valid x-only key. The key is only ever stored from an
    /// [`XOnlyPublicKey`], so this marks a broken invariant.
    fn current_agg_key(&self) -> XOnlyPublicKey;

    /// Returns every covenant, oldest first. The last one is current.
    fn covenants(&self) -> impl DoubleEndedIterator<Item = &Covenant> + ExactSizeIterator;

    /// Returns the operators that may be assigned withdrawals backed by the deposits of the
    /// covenant at `idx`, or `None` if it is out of range.
    ///
    /// The bitmap may include operators that never signed for that covenant, so the caller must
    /// also check that they are among its [`operators`](Covenant::operators).
    fn assignable_operators(&self, idx: CovenantIdx) -> Option<&OperatorBitmap>;

    /// Removes a slashed operator. It gets no more withdrawals from any covenant, and if it is in
    /// the current one, a new covenant is formed without it.
    ///
    /// # Panics
    ///
    /// Panics if this would leave no active operators.
    fn slash_operator(&mut self, idx: OperatorIdx);

    /// Applies an operator's unstake from `covenant_idx`, which must be a covenant it signed for.
    ///
    /// # Panics
    ///
    /// Panics if `covenant_idx` is out of range, or if this would leave no active operators.
    fn unstake_operator(&mut self, covenant_idx: CovenantIdx, idx: OperatorIdx);

    /// Creates a table with `operators` as the initial active set, skipping duplicate keys.
    ///
    /// # Panics
    ///
    /// Panics if `operators` is empty.
    fn from_operator_list(operators: &[EvenPublicKey]) -> Self {
        if operators.is_empty() {
            panic!(
                "Cannot create operator table with empty entries - at least one operator is required"
            );
        }

        // Reuse membership change flow to handle deduplication and seed script history.
        let mut table = Self::new_empty();
        table.apply_membership_changes(operators, &[]);
        table
    }

    /// Returns whether the operator table is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the MuSig2 key of the operator at `idx`, or `None` if there is no such operator.
    ///
    /// Use [`Self::musig2_pk_bytes`] when the x-only bytes are enough, since this lifts the key
    /// to a curve point.
    ///
    /// # Panics
    ///
    /// Panics if the stored bytes are not a valid x-only key. Keys only enter the table as an
    /// [`EvenPublicKey`], so this marks a broken invariant.
    fn musig2_pk(&self, idx: OperatorIdx) -> Option<EvenPublicKey> {
        self.musig2_pk_bytes(idx)
            .map(|key| EvenPublicKey::try_from(*key).expect("stored from a valid EvenPublicKey"))
    }

    /// Returns the covenant at `idx`, or `None` if it is out of range.
    fn covenant(&self, idx: CovenantIdx) -> Option<&Covenant> {
        self.covenants().nth(idx as usize)
    }

    /// Finds the covenant whose deposits are locked to `script`.
    ///
    /// Slash and unstake validation uses this, since a stake connector may belong to an earlier
    /// covenant. At most one covenant matches: a removed operator never returns under the same
    /// index, so no two covenants have the same operators.
    fn find_covenant(&self, script: &ScriptBuf) -> Option<(CovenantIdx, &Covenant)> {
        (0..)
            .zip(self.covenants())
            .find(|(_, covenant)| covenant.script() == script)
    }

    /// Returns the index of the current covenant.
    fn current_covenant_idx(&self) -> CovenantIdx {
        let last = self.covenants().len().checked_sub(1);
        last.expect("a table always has a covenant after bootstrap") as CovenantIdx
    }

    /// Returns the current covenant.
    fn current_covenant(&self) -> &Covenant {
        self.covenants()
            .next_back()
            .expect("a table always has a covenant after bootstrap")
    }

    /// Returns whether the operator is active in the current N/N multisig.
    ///
    /// Returns `false` for an unknown index.
    fn is_active(&self, idx: OperatorIdx) -> bool {
        self.active_operators().is_active(idx)
    }

    /// Returns the bitmap of currently active operators.
    fn active_operators(&self) -> &OperatorBitmap {
        self.current_covenant().operators()
    }

    /// Adds and removes operators. If the active set changed, the resulting operators form a new
    /// covenant with a new aggregated key, which becomes the current one.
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
    fn apply_membership_changes(
        &mut self,
        add_members: &[EvenPublicKey],
        remove_members: &[OperatorIdx],
    ) {
        // Start from the current active set and mutate a copy. The set is empty only while
        // bootstrapping, before the first covenant is recorded.
        let initial_active = self
            .covenants()
            .next_back()
            .map(|h| h.operators().clone())
            .unwrap_or_else(OperatorBitmap::new_empty);

        let mut active = initial_active.clone();
        add_operators(self, &mut active, add_members);
        remove_operators(self, &mut active, remove_members);

        // Record a new configuration only if the resolved set actually changed.
        if active != initial_active {
            record_covenant(self, active);
        }
    }
}

/// Recomputes the aggregated key for `active` and records the resulting N/N configuration.
///
/// # Panics
///
/// Panics if `active` has no active operators.
fn record_covenant(table: &mut impl OperatorTable, active: OperatorBitmap) {
    let agg_key = calculate_aggregated_key(table, &active);
    // The recomputed aggregated key changes the N/N deposit lock script, so surface it.
    info!(
        active_operators = active.active_indices().count(),
        agg_key = %agg_key,
        "Recomputed N/N aggregated key after membership change"
    );
    let covenant = Covenant::new(CovenantScript::from_agg_key(agg_key), active);
    table.push_covenant(agg_key, covenant);
}

/// Registers new operators and marks them active in `active`, skipping known keys.
///
/// # Panics
///
/// Panics if `next_idx` reaches `u32::MAX`.
fn add_operators(
    table: &mut impl OperatorTable,
    active: &mut OperatorBitmap,
    operators: &[EvenPublicKey],
) {
    for musig2_pk in operators {
        let musig2_pk_bytes = Buf32::from(*musig2_pk);

        // Check if it already exists in the table (which handles both existing operators
        // and internal duplicates in the input list, as the first occurrence is added)
        if table.musig2_pks_bytes().any(|key| key == &musig2_pk_bytes) {
            warn!(?musig2_pk, "Skipping duplicate operator");
            continue;
        }

        let idx = table.next_idx();
        if idx == u32::MAX {
            panic!("Operator index space exhausted: u32::MAX is reserved as a sentinel");
        }

        table.push_operator(musig2_pk_bytes);

        // Set new operator as active in bitmap
        active
            .try_set(idx, true)
            .expect("Sequential operator insertion should always succeed");

        debug!(operator_idx = idx, "Added operator");
    }
}

/// Marks operators inactive in `active`, skipping unknown indices.
fn remove_operators(
    table: &impl OperatorTable,
    active: &mut OperatorBitmap,
    indices: &[OperatorIdx],
) {
    for &idx in indices {
        // Only update if the operator exists
        if table.musig2_pk_bytes(idx).is_some() {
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
/// This does not change the table. [`record_covenant`] pairs the key with the covenant it records.
///
/// # Panics
///
/// Panics if there are no active operators.
fn calculate_aggregated_key(table: &impl OperatorTable, active: &OperatorBitmap) -> XOnlyPublicKey {
    let active_keys: Vec<PublicKey> = active
        .active_indices()
        .filter_map(|idx| table.musig2_pk(idx).map(|key| *key))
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

#[cfg(test)]
mod tests {
    use bitcoin::secp256k1::{SECP256K1, SecretKey};

    use super::*;

    /// Runs each shared membership test against every layout.
    macro_rules! test_each_layout {
        ($($name:ident),+ $(,)?) => {
            test_each_layout!(@layout v1, OperatorTableV1, $($name),+);
            test_each_layout!(@layout v2, OperatorTableV2, $($name),+);
        };
        (@layout $module:ident, $table:ident, $($name:ident),+) => {
            mod $module {
                use super::super::{$table, OperatorTable};

                $(
                    #[test]
                    fn $name() {
                        super::$name::<$table>();
                    }
                )+

                #[test]
                #[should_panic(expected = "Cannot create operator table with empty entries")]
                fn test_operator_table_empty_entries_panics() {
                    $table::from_operator_list(&[]);
                }
            }
        };
    }

    test_each_layout!(
        test_operator_table_from_operator_list,
        test_operator_table_insert,
        test_operator_table_insert_duplicate,
        test_operator_table_create_with_duplicate_deduplicates,
        test_operator_table_add_internal_duplicates,
        test_operator_table_update_active_status,
        test_active_operators_indices,
        test_covenant_history_tracking,
        test_no_op_membership_change_does_not_grow_history,
        test_covenant_history_on_additions,
    );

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

    fn test_operator_table_from_operator_list<T: OperatorTable>() {
        let operators = create_test_operator_pubkeys(3);
        let table = T::from_operator_list(&operators);

        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());
        assert_eq!(table.next_idx(), 3);

        // Verify all operators are present in the table
        for op_pk in &operators {
            let found = table
                .musig2_pks_bytes()
                .any(|key| key == &Buf32::from(*op_pk));
            assert!(found, "Operator {:?} not found in table", op_pk);
        }

        // Verify all operators start active
        for idx in 0..table.len() {
            assert!(table.is_active(idx));
        }
    }

    fn test_operator_table_insert<T: OperatorTable>() {
        let initial_operators = create_test_operator_pubkeys(1);
        let mut table = T::from_operator_list(&initial_operators);

        let new_operators = create_test_operator_pubkeys(2);
        table.apply_membership_changes(&new_operators, &[]);

        assert_eq!(table.len(), 3);
        assert_eq!(table.next_idx(), 3);

        // Verify inserted operators are correctly stored and active
        for (i, op_pk) in new_operators.iter().enumerate() {
            let idx = (i + 1) as u32;
            assert_eq!(table.musig2_pk(idx).unwrap(), *op_pk);
            assert!(table.is_active(idx));
        }
    }

    fn test_operator_table_insert_duplicate<T: OperatorTable>() {
        let initial_operators = create_test_operator_pubkeys(1);
        let mut table = T::from_operator_list(&initial_operators);

        // Try to add the same operator again - should be silently ignored
        table.apply_membership_changes(&initial_operators, &[]);

        // Check that state hasn't changed (still 1 operator)
        assert_eq!(table.len(), 1);
        assert_eq!(table.next_idx(), 1);
    }

    fn test_operator_table_create_with_duplicate_deduplicates<T: OperatorTable>() {
        let mut operators = create_test_operator_pubkeys(2);
        operators[1] = operators[0]; // Duplicate key

        let table = T::from_operator_list(&operators);

        // Should have deduplicated to just 1 operator
        assert_eq!(table.len(), 1);
        assert_eq!(table.next_idx(), 1);
        assert_eq!(table.musig2_pk(0).unwrap(), operators[0]);
    }

    fn test_operator_table_add_internal_duplicates<T: OperatorTable>() {
        let initial_operators = create_test_operator_pubkeys(1);
        let mut table = T::from_operator_list(&initial_operators);

        let new_operators = create_test_operator_pubkeys(1);
        // Try to add the same new operator twice in the same batch
        let duplicates = vec![new_operators[0], new_operators[0]];

        table.apply_membership_changes(&duplicates, &[]);

        // Should have only added one new operator
        assert_eq!(table.len(), 2);
        assert_eq!(table.next_idx(), 2);
    }

    fn test_operator_table_update_active_status<T: OperatorTable>() {
        let operators = create_test_operator_pubkeys(3);
        let mut table = T::from_operator_list(&operators);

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

    fn test_active_operators_indices<T: OperatorTable>() {
        let operators = create_test_operator_pubkeys(3);
        let mut table = T::from_operator_list(&operators);

        // Initially, all operators should be active
        let active_indices: Vec<_> = table.active_operators().active_indices().collect();
        assert_eq!(active_indices, vec![0, 1, 2]);

        // Mark operator 1 as inactive
        table.apply_membership_changes(&[], &[1]);

        // Now only operators 0 and 2 should be active
        let active_indices: Vec<_> = table.active_operators().active_indices().collect();
        assert_eq!(active_indices, vec![0, 2]);
    }

    fn test_covenant_history_tracking<T: OperatorTable>() {
        let operators = create_test_operator_pubkeys(3);
        let mut table = T::from_operator_list(&operators);

        let history: Vec<_> = table.covenants().collect();
        assert_eq!(history.len(), 1);
        let initial_script = table.current_covenant().script().clone();
        assert_eq!(history[0].script(), &initial_script);

        table.apply_membership_changes(&[], &[0]);

        let second_script = table.current_covenant().script().clone();
        assert_ne!(second_script, initial_script);

        let history: Vec<_> = table.covenants().collect();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].script(), &initial_script);
        assert_eq!(history[1].script(), &second_script);

        table.apply_membership_changes(&[], &[1]);

        let third_script = table.current_covenant().script().clone();
        assert_ne!(third_script, second_script);

        let history: Vec<_> = table.covenants().collect();
        assert_eq!(history.len(), 3);
        assert_eq!(history[0].script(), &initial_script);
        assert_eq!(history[1].script(), &second_script);
        assert_eq!(history[2].script(), &third_script);

        assert_ne!(initial_script, second_script);
        assert_ne!(second_script, third_script);
        assert_ne!(initial_script, third_script);
    }

    fn test_no_op_membership_change_does_not_grow_history<T: OperatorTable>() {
        let operators = create_test_operator_pubkeys(3);
        let mut table = T::from_operator_list(&operators);
        assert_eq!(table.covenants().count(), 1);

        // Removing an operator that isn't registered resolves to the same active set.
        table.apply_membership_changes(&[], &[99]);
        assert_eq!(table.covenants().count(), 1);

        // Re-adding an operator that is already active is deduplicated away.
        table.apply_membership_changes(&[operators[0]], &[]);
        assert_eq!(table.covenants().count(), 1);

        // Removing an operator that is already inactive is also a no-op.
        table.apply_membership_changes(&[], &[0]);
        assert_eq!(table.covenants().count(), 2);
        table.apply_membership_changes(&[], &[0]);
        assert_eq!(table.covenants().count(), 2);
    }

    fn test_covenant_history_on_additions<T: OperatorTable>() {
        let operators = create_test_operator_pubkeys(3);
        let mut table = T::from_operator_list(&operators);

        let history: Vec<_> = table.covenants().collect();
        assert_eq!(history.len(), 1);
        let initial_script = table.current_covenant().script().clone();

        let new_operators = create_test_operator_pubkeys(2);
        table.apply_membership_changes(&new_operators, &[]);

        let new_script = table.current_covenant().script().clone();
        assert_ne!(new_script, initial_script);

        let history: Vec<_> = table.covenants().collect();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].script(), &initial_script);
        assert_eq!(history[1].script(), &new_script);
    }
}
