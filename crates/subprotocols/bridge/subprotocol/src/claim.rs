//! Which operator-claim version the subprotocol commits as its export leaf.
//!
//! The leaf hash is consensus state, so the choice belongs to the subprotocol version rather
//! than to state or params. [`BridgeSubproto`](crate::BridgeSubproto) carries the selection as a
//! type parameter, which keeps one [`Subprotocol`](strata_asm_common::Subprotocol)
//! implementation covering every released version instead of one copy per claim shape.
//!
//! This parameterizes the claim axis only. A new layout of the operator table is a different kind
//! of change: it moves `STATE_VERSION` and needs a migration in the spec's `prepare`. It has its
//! own type parameter, [`OperatorTable`], because the rules are the same for every layout.

use strata_asm_bridge_types::{OperatorClaimUnlockV0, OperatorClaimUnlockV1, OperatorIdx};
use strata_asm_proto_bridge_state::OperatorTable;

/// Selects the claim shape a bridge subprotocol version commits for a fulfilled withdrawal.
pub trait ClaimVersion: 'static {
    /// Computes the export leaf committed for a fulfilled assignment.
    ///
    /// Takes the operator table rather than the whole bridge state, so that a later change to
    /// the state container leaves the claim axis untouched.
    ///
    /// # Panics
    ///
    /// Panics if `assignee` is not in `operators`. Operator entries are never removed from the
    /// table, so an assignee always resolves; a miss means the assignment and the operator table
    /// have diverged.
    fn export_leaf(
        operators: &impl OperatorTable,
        deposit_idx: u32,
        assignee: OperatorIdx,
    ) -> [u8; 32];
}

/// Commits [`OperatorClaimUnlockV0`] leaves, naming the assignee by operator table index.
///
/// This is the shape deployed chains have already committed leaves under.
#[derive(Debug)]
pub struct ClaimV0;

impl ClaimVersion for ClaimV0 {
    fn export_leaf(
        _operators: &impl OperatorTable,
        deposit_idx: u32,
        assignee: OperatorIdx,
    ) -> [u8; 32] {
        OperatorClaimUnlockV0::new(deposit_idx, assignee).compute_hash()
    }
}

/// Commits [`OperatorClaimUnlockV1`] leaves, naming the assignee by MuSig2 public key.
///
/// An operator index only resolves against the operator table at the height the fulfillment
/// landed, which the Bridge proof system does not carry. Holding the key lets a proof bind a leaf
/// to the operator that signed for it, without a table lookup.
#[derive(Debug)]
pub struct ClaimV1;

impl ClaimVersion for ClaimV1 {
    fn export_leaf(
        operators: &impl OperatorTable,
        deposit_idx: u32,
        assignee: OperatorIdx,
    ) -> [u8; 32] {
        let operator_pubkey = *operators
            .musig2_pk_bytes(assignee)
            .expect("assignee is registered in the operator table");
        OperatorClaimUnlockV1::new(deposit_idx, operator_pubkey).compute_hash()
    }
}
