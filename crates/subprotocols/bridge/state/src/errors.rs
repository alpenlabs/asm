use bitcoin::ScriptBuf;
use strata_asm_bridge_types::OperatorBitmapError;
use strata_asm_proto_bridge_txs::errors::{Mismatch, TxStructureError};
use thiserror::Error;

/// Reasons a deposit is rejected.
#[derive(Debug, Error)]
pub enum DepositValidationError {
    /// The deposit output is not locked to the expected aggregated operator key.
    #[error("Deposit output lock mismatch {0}")]
    WrongOutputLock(Mismatch<ScriptBuf>),

    /// Deposit output lock validation failed.
    #[error("Deposit output lock validation failed: {0}")]
    DepositOutput(#[from] DepositOutputError),

    /// The deposit amount does not match the expected amount for this bridge configuration.
    #[error("Invalid deposit amount {0}")]
    DepositAmountMismatch(Mismatch<u64>),

    /// An unassigned deposit with this index already exists.
    /// This should not occur since deposit indices are guaranteed unique by the N/N multisig.
    #[error("Deposit index {0} is already in the unassigned deposit table")]
    DepositIdxAlreadyExists(u32),

    /// The deposit index already backs a live withdrawal assignment.
    ///
    /// Assignment removes the deposit from the unassigned deposit table, so this is checked
    /// separately.
    #[error("Deposit index {0} already backs a withdrawal assignment")]
    DepositIdxAssigned(u32),

    /// The DRT output script does not match the expected locking script.
    #[error("DRT output script mismatch {0}")]
    DrtOutputScriptMismatch(Mismatch<ScriptBuf>),

    /// Failed to parse the Deposit Request Transaction.
    #[error("failed to parse DRT: {0}")]
    DrtParseError(#[from] TxStructureError),
}

/// Errors that can occur during deposit output lock validation.
#[derive(Debug, Error, Clone)]
pub enum DepositOutputError {
    /// The operator public key is malformed or invalid.
    #[error("Invalid operator public key")]
    InvalidOperatorKey,

    /// The deposit output is not locked to the expected aggregated operator key.
    #[error("Deposit output is not locked to the aggregated operator key")]
    WrongOutputLock,

    /// Missing deposit output at the expected index.
    #[error("Missing deposit output at index {0}")]
    MissingDepositOutput(usize),
}

/// Errors that can occur when creating or reassigning withdrawal assignments.
#[derive(Debug, Error)]
pub enum WithdrawalAssignmentError {
    /// No unassigned deposits are available for processing.
    #[error("No unassigned deposits available for withdrawal processing")]
    NoUnassignedDeposits,

    /// There are unassigned deposits, but no operator can be assigned any of them.
    #[error("No operator can be assigned any of the unassigned deposits")]
    NoServableDeposits,

    /// Deposit amount doesn't match the requested withdrawal amount.
    #[error("Deposit amount mismatch {0}")]
    DepositWithdrawalAmountMismatch(Mismatch<u64>),

    /// No eligible operators found for the deposit.
    #[error(
        "No assignable operator found in the deposit's covenant for deposit index {deposit_idx}"
    )]
    NoEligibleOperators { deposit_idx: u32 },

    /// Bitmap operation failed.
    #[error("Bitmap operation failed: {0}")]
    BitmapError(#[from] OperatorBitmapError),
}
