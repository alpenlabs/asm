//! Bridge V1 Subprotocol
//!
//! This crate implements the Strata bridge subprotocol.
//!
//! The bridge manages Bitcoin deposits, operators, withdrawal assignments,
//! between Bitcoin L1 and the orchestration layer.
//!
//! # Architecture
//!
//! The bridge consists of several key components:
//!
//! - **Operators**: Entities that process withdrawals and maintain bridge security
//! - **Deposits**: Bitcoin UTXOs locked to N/N multisig operator addresses
//! - **Assignments**: Task assignments linking deposits to specific operators
//! - **Withdrawals**: Commands for operators to release funds from the multisig.
//!
//! # Usage
//!
//! The main entry point is [`subprotocol::BridgeSubproto`], which implements the `Subprotocol`
//! trait for integration with the Anchor State Machine. It is parameterized by the operator
//! claim version it commits and the layout of its operator table. Each released version is a type
//! alias for one choice: [`BridgeSubprotoV1`] commits [`OperatorClaimUnlockV0`] leaves, and
//! [`BridgeSubprotoV2`] commits [`OperatorClaimUnlockV1`] leaves.

mod claim;
mod errors;
mod handler;
mod subprotocol;
mod validation;

#[cfg(test)]
mod test_utils;

pub use claim::{ClaimV0, ClaimV1, ClaimVersion};
pub use errors::*;
pub use strata_asm_proto_bridge_msgs::BridgeIncomingMsg;
// Re-exported so downstream users keep finding the state types here.
pub use strata_asm_proto_bridge_state::{
    AssignmentEntry, BridgeState, BridgeStateV1, CovenantIdx, DepositEntry, OperatorClaimUnlockV0,
    OperatorClaimUnlockV1, OperatorTable, OperatorTableV1,
};
pub use subprotocol::{BridgeSubproto, BridgeSubprotoV1, BridgeSubprotoV2};
