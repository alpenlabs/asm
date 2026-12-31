//! Persistent state of the bridge subprotocol.
//!
//! The state transition logic lives in `strata-asm-proto-bridge`. The main entry point is
//! [`BridgeState`].

pub mod assignment;
pub mod bridge;
pub mod covenant;
pub mod deposit;
mod errors;
pub mod operator;
mod selection;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

pub use assignment::AssignmentEntry;
pub use bridge::{BridgeState, BridgeStateV1, BridgeStateV2};
pub use covenant::CovenantIdx;
pub use deposit::DepositEntry;
pub use errors::*;
pub use operator::{OperatorTable, OperatorTableV1, OperatorTableV2};
pub use selection::AssignmentPolicy;
// Defined in `strata-asm-bridge-types`; re-exported so downstream users keep finding it here.
pub use strata_asm_bridge_types::{OperatorClaimUnlockV0, OperatorClaimUnlockV1};
