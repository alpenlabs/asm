//! Anchor State Machine (ASM) state transition logic for Strata.
//!
//! This crate defines [`compute_asm_transition`], the function that advances the global
//! `AnchorState` by validating a Bitcoin block, routing its transactions to
//! registered subprotocols and finalising their execution.  The surrounding
//! modules provide the handler and stage infrastructure used by the STF.

mod manager;
mod preprocess;
mod stage;
mod transition;
mod tx_filter;
mod types;

pub use preprocess::pre_process_asm;
pub use transition::{compute_asm_batch_transition, compute_asm_transition};
pub use tx_filter::{encode_block, group_txs_by_subprotocol};
pub use types::{AsmBlockInput, AsmPreProcessOutput, AsmStfBatchOutput, AsmStfInput, AsmStfOutput};
