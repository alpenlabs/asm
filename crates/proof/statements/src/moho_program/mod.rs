//! [`MohoProgram`](moho_runtime_interface::MohoProgram) implementations for the ASM STF.
//!
//! These modules adapt the ASM state transition function to the Moho runtime. They define how
//! L1 Bitcoin blocks are used as step inputs, how state commitments are computed, and how the
//! ASM STF is executed as a verified transition step in the recursive proof chain.
//!
//! [`single`] proves one block per step. [`batch`] proves a run of consecutive blocks per step.
//! This module holds what both share: the state commitment and the log handling that advances
//! the Moho predicate and export state.

pub mod batch;
pub mod single;

use moho_types::{ExportContainer, ExportState, InnerStateCommitment};
use strata_asm_common::{AnchorState, AsmLogEntry};
pub use strata_asm_logs::extract_next_predicate_from_logs;
use strata_asm_logs::{ExportExtraDataUpdate, NewExportEntry};
use tree_hash::{Sha256Hasher, TreeHash};

/// Computes the commitment for the shared anchor representation.
pub fn compute_anchor_state_commitment(state: &AnchorState) -> InnerStateCommitment {
    InnerStateCommitment::new(state.tree_hash_root::<Sha256Hasher>().0)
}

/// Applies each export-related log in `logs` to `prev`, returning the updated
/// export state.
///
/// [`NewExportEntry`] appends to the target container's MMR, while
/// [`ExportExtraDataUpdate`] overwrites the target container's `extra_data`.
/// Both create the container on first reference.
pub fn advance_export_state_with_logs(prev: ExportState, logs: &[AsmLogEntry]) -> ExportState {
    let mut containers = prev.containers().to_vec();
    for log in logs {
        if let Ok(export) = log.try_into_log::<NewExportEntry>() {
            container_mut(&mut containers, export.container_id())
                .add_entry(*export.entry_data())
                .expect("failed to add entry");
        } else if let Ok(update) = log.try_into_log::<ExportExtraDataUpdate>() {
            container_mut(&mut containers, update.container_id())
                .update_extra_data(*update.extra_data());
        }
    }
    ExportState::new(containers).expect("export containers stay unique and within capacity")
}

/// Returns a mutable reference to the container with `container_id`, creating
/// and appending an empty one if it does not already exist.
fn container_mut(containers: &mut Vec<ExportContainer>, container_id: u8) -> &mut ExportContainer {
    if let Some(pos) = containers
        .iter()
        .position(|c| c.container_id() == container_id)
    {
        &mut containers[pos]
    } else {
        containers.push(ExportContainer::new(container_id));
        containers.last_mut().expect("just pushed a container")
    }
}
