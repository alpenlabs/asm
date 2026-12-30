//! ASM STF proof statements.

use moho_runtime_impl::{compute_moho_attestation, RuntimeInputRef};
use moho_runtime_interface::MohoProgram;
use ssz::{view::DecodeView, Encode};
use strata_asm_common::AsmSpec;
use zkaleido::ZkVmEnv;

use crate::moho_program::{batch::AsmStfBatchProgram, single::AsmStfProgram};

/// Processes the ASM state transition function inside the ZKVM guest.
///
/// This is the main entrypoint for the ASM STF proof. It deserializes the runtime input
/// from the ZKVM, runs the Moho runtime verification against the provided spec, and
/// commits the resulting attestation as the proof's public output.
///
/// # Note
///
/// The `spec` must be hardcoded by the outer guest program rather than read from the ZKVM input,
/// as it defines the trusted chain parameters that the proof is verified against.
pub fn process_asm_stf<S: AsmSpec>(zkvm: &impl ZkVmEnv, spec: &S) {
    process_step::<AsmStfProgram<S>>(zkvm, spec);
}

/// Processes the batched ASM state transition function inside the ZKVM guest.
///
/// Same as [`process_asm_stf`], but the runtime input carries an
/// [`AsmStepBatch`](crate::moho_program::batch::AsmStepBatch) and one proof covers every block
/// in it. The same note on `spec` applies.
pub fn process_asm_stf_batch<S: AsmSpec>(zkvm: &impl ZkVmEnv, spec: &S) {
    process_step::<AsmStfBatchProgram<S>>(zkvm, spec);
}

fn process_step<P: MohoProgram>(zkvm: &impl ZkVmEnv, spec: &P::Spec) {
    let runtime_input_bytes = zkvm.read_buf();
    let runtime_input = RuntimeInputRef::from_ssz_bytes(&runtime_input_bytes)
        .expect("failed to deserialize runtime input for SSZ bytes");

    let attestation = compute_moho_attestation::<P>(runtime_input, spec);

    let attestation_bytes = attestation.as_ssz_bytes();
    zkvm.commit_buf(&attestation_bytes);
}
