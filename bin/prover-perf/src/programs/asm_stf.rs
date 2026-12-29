use std::{fs, path::Path};

use ssz::Encode;
use strata_asm_params::AsmRuntimeParams;
use strata_asm_proof_impl::{
    program::{AsmStepFormat, AsmStfProofInput, AsmStfProofProgram},
    test_utils::{
        create_asm_step_input, create_deterministic_genesis_anchor_state, create_moho_state,
    },
};
use strata_asm_sp1_guest_builder::{ASM_ELF_PATH, ASM_RUNTIME_PARAMS_PATH};
use strata_asm_spec::StrataAsmSpecV3;
use zkaleido::{ExecutionSummary, ProofReceiptWithMetadata, ZkVmExecutor, ZkVmProgram};
use zkaleido_sp1_host::SP1Host;

use crate::programs::{compute_sp1_predicate_key, INITIAL_ASM_STATE_ROOT_FILE};

pub(crate) async fn gen_execution_summary() -> ExecutionSummary {
    let host = init_asm_host().await;
    let input = create_proof_input(&host);
    let summary = <AsmStfProofProgram as ZkVmProgram>::execute(&input, &host)
        .expect("failed to generate execution summary");
    // The guest compiles spec 3 with the runtime params it was built with, so the native side
    // must run the same spec with the same params.
    let depths = load_runtime_params()
        .spec_v2
        .map(|section| section.confirmation_depths);
    let spec = StrataAsmSpecV3::new(depths);
    let native = AsmStfProofProgram::execute(&input, spec).expect("native ASM execution failed");
    // Compare the same witness and parent predicate to detect guest/native
    // semantic drift on this fixture, beyond merely checking successful execution.
    assert_eq!(
        summary.public_values().as_bytes(),
        native.as_ssz_bytes(),
        "SP1 ASM public values differ from native execution"
    );
    summary
}

pub(crate) async fn gen_proof_and_initial_root() -> (ProofReceiptWithMetadata, [u8; 32]) {
    let host = init_asm_host().await;
    let input = create_proof_input(&host);
    let proof = AsmStfProofProgram::prove(&input, &host).expect("failed to generate proof");
    let initial_asm_state_root = input
        .moho_pre_state()
        .inner_state()
        .as_bytes()
        .try_into()
        .expect("inner-state commitment is 32 bytes");
    (proof, initial_asm_state_root)
}

fn load_runtime_params() -> AsmRuntimeParams {
    let json = fs::read_to_string(ASM_RUNTIME_PARAMS_PATH).unwrap_or_else(|err| {
        panic!("failed to read guest runtime params at {ASM_RUNTIME_PARAMS_PATH}: {err}")
    });
    serde_json::from_str(&json).unwrap_or_else(|err| {
        panic!("failed to parse guest runtime params at {ASM_RUNTIME_PARAMS_PATH}: {err}")
    })
}

async fn init_asm_host() -> SP1Host {
    let elf = fs::read(ASM_ELF_PATH)
        .unwrap_or_else(|err| panic!("failed to read guest elf at {ASM_ELF_PATH}: {err}"));
    SP1Host::init(&elf).await
}

/// Returns the proof input for a one-block batch step.
fn create_proof_input(host: &SP1Host) -> AsmStfProofInput {
    let step_input = create_asm_step_input();
    let inner_pre_state = create_deterministic_genesis_anchor_state(&step_input.block().to_block());
    let moho_pre_state = create_moho_state(
        &inner_pre_state,
        compute_sp1_predicate_key(host.program_id().0),
    );
    AsmStfProofInput::new(
        AsmStepFormat::Batch,
        moho_pre_state,
        inner_pre_state,
        vec![step_input],
    )
}

/// Persists the moho pre-state's inner-state commitment so the moho recursive eval can rebuild a
/// matching `MohoState` without re-deriving an `AnchorState`. Caller is responsible for invoking
/// this in lockstep with `proof.save` so the root and proof files refresh as a pair.
pub(crate) fn save_initial_asm_state_root(initial_asm_state_root: &[u8; 32]) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(INITIAL_ASM_STATE_ROOT_FILE);
    fs::write(&path, initial_asm_state_root)
        .unwrap_or_else(|err| panic!("failed to write {}: {err}", path.display()));
}
