//! Admin → ASM STF interaction tests
//!
//! Tests the propagation of ASM verifying key updates as `AsmStfUpdate` logs
//! in the manifest, which the `MohoProgram` uses to set the next predicate key.

#![allow(
    unused_crate_dependencies,
    reason = "test dependencies shared across test suite"
)]

use bitcoin::consensus::serialize;
use harness::{
    admin::{asm_stf_vk_update, AdminExt, DEFAULT_CONFIRMATION_DEPTH},
    test_harness::{AsmTestHarnessBuilder, Setup},
};
use integration_tests::harness;
use moho_runtime_impl::RuntimeInput;
use moho_types::ExportState;
use ssz::Encode;
use strata_asm_common::AuxData;
use strata_asm_logs::AsmStfUpdate;
use strata_asm_proof_impl::{
    moho_program::{input::AsmStepInput, program::advance_export_state_with_logs},
    program::AsmStfProofProgram,
    test_utils::create_moho_state,
};
use strata_asm_spec::StrataAsmSpec;
use strata_asm_stf::{compute_asm_transition, compute_asm_transition_with_wtxids};
use strata_asm_worker::WorkerError;
use strata_btc_verification::{BlockWithWtxids, TxidInclusionProof};
use strata_predicate::PredicateKey;

/// Verifies ASM predicate updates emit an `AsmStfUpdate` log in the manifest after activation.
///
/// Flow:
/// 1. Submit ASM STF verifying-key update (gets queued)
/// 2. Mine blocks to trigger activation (confirmation_depth=2)
/// 3. Verify the manifest contains an `AsmStfUpdate` log with the correct predicate
#[tokio::test(flavor = "multi_thread")]
async fn test_asm_predicate_update_emits_log() {
    let Setup {
        harness,
        admin: mut ctx,
        ..
    } = AsmTestHarnessBuilder::default().build().await;

    // Submit an ASM predicate update (gets queued for StrataAdministrator role)
    let new_predicate = PredicateKey::always_accept();
    harness
        .submit_admin_action(&mut ctx, asm_stf_vk_update(new_predicate.clone()))
        .await
        .unwrap();

    // Verify it's queued, not applied yet
    let state = harness.admin_state().unwrap();
    assert_eq!(state.queued().len(), 1, "Predicate update should be queued");

    // Mine blocks to trigger activation.
    let activation_blocks = harness
        .mine_blocks(DEFAULT_CONFIRMATION_DEPTH as usize)
        .await
        .unwrap();

    // Admin queue should be empty
    let final_state = harness.admin_state().unwrap();
    assert_eq!(
        final_state.queued().len(),
        0,
        "Queue should be empty after activation"
    );

    // The update log is emitted at whichever block activated it; search the
    // blocks we just mined rather than dumping every stored manifest.
    let asm_stf_update = harness
        .find_log_in_blocks::<AsmStfUpdate>(&activation_blocks)
        .await
        .unwrap()
        .expect("expected an AsmStfUpdate log in the activation blocks");

    assert_eq!(
        asm_stf_update.new_predicate(),
        &new_predicate,
        "AsmStfUpdate log should contain the new predicate"
    );
}

/// Verifies that `AsmStfProofProgram::execute()` produces a `MohoAttestation` whose post-state
/// commitment reflects the updated predicate key.
///
/// Uses the full test harness (bitcoind regtest) to naturally submit an admin predicate update,
/// mine blocks for activation, and then replays the activation block through
/// `AsmStfProofProgram::execute()` to verify the proof output.
///
/// Flow:
/// 1. Set up harness with `confirmation_depth=2`, submit predicate update (always_accept →
///    never_accept)
/// 2. Mine blocks to trigger activation, capturing the pre-state and activation block
/// 3. Build `RuntimeInput` from the captured state/block and run `AsmStfProofProgram::execute()`
/// 4. Verify the output attestation's post-state commitment reflects the new predicate
#[tokio::test(flavor = "multi_thread")]
async fn test_proof_program_reflects_predicate_update() {
    let Setup {
        harness,
        admin: mut ctx,
        ..
    } = AsmTestHarnessBuilder::default().build().await;

    // Submit an ASM predicate update (gets queued for StrataAdministrator role).
    let new_predicate = PredicateKey::never_accept();
    harness
        .submit_admin_action(&mut ctx, asm_stf_vk_update(new_predicate.clone()))
        .await
        .unwrap();

    // Verify it's queued.
    let state = harness.admin_state().unwrap();
    assert_eq!(state.queued().len(), 1, "Predicate update should be queued");

    // Mine first confirmation block.
    harness.mine_block(None).await.unwrap();

    // Capture the pre-state before the activation block.
    let (_, pre_anchor_state) = harness
        .get_latest_asm_state()
        .unwrap()
        .expect("ASM state must exist before activation block");

    // Mine the activation block (confirmation_depth=2 reached).
    let activation_block_hash = harness.mine_block(None).await.unwrap();

    // Admin queue should be empty after activation.
    let final_state = harness.admin_state().unwrap();
    assert_eq!(
        final_state.queued().len(),
        0,
        "Queue should be empty after activation"
    );

    // Fetch the activation block.
    let activation_block = harness.get_block(activation_block_hash).await.unwrap();
    let coinbase_inclusion_proof =
        TxidInclusionProof::generate(&activation_block.txdata, 0).expect("valid index");

    // Build AsmStepInput from the real activation block.
    let step_input = AsmStepInput::new(
        activation_block.clone(),
        AuxData::default(),
        Some(coinbase_inclusion_proof.clone()),
    );

    // Build MohoState pre-state with always_accept (the initial predicate) and an empty export
    // state — nothing has been exported before the activation block.
    let initial_predicate = PredicateKey::always_accept();
    let initial_export_state = ExportState::new(vec![]).unwrap();
    let moho_pre_state = create_moho_state(&pre_anchor_state, initial_predicate);

    // Construct RuntimeInput and execute the proof program.
    let runtime_input = RuntimeInput::new(
        moho_pre_state,
        pre_anchor_state.as_ssz_bytes(),
        step_input.as_ssz_bytes(),
    );
    let attestation = AsmStfProofProgram::execute(&runtime_input, StrataAsmSpec)
        .expect("AsmStfProofProgram::execute failed");

    // Independently compute the expected post-state.
    let stf_output = compute_asm_transition(
        &StrataAsmSpec,
        &pre_anchor_state,
        &activation_block,
        step_input.aux_data(),
        Some(&coinbase_inclusion_proof),
    )
    .expect("compute_asm_transition failed");

    // The post MohoState should carry `never_accept` as the next predicate,
    // because the queued AsmStfUpdate log was emitted during the transition.
    let mut expected_post_moho = create_moho_state(&stf_output.state, new_predicate);

    // The proof program advances the export state by applying the transition's export logs to the
    // pre-state's export state. The bridge publishes its accumulated PoW as an
    // `ExportExtraDataUpdate` every block, so the expected post-state must apply the same logs to
    // match the proven commitment.
    expected_post_moho.export_state =
        advance_export_state_with_logs(initial_export_state, stf_output.manifest.logs());

    // The proven commitment in the attestation must match.
    assert_eq!(
        attestation.to().commitment(),
        &expected_post_moho.compute_commitment(),
        "post-state commitment should reflect the updated predicate (never_accept)"
    );

    // The activation block commits under the old program. Its unsupported successor
    // must fail explicitly before advancing the anchor or waiting for Moho.
    let committed = harness.get_latest_asm_state().unwrap();
    let error = harness.mine_block(None).await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<WorkerError>(),
        Some(WorkerError::UnsupportedExecutionPredicate(_))
    ));
    assert_eq!(harness.get_latest_asm_state().unwrap(), committed);
}

/// Verifies that the guest's selective block decode yields the same transition as the full
/// decode on a block whose SPS-50 transaction changes the anchor state.
#[tokio::test(flavor = "multi_thread")]
async fn test_selective_decode_matches_full_decode() {
    let Setup {
        harness,
        admin: mut ctx,
        ..
    } = AsmTestHarnessBuilder::default().build().await;

    let block_hash = harness
        .submit_admin_action(&mut ctx, asm_stf_vk_update(PredicateKey::never_accept()))
        .await
        .unwrap();
    let block = harness.get_block(block_hash).await.unwrap();
    let parent = harness
        .commitment_of(block.header.prev_blockhash)
        .await
        .unwrap();
    let pre_state = harness.get_asm_state_at(&parent).unwrap();
    let proof = TxidInclusionProof::generate(&block.txdata, 0).expect("valid index");
    let aux_data = AuxData::default();

    let decoded = BlockWithWtxids::decode(&serialize(&block)).unwrap();
    assert!(
        decoded.txdata().is_none(),
        "the coinbase commits to witness data, so the decode is selective"
    );
    assert!(
        decoded.tag_candidates().len() < block.txdata.len() - 1,
        "the block holds transactions the selective decode skips"
    );

    let full = compute_asm_transition(&StrataAsmSpec, &pre_state, &block, &aux_data, Some(&proof))
        .expect("full transition");
    let selective = compute_asm_transition_with_wtxids(
        &StrataAsmSpec,
        &pre_state,
        &decoded,
        &aux_data,
        Some(&proof),
    )
    .expect("selective transition");
    assert_eq!(full, selective);
    assert_ne!(
        full.state, pre_state,
        "the admin transaction changes the state"
    );
}
