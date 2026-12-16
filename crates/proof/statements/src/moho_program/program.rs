//! [`MohoProgram`] implementation for the ASM STF.
//!
//! This module contains the [`AsmStfProgram`] and [`AsmStfBatchProgram`] types that implement
//! [`MohoProgram`], wiring the ASM state transition function into the Moho runtime. They handle
//! state commitment via SSZ tree hashing, transition execution, and extraction of
//! post-transition artifacts such as predicate updates and export state entries.
use std::marker::PhantomData;

use moho_runtime_interface::MohoProgram;
use moho_types::{ExportContainer, ExportState, InnerStateCommitment, StateReference};
use strata_asm_common::{AnchorState, AsmLogEntry, AsmManifest, AsmSpec};
use strata_asm_logs::{ExportExtraDataUpdate, NewExportEntry};
use strata_asm_stf::{
    compute_asm_batch_transition, compute_asm_transition, AsmStfBatchOutput, AsmStfOutput,
};
use strata_predicate::PredicateKey;
use tree_hash::{Sha256Hasher, TreeHash};

use crate::moho_program::input::{AsmStepBatch, AsmStepInput};

/// Computes the commitment for the shared anchor representation.
pub fn compute_anchor_state_commitment(state: &AnchorState) -> InnerStateCommitment {
    InnerStateCommitment::new(state.tree_hash_root::<Sha256Hasher>().0)
}

pub use strata_asm_logs::extract_next_predicate_from_logs;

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

/// The ASM STF program adapted for the Moho runtime.
///
/// Implements [`MohoProgram`] to define how L1 Bitcoin blocks drive ASM state transitions
/// within the recursive proof system. Each step validates a block, executes the ASM STF,
/// and produces updated state, predicate keys, and export entries.
#[derive(Debug)]
pub struct AsmStfProgram<S>(PhantomData<S>);

impl<S: AsmSpec> MohoProgram for AsmStfProgram<S> {
    type State = AnchorState;

    type StepInput = AsmStepInput;

    type Spec = S;

    type StepOutput = AsmStfOutput;

    fn compute_input_reference(input: &AsmStepInput) -> StateReference {
        input.compute_ref()
    }

    fn extract_prev_reference(input: &Self::StepInput) -> StateReference {
        input.compute_prev_ref()
    }

    fn compute_state_commitment(state: &AnchorState) -> InnerStateCommitment {
        compute_anchor_state_commitment(state)
    }

    fn process_transition(pre_state: &AnchorState, spec: &S, input: &AsmStepInput) -> AsmStfOutput {
        compute_asm_transition(
            spec,
            pre_state,
            input.block(),
            input.aux_data(),
            input.coinbase_inclusion_proof(),
        )
        .unwrap_or_else(|e| panic!("asm: compute transition failed: {e}"))
    }

    fn extract_post_state(output: &Self::StepOutput) -> &Self::State {
        &output.state
    }

    fn extract_next_predicate(output: &Self::StepOutput) -> Option<PredicateKey> {
        extract_next_predicate_from_logs(&output.manifest.logs)
    }

    fn compute_next_export_state(prev: ExportState, output: &Self::StepOutput) -> ExportState {
        advance_export_state_with_logs(prev, &output.manifest.logs)
    }
}

/// The ASM STF program adapted for the Moho runtime, proving consecutive L1 blocks in one step.
///
/// One step pays the anchor state decode and the two state commitments once for the whole
/// batch. The recursion needs no change for this: a [`StepMohoAttestation`] binds the parent of
/// the first block and the last block, not a height or a block count.
///
/// [`StepMohoAttestation`]: moho_types::StepMohoAttestation
#[derive(Debug)]
pub struct AsmStfBatchProgram<S>(PhantomData<S>);

impl<S: AsmSpec> MohoProgram for AsmStfBatchProgram<S> {
    type State = AnchorState;

    type StepInput = AsmStepBatch;

    type Spec = S;

    type StepOutput = AsmStfBatchOutput;

    fn compute_input_reference(input: &AsmStepBatch) -> StateReference {
        input.compute_ref()
    }

    fn extract_prev_reference(input: &AsmStepBatch) -> StateReference {
        input.compute_prev_ref()
    }

    fn compute_state_commitment(state: &AnchorState) -> InnerStateCommitment {
        compute_anchor_state_commitment(state)
    }

    /// # Panics
    ///
    /// Panics if the batch is empty, if its blocks are not consecutive, if any block fails the
    /// STF, or if a block other than the last one updates the predicate.
    fn process_transition(
        pre_state: &AnchorState,
        spec: &S,
        input: &AsmStepBatch,
    ) -> AsmStfBatchOutput {
        let blocks: Vec<_> = input
            .steps()
            .iter()
            .map(AsmStepInput::as_block_input)
            .collect();
        let output = compute_asm_batch_transition(spec, pre_state, &blocks)
            .unwrap_or_else(|e| panic!("asm: compute batch transition failed: {e}"));
        assert_predicate_update_only_at_end(output.manifests());
        output
    }

    fn extract_post_state(output: &Self::StepOutput) -> &Self::State {
        output.state()
    }

    fn extract_next_predicate(output: &Self::StepOutput) -> Option<PredicateKey> {
        extract_next_predicate_from_logs(output.last_manifest().logs())
    }

    fn compute_next_export_state(prev: ExportState, output: &Self::StepOutput) -> ExportState {
        output.manifests().iter().fold(prev, |state, manifest| {
            advance_export_state_with_logs(state, manifest.logs())
        })
    }
}

/// Panics if any manifest but the last one updates the predicate.
///
/// The recursion checks a step only against the predicate in its starting state. An update
/// before the last block would let the outgoing program prove the blocks after it.
fn assert_predicate_update_only_at_end(manifests: &[AsmManifest]) {
    let Some((_, earlier)) = manifests.split_last() else {
        return;
    };
    if let Some(pos) = earlier
        .iter()
        .position(|manifest| extract_next_predicate_from_logs(manifest.logs()).is_some())
    {
        panic!(
            "asm: block {pos} of {} updates the predicate before the end of the batch",
            manifests.len()
        );
    }
}

#[cfg(test)]
mod tests {
    use arbitrary::{Arbitrary, Unstructured};
    use bitcoin::{Block, Network};
    use moho_runtime_impl::{compute_moho_attestation, RuntimeInput};
    use moho_types::{MohoState, StepMohoAttestation};
    use ssz::Encode;
    use strata_asm_common::{AsmError, AsmLogEntry, AuxData};
    use strata_asm_logs::AsmStfUpdate;
    use strata_asm_params::AsmGenesisParams;
    use strata_asm_spec::{construct_genesis_state, StrataAsmSpec};
    use strata_btc_types::BlockHashExt;
    use strata_btc_verification::{L1Anchor, L1VerificationError, TxidInclusionProof};
    use strata_identifiers::{L1BlockCommitment, L1BlockId, L1Height, WtxidsRoot};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::test_utils::create_moho_state;

    /// Height of the block the anchor state sits at. The fixtures after it are consecutive
    /// and share its difficulty epoch, so they extend the anchor without a retarget.
    const ANCHOR_HEIGHT: L1Height = 40_320;

    /// Returns step inputs for the fixture blocks at `heights`, in that order.
    fn step_inputs(heights: &[L1Height]) -> Vec<AsmStepInput> {
        let blocks = BtcMainnetSegment::load_blocks();
        heights
            .iter()
            .map(|height| {
                let block = blocks[height].clone();
                let coinbase_inclusion_proof = TxidInclusionProof::generate(&block.txdata, 0);
                AsmStepInput::new(block, AuxData::default(), coinbase_inclusion_proof)
            })
            .collect()
    }

    /// Builds a deterministic anchor state at the parent of `next`.
    ///
    /// The fixtures predate BIP34, so the anchor height is passed in rather than read from
    /// the coinbase.
    fn anchor_state(next: &Block) -> AnchorState {
        let buf = [42u8; 65_536];
        let mut params = AsmGenesisParams::arbitrary(&mut Unstructured::new(&buf))
            .expect("deterministic genesis params");
        params.set_anchor(L1Anchor {
            block: L1BlockCommitment::new(
                ANCHOR_HEIGHT,
                next.header.prev_blockhash.to_l1_block_id(),
            ),
            next_target: next.header.bits.to_consensus(),
            epoch_start_timestamp: 0,
            network: Network::Bitcoin,
        });
        construct_genesis_state(&params)
    }

    fn runtime_input(moho: MohoState, anchor: &AnchorState, payload: Vec<u8>) -> RuntimeInput {
        RuntimeInput::new(moho, anchor.as_ssz_bytes(), payload)
    }

    fn attest_batch(
        moho: MohoState,
        anchor: &AnchorState,
        steps: Vec<AsmStepInput>,
    ) -> StepMohoAttestation {
        let payload = AsmStepBatch::new(steps).as_ssz_bytes();
        compute_moho_attestation::<AsmStfBatchProgram<StrataAsmSpec>>(
            runtime_input(moho, anchor, payload),
            &StrataAsmSpec,
        )
    }

    fn manifest_with_logs(logs: Vec<AsmLogEntry>) -> AsmManifest {
        AsmManifest::new(0, L1BlockId::default(), WtxidsRoot::default(), logs).unwrap()
    }

    fn predicate_update() -> AsmLogEntry {
        AsmLogEntry::from_log(&AsmStfUpdate::new(PredicateKey::never_accept())).unwrap()
    }

    #[test]
    fn batch_attests_like_chained_single_steps() {
        let steps = step_inputs(&[40_321, 40_322, 40_323, 40_324]);
        let pre_anchor = anchor_state(steps[0].block());
        let pre_moho = create_moho_state(&pre_anchor, PredicateKey::always_accept());

        let batch = attest_batch(pre_moho.clone(), &pre_anchor, steps.clone());

        let mut anchor = pre_anchor;
        let mut moho = pre_moho;
        let mut singles: Vec<StepMohoAttestation> = Vec::new();
        for step in &steps {
            let attestation = compute_moho_attestation::<AsmStfProgram<StrataAsmSpec>>(
                runtime_input(moho.clone(), &anchor, step.as_ssz_bytes()),
                &StrataAsmSpec,
            );
            if let Some(prev) = singles.last() {
                assert_eq!(attestation.from(), prev.to());
            }

            // Rebuild the post-states the single step proved, to feed the next step.
            let output =
                AsmStfProgram::<StrataAsmSpec>::process_transition(&anchor, &StrataAsmSpec, step);
            let export_state = AsmStfProgram::<StrataAsmSpec>::compute_next_export_state(
                moho.export_state().clone(),
                &output,
            );
            anchor = output.state;
            moho = MohoState::new(
                compute_anchor_state_commitment(&anchor),
                moho.next_predicate().clone(),
                export_state,
            );
            assert_eq!(attestation.to().commitment(), &moho.compute_commitment());
            singles.push(attestation);
        }

        assert_eq!(batch.from(), singles.first().unwrap().from());
        assert_eq!(batch.to(), singles.last().unwrap().to());
    }

    #[test]
    fn batch_transition_rejects_empty_batch() {
        let steps = step_inputs(&[40_321]);
        let pre_anchor = anchor_state(steps[0].block());

        let err = compute_asm_batch_transition(&StrataAsmSpec, &pre_anchor, &[]).unwrap_err();

        assert!(
            matches!(err, AsmError::EmptyBatch),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn batch_transition_rejects_gap() {
        let steps = step_inputs(&[40_321, 40_323]);
        let pre_anchor = anchor_state(steps[0].block());
        let blocks: Vec<_> = steps.iter().map(AsmStepInput::as_block_input).collect();

        let err = compute_asm_batch_transition(&StrataAsmSpec, &pre_anchor, &blocks).unwrap_err();

        assert!(
            matches!(
                err,
                AsmError::InvalidL1Header(L1VerificationError::ContinuityError { .. })
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    #[should_panic(expected = "batch has no blocks")]
    fn batch_program_panics_on_empty_batch() {
        let steps = step_inputs(&[40_321]);
        let pre_anchor = anchor_state(steps[0].block());
        let pre_moho = create_moho_state(&pre_anchor, PredicateKey::always_accept());

        attest_batch(pre_moho, &pre_anchor, Vec::new());
    }

    #[test]
    fn predicate_update_allowed_at_last_block() {
        let manifests = [
            manifest_with_logs(Vec::new()),
            manifest_with_logs(vec![predicate_update()]),
        ];

        assert_predicate_update_only_at_end(&manifests);
    }

    #[test]
    #[should_panic(expected = "block 0 of 2 updates the predicate before the end of the batch")]
    fn predicate_update_rejected_before_last_block() {
        let manifests = [
            manifest_with_logs(vec![predicate_update()]),
            manifest_with_logs(Vec::new()),
        ];

        assert_predicate_update_only_at_end(&manifests);
    }
}
