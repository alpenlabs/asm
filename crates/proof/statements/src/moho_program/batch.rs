//! Batched ASM STF program for the Moho runtime.
//!
//! [`AsmStfBatchProgram`] proves a run of consecutive L1 blocks per step. The host encodes the step
//! as an [`AsmStepBatch`], and the program decodes it as a [`ScannedStepBatch`].
use std::marker::PhantomData;

use moho_runtime_interface::MohoProgram;
use moho_types::{ExportState, InnerStateCommitment, StateReference};
use ssz::{view::DecodeView, Decode, DecodeError};
use ssz_derive::{Decode, Encode};
use strata_asm_common::{AnchorState, AsmManifest, AsmSpec};
use strata_asm_stf::{compute_asm_batch_transition, AsmStfBatchOutput};
use strata_predicate::PredicateKey;

use super::{
    advance_export_state_with_logs, compute_anchor_state_commitment,
    extract_next_predicate_from_logs,
    single::{AsmStepInput, ScannedStepInput},
};

/// Private input for one batched ASM STF step, as the host builds and encodes it: consecutive L1
/// blocks, oldest first.
///
/// The program reads the encoding as a [`ScannedStepBatch`].
#[derive(Clone, Debug, PartialEq, Encode)]
pub struct AsmStepBatch {
    steps: Vec<AsmStepInput>,
}

impl AsmStepBatch {
    /// Creates a batch from per-block inputs, oldest first.
    pub fn new(steps: Vec<AsmStepInput>) -> Self {
        Self { steps }
    }

    /// Returns the per-block inputs, oldest first.
    pub fn steps(&self) -> &[AsmStepInput] {
        &self.steps
    }
}

/// An encoded [`AsmStepBatch`], as the program decodes it.
///
/// Nothing here checks that the batch is non-empty or that its blocks are consecutive.
/// The STF rejects both, so a decoded batch needs no checks of its own.
#[derive(Clone, Debug, PartialEq, Decode)]
pub struct ScannedStepBatch {
    steps: Vec<ScannedStepInput>,
}

/// Nothing is left to borrow, since the block is scanned while it is decoded.
impl<'a> DecodeView<'a> for ScannedStepBatch {
    fn from_ssz_bytes(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        Decode::from_ssz_bytes(bytes)
    }
}

impl ScannedStepBatch {
    /// Returns the per-block inputs, oldest first.
    pub fn steps(&self) -> &[ScannedStepInput] {
        &self.steps
    }

    /// Computes the state reference of the last block.
    ///
    /// # Panics
    ///
    /// Panics if the batch is empty.
    pub fn compute_ref(&self) -> StateReference {
        self.steps
            .last()
            .expect("batch has a last block")
            .compute_ref()
    }

    /// Computes the parent reference of the first block.
    ///
    /// # Panics
    ///
    /// Panics if the batch is empty.
    pub fn compute_prev_ref(&self) -> StateReference {
        self.steps
            .first()
            .expect("batch has a first block")
            .compute_prev_ref()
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

    type StepInput<'a> = ScannedStepBatch;

    type Spec = S;

    type StepOutput = AsmStfBatchOutput;

    fn compute_input_reference(input: &ScannedStepBatch) -> StateReference {
        input.compute_ref()
    }

    fn extract_prev_reference(input: &ScannedStepBatch) -> StateReference {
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
        input: &ScannedStepBatch,
    ) -> AsmStfBatchOutput {
        let blocks: Vec<_> = input
            .steps()
            .iter()
            .map(ScannedStepInput::as_block_input)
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
    use moho_runtime_impl::{compute_moho_attestation, RuntimeInputRef};
    use moho_types::{MohoState, StepMohoAttestation};
    use ssz::Encode;
    use strata_asm_common::{AsmError, AsmLogEntry, AuxData};
    use strata_asm_logs::{AsmStfUpdate, ExportExtraDataUpdate, NewExportEntry};
    use strata_asm_params::AsmGenesisParams;
    use strata_asm_spec::{construct_genesis_state, StrataAsmSpec};
    use strata_asm_stf::AsmStfOutput;
    use strata_btc_types::BlockHashExt;
    use strata_btc_verification::{L1Anchor, L1VerificationError, TxidInclusionProof};
    use strata_identifiers::{L1BlockCommitment, L1BlockId, L1Height, WtxidsRoot};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::{moho_program::single::AsmStfProgram, test_utils::create_moho_state};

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

    fn attest<P: MohoProgram<Spec = StrataAsmSpec>>(
        moho: MohoState,
        anchor: &AnchorState,
        payload: &[u8],
    ) -> StepMohoAttestation {
        compute_moho_attestation::<P>(
            RuntimeInputRef::new(moho, &anchor.as_ssz_bytes(), payload),
            &StrataAsmSpec,
        )
    }

    /// Decodes `step` the way the program does.
    fn scan(step: &AsmStepInput) -> ScannedStepInput {
        <ScannedStepInput as Decode>::from_ssz_bytes(&step.as_ssz_bytes()).unwrap()
    }

    fn attest_batch(
        moho: MohoState,
        anchor: &AnchorState,
        steps: Vec<AsmStepInput>,
    ) -> StepMohoAttestation {
        let payload = AsmStepBatch::new(steps).as_ssz_bytes();
        attest::<AsmStfBatchProgram<StrataAsmSpec>>(moho, anchor, &payload)
    }

    fn manifest_with_logs(logs: Vec<AsmLogEntry>) -> AsmManifest {
        AsmManifest::new(0, L1BlockId::default(), WtxidsRoot::default(), logs).unwrap()
    }

    fn predicate_update() -> AsmLogEntry {
        AsmLogEntry::from_log(&AsmStfUpdate::new(PredicateKey::never_accept())).unwrap()
    }

    fn export_entry(container_id: u8, entry: u8) -> AsmLogEntry {
        AsmLogEntry::from_log(&NewExportEntry::new(container_id, [entry; 32])).unwrap()
    }

    fn extra_data_update(container_id: u8, extra_data: u8) -> AsmLogEntry {
        AsmLogEntry::from_log(&ExportExtraDataUpdate::new(container_id, [extra_data; 32])).unwrap()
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
            let attestation =
                attest::<AsmStfProgram<StrataAsmSpec>>(moho.clone(), &anchor, &step.as_ssz_bytes());
            if let Some(prev) = singles.last() {
                assert_eq!(attestation.from(), prev.to());
            }

            // Rebuild the post-states the single step proved, to feed the next step.
            let output = AsmStfProgram::<StrataAsmSpec>::process_transition(
                &anchor,
                &StrataAsmSpec,
                &scan(step),
            );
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
    fn batch_export_state_matches_chained_single_steps() {
        // The fixture blocks carry no bridge transactions, so they emit no export entries. Build
        // the manifests directly instead. Entries land in more than one block, and container 0's
        // extra data is set twice, so the result depends on applying every block in order.
        let steps = step_inputs(&[40_321]);
        let state = anchor_state(steps[0].block());
        let manifests = vec![
            manifest_with_logs(vec![export_entry(0, 1), extra_data_update(0, 0xa1)]),
            manifest_with_logs(Vec::new()),
            manifest_with_logs(vec![
                export_entry(0, 2),
                export_entry(1, 3),
                extra_data_update(1, 0xb1),
            ]),
            manifest_with_logs(vec![extra_data_update(0, 0xa2)]),
        ];
        let prev = ExportState::new(Vec::new()).unwrap();

        let batched = AsmStfBatchProgram::<StrataAsmSpec>::compute_next_export_state(
            prev.clone(),
            &AsmStfBatchOutput::new(state.clone(), manifests.clone()),
        );

        let chained = manifests.into_iter().fold(prev, |export_state, manifest| {
            AsmStfProgram::<StrataAsmSpec>::compute_next_export_state(
                export_state,
                &AsmStfOutput::new(state.clone(), manifest),
            )
        });
        assert_eq!(batched, chained);

        let container = &batched.containers()[0];
        assert_eq!(container.entries_mmr().num_entries(), 2);
        assert_eq!(container.extra_data(), &[0xa2; 32]);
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
        let steps: Vec<_> = steps.iter().map(scan).collect();
        let blocks: Vec<_> = steps.iter().map(ScannedStepInput::as_block_input).collect();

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
