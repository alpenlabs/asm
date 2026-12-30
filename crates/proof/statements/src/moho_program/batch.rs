//! Batched ASM STF program for the Moho runtime.
//!
//! [`AsmStfBatchProgram`] proves a run of consecutive L1 blocks per step, reading an
//! [`AsmStepBatch`].
use std::marker::PhantomData;

use bitcoin::{block::Header, hashes::Hash};
use moho_runtime_interface::MohoProgram;
use moho_types::{ExportState, InnerStateCommitment, StateReference};
use ssz_derive::{Decode, Encode};
use strata_asm_common::{AnchorState, AsmManifest, AsmSpec, AuxData};
use strata_asm_stf::{
    compute_asm_batch_transition, encode_block, AsmBlockInput, AsmStfBatchOutput,
};
use strata_btc_verification::{compute_block_hash, EncodedBlock, TxidInclusionProof};
use strata_predicate::PredicateKey;

use super::{
    advance_export_state_with_logs, compute_anchor_state_commitment,
    extract_next_predicate_from_logs, single::AsmStepInput,
};

/// One block of an [`AsmStepBatch`].
#[derive(Clone, Debug, PartialEq, Encode, Decode)]
pub struct BatchStepInput {
    /// The Bitcoin block, without the witness data the STF ignores.
    block: EncodedBlock,
    /// Auxiliary data required to run the ASM STF.
    aux_data: AuxData,
    /// Txid inclusion proof for the coinbase transaction.
    coinbase_inclusion_proof: Option<TxidInclusionProof>,
}

impl From<&AsmStepInput> for BatchStepInput {
    fn from(input: &AsmStepInput) -> Self {
        Self {
            block: encode_block(input.block()),
            aux_data: input.aux_data().clone(),
            coinbase_inclusion_proof: TxidInclusionProof::generate(&input.block().txdata, 0),
        }
    }
}

impl BatchStepInput {
    fn header(&self) -> Header {
        self.block.header().expect("block has a valid header")
    }

    /// Borrows this input in the form the STF takes.
    pub fn as_block_input(&self) -> AsmBlockInput<'_> {
        AsmBlockInput {
            block: &self.block,
            aux_data: &self.aux_data,
            coinbase_inclusion_proof: self.coinbase_inclusion_proof.as_ref(),
        }
    }
}

/// Private input for one batched ASM STF step: consecutive L1 blocks, oldest first.
///
/// Nothing here checks that the batch is non-empty, or that its blocks are well formed and
/// consecutive. The STF rejects all of those, so a decoded batch needs no checks of its own.
#[derive(Clone, Debug, PartialEq, Encode, Decode)]
pub struct AsmStepBatch {
    steps: Vec<BatchStepInput>,
}

impl AsmStepBatch {
    /// Creates a batch from per-block inputs, oldest first.
    pub fn new(steps: &[AsmStepInput]) -> Self {
        Self {
            steps: steps.iter().map(BatchStepInput::from).collect(),
        }
    }

    /// Returns the per-block inputs, oldest first.
    pub fn steps(&self) -> &[BatchStepInput] {
        &self.steps
    }

    /// Computes the state reference of the last block.
    ///
    /// # Panics
    ///
    /// Panics if the batch is empty, or if the block has no valid header.
    pub fn compute_ref(&self) -> StateReference {
        let last = self.steps.last().expect("batch has a last block");
        StateReference::new(compute_block_hash(&last.header()).to_byte_array())
    }

    /// Computes the parent reference of the first block.
    ///
    /// # Panics
    ///
    /// Panics if the batch is empty, or if the block has no valid header.
    pub fn compute_prev_ref(&self) -> StateReference {
        let first = self.steps.first().expect("batch has a first block");
        StateReference::new(first.header().prev_blockhash.to_byte_array())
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
            .map(BatchStepInput::as_block_input)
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
    use ssz::{Decode, Encode};
    use strata_asm_common::{AsmError, AsmLogEntry, AuxData};
    use strata_asm_logs::{AsmStfUpdate, ExportExtraDataUpdate, NewExportEntry};
    use strata_asm_params::AsmGenesisParams;
    use strata_asm_spec::{construct_genesis_state, StrataAsmSpec};
    use strata_asm_stf::AsmStfOutput;
    use strata_btc_types::BlockHashExt;
    use strata_btc_verification::{L1Anchor, L1BodyError, L1VerificationError};
    use strata_identifiers::{L1BlockCommitment, L1BlockId, L1Height, WtxidsRoot};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::{
        moho_program::single::{AsmStfProgram, SingleStepInput},
        test_utils::create_moho_state,
    };

    /// Height of the block the anchor state sits at. The fixtures after it are consecutive
    /// and share its difficulty epoch, so they extend the anchor without a retarget.
    const ANCHOR_HEIGHT: L1Height = 40_320;

    /// Returns step inputs for the fixture blocks at `heights`, in that order.
    fn step_inputs(heights: &[L1Height]) -> Vec<AsmStepInput> {
        let blocks = BtcMainnetSegment::load_blocks();
        heights
            .iter()
            .map(|height| AsmStepInput::new(blocks[height].clone(), AuxData::default()))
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
        steps: &[AsmStepInput],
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

        let batch = attest_batch(pre_moho.clone(), &pre_anchor, &steps);

        let mut anchor = pre_anchor;
        let mut moho = pre_moho;
        let mut singles: Vec<StepMohoAttestation> = Vec::new();
        for step in &steps {
            let step = SingleStepInput::from(step);
            let attestation = compute_moho_attestation::<AsmStfProgram<StrataAsmSpec>>(
                runtime_input(moho.clone(), &anchor, step.as_ssz_bytes()),
                &StrataAsmSpec,
            );
            if let Some(prev) = singles.last() {
                assert_eq!(attestation.from(), prev.to());
            }

            // Rebuild the post-states the single step proved, to feed the next step.
            let output =
                AsmStfProgram::<StrataAsmSpec>::process_transition(&anchor, &StrataAsmSpec, &step);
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

    /// Decoding a batch does not look inside its blocks, so the STF has to reject bad ones.
    #[test]
    fn batch_transition_rejects_malformed_block() {
        let mut block = step_inputs(&[40_321])[0].block().clone();
        let pre_anchor = anchor_state(&block);
        block.txdata.clear();
        let step = AsmStepInput::new(block, AuxData::default());
        let bytes = AsmStepBatch::new(&[step]).as_ssz_bytes();
        let batch = AsmStepBatch::from_ssz_bytes(&bytes).expect("only the block is malformed");

        let err = compute_asm_batch_transition(
            &StrataAsmSpec,
            &pre_anchor,
            &[batch.steps()[0].as_block_input()],
        )
        .unwrap_err();

        assert!(
            matches!(err, AsmError::InvalidL1Body(L1BodyError::Malformed(_))),
            "{err}"
        );
    }

    #[test]
    fn batch_transition_rejects_gap() {
        let steps = step_inputs(&[40_321, 40_323]);
        let pre_anchor = anchor_state(steps[0].block());
        let batch = AsmStepBatch::new(&steps);
        let blocks: Vec<_> = batch
            .steps()
            .iter()
            .map(BatchStepInput::as_block_input)
            .collect();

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

        attest_batch(pre_moho, &pre_anchor, &[]);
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
