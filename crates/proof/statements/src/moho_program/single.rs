//! Single-block ASM STF program for the Moho runtime.
//!
//! [`AsmStfProgram`] proves one L1 block per step, reading an [`AsmStepInput`].
use std::marker::PhantomData;

use bitcoin::{hashes::Hash, Block};
use moho_runtime_interface::MohoProgram;
use moho_types::{ExportState, InnerStateCommitment, StateReference};
use ssz_derive::{Decode, Encode};
use strata_asm_common::{AnchorState, AsmSpec, AuxData};
use strata_asm_stf::{compute_asm_transition, AsmBlockInput, AsmStfOutput};
use strata_btc_verification::{compute_block_hash, BlockWithWtxids, TxidInclusionProof};
use strata_predicate::PredicateKey;

use super::{
    advance_export_state_with_logs, compute_anchor_state_commitment,
    extract_next_predicate_from_logs,
};

/// Private input for a single ASM STF step.
///
/// Contains the full L1 Bitcoin block and auxiliary data required to execute the state
/// transition.
#[derive(Clone, Debug, PartialEq, Encode, Decode)]
pub struct AsmStepInput {
    /// The Bitcoin block and its wtxids, SSZ-encoded as the block's consensus bytes.
    block: BlockWithWtxids,
    /// SSZ-encoded auxiliary data required to run the ASM STF.
    aux_data: AuxData,
    /// Optional txid inclusion proof for the coinbase transaction.
    coinbase_inclusion_proof: Option<TxidInclusionProof>,
}

impl AsmStepInput {
    /// Creates a new Moho step input.
    pub fn new(
        block: Block,
        aux_data: AuxData,
        coinbase_inclusion_proof: Option<TxidInclusionProof>,
    ) -> Self {
        Self {
            block: BlockWithWtxids::from_block(&block),
            aux_data,
            coinbase_inclusion_proof,
        }
    }

    /// Returns the block being processed, with its wtxids.
    pub fn block(&self) -> &BlockWithWtxids {
        &self.block
    }

    /// Returns the auxiliary data required for the ASM STF.
    pub fn aux_data(&self) -> &AuxData {
        &self.aux_data
    }

    /// Computes the state reference.
    ///
    /// In concrete terms, this just computes the blkid/blockhash.
    pub fn compute_ref(&self) -> StateReference {
        let raw_ref = compute_block_hash(&self.block.header);
        StateReference::new(raw_ref.to_byte_array())
    }

    /// Computes the previous state reference from the input.
    ///
    /// In concrete terms, this just extracts the parent blkid from the block's
    /// header.
    pub fn compute_prev_ref(&self) -> StateReference {
        let parent_ref = self.block.header.prev_blockhash.to_byte_array();
        StateReference::new(parent_ref)
    }

    /// Returns the optional coinbase inclusion proof.
    pub fn coinbase_inclusion_proof(&self) -> Option<&TxidInclusionProof> {
        self.coinbase_inclusion_proof.as_ref()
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

#[cfg(test)]
mod tests {
    use ssz::{Decode, Encode};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;

    #[test]
    fn test_ssz_roundtrip() {
        let block = BtcMainnetSegment::load_full_block();
        let input = AsmStepInput::new(block, AuxData::new(vec![], vec![]), None);

        let serialized = input.as_ssz_bytes();
        let decoded = AsmStepInput::from_ssz_bytes(&serialized).unwrap();

        assert_eq!(input.block(), decoded.block());
        assert_eq!(input.aux_data(), decoded.aux_data());
    }
}
