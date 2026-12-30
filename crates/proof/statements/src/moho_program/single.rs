//! Single-block ASM STF program for the Moho runtime.
//!
//! [`AsmStfProgram`] proves one L1 block per step. The host encodes the step as an
//! [`AsmStepInput`], and the program decodes it as a [`ScannedStepInput`].
use std::marker::PhantomData;

use bitcoin::{hashes::Hash, Block};
use moho_runtime_interface::MohoProgram;
use moho_types::{ExportState, InnerStateCommitment, StateReference};
use ssz::{view::DecodeView, Decode, DecodeError};
use ssz_derive::{Decode, Encode};
use strata_asm_common::{AnchorState, AsmSpec, AuxData};
use strata_asm_stf::{compute_asm_transition, AsmBlockInput, AsmStfOutput};
use strata_btc_verification::{compute_block_hash, ScannedBlock, TxidInclusionProof};
use strata_predicate::PredicateKey;

use super::{
    advance_export_state_with_logs, compute_anchor_state_commitment,
    extract_next_predicate_from_logs,
};

/// Private input for a single ASM STF step, as the host builds and encodes it.
///
/// Contains the full L1 Bitcoin block and auxiliary data required to execute the state
/// transition. The program reads the encoding as a [`ScannedStepInput`].
#[derive(Clone, Debug, PartialEq, Encode)]
pub struct AsmStepInput {
    /// The Bitcoin block, SSZ-encoded as the block's consensus bytes.
    #[ssz(with = "block_ssz")]
    block: Block,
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
            block,
            aux_data,
            coinbase_inclusion_proof,
        }
    }

    /// Returns the block being processed.
    pub fn block(&self) -> &Block {
        &self.block
    }
}

/// An encoded [`AsmStepInput`], as the program decodes it.
///
/// It has only what the STF reads from the block. Keeping the block's bytes too, so that this could
/// be encoded again, would cost the guest a copy of the whole block.
#[derive(Clone, Debug, PartialEq, Decode)]
pub struct ScannedStepInput {
    block: ScannedBlock,
    aux_data: AuxData,
    coinbase_inclusion_proof: Option<TxidInclusionProof>,
}

/// Nothing is left to borrow, since the block is scanned while it is decoded.
impl<'a> DecodeView<'a> for ScannedStepInput {
    fn from_ssz_bytes(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        Decode::from_ssz_bytes(bytes)
    }
}

impl ScannedStepInput {
    /// Returns the block being processed.
    pub fn block(&self) -> &ScannedBlock {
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
        let raw_ref = compute_block_hash(self.block.header());
        StateReference::new(raw_ref.to_byte_array())
    }

    /// Computes the previous state reference from the input.
    ///
    /// In concrete terms, this just extracts the parent blkid from the block's
    /// header.
    pub fn compute_prev_ref(&self) -> StateReference {
        let parent_ref = self.block.header().prev_blockhash.to_byte_array();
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

    type StepInput<'a> = ScannedStepInput;

    type Spec = S;

    type StepOutput = AsmStfOutput;

    fn compute_input_reference(input: &ScannedStepInput) -> StateReference {
        input.compute_ref()
    }

    fn extract_prev_reference(input: &ScannedStepInput) -> StateReference {
        input.compute_prev_ref()
    }

    fn compute_state_commitment(state: &AnchorState) -> InnerStateCommitment {
        compute_anchor_state_commitment(state)
    }

    fn process_transition(
        pre_state: &AnchorState,
        spec: &S,
        input: &ScannedStepInput,
    ) -> AsmStfOutput {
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

#[expect(unreachable_pub, reason = "used by ssz_derive field adapters")]
mod block_ssz {
    pub mod encode {
        use bitcoin::{consensus::Encodable, Block};

        pub fn is_ssz_fixed_len() -> bool {
            false
        }

        pub fn ssz_fixed_len() -> usize {
            ssz::BYTES_PER_LENGTH_OFFSET
        }

        pub fn ssz_bytes_len(block: &Block) -> usize {
            block.total_size()
        }

        pub fn ssz_append(block: &Block, buf: &mut Vec<u8>) {
            block
                .consensus_encode(buf)
                .expect("writing to a Vec cannot fail");
        }
    }
}

#[cfg(test)]
mod tests {
    use ssz::Encode;

    use super::*;
    use crate::test_utils::create_asm_step_input;

    #[test]
    fn program_decodes_what_the_host_encodes() {
        let input = create_asm_step_input();
        let bytes = input.as_ssz_bytes();
        assert_eq!(bytes.len(), input.ssz_bytes_len());

        let decoded = <ScannedStepInput as Decode>::from_ssz_bytes(&bytes).unwrap();

        assert_eq!(decoded.block(), &ScannedBlock::from_block(input.block()));
        assert_eq!(decoded.aux_data, input.aux_data);
        assert_eq!(
            decoded.coinbase_inclusion_proof,
            input.coinbase_inclusion_proof
        );
    }
}
