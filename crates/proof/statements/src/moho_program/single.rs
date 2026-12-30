//! Single-block ASM STF program for the Moho runtime.
//!
//! [`AsmStfProgram`] proves one L1 block per step, reading a [`SingleStepInput`].
use std::marker::PhantomData;

use bitcoin::{hashes::Hash, Block};
use moho_runtime_interface::MohoProgram;
use moho_types::{ExportState, InnerStateCommitment, StateReference};
use ssz_derive::{Decode, Encode};
use strata_asm_common::{AnchorState, AsmSpec, AuxData};
use strata_asm_stf::{compute_asm_transition, encode_block, AsmStfOutput};
use strata_btc_verification::{compute_block_hash, TxidInclusionProof};
use strata_predicate::PredicateKey;

use super::{
    advance_export_state_with_logs, compute_anchor_state_commitment,
    extract_next_predicate_from_logs,
};

/// The input for one L1 block, as the host builds it.
///
/// It has no encoding of its own, since guests read different ones. A single-block guest reads a
/// [`SingleStepInput`], and a batch guest reads a
/// [`BatchStepInput`](super::batch::BatchStepInput) for each block.
#[derive(Clone, Debug, PartialEq)]
pub struct AsmStepInput {
    block: Block,
    aux_data: AuxData,
}

impl AsmStepInput {
    /// Creates the input for `block`.
    pub fn new(block: Block, aux_data: AuxData) -> Self {
        Self { block, aux_data }
    }

    /// Returns the block being processed.
    pub fn block(&self) -> &Block {
        &self.block
    }

    /// Returns the auxiliary data required for the ASM STF.
    pub fn aux_data(&self) -> &AuxData {
        &self.aux_data
    }
}

/// Private input for a single ASM STF step.
///
/// Released guests read this encoding, so it cannot change. That is why it has the whole block and
/// a proof for the coinbase. Those guests need both, but the current STF needs neither.
#[derive(Clone, Debug, PartialEq, Encode, Decode)]
pub struct SingleStepInput {
    /// The Bitcoin block, SSZ-encoded as the block's consensus bytes.
    #[ssz(with = "block_ssz")]
    block: Block,
    /// Auxiliary data required to run the ASM STF.
    aux_data: AuxData,
    /// Txid inclusion proof for the coinbase transaction.
    coinbase_inclusion_proof: Option<TxidInclusionProof>,
}

impl From<&AsmStepInput> for SingleStepInput {
    fn from(input: &AsmStepInput) -> Self {
        Self {
            block: input.block.clone(),
            aux_data: input.aux_data.clone(),
            coinbase_inclusion_proof: TxidInclusionProof::generate(&input.block.txdata, 0),
        }
    }
}

#[expect(unreachable_pub, reason = "used by ssz_derive field adapters")]
mod block_ssz {
    pub mod encode {
        use bitcoin::{consensus::Encodable, Block};
        use ssz::BYTES_PER_LENGTH_OFFSET;

        pub fn is_ssz_fixed_len() -> bool {
            false
        }

        pub fn ssz_fixed_len() -> usize {
            BYTES_PER_LENGTH_OFFSET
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

    pub mod decode {
        use bitcoin::{consensus::deserialize, Block};
        use ssz::{DecodeError, BYTES_PER_LENGTH_OFFSET};

        pub fn is_ssz_fixed_len() -> bool {
            false
        }

        pub fn ssz_fixed_len() -> usize {
            BYTES_PER_LENGTH_OFFSET
        }

        pub fn from_ssz_bytes(bytes: &[u8]) -> Result<Block, DecodeError> {
            deserialize(bytes).map_err(|err| DecodeError::BytesInvalid(err.to_string()))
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

    type StepInput = SingleStepInput;

    type Spec = S;

    type StepOutput = AsmStfOutput;

    fn compute_input_reference(input: &SingleStepInput) -> StateReference {
        StateReference::new(compute_block_hash(&input.block.header).to_byte_array())
    }

    fn extract_prev_reference(input: &Self::StepInput) -> StateReference {
        StateReference::new(input.block.header.prev_blockhash.to_byte_array())
    }

    fn compute_state_commitment(state: &AnchorState) -> InnerStateCommitment {
        compute_anchor_state_commitment(state)
    }

    fn process_transition(
        pre_state: &AnchorState,
        spec: &S,
        input: &SingleStepInput,
    ) -> AsmStfOutput {
        let block = encode_block(pre_state.magic(), &input.block);
        compute_asm_transition(spec, pre_state, &block, &input.aux_data)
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
    use bitcoin::hashes::sha256;
    use ssz::{Decode, Encode};
    use strata_test_utils_btc::BtcMainnetSegment;

    use super::*;
    use crate::test_utils::create_asm_step_input;

    /// Released guests read this encoding, so it cannot change.
    #[test]
    fn encoding_is_the_one_released_guests_read() {
        let block = BtcMainnetSegment::load_blocks()
            .remove(&40_321)
            .expect("fixture block");
        let input = SingleStepInput::from(&AsmStepInput::new(block, AuxData::default()));
        let expected = concat!(
            // Offsets of the three fields.
            "0c000000e4000000ec000000",
            // The block.
            "0100000045720d24eae33ade0d10397a2e02989edef834701b965a9b161e864500000000",
            "993239a44a83d5c427fd3d7902789ea1a4d66a37d5848c7477a7cf47c2b071cd7690784b",
            "5746651c3af7ca0301010000000100000000000000000000000000000000000000000000",
            "00000000000000000000ffffffff08045746651c02db00ffffffff0100f2052a01000000",
            "434104c9f513361104db6a84fb6d5b364ba57a27cd19bd051239bf750d8999c6b437220d",
            "f8fea6b932a248df3cad1fdebb501791e02b7b893a44718d696542ba92a0acac00000000",
            // Empty aux data.
            "0800000008000000",
            // The coinbase proof: present, at position 0, with no siblings.
            "010000000008000000",
        );
        let hex: String = input
            .as_ssz_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hex, expected);

        // A full segwit block, whose proof has siblings.
        let bytes = SingleStepInput::from(&create_asm_step_input()).as_ssz_bytes();
        assert_eq!(bytes.len(), 1_586_846);
        assert_eq!(
            sha256::Hash::hash(&bytes).to_string(),
            "b5a9cb1ce597d6d46d1c83d2e0553de7395930d6998a219d745eac8bcef725ee"
        );
    }

    #[test]
    fn ssz_roundtrip() {
        let input = SingleStepInput::from(&create_asm_step_input());
        let bytes = input.as_ssz_bytes();
        assert_eq!(bytes.len(), input.ssz_bytes_len());
        assert_eq!(SingleStepInput::from_ssz_bytes(&bytes).unwrap(), input);
    }
}
