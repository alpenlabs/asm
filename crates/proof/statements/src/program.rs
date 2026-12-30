//! ASM STF [`ZkVmProgram`] definition.

use moho_runtime_impl::RuntimeInput;
use moho_types::{MohoState, StepMohoAttestation};
use ssz::{decode::Decode, encode::Encode};
use strata_asm_common::{AnchorState, AsmSpec};
use strata_l1_txfmt::MagicBytes;
use zkaleido::{
    DataFormatError, ProofType, PublicValues, ZkVmEnv, ZkVmError, ZkVmHost, ZkVmInputBuilder,
    ZkVmInputResult, ZkVmProgram, ZkVmResult,
};
use zkaleido_native_adapter::NativeHost;

use crate::{
    moho_program::{
        batch::AsmStepBatch,
        single::{AsmStepInput, SingleStepInput},
    },
    statements::{process_asm_stf, process_asm_stf_batch},
};

/// The step input an ASM guest reads.
///
/// A guest compiles one format, so each step has to be encoded in the format of the guest that
/// proves it. Guests released for specs 0 to 2 read [`Single`](Self::Single).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsmStepFormat {
    /// One block per step, run by [`process_asm_stf`].
    Single,
    /// A run of consecutive blocks per step, run by [`process_asm_stf_batch`].
    Batch,
}

impl AsmStepFormat {
    /// Runs the step statement for this format.
    pub fn process<S: AsmSpec>(self, zkvm: &impl ZkVmEnv, spec: &S) {
        match self {
            Self::Single => process_asm_stf(zkvm, spec),
            Self::Batch => process_asm_stf_batch(zkvm, spec),
        }
    }

    /// Whether one step in this format can carry `blocks` blocks.
    pub fn carries(self, blocks: usize) -> bool {
        match self {
            Self::Single => blocks == 1,
            Self::Batch => blocks > 0,
        }
    }

    /// Encodes the blocks' inputs as the step payload of a runtime input, for a chain with the
    /// given magic.
    fn encode_steps(self, magic: MagicBytes, steps: &[AsmStepInput]) -> Vec<u8> {
        match self {
            Self::Single => SingleStepInput::from(&steps[0]).as_ssz_bytes(),
            Self::Batch => AsmStepBatch::new(magic, steps).as_ssz_bytes(),
        }
    }
}

/// The input of an ASM step proof.
///
/// It names the format of the guest that proves it and keeps the blocks unencoded.
/// [`AsmStfProofProgram`] encodes them in that format when it prepares the guest's input, and
/// native execution runs the statement for that format, so the two always agree.
#[derive(Debug)]
pub struct AsmStfProofInput {
    format: AsmStepFormat,
    moho_pre_state: MohoState,
    anchor_pre_state: AnchorState,
    steps: Vec<AsmStepInput>,
}

impl AsmStfProofInput {
    /// Creates the input that proves `steps`, consecutive blocks oldest first, from the given
    /// pre-states, for a guest that reads `format`.
    ///
    /// # Panics
    ///
    /// Panics if one step in `format` cannot carry that many blocks. Check with
    /// [`AsmStepFormat::carries`].
    pub fn new(
        format: AsmStepFormat,
        moho_pre_state: MohoState,
        anchor_pre_state: AnchorState,
        steps: Vec<AsmStepInput>,
    ) -> Self {
        assert!(
            format.carries(steps.len()),
            "a {format:?} step cannot carry {} blocks",
            steps.len()
        );
        Self {
            format,
            moho_pre_state,
            anchor_pre_state,
            steps,
        }
    }

    /// Returns the format of the guest that proves this input.
    pub fn format(&self) -> AsmStepFormat {
        self.format
    }

    /// Returns the Moho state before the step.
    pub fn moho_pre_state(&self) -> &MohoState {
        &self.moho_pre_state
    }

    /// Assembles the runtime input the guest reads, with the blocks encoded in its format.
    fn to_runtime_input(&self) -> RuntimeInput {
        RuntimeInput::new(
            self.moho_pre_state.clone(),
            self.anchor_pre_state.as_ssz_bytes(),
            self.format
                .encode_steps(self.anchor_pre_state.magic(), &self.steps),
        )
    }
}

/// The ASM STF program for ZKVM proof generation and verification.
///
/// This implements [`ZkVmProgram`] to define how an [`AsmStfProofInput`] is encoded for the
/// guest that proves it and how the resulting [`StepMohoAttestation`] is extracted from the
/// proof's public values.
#[derive(Debug)]
pub struct AsmStfProofProgram;

impl ZkVmProgram for AsmStfProofProgram {
    type Input = AsmStfProofInput;
    type Output = StepMohoAttestation;

    fn name() -> String {
        "ASM STF".to_string()
    }

    fn proof_type() -> ProofType {
        ProofType::Groth16
    }

    fn prepare_input<'a, B>(input: &'a Self::Input) -> ZkVmInputResult<B::Input>
    where
        B: ZkVmInputBuilder<'a>,
    {
        let mut input_builder = B::new();
        input_builder.write_buf(&input.to_runtime_input().as_ssz_bytes())?;
        input_builder.build()
    }

    fn process_output<H>(public_values: &PublicValues) -> zkaleido::ZkVmResult<Self::Output>
    where
        H: ZkVmHost,
    {
        StepMohoAttestation::from_ssz_bytes(public_values.as_bytes()).map_err(|e| {
            ZkVmError::OutputExtractionError {
                source: DataFormatError::Other(e.to_string()),
            }
        })
    }
}

impl AsmStfProofProgram {
    /// Builds a native test host with a concrete spec captured outside the witness, reading
    /// steps in `format`.
    pub fn native_host<S: AsmSpec + Send + Sync + 'static>(
        spec: S,
        format: AsmStepFormat,
    ) -> NativeHost {
        NativeHost::new_with_random_key(move |zkvm| format.process(zkvm, &spec))
    }

    /// Executes the program natively under `spec`, reading the step in the input's format.
    pub fn execute<S: AsmSpec + Send + Sync + 'static>(
        input: &<Self as ZkVmProgram>::Input,
        spec: S,
    ) -> ZkVmResult<<Self as ZkVmProgram>::Output> {
        let host = Self::native_host(spec, input.format());
        let summary = <Self as ZkVmProgram>::execute(input, &host)?;
        <Self as ZkVmProgram>::process_output::<NativeHost>(summary.public_values())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    use ssz::Encode;
    use strata_asm_common::{AnchorState, AsmSpec, SpecId, Stage};
    use strata_asm_spec::StrataAsmSpec;
    use strata_predicate::PredicateKey;
    use zkaleido::ZkVmProgram;

    use crate::{
        program::{AsmStepFormat, AsmStfProofInput, AsmStfProofProgram},
        test_utils::{create_asm_step_input, create_genesis_anchor_state, create_moho_state},
    };

    struct ObservedSpec(Arc<AtomicUsize>);

    impl AsmSpec for ObservedSpec {
        const ID: SpecId = StrataAsmSpec::ID;
        type GenesisParams = <StrataAsmSpec as AsmSpec>::GenesisParams;

        fn prepare(&self, state: &AnchorState) -> AnchorState {
            self.0.fetch_add(1, Ordering::SeqCst);
            StrataAsmSpec.prepare(state)
        }

        fn call_subprotocols(&self, stage: &mut impl Stage) {
            StrataAsmSpec.call_subprotocols(stage);
        }

        fn construct_genesis_state(&self, params: &Self::GenesisParams) -> AnchorState {
            StrataAsmSpec.construct_genesis_state(params)
        }

        fn genesis_l1_height(&self, params: &Self::GenesisParams) -> u64 {
            StrataAsmSpec.genesis_l1_height(params)
        }
    }

    /// Creates the input for one ASM STF step on the fixture block in each of `formats`, all
    /// from the same pre-state.
    fn create_proof_inputs<const N: usize>(formats: [AsmStepFormat; N]) -> [AsmStfProofInput; N] {
        let step_input = create_asm_step_input();
        let inner_pre_state = create_genesis_anchor_state(step_input.block());
        let moho_pre_state = create_moho_state(&inner_pre_state, PredicateKey::always_accept());
        formats.map(|format| {
            AsmStfProofInput::new(
                format,
                moho_pre_state.clone(),
                inner_pre_state.clone(),
                vec![step_input.clone()],
            )
        })
    }

    #[test]
    fn test_stf() {
        let [input] = create_proof_inputs([AsmStepFormat::Single]);

        let output = AsmStfProofProgram::execute(&input, StrataAsmSpec).unwrap();
        // A wrapper with the same rules verifies that native execution uses
        // the supplied spec, rather than silently falling back to StrataAsmSpec.
        let preparations = Arc::new(AtomicUsize::new(0));
        let host = AsmStfProofProgram::native_host(
            ObservedSpec(preparations.clone()),
            AsmStepFormat::Single,
        );
        let summary = <AsmStfProofProgram as ZkVmProgram>::execute(&input, &host).unwrap();
        assert_eq!(summary.public_values().as_bytes(), output.as_ssz_bytes());
        assert_eq!(preparations.load(Ordering::SeqCst), 1);
    }

    #[test]
    #[should_panic(expected = "cannot carry 2 blocks")]
    fn single_step_input_rejects_a_second_block() {
        let step_input = create_asm_step_input();
        let inner_pre_state = create_genesis_anchor_state(step_input.block());
        let moho_pre_state = create_moho_state(&inner_pre_state, PredicateKey::always_accept());

        AsmStfProofInput::new(
            AsmStepFormat::Single,
            moho_pre_state,
            inner_pre_state,
            vec![step_input.clone(), step_input],
        );
    }

    #[test]
    fn formats_carry_their_block_counts() {
        assert!(AsmStepFormat::Single.carries(1));
        assert!(!AsmStepFormat::Single.carries(2));
        assert!(AsmStepFormat::Batch.carries(1));
        assert!(AsmStepFormat::Batch.carries(2));
        assert!(!AsmStepFormat::Single.carries(0));
        assert!(!AsmStepFormat::Batch.carries(0));
    }

    /// A one-block batch proves the same transition as the single-block step it wraps.
    #[test]
    fn formats_attest_the_same_block_alike() {
        let [single, batch] = create_proof_inputs([AsmStepFormat::Single, AsmStepFormat::Batch]);

        let single = AsmStfProofProgram::execute(&single, StrataAsmSpec).unwrap();
        let batch = AsmStfProofProgram::execute(&batch, StrataAsmSpec).unwrap();

        assert_eq!(batch, single);
    }
}
