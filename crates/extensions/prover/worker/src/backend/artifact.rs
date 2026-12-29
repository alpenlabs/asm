//! Binding between a loaded ASM proof host and its declared spec.

use strata_asm_common::{AsmSpec, SpecId};
use strata_asm_proof_impl::program::{AsmStepFormat, AsmStfProofProgram};
use strata_predicate::PredicateKey;
use zkaleido::{ZkVmHost, ZkVmRemoteHost, ZkVmRemoteProgram};

use super::resolve_predicate;
use crate::{ProverError, ProverResult, UnboundAsmProofInput};

/// Identity of a loaded ASM program; it does not authorize a chain upgrade.
///
/// The predicate is derived from the host's verifying key. The spec and the step
/// format are declared by code assembling the backend; an ELF's semantics cannot
/// be inferred from its VK. Release qualification must establish that the
/// artifact implements the declared spec and reads the declared format. Multiple
/// artifacts may implement the same spec.
#[derive(Debug)]
pub struct AsmProgramDescriptor {
    spec_id: SpecId,
    step_format: AsmStepFormat,
    predicate: PredicateKey,
}

impl AsmProgramDescriptor {
    /// Returns the spec declared by the program's assembly code.
    pub fn spec_id(&self) -> SpecId {
        self.spec_id
    }

    /// Returns the step format declared by the program's assembly code.
    pub fn step_format(&self) -> AsmStepFormat {
        self.step_format
    }

    /// Returns the predicate derived from the loaded host.
    pub fn predicate(&self) -> &PredicateKey {
        &self.predicate
    }
}

/// Keeps an ASM host and its derived identity together through proof submission.
#[derive(Debug)]
pub struct AsmProofHost<H> {
    host: H,
    descriptor: AsmProgramDescriptor,
}

impl<H: ZkVmHost> AsmProofHost<H> {
    /// Derives the host predicate and binds it to the declared spec and step format.
    ///
    /// The caller must supply an artifact implementing `S` that reads
    /// `step_format`; this declaration does not verify ELF semantics or
    /// authorize it for a particular parent.
    pub fn bind<S: AsmSpec>(host: H, step_format: AsmStepFormat) -> ProverResult<Self> {
        let predicate = resolve_predicate(&host)?;
        Ok(Self {
            host,
            descriptor: AsmProgramDescriptor {
                spec_id: S::ID,
                step_format,
                predicate,
            },
        })
    }

    /// Binds a host after checking its predicate against an independent artifact record.
    ///
    /// The caller is responsible for associating `S` with the expected predicate.
    /// This verifies loaded program identity, not the program's protocol semantics.
    pub fn bind_expected<S: AsmSpec>(
        host: H,
        expected_predicate: &PredicateKey,
        step_format: AsmStepFormat,
    ) -> ProverResult<Self> {
        let bound = Self::bind::<S>(host, step_format)?;
        if bound.descriptor.predicate() != expected_predicate {
            return Err(ProverError::AsmArtifactMismatch { spec_id: S::ID });
        }
        Ok(bound)
    }
}

impl<H: ZkVmRemoteHost + Sync> AsmProofHost<H> {
    /// Submits only inputs whose parent predicate matches this bound host, in
    /// the step format this host declares.
    ///
    /// # Errors
    ///
    /// [`ProverError::UnsupportedAsmRange`] if the host's step format cannot
    /// carry the input's blocks.
    pub(crate) async fn start_proving(
        &self,
        input: UnboundAsmProofInput,
    ) -> ProverResult<H::ProofId> {
        self.require_predicate(input.parent_predicate())?;
        let blocks = input.block_count();
        if !self.descriptor.step_format.carries(blocks) {
            return Err(ProverError::UnsupportedAsmRange {
                spec_id: self.descriptor.spec_id,
                blocks,
            });
        }
        let input = input.into_proof_input(self.descriptor.step_format);
        AsmStfProofProgram::start_proving(&input, &self.host)
            .await
            .map_err(ProverError::RemoteSubmit)
    }
}

impl<H> AsmProofHost<H> {
    /// Returns the identity derived when this host was bound.
    pub fn descriptor(&self) -> &AsmProgramDescriptor {
        &self.descriptor
    }

    /// Borrows the host for retrieval with the bound program identity.
    pub(crate) fn host(&self) -> &H {
        &self.host
    }

    /// Checks that the parent predicate permits this host before submission.
    ///
    /// The registry already selects the host by that predicate, so this only
    /// fails if a caller bypasses the lookup; it stays as the last check before
    /// work reaches the prover.
    fn require_predicate(&self, predicate: &PredicateKey) -> ProverResult<()> {
        if self.descriptor.predicate() != predicate {
            return Err(ProverError::UnsupportedAsmPredicate {
                spec_id: self.descriptor.spec_id,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use k256::schnorr::SigningKey;
    use strata_asm_proof_impl::test_utils::{
        create_asm_step_input, create_genesis_anchor_state, create_moho_state,
    };
    use strata_asm_spec::StrataAsmSpec;
    use zkaleido_native_adapter::NativeHost;

    use super::*;

    /// Binds a single-block host that only counts how often it is asked to
    /// prove.
    fn counting_host(seed: u8) -> (AsmProofHost<NativeHost>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let host = NativeHost::new(
            SigningKey::from_slice(&[seed; 32]).expect("valid test key"),
            move |_| {
                observed.fetch_add(1, Ordering::SeqCst);
            },
        );
        let bound = AsmProofHost::bind::<StrataAsmSpec>(host, AsmStepFormat::Single).unwrap();
        (bound, calls)
    }

    #[test]
    fn bound_host_uses_its_key_and_allows_same_spec_key_rotation() {
        let bind = |seed| {
            let key = SigningKey::from_slice(&[seed; 32]).expect("valid test key");
            let host = NativeHost::new(key, |zkvm| {
                AsmStepFormat::Single.process(zkvm, &StrataAsmSpec)
            });
            AsmProofHost::bind::<StrataAsmSpec>(host, AsmStepFormat::Single)
                .expect("native host binds")
        };
        let first = bind(1);
        let rebuilt = bind(2);
        let restarted = bind(1);

        assert_eq!(first.descriptor().spec_id(), StrataAsmSpec::ID);
        assert_eq!(first.descriptor().spec_id(), rebuilt.descriptor().spec_id());
        assert_eq!(
            first.descriptor().predicate(),
            restarted.descriptor().predicate()
        );
        assert_ne!(
            first.descriptor().predicate(),
            rebuilt.descriptor().predicate()
        );
        first
            .require_predicate(first.descriptor().predicate())
            .unwrap();
        assert!(matches!(
            first.require_predicate(rebuilt.descriptor().predicate()),
            Err(ProverError::UnsupportedAsmPredicate { .. })
        ));
        assert!(
            first
                .require_predicate(&PredicateKey::always_accept())
                .is_err()
        );
    }
    #[test]
    fn checked_binding_rejects_a_different_program_key() {
        let host = |seed| {
            NativeHost::new(
                SigningKey::from_slice(&[seed; 32]).expect("valid test key"),
                |zkvm| AsmStepFormat::Single.process(zkvm, &StrataAsmSpec),
            )
        };
        // A separately constructed record stands in for the registry's expected identity.
        let record = AsmProofHost::bind::<StrataAsmSpec>(host(1), AsmStepFormat::Single).unwrap();
        let expected = record.descriptor().predicate();
        let matching =
            AsmProofHost::bind_expected::<StrataAsmSpec>(host(1), expected, AsmStepFormat::Single)
                .unwrap();
        assert_eq!(matching.descriptor().predicate(), expected);
        assert!(matches!(
            AsmProofHost::bind_expected::<StrataAsmSpec>(host(2), expected, AsmStepFormat::Single),
            Err(ProverError::AsmArtifactMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn mismatched_parent_never_reaches_the_prover() {
        let (bound, calls) = counting_host(3);
        let input = |predicate| {
            let step = create_asm_step_input();
            let anchor_pre_state = create_genesis_anchor_state(&step.block().to_block());
            let moho_pre_state = create_moho_state(&anchor_pre_state, predicate);
            UnboundAsmProofInput::new(moho_pre_state, anchor_pre_state, vec![step])
        };

        let rejected = input(PredicateKey::always_accept());
        assert!(matches!(
            bound.start_proving(rejected).await,
            Err(ProverError::UnsupportedAsmPredicate { .. })
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let accepted = input(bound.descriptor().predicate().clone());
        bound.start_proving(accepted).await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    /// A guest that reads one block per step never receives a longer range.
    #[tokio::test]
    async fn single_block_host_never_receives_a_range() {
        let (bound, calls) = counting_host(4);
        let step = create_asm_step_input();
        let anchor_pre_state = create_genesis_anchor_state(&step.block().to_block());
        let moho_pre_state =
            create_moho_state(&anchor_pre_state, bound.descriptor().predicate().clone());
        let input =
            UnboundAsmProofInput::new(moho_pre_state, anchor_pre_state, vec![step.clone(), step]);

        assert!(matches!(
            bound.start_proving(input).await,
            Err(ProverError::UnsupportedAsmRange { blocks: 2, .. })
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
