//! Native (in-process) proof host construction and predicate resolution.

use k256::schnorr::SigningKey;
#[cfg(not(feature = "sp1"))]
use strata_asm_common::AsmSpec;
use strata_asm_proof_impl::program::AsmStepFormat;
use strata_predicate::{PredicateKey, PredicateTypeId};
use zkaleido::ZkVmHost;

use super::ProofHost;
use crate::errors::{ProverError, ProverResult};

/// Resolves the [`PredicateKey`] for a native host.
///
/// Native execution does not produce a real cryptographic proof; the predicate
/// simply carries the verifying-key bytes verbatim under the BIP-340 Schnorr
/// type as a placeholder identifier.
pub(super) fn resolve_native_predicate(host: &impl ZkVmHost) -> ProverResult<PredicateKey> {
    PredicateKey::try_new(
        PredicateTypeId::Bip340Schnorr,
        host.vk().as_bytes().to_vec(),
    )
    .map_err(|e| ProverError::backend("failed to construct native predicate key", e))
}

/// Builds native execution with the concrete spec captured outside the witness,
/// reading steps in `step_format`.
#[cfg(not(feature = "sp1"))]
pub(super) fn asm_host<S: AsmSpec + Send + Sync + 'static>(
    key: SigningKey,
    spec: S,
    step_format: AsmStepFormat,
) -> ProverResult<ProofHost> {
    Ok(ProofHost::new(key, move |zkvm| {
        step_format.process(zkvm, &spec)
    }))
}

#[cfg(feature = "sp1")]
pub(super) fn asm_host<S>(_: SigningKey, _: S, _: AsmStepFormat) -> ProverResult<ProofHost> {
    Err(ProverError::BackendUnavailable(
        "native ASM artifact requested but binary was built with the `sp1` feature",
    ))
}

#[cfg(not(feature = "sp1"))]
pub(super) fn moho_host(key: &SigningKey) -> ProverResult<ProofHost> {
    Ok(ProofHost::new(
        key.clone(),
        moho_recursive_proof::process_recursive_moho_proof,
    ))
}

#[cfg(feature = "sp1")]
pub(super) fn moho_host(_: &SigningKey) -> ProverResult<ProofHost> {
    Err(ProverError::BackendUnavailable(
        "native Moho artifact requested but binary was built with the `sp1` feature",
    ))
}
