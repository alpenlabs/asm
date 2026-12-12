//! SP1 proof host construction and predicate resolution.

use std::path::Path;

use strata_predicate::PredicateKey;
use zkaleido::ZkVmHost;
#[cfg(feature = "sp1")]
use {
    sp1_sdk::{HashableKey, SP1VerifyingKey},
    std::fs,
    strata_predicate::PredicateTypeId,
    zkaleido_sp1_host::SP1Host,
};

use super::ProofHost;
use crate::errors::{ProverError, ProverResult};

/// Loads an SP1 host from the guest ELF at `path`.
///
/// Runs at startup before worker tasks begin. The ELF read is synchronous;
/// host setup uses the SDK async API.
#[cfg(feature = "sp1")]
pub(super) async fn load_host(path: &Path) -> ProverResult<ProofHost> {
    let elf = fs::read(path).map_err(|e| ProverError::backend("failed to read guest ELF", e))?;
    Ok(SP1Host::init(&elf).await)
}

#[cfg(not(feature = "sp1"))]
pub(super) async fn load_host(_path: &Path) -> ProverResult<ProofHost> {
    Err(ProverError::BackendUnavailable(
        "sp1 artifact requested but binary was built without the `sp1` feature",
    ))
}

/// Resolves the [`PredicateKey`] for an SP1 host.
///
/// SP1 proofs are compressed (STARK) proofs, so the predicate is
/// `Sp1Compressed` over the program verifying-key digest (`hash_u32`, each
/// word little endian).
#[cfg(feature = "sp1")]
pub(super) fn resolve_sp1_predicate(host: &impl ZkVmHost) -> ProverResult<PredicateKey> {
    let vk = host.vk();
    let sp1_vk: SP1VerifyingKey = bincode::deserialize(vk.as_bytes())
        .map_err(|e| ProverError::backend("failed to deserialize SP1 verifying key", e))?;

    let condition: Vec<u8> = sp1_vk
        .hash_u32()
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();

    PredicateKey::try_new(PredicateTypeId::Sp1Compressed, condition)
        .map_err(|e| ProverError::backend("failed to construct SP1 predicate key", e))
}

#[cfg(not(feature = "sp1"))]
pub(super) fn resolve_sp1_predicate(_host: &impl ZkVmHost) -> ProverResult<PredicateKey> {
    Err(ProverError::BackendUnavailable(
        "SP1 predicate key resolution requires the `sp1` feature",
    ))
}
