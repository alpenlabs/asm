//! JSON-RPC interface for the ASM prover.
//!
//! The asm-runner serves these methods under the `strata_asm` namespace when the prover is
//! configured. They live apart from `strata-asm-rpc` so that a client that only needs proofs
//! does not pull in the types that the state queries return.

use bitcoin::BlockHash;
use jsonrpsee::{core::RpcResult, proc_macros::rpc};
use strata_asm_prover_types::{AsmProof, MohoProof, ProverStatus};

/// Proof-related ASM RPCs: registered only when the proof orchestrator is configured.
#[cfg_attr(not(feature = "client"), rpc(server, namespace = "strata_asm"))]
#[cfg_attr(feature = "client", rpc(server, client, namespace = "strata_asm"))]
pub trait AsmProofApi {
    /// Return the current prover worker status: queue depth and the last
    /// committed/proven blocks.
    #[method(name = "getProverStatus")]
    async fn get_prover_status(&self) -> RpcResult<ProverStatus>;

    /// Return the ASM step proof for the given block, if one exists.
    #[method(name = "getAsmProof")]
    async fn get_asm_proof(&self, block_hash: BlockHash) -> RpcResult<Option<AsmProof>>;

    /// Return the Moho recursive proof for the given block, if one exists.
    #[method(name = "getMohoProof")]
    async fn get_moho_proof(&self, block_hash: BlockHash) -> RpcResult<Option<MohoProof>>;
}
