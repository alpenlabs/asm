//! JSON-RPC interface for the ASM prover.
//!
//! The asm-runner serves these methods under the `strata_asm` namespace when the prover is
//! configured. They live apart from `strata-asm-rpc` so that a client that only needs proofs
//! does not pull in the types that the state queries return.

use bitcoin::BlockHash;
use jsonrpsee::{core::RpcResult, proc_macros::rpc};
use strata_asm_prover_types::{AsmProof, AsmProofEntry, MohoProof, MohoProofEntry, ProverStatus};

/// Proof-related ASM RPCs: registered only when the proof orchestrator is configured.
#[cfg_attr(not(feature = "client"), rpc(server, namespace = "strata_asm"))]
#[cfg_attr(feature = "client", rpc(server, client, namespace = "strata_asm"))]
pub trait AsmProofApi {
    /// Return the current prover worker status: queue depth and the last
    /// committed/proven blocks.
    #[method(name = "getProverStatus")]
    async fn get_prover_status(&self) -> RpcResult<ProverStatus>;

    /// Return the ASM step proof that covers only the given block, if one exists.
    ///
    /// A proof over several blocks is not found here. Use `getAsmProofContaining` for those.
    #[method(name = "getAsmProof")]
    async fn get_asm_proof(&self, block_hash: BlockHash) -> RpcResult<Option<AsmProof>>;

    /// Return the Moho recursive proof anchored at the given block, if one exists.
    #[method(name = "getMohoProof")]
    async fn get_moho_proof(&self, block_hash: BlockHash) -> RpcResult<Option<MohoProof>>;

    /// Return the ASM step proof whose range holds the given block, with that range.
    ///
    /// The range may span more blocks than the one asked for. Only proofs whose range ends on
    /// bitcoind's canonical chain are served. Errors if the block is not on that chain.
    #[method(name = "getAsmProofContaining")]
    async fn get_asm_proof_containing(
        &self,
        block_hash: BlockHash,
    ) -> RpcResult<Option<AsmProofEntry>>;

    /// Return the newest Moho recursive proof, with its anchor, if it covers the given block.
    ///
    /// A proof covers a block when its anchor is that block or a later block on the same
    /// chain, so the Moho state it attests already includes the block. Only anchors on
    /// bitcoind's canonical chain are served. Read the Moho state and export-entry proofs at
    /// the returned anchor, not at the given block.
    ///
    /// Returns `None` when the newest proof does not cover the block yet, because the prover
    /// has not reached it. The prover runs behind the chain tip, so pass the oldest block the
    /// state must include, not the tip. Errors if the block is not on the canonical chain.
    ///
    /// The client should still check the answer against its own node. The proof's attested
    /// state reference is the anchor's block hash. That block must be on the client's
    /// canonical chain, at a height at or above the block asked for.
    #[method(name = "getLatestMohoProofCovering")]
    async fn get_latest_moho_proof_covering(
        &self,
        block_hash: BlockHash,
    ) -> RpcResult<Option<MohoProofEntry>>;
}
