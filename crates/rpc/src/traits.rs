//! Traits for the AnchorStateMachine (ASM) RPC service.

use bitcoin::BlockHash;
use jsonrpsee::{core::RpcResult, proc_macros::rpc};
use moho_types::MohoState;
use strata_asm_admin_types::Role;
use strata_asm_bridge_types::SafeHarbor;
use strata_asm_checkpoint_types::CheckpointTip;
use strata_asm_common::{AnchorState, AsmManifest};
use strata_asm_params::AsmParams;
use strata_asm_proto_bridge::{AssignmentEntry, DepositEntry};
use strata_asm_prover_types::{AsmProof, MohoProof, ProverStatus};
use strata_asm_worker::AsmWorkerStatus;
use strata_identifiers::Buf32;

use crate::types::{AdminSeqNoBlock, ExportEntryWithProof};

/// Control-plane ASM RPCs: liveness and overall worker status.
#[cfg_attr(not(feature = "client"), rpc(server, namespace = "strata_asm"))]
#[cfg_attr(feature = "client", rpc(server, client, namespace = "strata_asm"))]
pub trait AsmControlApi {
    /// Return the uptime of the ASM runner in seconds, measured against a monotonic clock
    /// captured when the RPC server was constructed. Doubles as a liveness probe: any successful
    /// response means the RPC server is reachable.
    #[method(name = "uptime")]
    async fn get_uptime(&self) -> RpcResult<u64>;

    /// Return the current ASM worker status.
    #[method(name = "getStatus")]
    async fn get_status(&self) -> RpcResult<AsmWorkerStatus>;

    /// Return the static ASM parameters this instance was launched with.
    #[method(name = "getParams")]
    async fn get_params(&self) -> RpcResult<AsmParams>;
}

/// State-query ASM RPCs: derived purely from the ASM state DB and keyed by L1 block hash.
#[cfg_attr(not(feature = "client"), rpc(server, namespace = "strata_asm"))]
#[cfg_attr(feature = "client", rpc(server, client, namespace = "strata_asm"))]
pub trait AsmStateApi {
    /// Return the authority's last consumed sequence number at a Bitcoin block hash or
    /// at this runner's latest processed Bitcoin block (the string `"latest"`).
    ///
    /// A signed action can consume its sequence number even if the action is subsequently rejected.
    /// Returns `None` when the state, admin section, or authority is absent. Unsupported section
    /// versions and malformed state are RPC errors.
    #[method(name = "getAdminSeqNo")]
    async fn get_admin_seq_no(
        &self,
        block_hash: AdminSeqNoBlock,
        role: Role,
    ) -> RpcResult<Option<u64>>;

    /// Return the assignment state for the provided Bitcoin block hash.
    #[method(name = "getAssignments")]
    async fn get_assignments(&self, block_hash: BlockHash) -> RpcResult<Vec<AssignmentEntry>>;

    /// Return the deposit state for the provided Bitcoin block hash.
    #[method(name = "getDeposits")]
    async fn get_deposits(&self, block_hash: BlockHash) -> RpcResult<Vec<DepositEntry>>;

    /// Return the safe harbor address for the provided Bitcoin block hash.
    #[method(name = "getSafeHarbor")]
    async fn get_safe_harbor(&self, block_hash: BlockHash) -> RpcResult<Option<SafeHarbor>>;

    /// Return the verified checkpoint tip for the provided Bitcoin block hash.
    #[method(name = "getCheckpointTip")]
    async fn get_checkpoint_tip(&self, block_hash: BlockHash) -> RpcResult<Option<CheckpointTip>>;

    /// Return the `AnchorState` for the provided Bitcoin block hash.
    #[method(name = "getAnchorState")]
    async fn get_anchor_state(&self, block_hash: BlockHash) -> RpcResult<Option<AnchorState>>;

    /// Return the `AsmManifest` for the provided Bitcoin block hash.
    ///
    /// The manifest carries the block's emitted logs, which the anchor state
    /// does not retain.
    #[method(name = "getManifest")]
    async fn get_manifest(&self, block_hash: BlockHash) -> RpcResult<Option<AsmManifest>>;
}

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

/// Moho-state ASM RPCs: registered only when the proof orchestrator is configured, since the
/// Moho worker that materializes this state runs alongside it.
#[cfg_attr(not(feature = "client"), rpc(server, namespace = "strata_asm"))]
#[cfg_attr(feature = "client", rpc(server, client, namespace = "strata_asm"))]
pub trait AsmMohoApi {
    /// Return the `MohoState` for the provided Bitcoin block hash.
    #[method(name = "getMohoState")]
    async fn get_moho_state(&self, block_hash: BlockHash) -> RpcResult<Option<MohoState>>;

    /// Return the SSZ-encoded MMR inclusion proof for `leaf` in the export
    /// container at `container_id`.
    ///
    /// Errors when no proof can be built, including when the leaf is simply not
    /// part of that block's container.
    ///
    /// Deprecated: use `getExportEntryIndex` and then `getExportEntryProof`.
    #[deprecated(note = "use getExportEntryIndex and then getExportEntryProof")]
    #[method(name = "getExportEntryMMRProof")]
    async fn get_export_entry_mmr_proof(
        &self,
        block_hash: BlockHash,
        container_id: u8,
        leaf: [u8; 32],
    ) -> RpcResult<Vec<u8>>;

    /// Return the MMR index of `leaf` in the export container at
    /// `container_id`, as of `block_hash`.
    ///
    /// Returns `None` when the leaf is not part of that block's container: the
    /// container does not exist yet, the leaf is unknown, or it was added after
    /// the block. Errors when the block is not on the canonical chain or has no
    /// Moho state yet.
    ///
    /// If `leaf` was added more than once, this returns the index of its first
    /// copy.
    #[method(name = "getExportEntryIndex")]
    async fn get_export_entry_index(
        &self,
        block_hash: BlockHash,
        container_id: u8,
        leaf: Buf32,
    ) -> RpcResult<Option<u64>>;

    /// Return the leaf hash and its MMR inclusion proof at `mmr_index`, as of `block_hash`.
    ///
    /// The hash and proof are verified together against the container's MMR in that
    /// block's [`MohoState`]. The hash is not the original export payload.
    /// Errors when the block is not canonical, its Moho state or container is missing,
    /// the index is out of range, or the indexed leaf and proof do not match the state.
    #[method(name = "getExportEntryProof")]
    async fn get_export_entry_proof(
        &self,
        block_hash: BlockHash,
        container_id: u8,
        mmr_index: u64,
    ) -> RpcResult<ExportEntryWithProof>;
}
