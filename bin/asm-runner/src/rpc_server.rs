//! RPC server implementation for ASM queries

use std::{error::Error as StdError, fmt::Display, iter, sync::Arc, time::Instant};

use anyhow::{Result, ensure};
use asm_storage::{SledAsmManifestDb, SledAsmStateDb};
use async_trait::async_trait;
use bitcoin::BlockHash;
use bitcoind_async_client::traits::Reader;
use jsonrpsee::{
    core::RpcResult,
    server::ServerBuilder,
    types::{ErrorObject, ErrorObjectOwned},
};
use moho_types::MohoState;
use ssz::{Decode, Encode};
use strata_asm_admin_types::Role;
use strata_asm_bridge_types::SafeHarbor;
use strata_asm_checkpoint_types::CheckpointTip;
use strata_asm_common::{AnchorState, AsmManifest, SectionStateExt, Subprotocol};
use strata_asm_moho_storage::{
    SledExportEntriesDb, SledMohoStateDb, build_export_entry_mmr_proof, find_export_entry_index,
};
use strata_asm_params::AsmParams;
use strata_asm_proto_admin::AdministrationSubprotocol;
use strata_asm_proto_bridge::{AssignmentEntry, BridgeStateV1, DepositEntry};
use strata_asm_proto_bridge_txs::BRIDGE_SUBPROTOCOL_ID;
use strata_asm_proto_checkpoint::CheckpointState;
use strata_asm_proto_checkpoint_txs::CHECKPOINT_SUBPROTOCOL_ID;
use strata_asm_prover_rpc::AsmProofApiServer;
use strata_asm_prover_storage::{ProofDb, SledProofDb};
use strata_asm_prover_types::{
    AsmProof, AsmProofEntry, L1Range, MohoProof, MohoProofEntry, ProverStatus,
};
use strata_asm_prover_worker::ProverWorkerHandle;
use strata_asm_rpc::{
    traits::{AsmControlApiServer, AsmMohoApiServer, AsmStateApiServer},
    types::{AdminSeqNoBlock, AdminSeqNoBlockTag, AsmStatus, ExportEntryWithProof},
};
use strata_asm_worker::{AsmWorkerHandle, AsmWorkerStatus};
use strata_btc_types::{BlockHashExt, L1BlockIdBitcoinExt};
use strata_identifiers::{Buf32, L1BlockCommitment};
use strata_merkle::MerkleProof;
use strata_tasks::ShutdownGuard;
use tokio::task;
use tracing::{info, warn};

use crate::bitcoin_client::RetryingBitcoinClient;

/// Convert any error to an RPC error
fn to_rpc_error(e: impl Display) -> ErrorObjectOwned {
    ErrorObject::owned(-32000, e.to_string(), None::<()>)
}

/// Resolves `block_hash` to its commitment for an RPC handler.
///
/// Reads without retrying: the retry budget is sized for a worker to sit out a
/// bitcoind restart, which is far longer than a caller awaiting a response
/// should be made to block.
async fn to_block_commitment(
    bitcoin_client: &RetryingBitcoinClient,
    block_hash: BlockHash,
) -> anyhow::Result<L1BlockCommitment> {
    let block_id = block_hash.to_l1_block_id();
    let height = bitcoin_client
        .no_retry()
        .get_block_height(&block_hash)
        .await? as u32;
    Ok(L1BlockCommitment::new(height, block_id))
}

/// Resolves `block_hash` like [`to_block_commitment`], and errors unless the
/// block is on bitcoind's canonical chain.
///
/// The export-entry index follows the canonical chain, while a reorged-out block
/// keeps its stored Moho state. Answering for such a block would check one
/// chain's index against the other chain's MMR.
async fn to_canonical_block_commitment(
    bitcoin_client: &RetryingBitcoinClient,
    block_hash: BlockHash,
) -> anyhow::Result<L1BlockCommitment> {
    let commitment = to_block_commitment(bitcoin_client, block_hash).await?;
    let chain = BitcoindChain::read(bitcoin_client).await?;
    ensure_on_chain(&chain, commitment).await?;
    Ok(commitment)
}

/// Tells which blocks are on the canonical chain.
trait CanonicalChain {
    /// Whether `block` is on the canonical chain.
    async fn contains(&self, block: L1BlockCommitment) -> Result<bool>;
}

/// bitcoind's canonical chain.
///
/// Each check asks bitcoind again, so a reorg between two checks can change the
/// answer. The tip is read once, up front, so that a block above it counts as
/// off the chain instead of failing the height lookup.
struct BitcoindChain<'a> {
    bitcoin_client: &'a RetryingBitcoinClient,
    tip_height: u64,
}

impl<'a> BitcoindChain<'a> {
    /// Reads the tip. Reads without retrying, like [`to_block_commitment`].
    async fn read(bitcoin_client: &'a RetryingBitcoinClient) -> Result<Self> {
        let tip_height = bitcoin_client.no_retry().get_block_count().await?;
        Ok(Self {
            bitcoin_client,
            tip_height,
        })
    }
}

impl CanonicalChain for BitcoindChain<'_> {
    async fn contains(&self, block: L1BlockCommitment) -> Result<bool> {
        let height = u64::from(block.height());
        if height > self.tip_height {
            return Ok(false);
        }
        let canonical = self
            .bitcoin_client
            .no_retry()
            .get_block_hash(height)
            .await?;
        Ok(canonical == block.blkid().to_block_hash())
    }
}

/// Errors unless `block` is on `chain`.
///
/// The proof lookups check this after they walk the proofs, so that a reorg
/// that takes `block` off the chain during the walk fails the call. A reorg the
/// other way is not caught. If the walk finds a proof on one branch and the
/// chain then moves to `block`'s branch, both checks pass, and the call returns
/// a proof that does not cover `block`. The window is the gap between two
/// bitcoind calls, so this is accepted.
async fn ensure_on_chain(chain: &impl CanonicalChain, block: L1BlockCommitment) -> Result<()> {
    ensure!(
        chain.contains(block).await?,
        "block {} is not on the canonical chain",
        block.blkid().to_block_hash()
    );
    Ok(())
}

/// Runs each step of a sled walk inside [`task::block_in_place`].
///
/// A step can read a cold page from disk. The lookups interleave those steps
/// with bitcoind calls, so the walk cannot run whole on the blocking pool.
/// Needs the multi-threaded runtime the runner builds.
fn step_in_place<I>(mut walk: I) -> impl Iterator<Item = I::Item> + Send
where
    I: Iterator + Send,
{
    iter::from_fn(move || task::block_in_place(|| walk.next()))
}

/// Returns the first of `ranges` that ends on `chain`, if it reaches `height`.
///
/// `ranges` start at or below `height`, highest start first. A range that ends
/// on the canonical chain lies wholly on it, so if it reaches `height` it holds
/// the canonical block there. The prover never proves two overlapping ranges on
/// one chain, so if the first such range falls short of `height`, no later range
/// holds that block.
async fn find_range_holding<E>(
    ranges: impl Iterator<Item = Result<L1Range, E>>,
    height: u32,
    chain: &impl CanonicalChain,
) -> Result<Option<L1Range>>
where
    E: StdError + Send + Sync + 'static,
{
    for range in ranges {
        let range = range?;
        if chain.contains(range.end()).await? {
            return Ok((range.end().height() >= height).then_some(range));
        }
    }
    Ok(None)
}

/// Returns the first of `blocks` that is on `chain`.
async fn find_first_on_chain<E>(
    blocks: impl Iterator<Item = Result<L1BlockCommitment, E>>,
    chain: &impl CanonicalChain,
) -> Result<Option<L1BlockCommitment>>
where
    E: StdError + Send + Sync + 'static,
{
    for block in blocks {
        let block = block?;
        if chain.contains(block).await? {
            return Ok(Some(block));
        }
    }
    Ok(None)
}

/// Always-on ASM RPC handlers backed by the ASM state DB and worker status.
#[derive(Clone)]
pub(crate) struct AsmRpcServer {
    state_db: Arc<SledAsmStateDb>,
    manifest_db: Arc<SledAsmManifestDb>,
    asm_worker: Arc<AsmWorkerHandle>,
    bitcoin_client: Arc<RetryingBitcoinClient>,
    params: Arc<AsmParams>,
    /// Monotonic start instant, used to compute uptime for the control API.
    start_time: Instant,
}

impl AsmRpcServer {
    pub(crate) fn new(
        state_db: Arc<SledAsmStateDb>,
        manifest_db: Arc<SledAsmManifestDb>,
        asm_worker: Arc<AsmWorkerHandle>,
        bitcoin_client: Arc<RetryingBitcoinClient>,
        params: AsmParams,
    ) -> Self {
        Self {
            state_db,
            manifest_db,
            asm_worker,
            bitcoin_client,
            params: Arc::new(params),
            start_time: Instant::now(),
        }
    }

    async fn get_bridge_state(&self, block_hash: BlockHash) -> RpcResult<Option<BridgeStateV1>> {
        let commitment = to_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;
        let state = self.state_db.get(&commitment).map_err(to_rpc_error)?;
        match state {
            Some(state) => {
                let bridge_state = state
                    .find_section(BRIDGE_SUBPROTOCOL_ID)
                    .expect("bridge subprotocol should be enabled");

                let bridge_state = BridgeStateV1::from_ssz_bytes(&bridge_state.data)
                    .expect("bridge state deserialization should be infallible");

                Ok(Some(bridge_state))
            }
            None => Ok(None),
        }
    }

    async fn get_checkpoint_state(
        &self,
        block_hash: BlockHash,
    ) -> RpcResult<Option<CheckpointState>> {
        let commitment = to_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;
        let state = self.state_db.get(&commitment).map_err(to_rpc_error)?;
        match state {
            Some(state) => {
                let checkpoint_state = state
                    .find_section(CHECKPOINT_SUBPROTOCOL_ID)
                    .expect("checkpoint subprotocol should be enabled");

                let checkpoint_state = CheckpointState::from_ssz_bytes(&checkpoint_state.data)
                    .expect("checkpoint state deserialization should be infallible");

                Ok(Some(checkpoint_state))
            }
            None => Ok(None),
        }
    }
}

#[async_trait]
impl AsmControlApiServer for AsmRpcServer {
    async fn get_uptime(&self) -> RpcResult<u64> {
        Ok(self.start_time.elapsed().as_secs())
    }

    async fn get_status(&self) -> RpcResult<AsmStatus> {
        let AsmWorkerStatus {
            is_initialized,
            cur_block,
            cur_state,
        } = self.asm_worker.monitor().get_current();
        Ok(AsmStatus {
            is_initialized,
            cur_block,
            cur_state,
        })
    }

    async fn get_params(&self) -> RpcResult<AsmParams> {
        Ok((*self.params).clone())
    }
}

#[async_trait]
impl AsmStateApiServer for AsmRpcServer {
    async fn get_admin_seq_no(
        &self,
        block_hash: AdminSeqNoBlock,
        role: Role,
    ) -> RpcResult<Option<u64>> {
        let state = match block_hash {
            AdminSeqNoBlock::Hash(hash) => self.get_anchor_state(hash).await?,
            AdminSeqNoBlock::Tag(AdminSeqNoBlockTag::Latest) => {
                self.asm_worker.monitor().get_current().cur_state
            }
        };
        let Some(state) = state else {
            return Ok(None);
        };
        let Some(section) = state.find_section(AdministrationSubprotocol::ID) else {
            return Ok(None);
        };
        let admin_state = section
            .try_to_state::<AdministrationSubprotocol>()
            .map_err(to_rpc_error)?;
        Ok(admin_state
            .authority(role)
            .map(|authority| authority.last_seqno()))
    }

    async fn get_assignments(&self, block_hash: BlockHash) -> RpcResult<Vec<AssignmentEntry>> {
        match self.get_bridge_state(block_hash).await? {
            Some(bridge_state) => Ok(bridge_state.assignments().assignments().to_vec()),
            None => Ok(vec![]),
        }
    }

    async fn get_deposits(&self, block_hash: BlockHash) -> RpcResult<Vec<DepositEntry>> {
        match self.get_bridge_state(block_hash).await? {
            Some(bridge_state) => Ok(bridge_state.deposits().deposits().cloned().collect()),
            None => Ok(vec![]),
        }
    }

    async fn get_safe_harbor(&self, block_hash: BlockHash) -> RpcResult<Option<SafeHarbor>> {
        match self.get_bridge_state(block_hash).await? {
            Some(bridge_state) => Ok(Some(bridge_state.safe_harbor().clone())),
            None => Ok(None),
        }
    }

    async fn get_checkpoint_tip(&self, block_hash: BlockHash) -> RpcResult<Option<CheckpointTip>> {
        match self.get_checkpoint_state(block_hash).await? {
            Some(checkpoint_state) => Ok(Some(*checkpoint_state.verified_tip())),
            None => Ok(None),
        }
    }

    async fn get_anchor_state(&self, block_hash: BlockHash) -> RpcResult<Option<AnchorState>> {
        let commitment = to_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;

        self.state_db.get(&commitment).map_err(to_rpc_error)
    }

    async fn get_manifest(&self, block_hash: BlockHash) -> RpcResult<Option<AsmManifest>> {
        let commitment = to_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;

        self.manifest_db.get(&commitment).map_err(to_rpc_error)
    }
}

/// DB handles and the prover worker handle required to serve the proof and Moho-state
/// RPCs — populated only when proof generation is configured.
pub(crate) struct AsmProofRpcDeps {
    pub proof_db: SledProofDb,
    pub prover_handle: Arc<ProverWorkerHandle>,
    pub moho_state_db: SledMohoStateDb,
    pub export_entries_db: SledExportEntriesDb,
}

/// RPC handlers serving the ASM/Moho proofs and the prover worker's status.
pub(crate) struct AsmProofRpcServer {
    bitcoin_client: Arc<RetryingBitcoinClient>,
    proof_db: SledProofDb,
    prover_handle: Arc<ProverWorkerHandle>,
}

impl AsmProofRpcServer {
    pub(crate) fn new(
        bitcoin_client: Arc<RetryingBitcoinClient>,
        proof_db: SledProofDb,
        prover_handle: Arc<ProverWorkerHandle>,
    ) -> Self {
        Self {
            bitcoin_client,
            proof_db,
            prover_handle,
        }
    }
}

#[async_trait]
impl AsmProofApiServer for AsmProofRpcServer {
    async fn get_prover_status(&self) -> RpcResult<ProverStatus> {
        Ok(self.prover_handle.status())
    }

    async fn get_asm_proof(&self, block_hash: BlockHash) -> RpcResult<Option<AsmProof>> {
        let commitment = to_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;
        let range = L1Range::single(commitment);

        self.proof_db
            .get_asm_proof(range)
            .await
            .map_err(to_rpc_error)
    }

    async fn get_moho_proof(&self, block_hash: BlockHash) -> RpcResult<Option<MohoProof>> {
        let commitment = to_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;

        self.proof_db
            .get_moho_proof(commitment)
            .await
            .map_err(to_rpc_error)
    }

    async fn get_asm_proof_containing(
        &self,
        block_hash: BlockHash,
    ) -> RpcResult<Option<AsmProofEntry>> {
        let block = to_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;
        let chain = BitcoindChain::read(&self.bitcoin_client)
            .await
            .map_err(to_rpc_error)?;

        let ranges = step_in_place(self.proof_db.iter_asm_ranges_down_from(block.height()));
        let range = find_range_holding(ranges, block.height(), &chain)
            .await
            .map_err(to_rpc_error)?;
        ensure_on_chain(&chain, block).await.map_err(to_rpc_error)?;
        let Some(range) = range else {
            return Ok(None);
        };

        let proof = self
            .proof_db
            .get_asm_proof(range)
            .await
            .map_err(to_rpc_error)?;
        Ok(proof.map(|proof| AsmProofEntry { range, proof }))
    }

    async fn get_latest_moho_proof_covering(
        &self,
        block_hash: BlockHash,
    ) -> RpcResult<Option<MohoProofEntry>> {
        let block = to_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;
        let chain = BitcoindChain::read(&self.bitcoin_client)
            .await
            .map_err(to_rpc_error)?;

        // The newest canonical anchor covers the block only if it is at or above
        // it, so the walk can stop at the block's height.
        let anchors = step_in_place(self.proof_db.iter_moho_anchors_down_to(block.height()));
        let anchor = find_first_on_chain(anchors, &chain)
            .await
            .map_err(to_rpc_error)?;
        ensure_on_chain(&chain, block).await.map_err(to_rpc_error)?;
        let Some(anchor) = anchor else {
            return Ok(None);
        };

        let proof = self
            .proof_db
            .get_moho_proof(anchor)
            .await
            .map_err(to_rpc_error)?;
        Ok(proof.map(|proof| MohoProofEntry { anchor, proof }))
    }
}

/// RPC handlers serving the per-block Moho state and export-entry MMR proofs.
pub(crate) struct AsmMohoRpcServer {
    bitcoin_client: Arc<RetryingBitcoinClient>,
    moho_state_db: SledMohoStateDb,
    export_entries_db: SledExportEntriesDb,
}

impl AsmMohoRpcServer {
    pub(crate) fn new(
        bitcoin_client: Arc<RetryingBitcoinClient>,
        moho_state_db: SledMohoStateDb,
        export_entries_db: SledExportEntriesDb,
    ) -> Self {
        Self {
            bitcoin_client,
            moho_state_db,
            export_entries_db,
        }
    }
}

#[async_trait]
impl AsmMohoApiServer for AsmMohoRpcServer {
    async fn get_moho_state(&self, block_hash: BlockHash) -> RpcResult<Option<MohoState>> {
        let commitment = to_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;

        self.moho_state_db.get(commitment).map_err(to_rpc_error)
    }

    async fn get_export_entry_mmr_proof(
        &self,
        block_hash: BlockHash,
        container_id: u8,
        leaf: [u8; 32],
    ) -> RpcResult<Vec<u8>> {
        let commitment = to_canonical_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;

        let mmr_index = find_export_entry_index(
            &self.moho_state_db,
            &self.export_entries_db,
            commitment,
            container_id,
            &leaf,
        )
        .await
        .map_err(to_rpc_error)?
        .ok_or_else(|| {
            to_rpc_error(format!(
                "leaf not found in container {container_id} at {block_hash}"
            ))
        })?;

        let (_, proof) = build_export_entry_mmr_proof(
            &self.moho_state_db,
            &self.export_entries_db,
            commitment,
            container_id,
            mmr_index,
        )
        .await
        .map_err(to_rpc_error)?;

        Ok(proof.as_ssz_bytes())
    }

    async fn get_export_entry_index(
        &self,
        block_hash: BlockHash,
        container_id: u8,
        leaf: Buf32,
    ) -> RpcResult<Option<u64>> {
        let commitment = to_canonical_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;

        find_export_entry_index(
            &self.moho_state_db,
            &self.export_entries_db,
            commitment,
            container_id,
            &leaf.0,
        )
        .await
        .map_err(to_rpc_error)
    }

    async fn get_export_entry_proof(
        &self,
        block_hash: BlockHash,
        container_id: u8,
        mmr_index: u64,
    ) -> RpcResult<ExportEntryWithProof> {
        let commitment = to_canonical_block_commitment(&self.bitcoin_client, block_hash)
            .await
            .map_err(to_rpc_error)?;

        let (leaf_hash, proof) = build_export_entry_mmr_proof(
            &self.moho_state_db,
            &self.export_entries_db,
            commitment,
            container_id,
            mmr_index,
        )
        .await
        .map_err(to_rpc_error)?;

        Ok(ExportEntryWithProof {
            leaf_hash: Buf32::from(leaf_hash),
            proof: MerkleProof::from_cohashes(proof.cohashes(), proof.index()),
        })
    }
}

/// Run the RPC server.
#[expect(
    clippy::too_many_arguments,
    reason = "wires every dependency the RPC handlers need; one call site"
)]
pub(crate) async fn run_rpc_server(
    state_db: Arc<SledAsmStateDb>,
    manifest_db: Arc<SledAsmManifestDb>,
    asm_worker: Arc<AsmWorkerHandle>,
    bitcoin_client: Arc<RetryingBitcoinClient>,
    params: AsmParams,
    proof_deps: Option<AsmProofRpcDeps>,
    rpc_host: String,
    rpc_port: u16,
    shutdown: ShutdownGuard,
) -> Result<()> {
    let asm_rpc = AsmRpcServer::new(
        state_db,
        manifest_db,
        asm_worker,
        bitcoin_client.clone(),
        params,
    );
    let mut module = AsmControlApiServer::into_rpc(asm_rpc.clone());
    module.merge(AsmStateApiServer::into_rpc(asm_rpc))?;

    if let Some(deps) = proof_deps {
        let AsmProofRpcDeps {
            proof_db,
            prover_handle,
            moho_state_db,
            export_entries_db,
        } = deps;

        let proof_module =
            AsmProofRpcServer::new(bitcoin_client.clone(), proof_db, prover_handle).into_rpc();
        module.merge(proof_module)?;

        let moho_module =
            AsmMohoRpcServer::new(bitcoin_client, moho_state_db, export_entries_db).into_rpc();
        module.merge(moho_module)?;
    }

    let server = ServerBuilder::default()
        .build(format!("{}:{}", rpc_host, rpc_port))
        .await?;

    let rpc_handle = server.start(module);
    let rpc_handle_for_shutdown = rpc_handle.clone();
    let rpc_handle_for_stop = rpc_handle.clone();

    info!(%rpc_host, %rpc_port, "ASM RPC server listening");

    tokio::select! {
        _ = shutdown.wait_for_shutdown() => {
            info!("ASM RPC server shutting down");
            if let Err(err) = rpc_handle.stop() {
                warn!(?err, "failed to stop ASM RPC server handle");
            }
            rpc_handle_for_shutdown.stopped().await;
        }
        _ = rpc_handle_for_stop.stopped() => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, convert::Infallible};

    use strata_identifiers::L1BlockId;

    use super::*;

    /// A canonical chain made of exactly the blocks it holds.
    struct FakeChain(HashSet<L1BlockCommitment>);

    impl CanonicalChain for FakeChain {
        async fn contains(&self, block: L1BlockCommitment) -> Result<bool> {
            Ok(self.0.contains(&block))
        }
    }

    /// Returns the block at `height` on the branch tagged `branch`. Each pair
    /// gets its own block id.
    fn block(height: u32, branch: u8) -> L1BlockCommitment {
        let mut id = [branch; 32];
        id[..4].copy_from_slice(&height.to_be_bytes());
        L1BlockCommitment::new(height, L1BlockId::from(Buf32::from(id)))
    }

    fn range(start: L1BlockCommitment, end: L1BlockCommitment) -> L1Range {
        L1Range::new(start, end).expect("test ranges ascend")
    }

    /// Branch 1 from 90 to 110 is canonical.
    fn chain() -> FakeChain {
        FakeChain((90..=110).map(|height| block(height, 1)).collect())
    }

    fn stored<T>(
        items: impl IntoIterator<Item = T>,
    ) -> impl Iterator<Item = Result<T, Infallible>> {
        items.into_iter().map(Ok)
    }

    #[tokio::test]
    async fn range_holding_finds_the_range_that_spans_the_block() {
        let spanning = range(block(95, 1), block(105, 1));
        let earlier = range(block(90, 1), block(94, 1));

        let found = find_range_holding(stored([spanning, earlier]), 100, &chain()).await;

        assert_eq!(found.unwrap(), Some(spanning));
    }

    /// L1 forked at 102, inside a range that was already proven. The proof
    /// over the abandoned branch sorts first and is passed over.
    #[tokio::test]
    async fn range_holding_skips_a_range_that_ends_off_the_chain() {
        let abandoned = range(block(95, 1), block(105, 2));
        let canonical = range(block(95, 1), block(104, 1));

        let found = find_range_holding(stored([abandoned, canonical]), 100, &chain()).await;

        assert_eq!(found.unwrap(), Some(canonical));
    }

    /// The highest canonical range stops below the block, so no proof holds it
    /// yet.
    #[tokio::test]
    async fn range_holding_is_none_when_the_block_is_not_proven() {
        let below = range(block(95, 1), block(99, 1));
        let earlier = range(block(90, 1), block(94, 1));

        let found = find_range_holding(stored([below, earlier]), 100, &chain()).await;

        assert_eq!(found.unwrap(), None);
    }

    /// Proofs written by v0.6.x cover one block each. The walk skips the
    /// orphaned sibling that sorts before the block's own range, and serves
    /// that range.
    #[tokio::test]
    async fn range_holding_finds_a_one_block_range() {
        let orphan = L1Range::single(block(100, 2));
        let exact = L1Range::single(block(100, 1));
        let earlier = L1Range::single(block(99, 1));

        let found = find_range_holding(stored([orphan, exact, earlier]), 100, &chain()).await;

        assert_eq!(found.unwrap(), Some(exact));
    }

    #[tokio::test]
    async fn first_on_chain_skips_blocks_off_the_chain() {
        let found = find_first_on_chain(stored([block(100, 2), block(97, 1)]), &chain()).await;

        assert_eq!(found.unwrap(), Some(block(97, 1)));
    }

    #[tokio::test]
    async fn first_on_chain_is_none_when_no_block_is_on_the_chain() {
        let found = find_first_on_chain(stored([block(100, 2), block(95, 3)]), &chain()).await;

        assert_eq!(found.unwrap(), None);
    }

    #[tokio::test]
    async fn ensure_on_chain_rejects_a_block_off_the_chain() {
        assert!(ensure_on_chain(&chain(), block(100, 1)).await.is_ok());
        assert!(ensure_on_chain(&chain(), block(100, 2)).await.is_err());
    }
}
