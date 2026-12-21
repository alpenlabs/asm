//! Service state for the prover worker.

use jsonrpsee::http_client::HttpClient;
use strata_asm_prover_types::{L1Range, ProofId};
use strata_identifiers::L1BlockCommitment;
use strata_service::ServiceState;
use tracing::{debug, info};
use zkaleido::ZkVmRemoteHost;

use crate::{
    AsmHostRegistry, ProverContext,
    config::OrchestratorConfig,
    constants,
    errors::{ProverError, ProverResult},
    input::InputBuilder,
    queue::PendingProofQueue,
};

/// Service state for the prover worker.
///
/// Holds everything the [`ProverService`](crate::service::ProverService) mutates
/// or reads while processing inputs: the storage/chain context, the remote
/// hosts, the input builder, and the in-memory pending-proof queue. Generic over
/// the prover context `C` and the remote host `H`, mirroring how
/// [`AsmWorkerServiceState`](https://docs.rs/strata-asm-worker) is generic over
/// its worker context and ASM spec.
#[derive(Debug)]
pub struct ProverServiceState<C, H> {
    /// Context the service reads storage and chain data through.
    pub(crate) ctx: C,

    /// Remote hosts for ASM step proofs, keyed by predicate.
    pub(crate) asm: AsmHostRegistry<H>,

    /// Remote host for Moho recursive proofs.
    pub(crate) moho: H,

    /// Orchestration tuning (tick interval, concurrency limit).
    pub(crate) config: OrchestratorConfig,

    /// Assembles ZkVM inputs for each proof type.
    pub(crate) input_builder: InputBuilder,

    /// Proofs awaiting submission to the remote prover.
    pub(crate) queue: PendingProofQueue,

    /// Most recent block the Moho worker committed. Initialized from the
    /// latest persisted Moho state at construction and advanced by the commit
    /// subscription. Surfaced through
    /// [`ProverStatus`](strata_asm_prover_types::ProverStatus) for observability.
    pub(crate) last_committed: Option<L1BlockCommitment>,

    /// Highest block with a completed Moho recursive proof. Initialized from
    /// the proof store at construction and advanced as reconciliation stores
    /// newly completed proofs. Surfaced through
    /// [`ProverStatus`](strata_asm_prover_types::ProverStatus) for observability.
    pub(crate) last_proven: Option<L1BlockCommitment>,

    /// Peer asm-runner proofs are fetched from; present iff the worker runs
    /// in [`ProverMode::Follower`](crate::config::ProverMode::Follower).
    pub(crate) peer: Option<Peer>,
}

/// The peer a follower fetches proofs from, with its health.
#[derive(Debug)]
pub(crate) struct Peer {
    /// RPC client for the peer asm-runner, used through the
    /// `AsmProofApiClient` trait `strata-asm-prover-rpc` generates.
    pub(crate) client: HttpClient,

    /// What the follower has seen of this peer so far.
    pub(crate) health: PeerHealth,
}

/// How well the peer has been serving this follower.
///
/// The two fields answer different questions and are kept apart for that
/// reason: probe failures ask whether the peer is up right now, the invalid
/// proof whether it is worth talking to at all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PeerHealth {
    /// Consecutive failed status probes. Reset on the first success.
    pub(crate) failures: u32,

    /// Whether this peer has ever served a proof that did not verify.
    ///
    /// Sticky, unlike the probe count. One bad receipt is enough: it is
    /// re-enqueued and refetched on every tick, so the peer can never carry us
    /// past that block, and the good receipts around it change nothing.
    pub(crate) served_invalid_proof: bool,
}

impl<C, H> ProverServiceState<C, H>
where
    C: ProverContext + Send + Sync,
{
    /// Creates the service state, seeding the pending queue with the Moho
    /// proof of the latest Moho-worker-committed block — mirroring how the
    /// workers resume from their stored state at construction.
    ///
    /// The latest Moho state is the exact watermark of the commit stream that
    /// drives the prover, and that stream only delivers blocks committed after
    /// subscribing — so proofs pending at shutdown would otherwise sit
    /// unrecovered until the next new L1 block arrives. The single seed is
    /// sufficient: the scheduler pulls a deferred proof's missing
    /// prerequisites back into the queue, recursively walking the chain down
    /// to the last block that already has a Moho proof. Already-completed or
    /// already-submitted proofs are filtered out by the scheduler, so this
    /// only resurrects the genuinely-missing work.
    ///
    /// The latest Moho state may sit on an abandoned reorg branch (orphaned
    /// states are never pruned). That is acceptable for a seed: its ancestry
    /// still covers all history shared with the canonical chain, and any
    /// canonical-only blocks are pulled in by the cascade when the next
    /// commit arrives.
    ///
    /// # Errors
    ///
    /// [`ProverError::GenesisMismatch`] or [`ProverError::MohoPredicateMismatch`]
    /// if the stored Moho proofs start from another block than the input
    /// builder's genesis or were made by another Moho program, such as after
    /// the proving genesis or the Moho artifact changed. No new proof could
    /// extend them, and the worker would prove the same blocks forever.
    pub(crate) async fn new(
        ctx: C,
        asm: AsmHostRegistry<H>,
        moho: H,
        config: OrchestratorConfig,
        input_builder: InputBuilder,
        peer: Option<HttpClient>,
    ) -> ProverResult<Self> {
        let last_committed = ctx
            .get_latest_moho_state()
            .await
            .map_err(|e| ProverError::storage("failed to fetch latest moho state", e))?
            .map(|(block, _)| block);
        let latest_proof = ctx
            .get_latest_moho_proof()
            .await
            .map_err(|e| ProverError::storage("failed to fetch latest moho proof", e))?;
        if let Some((_, proof)) = &latest_proof {
            input_builder.verifier().check_stored_proof(proof)?;
        }
        let last_proven = latest_proof.map(|(block, _)| block);

        let mut queue = PendingProofQueue::new();
        if let Some(seed) = last_committed {
            // Nothing to recover when the committed tip is already proven.
            // Compare blocks, not heights: an orphaned proof can outrank the
            // committed tip after a reorg to a shorter chain.
            //
            // Proofs exist only above genesis; seeding a Moho proof at or
            // below it would leave the scheduler chasing prerequisites that
            // can never be built.
            if last_proven != Some(seed) && input_builder.is_above_genesis(&seed) {
                info!(%seed, "seeding proof recovery from latest committed block");
                // The Moho proof alone is enough: its ASM step proof, if
                // missing, is pulled in by the prerequisite cascade.
                queue.enqueue(ProofId::Moho(seed));
            }
        }

        Ok(Self {
            ctx,
            asm,
            moho,
            config,
            input_builder,
            queue,
            last_committed,
            last_proven,
            peer: peer.map(|client| Peer {
                client,
                health: PeerHealth::default(),
            }),
        })
    }

    /// Expands a committed block into the proofs it requires and enqueues them,
    /// returning whether the block needs any.
    ///
    /// Each committed [`L1BlockCommitment`] above genesis maps to one ASM step
    /// proof and one Moho recursive proof. The Moho worker also commits the
    /// blocks from the ASM genesis up to a later proving genesis, and those need
    /// none. Scheduling happens on the next tick; this only records the work.
    pub(crate) fn enqueue_block_proofs(&mut self, block: L1BlockCommitment) -> bool {
        self.last_committed = Some(block);
        if !self.input_builder.is_above_genesis(&block) {
            return false;
        }
        debug!(%block, "moho worker committed block, enqueuing proofs");
        self.queue.enqueue(ProofId::Asm(L1Range::single(block)));
        self.queue.enqueue(ProofId::Moho(block));
        true
    }

    /// Advances the proven frontier if `proof_id` is a Moho proof above it.
    ///
    /// Called whenever a completed Moho proof lands in the proof store —
    /// whether reconciled from the remote prover or fetched from a peer.
    pub(crate) fn advance_proven(&mut self, proof_id: &ProofId) {
        if let ProofId::Moho(block) = proof_id
            && self
                .last_proven
                .is_none_or(|cur| block.height() > cur.height())
        {
            self.last_proven = Some(*block);
        }
    }
}

impl<C, H> ServiceState for ProverServiceState<C, H>
where
    C: ProverContext + Send + Sync + 'static,
    H: ZkVmRemoteHost + Send + Sync + 'static,
{
    fn name(&self) -> &str {
        constants::SERVICE_NAME
    }
}
