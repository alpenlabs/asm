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

    /// Whether the follower is proving locally. It queues proofs only while
    /// this holds.
    pub(crate) falling_back: bool,
}

/// How well the peer has been serving this follower.
///
/// The fields answer different questions and are kept apart for that reason:
/// failures ask whether the peer is up right now, the invalid proof whether it
/// is worth talking to at all, and `reached` whether it keeps pace.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct PeerHealth {
    /// Consecutive failed fetches. Reset on the first answer.
    pub(crate) failures: u32,

    /// Whether this peer has ever served a proof that did not verify.
    ///
    /// Sticky, unlike the failure count. One bad receipt is enough: most
    /// likely the peer proves under another backend identity, so its next
    /// receipt would fail the same way.
    pub(crate) served_invalid_proof: bool,

    /// How far the peer has been seen to get: the anchor of the newest proof it
    /// served that this node now holds, or this node's tip at the time, when
    /// the peer's newest proof was above it. `None` until the peer serves one.
    pub(crate) reached: Option<L1BlockCommitment>,
}

impl<C, H> ProverServiceState<C, H>
where
    C: ProverContext + Send + Sync,
{
    /// Creates the service state.
    ///
    /// A generator seeds the pending queue at once, as
    /// [`seed_recovery`](Self::seed_recovery) describes. A follower seeds it
    /// when it starts to fall back.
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
        let last_proven = ctx
            .get_latest_moho_proof()
            .await
            .map_err(|e| ProverError::storage("failed to fetch latest moho proof", e))?
            .map(|(block, _)| block);

        let mut state = Self {
            ctx,
            asm,
            moho,
            config,
            input_builder,
            queue: PendingProofQueue::new(),
            last_committed,
            last_proven,
            peer: peer.map(|client| Peer {
                client,
                health: PeerHealth::default(),
                falling_back: false,
            }),
        };
        if state.peer.is_none() {
            state.seed_recovery();
        }
        Ok(state)
    }

    /// Enqueues the Moho proof of the last committed block, so proving resumes
    /// from it.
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
    fn seed_recovery(&mut self) {
        let Some(seed) = self.last_committed else {
            return;
        };
        // Nothing to recover when the committed tip is already proven.
        // Compare blocks, not heights: an orphaned proof can outrank the
        // committed tip after a reorg to a shorter chain.
        //
        // Proofs exist only above genesis; seeding a Moho proof at or
        // below it would leave the scheduler chasing prerequisites that
        // can never be built.
        if self.last_proven != Some(seed) && seed.height() > self.input_builder.genesis().height() {
            info!(%seed, "seeding proof recovery from latest committed block");
            // The Moho proof alone is enough: its ASM step proof, if
            // missing, is pulled in by the prerequisite cascade.
            self.queue.enqueue(ProofId::Moho(seed));
        }
    }

    /// Whether committed blocks are queued for proving: always for a
    /// generator, and for a follower only while it falls back.
    ///
    /// A follower's proofs come from the peer. A proof queued while it follows
    /// may sit below the peer's next proof, and proving it would only repeat
    /// what that proof covers.
    fn queues_commits(&self) -> bool {
        self.peer.as_ref().is_none_or(|peer| peer.falling_back)
    }

    /// Starts proving locally for a follower, seeding the queue from the last
    /// committed block if it was not falling back already. The cascade stops
    /// at the newest Moho proof, which is the peer's unless local proving got
    /// further.
    pub(crate) fn start_fallback(&mut self) {
        let Some(peer) = self.peer.as_mut() else {
            return;
        };
        if !peer.falling_back {
            peer.falling_back = true;
            self.seed_recovery();
        }
    }

    /// Stops proving locally for a follower and drops the queued proofs. Local
    /// jobs already in flight still complete through reconcile.
    pub(crate) fn stop_fallback(&mut self) {
        if let Some(peer) = self.peer.as_mut() {
            peer.falling_back = false;
            self.queue.clear();
        }
    }

    /// Expands a committed block into the proofs it requires and enqueues them.
    ///
    /// Each committed [`L1BlockCommitment`] maps to one ASM step proof and one
    /// Moho recursive proof. Scheduling happens on the next tick; this only
    /// records the work.
    pub(crate) fn enqueue_block_proofs(&mut self, block: L1BlockCommitment) {
        self.last_committed = Some(block);
        if !self.queues_commits() {
            return;
        }
        debug!(%block, "moho worker committed block, enqueuing proofs");
        self.queue.enqueue(ProofId::Asm(L1Range::single(block)));
        self.queue.enqueue(ProofId::Moho(block));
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
