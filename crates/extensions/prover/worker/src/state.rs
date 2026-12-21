//! Service state for the prover worker.

use jsonrpsee::http_client::HttpClient;
use strata_asm_prover_types::ProofId;
use strata_identifiers::L1BlockCommitment;
use strata_service::ServiceState;
use tracing::debug;
use zkaleido::ZkVmRemoteHost;

use crate::{
    AsmHostRegistry, ProverContext,
    config::OrchestratorConfig,
    constants,
    errors::{ProverError, ProverResult},
    input::InputBuilder,
    plan::{BatchPlanner, ContextPlanStore},
    queue::PendingProofQueue,
};

/// Service state for the prover worker.
///
/// Holds everything the [`ProverService`](crate::service::ProverService) mutates
/// or reads while processing inputs: the storage/chain context, the remote
/// hosts, the input builder, the batch planner, and the in-memory pending-proof
/// queue. Generic over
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

    /// Seals committed blocks into batches and enqueues their proofs.
    pub(crate) planner: BatchPlanner,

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

    /// Whether the follower is proving locally. It plans proofs only while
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
    H: Sync,
{
    /// Creates the service state.
    ///
    /// The queue starts empty. Proofs pending at shutdown are recovered by the
    /// planner's first walk, from the latest Moho state back to the last proven
    /// block, on the first tick or commit. A follower walks on its first
    /// fallback instead.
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
        let planner = BatchPlanner::new(input_builder.genesis(), config.batch.max_blocks);

        Ok(Self {
            ctx,
            asm,
            moho,
            config,
            input_builder,
            queue: PendingProofQueue::new(),
            planner,
            last_committed,
            last_proven,
            peer: peer.map(|client| Peer {
                client,
                health: PeerHealth::default(),
                falling_back: false,
            }),
        })
    }

    /// Whether committed blocks are planned: always for a generator, and for a
    /// follower only while it falls back.
    ///
    /// A follower's proofs come from the peer. A proof planned while it follows
    /// may sit below the peer's next proof, and proving it would only repeat
    /// what that proof covers.
    fn plans_commits(&self) -> bool {
        self.peer.as_ref().is_none_or(|peer| peer.falling_back)
    }

    /// Starts proving locally for a follower. The next
    /// [`recover_plan`](Self::recover_plan) walks from the last committed
    /// block down to the newest Moho proof, which is the peer's unless local
    /// proving got further.
    pub(crate) fn start_fallback(&mut self) {
        if let Some(peer) = self.peer.as_mut() {
            peer.falling_back = true;
        }
    }

    /// Stops proving locally for a follower and drops the plan and the queued
    /// proofs. Local jobs already in flight still complete through reconcile.
    pub(crate) fn stop_fallback(&mut self) {
        if let Some(peer) = self.peer.as_mut() {
            peer.falling_back = false;
            self.planner.reset();
            self.queue.clear();
        }
    }

    /// Plans a block the Moho worker committed.
    ///
    /// Scheduling happens on the next tick; this only records the work.
    pub(crate) async fn plan_commit(&mut self, block: L1BlockCommitment) -> ProverResult<()> {
        self.last_committed = Some(block);
        if !self.plans_commits() {
            return Ok(());
        }
        debug!(%block, "moho worker committed block, planning its proofs");
        let store = ContextPlanStore {
            ctx: &self.ctx,
            asm: &self.asm,
        };
        self.planner
            .plan_commit(&store, &mut self.queue, block)
            .await
    }

    /// Plans from the last committed block again if the planner has not
    /// planned it yet: at startup, after a planning step failed, or when a
    /// follower starts to fall back.
    pub(crate) async fn recover_plan(&mut self) -> ProverResult<()> {
        if !self.plans_commits() {
            return Ok(());
        }
        let store = ContextPlanStore {
            ctx: &self.ctx,
            asm: &self.asm,
        };
        self.planner
            .recover(&store, &mut self.queue, self.last_committed)
            .await
    }

    /// Advances the proven frontier if `proof_id` is a Moho proof above it, and
    /// lets the planner drop the batches the proof makes unneeded.
    ///
    /// Called whenever a completed Moho proof lands in the proof store —
    /// whether reconciled from the remote prover or fetched from a peer.
    pub(crate) fn advance_proven(&mut self, proof_id: &ProofId) {
        let ProofId::Moho(block) = proof_id else {
            return;
        };
        self.planner.forget_proven(*block);
        if self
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
