//! Service framework integration for the prover worker.
//!
//! Mirrors the ASM worker (`strata-asm-worker`): a logic-only [`ProverService`]
//! ZST implements the framework traits, while all mutable data lives in
//! [`ProverServiceState`]. The service is driven by the framework's input loop,
//! fed by a [`TickingInput`](strata_service::TickingInput) that merges the Moho
//! worker's commit subscription with a periodic wakeup tick:
//!
//! - [`TickMsg::Msg`] — a newly committed block; plan it into a batch and enqueue the batch's
//!   proofs once it is sealed ([`plan`](crate::plan)), and warn about queued ASM upgrades this node
//!   has no artifact for ([`upgrade_watch`]).
//! - [`TickMsg::Tick`] — reconcile in-flight remote proofs ([`reconcile`]), plan again if the
//!   planner has not caught up with the last committed block, then acquire pending proofs: schedule
//!   them on the proving backend ([`schedule`]) in generator mode, or take the peer asm-runner's
//!   newest Moho proof ([`follow`]) in follower mode.

use std::marker;

use strata_asm_prover_types::ProverStatus;
use strata_service::{AsyncService, Response, Service, TickMsg};
use tracing::{debug, error, warn};
use zkaleido::ZkVmRemoteHost;

use crate::{
    ProverContext, config::ProverMode, errors::ProverResult, follow, message::ProverMessage,
    reconcile, schedule, state::ProverServiceState, upgrade_watch,
};

/// Prover service implementation using the service framework.
///
/// A zero-sized logic holder generic over the prover context `C` and the remote
/// host `H`; all state lives in [`ProverServiceState`].
#[derive(Debug)]
pub struct ProverService<C, H> {
    _phantom: marker::PhantomData<(C, H)>,
}

impl<C, H> Service for ProverService<C, H>
where
    C: ProverContext + Send + Sync + 'static,
    H: ZkVmRemoteHost + Send + Sync + 'static,
{
    type State = ProverServiceState<C, H>;
    type Msg = ProverMessage;
    type Status = ProverStatus;

    fn get_status(state: &Self::State) -> Self::Status {
        ProverStatus {
            pending: state.queue.len(),
            open_batch: state.planner.open_batch(),
            last_committed: state.last_committed,
            last_proven: state.last_proven,
        }
    }
}

impl<C, H> AsyncService for ProverService<C, H>
where
    C: ProverContext + Send + Sync + 'static,
    H: ZkVmRemoteHost + Send + Sync + 'static,
{
    async fn process_input(state: &mut Self::State, input: Self::Msg) -> anyhow::Result<Response> {
        match input {
            // A newly committed block: plan its proofs. Scheduling happens on the
            // next tick. A planning failure is retried there too. Only blocks this
            // worker proves are checked for queued upgrades. An upgrade still queued
            // above genesis shows up again in those blocks.
            TickMsg::Msg(block) => {
                if let Err(e) = state.plan_commit(block).await {
                    warn!(?e, %block, "failed to plan committed block");
                }
                if state.input_builder.is_above_genesis(&block) {
                    upgrade_watch::warn_unprovable_asm_upgrades(&state.ctx, &state.asm, &block);
                }
            }

            // Periodic wakeup: drive reconcile + schedule. Transient failures are
            // logged and swallowed so the service keeps running, matching the
            // pre-framework orchestrator loop.
            TickMsg::Tick => {
                if let Err(e) = tick(state).await {
                    if e.is_terminal() {
                        return Err(e.into());
                    }
                    error!(?e, "prover tick failed");
                }
            }
        }
        Ok(Response::Continue)
    }
}

/// Executes one orchestration cycle: reconcile in-flight proofs, catch the
/// plan up with the last committed block, then acquire pending proofs per the
/// configured [`ProverMode`].
///
/// Reconciliation runs in both modes: a follower may have local jobs in
/// flight from an earlier fallback, and it is a no-op when nothing is.
///
/// A planning failure does not stop the cycle: the queue may already hold work.
async fn tick<C, H>(state: &mut ProverServiceState<C, H>) -> ProverResult<()>
where
    C: ProverContext + Send + Sync,
    H: ZkVmRemoteHost + Send + Sync,
{
    if !state.queue.is_empty() {
        debug!(pending = state.queue.len(), "prover tick");
    }

    reconcile::reconcile_active_proofs(state).await?;
    if let Err(e) = state.recover_plan().await {
        warn!(?e, "failed to plan committed blocks");
    }
    match state.config.mode {
        ProverMode::Generator => schedule::schedule_proofs(state).await?,
        ProverMode::Follower(_) => follow::follow_proofs(state).await?,
    }
    Ok(())
}
