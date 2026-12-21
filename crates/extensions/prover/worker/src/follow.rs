//! Follower-mode proof acquisition.
//!
//! Instead of submitting proving jobs, a follower takes the newest Moho proof
//! from a peer asm-runner's proof RPC and stores it in the same proof store the
//! generator path writes to. A Moho proof covers every block up to its anchor,
//! so the follower needs nothing else from the peer: no ASM step proofs and no
//! older Moho proofs.
//!
//! Each tick the service asks the peer for its newest Moho proof
//! ([`fetch_latest`]), folds the answer into what it knows of the peer
//! ([`record`]), and then decides whether to prove locally
//! ([`fallback_reason`]). It falls back when the peer is unreachable (too many
//! consecutive failed fetches), when its progress trails our committed tip
//! beyond the configured lag, or when it has served a receipt that does not
//! verify. A fallback schedules pending proofs on the local proving backend,
//! exactly as in generator mode.
//!
//! The decision is re-taken every tick, so a recovered peer immediately stops
//! new local submissions; local jobs already in flight are completed by the
//! regular reconcile pass that runs in both modes. Duplicated work is
//! harmless: the scheduler skips proofs that already exist, and the fetch
//! skips a proof already stored.
//!
//! The follower's proof history is sparse. It holds the Moho proofs that were
//! the peer's newest when it asked, and no ASM step proofs. A client that needs
//! a proof for one block should ask for the newest proof covering it
//! (`getLatestMohoProofCovering`) rather than for the proof at that block.
//!
//! Proofs are planned only while the follower falls back. A proof planned
//! while it follows could sit below the peer's next proof, and proving it
//! would only repeat what that proof covers. A fallback walks up from the
//! newest Moho proof, which is the peer's unless local proving got further,
//! and plans each commit from there. A newer proof from the peer drops the
//! plan, and the fallback walks again from it.

use jsonrpsee::http_client::HttpClient;
use strata_asm_prover_rpc::AsmProofApiClient;
use strata_asm_prover_types::{MohoProofEntry, ProofId};
use strata_btc_types::L1BlockIdBitcoinExt;
use strata_identifiers::L1BlockCommitment;
use tracing::{debug, info, warn};
use zkaleido::ZkVmRemoteHost;

use crate::{
    ProverContext,
    config::{FollowerConfig, ProverMode},
    errors::{ProverError, ProverResult},
    proof_store::{self, ProofSource},
    schedule,
    state::{PeerHealth, ProverServiceState},
    verify::ProofVerifier,
};

/// Takes the peer's newest Moho proof, then falls back to local generation if
/// the peer cannot carry this node.
pub(crate) async fn follow_proofs<C, H>(state: &mut ProverServiceState<C, H>) -> ProverResult<()>
where
    C: ProverContext + Send + Sync,
    H: ZkVmRemoteHost + Send + Sync,
{
    let ProverMode::Follower(config) = state.config.mode.clone() else {
        return Ok(());
    };
    let genesis = state.input_builder.genesis();
    let Some(peer) = state.peer.as_mut() else {
        return Err(ProverError::MissingDependency("peer"));
    };

    // A peer that served a bad receipt is not asked again: it already decides
    // the fallback below, and its next receipt would most likely fail too.
    let outcome = if peer.health.served_invalid_proof {
        None
    } else {
        let outcome = fetch_latest(
            &state.ctx,
            &peer.client,
            &state.input_builder.verifier(),
            genesis,
            state.last_committed,
        )
        .await?;
        record(&mut peer.health, outcome, state.last_committed);
        Some(outcome)
    };
    let health = peer.health;

    if let Some(FetchOutcome::Proven(anchor)) = outcome
        && state
            .last_proven
            .is_none_or(|proven| anchor.height() > proven.height())
    {
        state.advance_proven(&ProofId::Moho(anchor));
        state.stop_fallback();
    }

    let Some(reason) = fallback_reason(health, state.last_committed, genesis.height(), &config)
    else {
        state.stop_fallback();
        return Ok(());
    };
    match reason {
        FallbackReason::Unavailable { failures } => {
            warn!(
                failures,
                "peer unreachable, falling back to local proof generation"
            );
        }
        FallbackReason::Lagging { lag } => {
            warn!(
                lag,
                "peer lagging excessively, falling back to local proof generation"
            );
        }
        FallbackReason::InvalidProofs => {
            warn!(
                "peer served a proof that does not verify, falling back to local proof generation"
            );
        }
    }
    state.start_fallback();
    if let Err(e) = state.recover_plan().await {
        warn!(?e, "failed to plan committed blocks");
    }
    schedule::schedule_proofs(state).await
}

/// Why the follower gave up on the peer this tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FallbackReason {
    /// Too many consecutive fetches failed.
    Unavailable { failures: u32 },
    /// The peer's progress trails our committed tip beyond the configured
    /// tolerance.
    Lagging { lag: u32 },
    /// The peer has served a receipt that does not verify locally.
    InvalidProofs,
}

/// Decides whether the follower has to prove locally this tick, and why.
///
/// A failed fetch waits out a blip until the failures reach the tolerance. A
/// peer that answers is judged on lag: how far its progress (or
/// `genesis_height`, when it has served nothing yet) trails our committed tip.
/// A young chain therefore never trips the lag fallback, while a peer that
/// never proves anything eventually does.
fn fallback_reason(
    health: PeerHealth,
    last_committed: Option<L1BlockCommitment>,
    genesis_height: u32,
    config: &FollowerConfig,
) -> Option<FallbackReason> {
    // Checked first, against a flag that never clears, so that one bad receipt
    // is enough. Without it, a peer proving under a different backend identity
    // would keep answering, and the follower would wait out the lag tolerance.
    if health.served_invalid_proof {
        return Some(FallbackReason::InvalidProofs);
    }

    if health.failures > 0 {
        return (health.failures >= config.max_peer_failures).then_some(
            FallbackReason::Unavailable {
                failures: health.failures,
            },
        );
    }

    // Nothing committed yet means nothing to prove either.
    let committed = last_committed?;
    let reached = health
        .reached
        .map_or(genesis_height, |block| block.height());
    let lag = committed.height().saturating_sub(reached);
    (lag > config.max_lag).then_some(FallbackReason::Lagging { lag })
}

/// What asking the peer for its newest Moho proof came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchOutcome {
    /// The call to the peer failed.
    Failed,
    /// The peer has no Moho proof yet.
    Empty,
    /// This node now holds a checked Moho proof at the anchor. Either it had
    /// one already, or it stored the peer's.
    Proven(L1BlockCommitment),
    /// The anchor is above this node's committed tip, so there is no state to
    /// check the proof against yet.
    Ahead,
    /// The anchor is at or below this node's tip, but this node has no Moho
    /// state for it. The peer proves a branch this node does not follow.
    OffBranch,
    /// The peer served a receipt that does not verify. It was not stored.
    Invalid,
}

/// Asks the peer for its newest Moho proof, and stores it if this node can
/// check it and does not hold it yet.
///
/// The newest proof covering `genesis` is the peer's newest proof on its
/// canonical chain. A receipt is checked against this node's own Moho states,
/// so only a proof anchored at a block this node has committed can be checked.
/// The anchor of a proof already stored is taken as it is: the stored receipt
/// was checked when it was written.
///
/// Errors only when this node's own storage fails. A failed call to the peer
/// is an outcome, which [`record`] counts.
async fn fetch_latest<C: ProverContext>(
    ctx: &C,
    peer: &HttpClient,
    verifier: &ProofVerifier<'_>,
    genesis: L1BlockCommitment,
    tip: Option<L1BlockCommitment>,
) -> ProverResult<FetchOutcome> {
    let entry = match peer
        .get_latest_moho_proof_covering(genesis.blkid().to_block_hash())
        .await
    {
        Ok(entry) => entry,
        Err(e) => {
            warn!(%e, "failed to fetch the latest Moho proof from peer");
            return Ok(FetchOutcome::Failed);
        }
    };
    let Some(MohoProofEntry { anchor, proof }) = entry else {
        return Ok(FetchOutcome::Empty);
    };

    let proof_id = ProofId::Moho(anchor);
    if proof_store::proof_exists(ctx, &proof_id).await? {
        return Ok(FetchOutcome::Proven(anchor));
    }

    let has_state = ctx
        .get_moho_state(anchor)
        .await
        .map_err(|e| ProverError::storage("failed to fetch moho state", e))?
        .is_some();
    if !has_state {
        let outcome = classify_unknown_anchor(anchor, tip);
        debug!(%anchor, ?outcome, "no Moho state for the peer's latest proof");
        return Ok(outcome);
    }

    let expected = verifier.expected_attestation(ctx, &proof_id).await?;
    if let Err(e) = verifier.verify(&proof.0, &expected) {
        warn!(%proof_id, %e, "peer served a proof that does not verify, discarding it");
        return Ok(FetchOutcome::Invalid);
    }

    proof_store::store_completed_proof(ctx, proof_id, proof.0, ProofSource::Peer).await?;
    info!(%proof_id, "proof fetched from peer");
    Ok(FetchOutcome::Proven(anchor))
}

/// Classifies a peer proof anchored at a block this node has no Moho state for.
///
/// Above this node's tip, the anchor may be a block it has not reached yet, so
/// the peer counts as ahead. At or below the tip, this node would hold the
/// state if the block were on its chain, so the peer proves another branch.
fn classify_unknown_anchor(
    anchor: L1BlockCommitment,
    tip: Option<L1BlockCommitment>,
) -> FetchOutcome {
    if tip.is_none_or(|tip| anchor.height() > tip.height()) {
        FetchOutcome::Ahead
    } else {
        FetchOutcome::OffBranch
    }
}

/// Folds one fetch into what the follower knows of its peer, given this
/// node's committed `tip`.
///
/// Any answer resets the failure count, so a nonzero count means this tick's
/// fetch failed. The peer's progress moves to the anchor of a proof this node
/// now holds.
///
/// A proof above the tip cannot be checked yet, so it moves the progress only
/// as far as the tip. That way a peer ahead of a follower that is still syncing
/// keeps pace, and one unchecked answer cannot hold off the fallback for good.
/// A peer that makes such a claim on every fetch does hold it off, because this
/// node cannot tell it from a peer that is really ahead. The peer is trusted
/// for liveness, so this is accepted.
///
/// A proof at or below the tip that this node has no state for leaves the
/// progress where it was. So a peer on another branch falls behind as this
/// node's tip moves on, and the lag tolerance turns that into local proving.
/// A branch this node has left keeps its Moho states, so a peer still on it
/// makes progress only up to where this node left it.
fn record(health: &mut PeerHealth, outcome: FetchOutcome, tip: Option<L1BlockCommitment>) {
    match outcome {
        FetchOutcome::Failed => {
            health.failures = health.failures.saturating_add(1);
            return;
        }
        FetchOutcome::Proven(anchor) => health.reached = Some(anchor),
        FetchOutcome::Ahead => {
            if let Some(tip) = tip {
                health.reached = Some(tip);
            }
        }
        FetchOutcome::Invalid => health.served_invalid_proof = true,
        FetchOutcome::Empty | FetchOutcome::OffBranch => {}
    }
    health.failures = 0;
}

#[cfg(test)]
mod tests {
    use strata_identifiers::{L1BlockCommitment, L1BlockId};

    use super::*;

    fn commitment(height: u32) -> L1BlockCommitment {
        L1BlockCommitment::new(height, L1BlockId::default())
    }

    fn follower_config(max_lag: u32, max_peer_failures: u32) -> FollowerConfig {
        FollowerConfig {
            peer_url: "http://127.0.0.1:0".to_owned(),
            max_lag,
            max_peer_failures,
        }
    }

    /// A peer whose last `failures` fetches failed.
    fn failing(failures: u32) -> PeerHealth {
        PeerHealth {
            failures,
            ..PeerHealth::default()
        }
    }

    /// A peer that answers and has reached `height`, if anything.
    fn reached(height: Option<u32>) -> PeerHealth {
        PeerHealth {
            reached: height.map(commitment),
            ..PeerHealth::default()
        }
    }

    const GENESIS: u32 = 100;

    // --- fallback_reason decision table ---

    #[test]
    fn fetch_failures_below_threshold_wait() {
        let config = follower_config(6, 3);
        let reason = fallback_reason(failing(2), Some(commitment(105)), GENESIS, &config);
        assert_eq!(reason, None);
    }

    #[test]
    fn fetch_failures_at_threshold_fall_back() {
        let config = follower_config(6, 3);
        let reason = fallback_reason(failing(3), Some(commitment(105)), GENESIS, &config);
        assert_eq!(reason, Some(FallbackReason::Unavailable { failures: 3 }));
    }

    #[test]
    fn nothing_committed_waits() {
        let config = follower_config(6, 3);
        let reason = fallback_reason(reached(Some(104)), None, GENESIS, &config);
        assert_eq!(reason, None);
    }

    #[test]
    fn peer_within_lag_is_followed() {
        let config = follower_config(6, 3);
        let reason = fallback_reason(reached(Some(104)), Some(commitment(106)), GENESIS, &config);
        assert_eq!(reason, None);
    }

    /// The lag fallback is strict: lag equal to `max_lag` is still followed.
    #[test]
    fn lag_at_threshold_is_still_followed() {
        let config = follower_config(6, 3);
        let reason = fallback_reason(reached(Some(100)), Some(commitment(106)), GENESIS, &config);
        assert_eq!(reason, None);
    }

    #[test]
    fn lag_beyond_threshold_falls_back() {
        let config = follower_config(6, 3);
        let reason = fallback_reason(reached(Some(100)), Some(commitment(107)), GENESIS, &config);
        assert_eq!(reason, Some(FallbackReason::Lagging { lag: 7 }));
    }

    /// A peer with no proofs yet is measured from genesis: a young chain does
    /// not trip the fallback...
    #[test]
    fn unproven_peer_on_young_chain_is_followed() {
        let config = follower_config(6, 3);
        let reason = fallback_reason(reached(None), Some(commitment(104)), GENESIS, &config);
        assert_eq!(reason, None);
    }

    /// ...but a peer that never proves anything eventually does.
    #[test]
    fn unproven_peer_far_behind_falls_back() {
        let config = follower_config(6, 3);
        let reason = fallback_reason(reached(None), Some(commitment(120)), GENESIS, &config);
        assert_eq!(reason, Some(FallbackReason::Lagging { lag: 20 }));
    }

    /// One invalid proof drops the peer, even though it answers every fetch and
    /// keeps pace with our tip.
    #[test]
    fn one_invalid_proof_falls_back() {
        let config = follower_config(6, 3);
        let health = PeerHealth {
            served_invalid_proof: true,
            ..reached(Some(104))
        };
        let reason = fallback_reason(health, Some(commitment(106)), GENESIS, &config);
        assert_eq!(reason, Some(FallbackReason::InvalidProofs));
    }

    // --- record ---

    #[test]
    fn failed_fetches_count_up_until_any_answer() {
        let mut health = PeerHealth::default();
        record(&mut health, FetchOutcome::Failed, None);
        record(&mut health, FetchOutcome::Failed, None);
        assert_eq!(health.failures, 2);

        record(&mut health, FetchOutcome::Empty, None);
        assert_eq!(health, PeerHealth::default());
    }

    #[test]
    fn invalid_receipt_marks_the_peer() {
        let mut health = reached(Some(104));
        record(&mut health, FetchOutcome::Invalid, Some(commitment(106)));
        assert!(health.served_invalid_proof);
        assert_eq!(health.reached, Some(commitment(104)));
    }

    // --- classify_unknown_anchor ---

    #[test]
    fn unknown_anchor_above_the_tip_is_ahead() {
        let outcome = classify_unknown_anchor(commitment(108), Some(commitment(107)));
        assert_eq!(outcome, FetchOutcome::Ahead);
    }

    #[test]
    fn unknown_anchor_at_the_tip_is_off_branch() {
        let outcome = classify_unknown_anchor(commitment(107), Some(commitment(107)));
        assert_eq!(outcome, FetchOutcome::OffBranch);
    }

    #[test]
    fn unknown_anchor_with_nothing_committed_is_ahead() {
        let outcome = classify_unknown_anchor(commitment(101), None);
        assert_eq!(outcome, FetchOutcome::Ahead);
    }

    // --- record and fallback_reason together ---

    /// A follower still syncing is far above genesis but below the peer's
    /// newest proof. It can use that proof once it catches up, so the peer
    /// must not be judged lagging.
    #[test]
    fn peer_ahead_of_a_syncing_follower_is_followed() {
        let config = follower_config(6, 3);
        let tip = commitment(150);
        let mut health = PeerHealth::default();

        record(
            &mut health,
            classify_unknown_anchor(commitment(200), Some(tip)),
            Some(tip),
        );

        assert_eq!(health.reached, Some(tip));
        assert_eq!(fallback_reason(health, Some(tip), GENESIS, &config), None);
    }

    /// An anchor above the tip cannot be checked, so it counts only as far as
    /// the tip. A peer that claims a far-off block once, then serves nothing
    /// this node can use, still falls behind.
    #[test]
    fn unchecked_anchor_counts_only_up_to_the_tip() {
        let config = follower_config(6, 3);
        let mut health = PeerHealth::default();

        record(
            &mut health,
            classify_unknown_anchor(commitment(u32::MAX), Some(commitment(150))),
            Some(commitment(150)),
        );
        let tip = commitment(157);
        record(&mut health, FetchOutcome::Empty, Some(tip));

        assert_eq!(
            fallback_reason(health, Some(tip), GENESIS, &config),
            Some(FallbackReason::Lagging { lag: 7 })
        );
    }

    /// A peer on another branch keeps answering, but with proofs this node
    /// cannot check. Its progress stays at the last proof this node holds, so
    /// it falls behind as our tip moves on.
    #[test]
    fn peer_on_another_branch_falls_behind() {
        let config = follower_config(6, 3);
        let tip = commitment(111);
        let mut health = PeerHealth::default();

        record(
            &mut health,
            FetchOutcome::Proven(commitment(104)),
            Some(tip),
        );
        record(
            &mut health,
            classify_unknown_anchor(commitment(110), Some(tip)),
            Some(tip),
        );

        assert_eq!(health.reached, Some(commitment(104)));
        assert_eq!(
            fallback_reason(health, Some(tip), GENESIS, &config),
            Some(FallbackReason::Lagging { lag: 7 })
        );
    }
}
