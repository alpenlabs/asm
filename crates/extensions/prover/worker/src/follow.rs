//! Follower-mode proof acquisition.
//!
//! Instead of submitting proving jobs, a follower takes the newest Moho proof
//! from a peer asm-runner's proof RPC and stores it in the same proof store the
//! generator path writes to. A Moho proof covers every block up to its anchor,
//! so the follower needs nothing else from the peer: no ASM step proofs and no
//! older Moho proofs. Each tick the service probes the peer's prover status and
//! picks one of three actions ([`follow_action`]):
//!
//! - **Fetch** — the peer is healthy: take its newest Moho proof ([`fetch_latest`]).
//! - **Fallback** — the peer is unreachable (too many consecutive failed probes), its proven
//!   frontier trails our committed tip beyond the configured lag, or it has served a receipt that
//!   does not verify: schedule pending proofs on the local proving backend, exactly as in generator
//!   mode.
//! - **Wait** — the peer is flaky but still within tolerance, or this node has committed nothing
//!   yet.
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
//! Proofs are queued only while the follower falls back. A proof queued while
//! it follows could sit below the peer's next proof, and proving it would only
//! repeat what that proof covers. A fallback seeds the queue from the last
//! committed block, and the cascade stops at the newest Moho proof, which is
//! the peer's. A fetch drops the queue again.

use jsonrpsee::http_client::HttpClient;
use strata_asm_prover_rpc::AsmProofApiClient;
use strata_asm_prover_types::{MohoProofEntry, ProofId, ProverStatus};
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

/// Probes the peer and either takes its newest Moho proof or falls back to
/// local generation.
pub(crate) async fn follow_proofs<C, H>(state: &mut ProverServiceState<C, H>) -> ProverResult<()>
where
    C: ProverContext + Send + Sync,
    H: ZkVmRemoteHost + Send + Sync,
{
    let ProverMode::Follower(config) = state.config.mode.clone() else {
        return Ok(());
    };
    let Some(peer) = state.peer.as_mut() else {
        return Err(ProverError::MissingDependency("peer"));
    };

    let status = match peer.client.get_prover_status().await {
        Ok(status) => {
            peer.health.failures = 0;
            Some(status)
        }
        Err(e) => {
            peer.health.failures = peer.health.failures.saturating_add(1);
            warn!(%e, failures = peer.health.failures, "failed to probe peer prover status");
            None
        }
    };
    // Cheap handle clone, releasing the state borrow for the arms below.
    let (client, health) = (peer.client.clone(), peer.health);

    let genesis = state.input_builder.genesis();
    match follow_action(
        status.as_ref(),
        state.last_committed,
        genesis.height(),
        &config,
        health,
    ) {
        FollowAction::Fetch => {
            state.stop_fallback();
            let fetched = fetch_latest(
                &state.ctx,
                &client,
                &state.input_builder.verifier(),
                genesis,
            )
            .await;
            match fetched {
                Ok(FetchOutcome::Proven(anchor)) => {
                    state.advance_proven(&ProofId::Moho(anchor));
                }
                Ok(FetchOutcome::NotAvailable) => {}
                Ok(FetchOutcome::Invalid) => {
                    if let Some(peer) = state.peer.as_mut() {
                        peer.health.served_invalid_proof = true;
                    }
                }
                Err(e) => warn!(%e, "follower fetch failed, retrying next tick"),
            }
        }
        FollowAction::Fallback(reason) => {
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
            schedule::schedule_proofs(state).await?;
        }
        FollowAction::Wait => {}
    }
    Ok(())
}

/// What the follower should do this tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FollowAction {
    /// The peer is healthy: take its newest Moho proof.
    Fetch,
    /// The peer cannot serve us: generate pending proofs locally.
    Fallback(FallbackReason),
    /// Nothing to do this tick.
    Wait,
}

/// Why the follower gave up on the peer this tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FallbackReason {
    /// Too many consecutive status probes failed.
    Unavailable { failures: u32 },
    /// The peer's proven frontier trails our committed tip beyond the
    /// configured tolerance.
    Lagging { lag: u32 },
    /// The peer has served a receipt that does not verify locally.
    InvalidProofs,
}

/// Decides the follower's action from the latest peer probe.
///
/// `peer_status` is `None` when this tick's probe failed; the probe-failure
/// count decides between waiting out a blip and declaring the peer
/// unavailable. A reachable peer is judged on lag: how far its proven
/// frontier (or `genesis_height`, when it has proven nothing yet) trails our
/// committed tip. A young chain therefore never trips the lag fallback, while
/// a peer that never proves anything eventually does.
///
/// A peer that has served even one receipt this node cannot verify is given up
/// on regardless of either, since it is by definition serving proofs this node
/// cannot use.
// TODO(STR-4062): a peer on a different fork passes both checks forever — probes
// succeed and its proven frontier keeps pace — yet its proofs are for blocks
// this node does not have, so every fetch comes back unusable and proof
// acquisition silently stalls. Judge lag against the peer's last proven block
// as confirmed on our own chain instead, so a diverged peer's confirmed
// progress freezes and the max_lag tolerance converts persistent divergence
// into local-proving fallback.
fn follow_action(
    peer_status: Option<&ProverStatus>,
    last_committed: Option<L1BlockCommitment>,
    genesis_height: u32,
    config: &FollowerConfig,
    health: PeerHealth,
) -> FollowAction {
    // Checked before anything else, and against a flag that never clears: a
    // peer proving under a different backend identity is reachable and keeping
    // pace, so neither of the checks below would ever fire on it.
    if health.served_invalid_proof {
        return FollowAction::Fallback(FallbackReason::InvalidProofs);
    }

    let Some(status) = peer_status else {
        if health.failures >= config.max_peer_failures {
            return FollowAction::Fallback(FallbackReason::Unavailable {
                failures: health.failures,
            });
        }
        return FollowAction::Wait;
    };

    // Nothing committed yet means nothing pending either.
    let Some(committed) = last_committed else {
        return FollowAction::Wait;
    };

    let peer_proven = status
        .last_proven
        .map(|block| block.height())
        .unwrap_or(genesis_height);

    let lag = committed.height().saturating_sub(peer_proven);
    if lag > config.max_lag {
        return FollowAction::Fallback(FallbackReason::Lagging { lag });
    }

    FollowAction::Fetch
}

/// What asking the peer for its newest Moho proof came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchOutcome {
    /// This node now holds a checked Moho proof at the anchor. Either it had
    /// one already, or it stored the peer's.
    Proven(L1BlockCommitment),
    /// The peer has no proof this node can check yet: none at all, or one
    /// anchored at a block this node has no Moho state for.
    NotAvailable,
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
async fn fetch_latest<C: ProverContext>(
    ctx: &C,
    peer: &HttpClient,
    verifier: &ProofVerifier<'_>,
    genesis: L1BlockCommitment,
) -> ProverResult<FetchOutcome> {
    let entry = peer
        .get_latest_moho_proof_covering(genesis.blkid().to_block_hash())
        .await
        .map_err(|e| ProverError::peer("failed to fetch the latest Moho proof from peer", e))?;
    let Some(MohoProofEntry { anchor, proof }) = entry else {
        return Ok(FetchOutcome::NotAvailable);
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
        debug!(%anchor, "no Moho state for the peer's latest proof");
        return Ok(FetchOutcome::NotAvailable);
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

    /// A peer with `failures` failed probes that has served nothing invalid.
    fn probes(failures: u32) -> PeerHealth {
        PeerHealth {
            failures,
            served_invalid_proof: false,
        }
    }

    fn peer_status(last_proven: Option<u32>) -> ProverStatus {
        ProverStatus {
            pending: 0,
            last_committed: None,
            last_proven: last_proven.map(commitment),
        }
    }

    const GENESIS: u32 = 100;

    #[test]
    fn probe_failures_below_threshold_wait() {
        let config = follower_config(6, 3);
        let action = follow_action(None, Some(commitment(105)), GENESIS, &config, probes(2));
        assert_eq!(action, FollowAction::Wait);
    }

    #[test]
    fn probe_failures_at_threshold_fall_back() {
        let config = follower_config(6, 3);
        let action = follow_action(None, Some(commitment(105)), GENESIS, &config, probes(3));
        assert_eq!(
            action,
            FollowAction::Fallback(FallbackReason::Unavailable { failures: 3 })
        );
    }

    #[test]
    fn nothing_committed_waits() {
        let config = follower_config(6, 3);
        let status = peer_status(Some(104));
        let action = follow_action(Some(&status), None, GENESIS, &config, probes(0));
        assert_eq!(action, FollowAction::Wait);
    }

    #[test]
    fn peer_within_lag_is_fetched_from() {
        let config = follower_config(6, 3);
        let status = peer_status(Some(104));
        let action = follow_action(
            Some(&status),
            Some(commitment(106)),
            GENESIS,
            &config,
            probes(0),
        );
        assert_eq!(action, FollowAction::Fetch);
    }

    /// The lag fallback is strict: lag equal to `max_lag` still fetches.
    #[test]
    fn lag_at_threshold_still_fetches() {
        let config = follower_config(6, 3);
        let status = peer_status(Some(100));
        let action = follow_action(
            Some(&status),
            Some(commitment(106)),
            GENESIS,
            &config,
            probes(0),
        );
        assert_eq!(action, FollowAction::Fetch);
    }

    #[test]
    fn lag_beyond_threshold_falls_back() {
        let config = follower_config(6, 3);
        let status = peer_status(Some(100));
        let action = follow_action(
            Some(&status),
            Some(commitment(107)),
            GENESIS,
            &config,
            probes(0),
        );
        assert_eq!(
            action,
            FollowAction::Fallback(FallbackReason::Lagging { lag: 7 })
        );
    }

    /// A peer with no proofs yet is measured from genesis: a young chain does
    /// not trip the fallback...
    #[test]
    fn unproven_peer_on_young_chain_fetches() {
        let config = follower_config(6, 3);
        let status = peer_status(None);
        let action = follow_action(
            Some(&status),
            Some(commitment(104)),
            GENESIS,
            &config,
            probes(0),
        );
        assert_eq!(action, FollowAction::Fetch);
    }

    /// One invalid proof drops the peer, even though it answers every probe and
    /// keeps pace with our tip — neither of the other two checks would ever
    /// fire on it.
    #[test]
    fn one_invalid_proof_falls_back() {
        let config = follower_config(6, 3);
        let status = peer_status(Some(104));
        let health = PeerHealth {
            failures: 0,
            served_invalid_proof: true,
        };
        let action = follow_action(
            Some(&status),
            Some(commitment(106)),
            GENESIS,
            &config,
            health,
        );
        assert_eq!(
            action,
            FollowAction::Fallback(FallbackReason::InvalidProofs)
        );
    }

    /// ...but a peer that never proves anything eventually does.
    #[test]
    fn unproven_peer_far_behind_falls_back() {
        let config = follower_config(6, 3);
        let status = peer_status(None);
        let action = follow_action(
            Some(&status),
            Some(commitment(120)),
            GENESIS,
            &config,
            probes(0),
        );
        assert_eq!(
            action,
            FollowAction::Fallback(FallbackReason::Lagging { lag: 20 })
        );
    }
}
