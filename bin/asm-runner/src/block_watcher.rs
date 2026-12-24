//! Minimal Bitcoin block watcher for the ASM runner.
//!
//! Subscribes to a bitcoind `hashblock` ZMQ topic and submits each new block
//! hash to the ASM worker. The worker resolves the height, then walks back from
//! the submitted block to its last stored anchor, so any heights skipped while
//! the runner was down (or dropped by ZMQ) are synced by the worker itself —
//! including across L1 reorgs. We subscribe to `hashblock` rather than
//! `rawblock` because the worker re-fetches each full block by RPC when it runs
//! the STF, so the 32-byte hash is all this watcher needs.
//!
//! ZMQ only forwards blocks mined after we subscribe, so on startup the worker
//! would sit at its persisted height until the next block is mined. To avoid
//! that idle wait, the watcher submits the current chain tip once after
//! subscribing; the worker walks back from it to catch up immediately.
//!
//! A device on the path to bitcoind can drop an idle connection without telling
//! either end, and a subscriber never sends, so it would wait on the dead
//! connection forever. The watcher therefore sends a ZMTP heartbeat, and ZMQ
//! replaces a connection that stops answering. ZMQ does not replay the block
//! announced into the lost connection, so the watcher submits the chain tip
//! again once the connection is re-established.

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, bail};
use bitcoincore_zmq::{
    Message, MonitorMessage, SocketEvent, SocketMessage, subscribe_async_monitor,
    subscribe_async_monitor_stream::MessageStream,
};
use futures::StreamExt;
use strata_asm_worker::AsmWorkerHandle;
use strata_tasks::ShutdownGuard;
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

use crate::{bitcoin_client::RetryingBitcoinClient, config::BitcoinConfig};

/// Timeout for the initial ZMQ handshake with bitcoind.
const ZMQ_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// Drives the ASM worker by subscribing to bitcoind's `hashblock` ZMQ topic and
/// submitting each new block hash. The worker syncs any skipped heights itself
/// by walking back from the submitted block to its last anchor, so this watcher
/// does not backfill.
///
/// N.B. Will be (eventually) onto SF rails and integrated with the worker "natively".
pub(crate) async fn drive_asm_from_bitcoin(
    config: BitcoinConfig,
    bitcoin_client: Arc<RetryingBitcoinClient>,
    asm_worker: Arc<AsmWorkerHandle>,
    shutdown: ShutdownGuard,
) -> Result<()> {
    info!("starting ASM block watcher");

    let socket = config.hashblock_connection_string.as_str();
    let heartbeat_interval_ms = i32::try_from(config.zmq_heartbeat_interval.as_millis())
        .context("ZMQ heartbeat interval is too large")?;
    let stream = timeout(
        ZMQ_HANDSHAKE_TIMEOUT,
        subscribe_with_heartbeat(socket, heartbeat_interval_ms),
    )
    .await
    .context("timed out waiting for bitcoind ZMQ handshake")?
    .context("failed to subscribe to bitcoind ZMQ")?;

    let mut stream = stream;

    // Submit the current tip once to catch up from the persisted height without
    // waiting for the next mined block. This runs *after* subscribing so any
    // block mined in between still arrives over ZMQ — no gap between the
    // catch-up and the live stream. A failure here isn't fatal even after the
    // retries are exhausted: the next ZMQ block drives the same walk-back, just
    // later. The tip hash comes from one `getblockchaininfo` call, so there's no
    // window where a block mined between a height read and a hash read could
    // desync them.
    match bitcoin_client.get_blockchain_info().await {
        Ok(info) => {
            let block_hash = info.best_block_hash;
            match asm_worker.submit_block_async(block_hash).await {
                Ok(processed) => {
                    debug!(%block_hash, processed = processed.len(), "submitted chain tip to ASM worker");
                }
                Err(err) => error!(?err, %block_hash, "failed to submit chain tip on startup"),
            }
        }
        Err(err) => warn!(?err, "failed to fetch chain tip for startup catch-up"),
    }

    loop {
        let msg = tokio::select! {
            _ = shutdown.wait_for_shutdown() => {
                info!("ASM block watcher shutting down");
                return Ok(());
            }
            item = stream.next() => match item {
                Some(item) => item,
                // Unreachable with the current bitcoincore-zmq: its stream never
                // yields `None`, it panics instead, and the task manager turns
                // that into a shutdown. If that ever changes, returning `Ok`
                // here would stop block ingestion without a trace while the
                // runner keeps serving stale state, so fail the task and let the
                // supervisor bring the process down.
                None => bail!("ZMQ stream ended unexpectedly"),
            }
        };

        let socket_msg = match msg {
            Ok(m) => m,
            Err(err) => {
                error!(?err, "ZMQ receive error");
                continue;
            }
        };

        let block_hash = match socket_msg {
            SocketMessage::Message(Message::HashBlock(hash, _)) => hash,
            // The initial handshake is consumed in `subscribe_with_heartbeat`, so
            // this is a reconnect: resubmit the tip to cover blocks missed meanwhile.
            SocketMessage::Event(MonitorMessage {
                event: SocketEvent::HandshakeSucceeded,
                ..
            }) => {
                info!("bitcoind ZMQ connection re-established; resubmitting chain tip");
                match bitcoin_client.get_blockchain_info().await {
                    Ok(info) => info.best_block_hash,
                    Err(err) => {
                        warn!(?err, "failed to fetch chain tip after ZMQ reconnect");
                        continue;
                    }
                }
            }
            SocketMessage::Event(MonitorMessage {
                event: SocketEvent::Disconnected { .. },
                ..
            }) => {
                warn!("bitcoind ZMQ connection lost");
                continue;
            }
            // We only subscribe to hashblock, but ignore anything else defensively.
            _ => continue,
        };

        match asm_worker.submit_block_async(block_hash).await {
            Ok(processed) => {
                debug!(%block_hash, processed = processed.len(), "submitted block to ASM worker");
            }
            Err(err) => error!(?err, %block_hash, "failed to submit block from ZMQ"),
        }
    }
}

/// Subscribes to `endpoint` with a heartbeat of `heartbeat_interval_ms` on its
/// connection, and waits until the endpoint has completed its handshake.
///
/// Messages that arrive during the wait are discarded. A
/// `heartbeat_interval_ms` of zero disables the heartbeat.
async fn subscribe_with_heartbeat(
    endpoint: &str,
    heartbeat_interval_ms: i32,
) -> Result<MessageStream, bitcoincore_zmq::Error> {
    // The socket starts with no endpoint: ZMQ applies socket options only to
    // the connections made after they are set.
    let mut stream = subscribe_async_monitor(&[])?;
    {
        let socket = stream.as_zmq_socket().as_raw_socket();
        socket.set_heartbeat_ivl(heartbeat_interval_ms)?;
        socket.set_heartbeat_timeout(heartbeat_interval_ms)?;
        socket.connect(endpoint)?;
    }

    while let Some(item) = stream.next().await {
        if let SocketMessage::Event(MonitorMessage {
            event: SocketEvent::HandshakeSucceeded,
            ..
        }) = item?
        {
            break;
        }
    }

    Ok(stream)
}
