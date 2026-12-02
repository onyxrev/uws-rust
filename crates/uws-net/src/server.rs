//! The UWS block server: banner, Noise_XX, and request dispatch
//! (RFC-0001 §6).

use crate::banner;
use crate::endpoint::EndpointCache;
use crate::frame::{self, opcode};
use crate::logging::{self, Direction, LogLevel};
use crate::noise::NoiseSession;
use crate::proto;
use ed25519_dalek::SigningKey;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::sync::{watch, Mutex};
use uws_core::coords::BlockId;
use uws_core::dag::Inventory;
use uws_storage::store::BLOCK_DIM;
use uws_storage::BlockStore;

/// Server identity and placement.
pub struct ServerOptions {
    /// The block this node owns and serves.
    pub block: BlockId,
    /// The node's Ed25519 identity key (inventory `public_key`).
    pub signing_key: SigningKey,
    /// Bind address; port 0 picks a free port.
    pub listen: std::net::SocketAddr,
    /// Timestamp stamped into the node's announced Endpoint Record
    /// (§5.1). Callers with a persistent identity SHOULD pass a
    /// never-regressing value (persisted across restarts) so a
    /// same-second restart cannot leave resolvers pinned to the stale
    /// route by the strictly-higher rule (§5.2 rule 2).
    pub endpoint_timestamp: i64,
    /// Route published in the node's Endpoint Record (§5.1). `None`
    /// announces the bound socket address — for a wildcard bind that
    /// is `0.0.0.0:port`, useless as a route, so operators SHOULD set
    /// an explicit `host:port` (a hostname is fine) when binding
    /// any-interface addresses.
    pub announce_address: Option<String>,
    /// Durable mode (§7.2): fsync the WAL before acknowledging each
    /// `NUDGE_BATCH`. Default `true` — see `ServerOptions::defaults`.
    pub sync_wal: bool,
    /// Runtime log level (§6.7): `Error` (the default) logs failures
    /// only; `Info` adds one line per connection and frame.
    pub log_level: LogLevel,
    /// Maximum concurrent sessions (§6.7); excess connections are closed
    /// immediately.
    pub max_connections: usize,
    /// Per-session frame budget over the budget window (§6.7); a session
    /// that exceeds it receives `ERROR RATE_LIMITED` and is closed.
    pub frame_budget: usize,
}

/// RFC-0001 §6.7/§7.2 defaults: durable nudges, 1,024 sessions, 10,000
/// frames per window.
pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
pub const DEFAULT_FRAME_BUDGET: usize = 10_000;
/// The frame-budget window.
pub const FRAME_BUDGET_WINDOW: Duration = Duration::from_secs(10);

impl ServerOptions {
    /// Reference defaults for every limit.
    pub fn defaults() -> Self {
        Self {
            block: BlockId { x: 0, y: 0 },
            signing_key: SigningKey::from_bytes(&[0; 32]),
            listen: "127.0.0.1:9000".parse().expect("valid default"),
            endpoint_timestamp: unix_now(),
            announce_address: None,
            sync_wal: true,
            log_level: LogLevel::default(),
            max_connections: DEFAULT_MAX_CONNECTIONS,
            frame_budget: DEFAULT_FRAME_BUDGET,
        }
    }
}

/// A running server; `shutdown` stops the accept loop.
pub struct ServerHandle {
    pub addr: std::net::SocketAddr,
    shutdown: watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

impl ServerHandle {
    /// Stop accepting connections and wait for the accept loop to finish.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.join.await;
    }
}

struct Shared {
    store: Arc<BlockStore>,
    inventory: Arc<Mutex<Inventory>>,
    endpoints: Arc<Mutex<EndpointCache>>,
    block: BlockId,
    signing_key: SigningKey,
    sync_wal: bool,
    log_level: LogLevel,
    frame_budget: usize,
    sessions: Arc<Semaphore>,
}

/// Bind, announce this node's endpoint record, and start serving.
pub async fn start_server(
    store: Arc<BlockStore>,
    inventory: Arc<Mutex<Inventory>>,
    endpoints: Arc<Mutex<EndpointCache>>,
    options: ServerOptions,
) -> std::io::Result<ServerHandle> {
    let listener = TcpListener::bind(options.listen).await?;
    let addr = listener.local_addr()?;
    let record = crate::endpoint::EndpointRecord {
        block: options.block,
        timestamp: options.endpoint_timestamp,
        addr: options
            .announce_address
            .clone()
            .unwrap_or_else(|| addr.to_string()),
    }
    .sign(&options.signing_key);
    endpoints.lock().await.insert_own(record);

    let (shutdown, shutdown_rx) = watch::channel(false);
    let shared = Arc::new(Shared {
        store,
        inventory,
        endpoints,
        block: options.block,
        signing_key: options.signing_key,
        sync_wal: options.sync_wal,
        log_level: options.log_level,
        frame_budget: options.frame_budget,
        sessions: Arc::new(Semaphore::new(options.max_connections)),
    });
    let join = tokio::spawn(serve_loop(listener, shared, shutdown_rx));
    Ok(ServerHandle {
        addr,
        shutdown,
        join,
    })
}

/// Backoff after a failed `accept`: transient errors (EMFILE, ENFILE,
/// ENOMEM, ECONNABORTED — a connection burst against a small fd limit
/// can trigger these) must never take the listener down permanently.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

async fn serve_loop(
    listener: TcpListener,
    shared: Arc<Shared>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        // Connection cap (§6.7): a permit per session; when
                        // the semaphore is exhausted, close the connection
                        // at once.
                        let permit = shared.sessions.clone().try_acquire_owned();
                        let shared = Arc::clone(&shared);
                        tokio::spawn(async move {
                            match permit {
                                Ok(permit) => {
                                    handle_conn(stream, shared).await;
                                    drop(permit);
                                }
                                Err(_) => { /* over the cap: refuse */ }
                            }
                        });
                    }
                    Err(e) => {
                        // Transient accept failures are logged and
                        // retried, never fatal: existing sessions keep
                        // serving and new ones resume with the backlog.
                        eprintln!("uws accept failed: {e}");
                        tokio::time::sleep(ACCEPT_BACKOFF).await;
                    }
                }
            }
        }
    }
}

/// How a dispatch failure is handled.
enum Fail {
    /// Reply with an `ERROR` frame; keep the session open.
    Error(u8, String),
    /// Drop the connection.
    Close,
}

/// Handshake timeout (§6.7): a connection that does not complete the
/// banner and Noise handshake in time is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// Idle timeout (§6.7): a session receiving nothing for this long is
/// closed. Long READ_RECT streams do not count (the server is sending).
const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

async fn handle_conn(mut stream: TcpStream, shared: Arc<Shared>) {
    let peer = stream
        .peer_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let handshake = async {
        banner::write_banner(&mut stream).await?;
        NoiseSession::handshake_responder(&mut stream, &shared.signing_key).await
    };
    let Ok(mut session) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .unwrap_or(Err(crate::error::NetError::Closed))
    else {
        // §6.7: a connection that never completed the banner + Noise
        // handshake surfaces even with logging off — it is a failure.
        logging::emit_error(logging::handshake_failed_line(&peer));
        return;
    };
    if shared.log_level.info() {
        logging::emit(shared.log_level, || logging::connected_line(&peer));
    }
    // Per-session frame budget over a fixed window (§6.7).
    let mut budget = shared.frame_budget;
    let mut window_start = tokio::time::Instant::now();
    let mut frames = 0usize;
    let reason = loop {
        let (op, payload) =
            match tokio::time::timeout(IDLE_TIMEOUT, session.recv_frame(&mut stream)).await {
                Ok(Ok(frame)) => frame,
                // Fatal violation (§6.4): the framing itself failed —
                // decrypt error, bad Noise message length, or an
                // inconsistent or oversized `payload_len`. The peer's
                // framing can no longer be trusted, so the connection is
                // closed without an `ERROR` frame. Payload-semantic
                // violations take the `Fail::Error` path instead and
                // keep the session alive.
                Ok(Err(_)) => break "framing error",
                Err(_) => break "idle", // idle
            };
        frames += 1;
        logging::emit(shared.log_level, || {
            logging::frame_line(&peer, Direction::In, op, payload.len())
        });
        // Budget check: refill every window, hard-stop when exhausted.
        if window_start.elapsed() >= FRAME_BUDGET_WINDOW {
            window_start = tokio::time::Instant::now();
            budget = shared.frame_budget;
        }
        if budget == 0 {
            let payload =
                proto::encode_error(frame::error_code::RATE_LIMITED, "frame budget exhausted");
            let _ = reply(
                &mut session,
                &mut stream,
                &shared,
                &peer,
                opcode::ERROR,
                &payload,
            )
            .await;
            break "over budget";
        }
        budget -= 1;
        match dispatch(&mut session, &mut stream, &shared, &peer, op, payload).await {
            Ok(()) => {}
            Err(Fail::Error(code, detail)) => {
                let payload = proto::encode_error(code, &detail);
                if reply(
                    &mut session,
                    &mut stream,
                    &shared,
                    &peer,
                    opcode::ERROR,
                    &payload,
                )
                .await
                .is_err()
                {
                    break "send failed";
                }
            }
            Err(Fail::Close) => break "requested",
        }
    };
    logging::emit(shared.log_level, || {
        logging::closed_line(&peer, frames, reason)
    });
}

/// Send a response frame, logging it at INFO with the session's peer.
async fn reply(
    session: &mut NoiseSession,
    stream: &mut TcpStream,
    shared: &Shared,
    peer: &str,
    op: u8,
    payload: &[u8],
) -> Result<(), Fail> {
    logging::emit(shared.log_level, || {
        logging::frame_line(peer, Direction::Out, op, payload.len())
    });
    session
        .send_frame(stream, op, payload)
        .await
        .map_err(|_| Fail::Close)
}

fn malformed<T>(detail: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::Error(frame::error_code::MALFORMED, detail.into()))
}

fn internal<T>(detail: impl Into<String>) -> Result<T, Fail> {
    Err(Fail::Error(frame::error_code::INTERNAL, detail.into()))
}

async fn dispatch(
    session: &mut NoiseSession,
    stream: &mut TcpStream,
    shared: &Shared,
    peer: &str,
    op: u8,
    payload: Vec<u8>,
) -> Result<(), Fail> {
    match op {
        opcode::DESCRIBE => {
            // `min_claim_pow` is read from the inventory (§4.5): it is
            // the policy actually enforced on ingest, not a second
            // configuration that could drift from it. Informational on
            // the wire — enforcement cannot be proven remotely (§6.5).
            let min_claim_pow = shared.inventory.lock().await.min_pow();
            let json = proto::describe_payload(
                shared.block,
                shared.store.ema_alpha_ppm(),
                min_claim_pow,
                &shared.store.block_hash(),
            );
            reply(session, stream, shared, peer, opcode::DESCRIBE_RESP, &json).await
        }
        opcode::READ_BATCH => {
            let coords = proto::decode_read_batch(&payload)
                .map_err(|e| Fail::Error(frame::error_code::MALFORMED, e.to_string()))?;
            let mut heads = Vec::with_capacity(coords.len());
            for &(x, y) in &coords {
                match shared.store.read_point(x, y) {
                    Ok(head) => heads.push(head),
                    Err(uws_storage::StorageError::CoordinateOutOfBounds { .. }) => {
                        return malformed(format!("coordinate ({x}, {y}) out of bounds"));
                    }
                    Err(e) => return internal(e.to_string()),
                }
            }
            let resp = proto::encode_read_resp(&heads);
            reply(session, stream, shared, peer, opcode::READ_RESP, &resp).await
        }
        opcode::NUDGE_BATCH => {
            let items = proto::decode_nudge_batch(&payload)
                .map_err(|e| Fail::Error(frame::error_code::MALFORMED, e.to_string()))?;
            // Pre-validate bounds so a batch is all-or-nothing (§6.2 wire
            // order; applied nudges remain applied if a later one fails).
            for &(x, y, _) in &items {
                if x >= BLOCK_DIM || y >= BLOCK_DIM {
                    return malformed(format!("coordinate ({x}, {y}) out of bounds"));
                }
            }
            let mut response = Vec::with_capacity(items.len());
            if shared.store.is_read_only() {
                for _ in &items {
                    response.push(rejected_item());
                }
            } else {
                let timestamp = unix_now();
                for &(x, y, value) in &items {
                    match shared.store.nudge(x, y, value, timestamp) {
                        Ok(receipt) => response.push(proto::NudgeItem {
                            status: frame::status::ACCEPTED,
                            new_head: receipt.new_head,
                            head_hash: receipt.head_hash,
                        }),
                        Err(uws_storage::StorageError::ReadOnly) => {
                            response.push(rejected_item());
                        }
                        Err(e) => return internal(e.to_string()),
                    }
                }
            }
            let resp = proto::encode_nudge_resp(&response);
            // Durable mode (§7.2): one WAL sync per batch, so receipts
            // never reference entries a power failure could lose.
            if shared.sync_wal {
                shared
                    .store
                    .sync_wal()
                    .map_err(|e| Fail::Error(frame::error_code::INTERNAL, e.to_string()))?;
            }
            reply(session, stream, shared, peer, opcode::NUDGE_RESP, &resp).await
        }
        opcode::GET_CHAIN => {
            let (x, y, depth) = proto::decode_get_chain(&payload)
                .map_err(|e| Fail::Error(frame::error_code::MALFORMED, e.to_string()))?;
            let entries = match shared.store.chain_tail(x, y, depth) {
                Ok(entries) => entries,
                Err(uws_storage::StorageError::CoordinateOutOfBounds { .. }) => {
                    return malformed(format!("coordinate ({x}, {y}) out of bounds"));
                }
                Err(e) => return internal(e.to_string()),
            };
            let resp = proto::encode_chain_resp(&entries);
            reply(session, stream, shared, peer, opcode::CHAIN_RESP, &resp).await
        }
        opcode::RESOLVE_BLOCK => {
            let block = proto::decode_resolve_block(&payload)
                .map_err(|e| Fail::Error(frame::error_code::MALFORMED, e.to_string()))?;
            let record = shared.endpoints.lock().await.get(block);
            let resp = proto::encode_resolve_resp(record.as_deref());
            reply(session, stream, shared, peer, opcode::RESOLVE_RESP, &resp).await
        }
        opcode::GET_HASHES => {
            // Paginated record-hash listing (§6.6): the set's hashes
            // strictly greater than the cursor, ascending, up to the
            // frame cap. The puller walks pages until a short one ends
            // the iteration. In the flat record set (§4) every stored
            // record appears exactly once.
            let cursor = proto::decode_get_hashes(&payload)
                .map_err(|e| Fail::Error(frame::error_code::MALFORMED, e.to_string()))?;
            let hashes = shared.inventory.lock().await.record_hashes();
            let page: Vec<[u8; 32]> = hashes
                .into_iter()
                .filter(|hash| *hash > cursor)
                .take(frame::MAX_HASH_BATCH)
                .collect();
            let resp = proto::encode_hashes_resp(&page)
                .map_err(|e| Fail::Error(frame::error_code::INTERNAL, e.to_string()))?;
            reply(session, stream, shared, peer, opcode::HASHES, &resp).await
        }
        opcode::GET_CLAIMS => {
            let hashes = proto::decode_get_claims(&payload)
                .map_err(|e| Fail::Error(frame::error_code::MALFORMED, e.to_string()))?;
            // Missing hashes are simply omitted (§6.6).
            let mut records = Vec::with_capacity(hashes.len());
            {
                let inventory = shared.inventory.lock().await;
                for hash in &hashes {
                    if let Some(record) = inventory.record(hash) {
                        records.push(record.clone());
                    }
                }
            }
            let resp = proto::encode_claims_resp(&records)
                .map_err(|e| Fail::Error(frame::error_code::INTERNAL, e.to_string()))?;
            reply(session, stream, shared, peer, opcode::CLAIMS_RESP, &resp).await
        }
        opcode::ANNOUNCE_RECORDS => {
            // Unsolicited record-hash push (§6.6): accept without error
            // and without a reply. Unknown hashes are pulled by this
            // node's own gossip cycle, over its own session.
            proto::decode_hashes_resp(&payload)
                .map_err(|e| Fail::Error(frame::error_code::MALFORMED, e.to_string()))?;
            Ok(())
        }
        opcode::ANNOUNCE_ENDPOINT => {
            // Unsolicited endpoint-record push (§5.2 rule 4): apply the
            // §5.2 caching rules and never answer the frame. A record we
            // cannot verify — the block is not claimed here, or the
            // signature fails — is dropped silently; announcements are
            // best-effort and the sender's next cycle retries. Relay is
            // a local policy matter, not implemented by the reference
            // node (§5.2 rule 4 MAY).
            let record = proto::decode_announce_endpoint(&payload)
                .map_err(|e| Fail::Error(frame::error_code::MALFORMED, e.to_string()))?;
            let applied = {
                let inventory = shared.inventory.lock().await;
                let mut endpoints = shared.endpoints.lock().await;
                endpoints.apply(record, &inventory)
            };
            match applied {
                Ok(_) => Ok(()),
                Err(crate::error::NetError::UntrustedEndpoint(_)) => Ok(()),
                Err(e) => Err(Fail::Error(frame::error_code::INTERNAL, e.to_string())),
            }
        }
        opcode::READ_RECT => stream_read_rect(session, stream, shared, peer, payload).await,
        _ => malformed(format!("unknown opcode 0x{op:02X}")),
    }
}

fn rejected_item() -> proto::NudgeItem {
    proto::NudgeItem {
        status: frame::status::REJECTED,
        new_head: 0,
        head_hash: [0; 32],
    }
}

async fn stream_read_rect(
    session: &mut NoiseSession,
    stream: &mut TcpStream,
    shared: &Shared,
    peer: &str,
    payload: Vec<u8>,
) -> Result<(), Fail> {
    let (stream_id, local_x, local_y, width, height) = proto::decode_read_rect(&payload)
        .map_err(|e| Fail::Error(frame::error_code::MALFORMED, e.to_string()))?;
    // §6.3 bounds.
    if local_x.checked_add(width).is_none_or(|e| e > BLOCK_DIM)
        || local_y.checked_add(height).is_none_or(|e| e > BLOCK_DIM)
    {
        return malformed(format!(
            "rect ({local_x}, {local_y}) + {width}x{height} exceeds the block edge"
        ));
    }

    let mut pending: Vec<i32> = Vec::new();
    for row in 0..height {
        let heads = match shared.store.read_rect(local_x, local_y + row, width, 1) {
            Ok(heads) => heads,
            Err(uws_storage::StorageError::RectOutOfBounds { .. }) => {
                return malformed("rect out of bounds");
            }
            Err(e) => return internal(e.to_string()),
        };
        pending.extend(heads);
        while pending.len() >= frame::MAX_CHUNK_WEIGHTS {
            let chunk: Vec<i32> = pending.drain(..frame::MAX_CHUNK_WEIGHTS).collect();
            send_chunk(session, stream, shared, peer, stream_id, &chunk, 0).await?;
        }
    }
    // The final chunk carries IS_FINAL and MAY be empty (§6.3).
    send_chunk(
        session,
        stream,
        shared,
        peer,
        stream_id,
        &pending,
        frame::IS_FINAL,
    )
    .await
}

async fn send_chunk(
    session: &mut NoiseSession,
    stream: &mut TcpStream,
    shared: &Shared,
    peer: &str,
    stream_id: u32,
    weights: &[i32],
    flags: u8,
) -> Result<(), Fail> {
    let payload = proto::encode_read_rect_chunk(stream_id, flags, weights)
        .map_err(|e| Fail::Error(frame::error_code::INTERNAL, e.to_string()))?;
    reply(
        session,
        stream,
        shared,
        peer,
        opcode::READ_RECT_CHUNK,
        &payload,
    )
    .await
}

/// Unix epoch seconds, the node-local nudge timestamp (§7.2).
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_now_is_sane() {
        let now = unix_now();
        assert!(now > 1_500_000_000);
    }
}
