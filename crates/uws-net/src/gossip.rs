//! Record-set synchronization and resolver gossip (RFC-0001 §4.4, §6.6).
//!
//! `sync_records` reconciles the peer's record-hash set: page `GET_HASHES`
//! over every hash the peer holds, then fetch missing Claim Records in
//! batches. Every record is judged in isolation on arrival (§4.2/§4.5).
//! `pull_endpoint_records` resolves endpoint records for every block the
//! local inventory knows, applying the §5.2 rules.
//!
//! Locking discipline: the shared inventory and endpoint cache are locked
//! only for short, synchronous sections — never across network awaits — so
//! mutual gossip between two nodes cannot deadlock.
//!
//! Transport trust is unnecessary (§6.6): Claim Records and Endpoint
//! Records are Ed25519-signed and verified against the local inventory, so
//! a hostile peer can at most replay or withhold records.

use crate::client::Client;
use crate::endpoint::{EndpointCache, SignedEndpointRecord};
use crate::error::NetError;
use crate::frame::{self, opcode};
use crate::proto;
use ed25519_dalek::SigningKey;
use std::collections::{HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use uws_core::claim::{derive_block, ClaimRecord, ZERO_HASH};
use uws_core::coords::BlockId;
use uws_core::dag::Inventory;

/// Outcome of one `sync_records` run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Record hashes the peer reported, across all pages.
    pub hashes: usize,
    /// Claim Records received.
    pub fetched: usize,
    /// Records newly inserted into the local record set.
    pub inserted: usize,
    /// Records rejected as invalid (bad signature, bounds, encoding) or
    /// unrequested (§6.6 puller hardening).
    pub rejected: usize,
    /// A per-sync cap was hit (records or unknown hashes); the remainder
    /// is left for the next cycle.
    pub capped: bool,
    /// Peers that could not be connected, stalled past the I/O timeout,
    /// or misbehaved mid-sync this cycle.
    pub failed: usize,
}

/// Maximum unknown record hashes one `sync_records` run will chase (§6.6
/// puller hardening): bounds the `requested` set against a hostile peer
/// feeding endless fabricated hash pages, and — because every record is
/// fetched only by a requested hash — the fetch volume beyond it.
/// Known hashes are a cheap set lookup and do not count, so large sets
/// keep making progress across cycles without persisted cursors.
pub const MAX_SYNC_HASHES: usize = 65_536;

/// Reconcile the peer's record set into the local inventory (§6.6): page
/// `GET_HASHES` over every hash the peer holds (cursor pagination), then
/// fetch missing records in batches. Each record is judged in isolation
/// (§4.2/§4.5); hashes refused by local policy are remembered as a
/// fetch-suppression hint and not re-requested.
pub async fn sync_records(
    client: &mut Client,
    inventory: &Mutex<Inventory>,
) -> Result<SyncOutcome, NetError> {
    let mut outcome = SyncOutcome::default();

    // Each hash is requested at most once per sync.
    let mut requested: HashSet<[u8; 32]> = HashSet::new();
    let mut wanted: VecDeque<[u8; 32]> = VecDeque::new();

    // Hash pagination (§6.6): start at cursor zero and repeat with the
    // last hash of each full page until a short page ends the iteration.
    let mut cursor = ZERO_HASH;
    let mut chased = 0usize;
    loop {
        let (op, payload) = client
            .request(opcode::GET_HASHES, &proto::encode_get_hashes(&cursor))
            .await?;
        if op != opcode::HASHES {
            return Err(unexpected(opcode::HASHES, op, payload));
        }
        let hashes = proto::decode_hashes_resp(&payload)?;
        let page_count = hashes.len();
        let last = hashes.last().copied();
        outcome.hashes += page_count;

        {
            let inv = inventory.lock().await;
            for hash in hashes {
                // §4.5: policy-refused hashes are remembered — never
                // re-request them.
                if !inv.contains(&hash) && !inv.is_pow_rejected(&hash) && requested.insert(hash) {
                    wanted.push_back(hash);
                    chased += 1;
                }
            }
        }
        // Puller hardening (§6.6): endless fabricated hash pages cannot
        // balloon the request set past this bound. On overflow the sync
        // aborts — the remainder is left for the next cycle.
        if chased >= MAX_SYNC_HASHES {
            outcome.capped = true;
            return Ok(outcome);
        }
        if page_count < frame::MAX_HASH_BATCH {
            break; // short page: the iteration is complete
        }
        let last = last.expect("a full page is non-empty");
        if last == cursor {
            break; // no forward progress: misbehaving peer
        }
        cursor = last;
    }

    // Fetch missing records (§6.6): batches of MAX_CLAIM_BATCH hashes →
    // raw 256-byte records → insert. Each record is judged on its own
    // difficulty and validity (§4.2); refused hashes feed the hint. The
    // hash cap above bounds the whole phase, because every record is
    // fetched only by a requested hash.
    while !wanted.is_empty() {
        let take = wanted.len().min(frame::MAX_CLAIM_BATCH);
        let batch: Vec<[u8; 32]> = (0..take)
            .map(|_| wanted.pop_front().expect("non-empty"))
            .collect();
        let payload = proto::encode_get_claims(&batch)?;
        let (op, resp) = client.request(opcode::GET_CLAIMS, &payload).await?;
        if op != opcode::CLAIMS_RESP {
            return Err(unexpected(opcode::CLAIMS_RESP, op, resp));
        }
        let records = proto::decode_claims_resp(&resp)?;
        // Puller hardening (§6.6): only records whose hash we asked
        // for enter the pipeline; anything else a peer pushes is
        // dropped and counted.
        let records: Vec<ClaimRecord> = records
            .into_iter()
            .filter(|record| {
                let known = requested.contains(&record.record_hash());
                if !known {
                    outcome.rejected += 1;
                }
                known
            })
            .collect();
        outcome.fetched += records.len();
        {
            let mut inv = inventory.lock().await;
            for record in records {
                match inv.insert(record) {
                    Ok(uws_core::dag::InsertOutcome::Duplicate) => {}
                    Ok(_) => outcome.inserted += 1,
                    Err(_) => outcome.rejected += 1,
                }
            }
        }
    }

    Ok(outcome)
}

/// Resolve endpoint records for `blocks` from the peer and apply the §5.2
/// caching rules. Returns the number of records that changed the cache.
pub async fn pull_endpoint_records(
    client: &mut Client,
    blocks: &[BlockId],
    inventory: &Mutex<Inventory>,
    cache: &Mutex<EndpointCache>,
) -> Result<usize, NetError> {
    let mut applied = 0;
    for &block in blocks {
        let Some(record) = client.resolve_block(block).await? else {
            continue;
        };
        {
            let inv = inventory.lock().await;
            let mut guard = cache.lock().await;
            if guard.apply(record, &inv)? {
                applied += 1;
            }
        }
    }
    Ok(applied)
}

/// One full gossip cycle against every configured peer: sync the record
/// set, then pull endpoint records for every block the inventory now
/// knows. Default per-peer I/O timeout for one gossip cycle (§6.6): a
/// peer that stalls is skipped and retried next cycle.
pub const GOSSIP_PEER_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn gossip_cycle(
    peers: &[SocketAddr],
    own_key: &SigningKey,
    inventory: &Arc<Mutex<Inventory>>,
    endpoints: &Arc<Mutex<EndpointCache>>,
) -> (SyncOutcome, usize) {
    gossip_cycle_with_timeout(peers, own_key, inventory, endpoints, GOSSIP_PEER_TIMEOUT).await
}

/// `gossip_cycle` with an explicit per-peer timeout (tests use short ones).
pub async fn gossip_cycle_with_timeout(
    peers: &[SocketAddr],
    own_key: &SigningKey,
    inventory: &Arc<Mutex<Inventory>>,
    endpoints: &Arc<Mutex<EndpointCache>>,
    peer_timeout: Duration,
) -> (SyncOutcome, usize) {
    let mut total = SyncOutcome::default();
    let mut applied = 0;
    for peer in peers {
        // One bounded attempt per peer: connect, sync the record set,
        // pull endpoints — all under the I/O timeout (§6.6).
        let attempt = async {
            let mut client = Client::connect_unverified(*peer, own_key).await?;
            let outcome = sync_records(&mut client, inventory).await?;
            let blocks = inventory.lock().await.known_blocks();
            let applied = pull_endpoint_records(&mut client, &blocks, inventory, endpoints).await;
            // §6.6 announce push: hand the peer our own record hash so
            // its sync can discover us even when it does not list us as
            // a peer. Fire and forget — the receiver accepts an
            // unsolicited ANNOUNCE_RECORDS without replying.
            let own_hash = {
                let public_key = own_key.verifying_key().to_bytes();
                inventory
                    .lock()
                    .await
                    .record_from(&public_key)
                    .map(|record| record.record_hash())
            };
            if let Some(hash) = own_hash {
                let _ = announce_records(&mut client, &[hash]).await;
            }
            // §5.1: announce our own Endpoint Record so the peer's
            // resolver cache learns our route without polling
            // RESOLVE_BLOCK. Best effort — the peer drops the record
            // while it cannot verify it (§5.2 rule 4) and our next
            // cycle retries.
            let own_block = derive_block(&own_key.verifying_key().to_bytes());
            let own_record = endpoints.lock().await.get(own_block);
            if let Some(record) = own_record {
                let _ = announce_endpoint(&mut client, &record).await;
            }
            Ok::<_, crate::error::NetError>((outcome, applied))
        };
        let Ok(Ok((outcome, applied_now))) = tokio::time::timeout(peer_timeout, attempt).await
        else {
            total.failed += 1; // dead, stalled, or misbehaving peer
            continue;
        };
        total.fetched += outcome.fetched;
        total.inserted += outcome.inserted;
        total.rejected += outcome.rejected;
        total.hashes += outcome.hashes;
        total.capped |= outcome.capped;
        applied += applied_now.unwrap_or(0);
    }
    (total, applied)
}

/// Push record hashes to the peer as unsolicited `ANNOUNCE_RECORDS`
/// gossip (§6.6). The peer does not answer on this session; it pulls
/// unknown hashes with its own `GET_CLAIMS` session.
pub async fn announce_records(client: &mut Client, hashes: &[[u8; 32]]) -> Result<(), NetError> {
    let payload = proto::encode_hashes_resp(hashes)?;
    client.send(opcode::ANNOUNCE_RECORDS, &payload).await
}

/// Push a cached Endpoint Record to the peer as an unsolicited
/// `ANNOUNCE_ENDPOINT` (§5.1, §5.2 rule 4) — the wire mechanism by
/// which a resolver learns about new or updated routes without polling
/// `RESOLVE_BLOCK`. The peer applies the §5.2 rules and does not answer
/// on this session; records it cannot verify yet are dropped and
/// retried by the sender's next cycle.
pub async fn announce_endpoint(
    client: &mut Client,
    record: &SignedEndpointRecord,
) -> Result<(), NetError> {
    let payload = proto::encode_announce_endpoint(record)?;
    client.send(opcode::ANNOUNCE_ENDPOINT, &payload).await
}

fn unexpected(expected: u8, got: u8, payload: Vec<u8>) -> NetError {
    if got == opcode::ERROR {
        let (code, detail) = proto::decode_error(&payload)
            .unwrap_or((0xFF, String::from("unparseable error frame")));
        return NetError::Server { code, detail };
    }
    NetError::Malformed(format!("expected opcode 0x{expected:02X}, got 0x{got:02X}"))
}
