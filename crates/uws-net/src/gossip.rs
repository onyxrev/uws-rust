//! Peer-side DAG synchronization and resolver gossip (RFC-0001 §4.4, §6.6).
//!
//! `sync_dag` pulls the peer's DAG tips, then recursively fetches Claim
//! Records (and their unknown parents) until it reaches known hashes or
//! genesis. `pull_endpoint_records` resolves endpoint records for every
//! block the local inventory knows, applying the §5.2 rules.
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
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use uws_core::claim::{derive_block, ClaimRecord, ZERO_HASH};
use uws_core::coords::BlockId;
use uws_core::dag::Inventory;

/// Outcome of one `sync_dag` run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    /// Tip hashes the peer reported, across all pages.
    pub tips: usize,
    /// Claim Records received.
    pub fetched: usize,
    /// Records newly inserted into the local DAG.
    pub inserted: usize,
    /// Records rejected as invalid (bad signature, bounds, encoding) or
    /// unrequested (§6.6 puller hardening).
    pub rejected: usize,
    /// Records left unresolved: their parents were unavailable from this
    /// peer.
    pub unresolved: usize,
    /// A per-sync cap was hit (records or unknown tips); the remainder
    /// is left for the next cycle.
    pub capped: bool,
    /// Peers that could not be connected, stalled past the I/O timeout,
    /// or misbehaved mid-sync this cycle.
    pub failed: usize,
}

impl SyncOutcome {
    /// Records that entered the pipeline this run (fetched + rejected at
    /// the filter) — the running count against the cap.
    fn fetched_total(&self) -> usize {
        self.fetched + self.rejected
    }
}

/// Maximum records one `sync_dag` run will ingest (§6.6 puller
/// hardening): bounds the memory a hostile peer can consume through
/// fabricated parent chains. 65,536 records = 16 MiB.
pub const MAX_SYNC_RECORDS: usize = 65_536;

/// Maximum unknown tip hashes one `sync_dag` run will chase (§6.6 puller
/// hardening): bounds the `requested` set against a hostile peer feeding
/// endless fabricated tip pages. Known tips are a cheap set lookup and
/// do not count, so large flat DAGs keep making progress across cycles
/// without persisted cursors.
pub const MAX_SYNC_TIPS: usize = 65_536;

/// Pull the peer's DAG into the local inventory (§6.6): walk the tip
/// pages (cursor pagination), then recursively fetch records and their
/// unknown parents, inserting in dependency order.
pub async fn sync_dag(
    client: &mut Client,
    inventory: &Mutex<Inventory>,
) -> Result<SyncOutcome, NetError> {
    let mut outcome = SyncOutcome::default();

    // Each hash is requested at most once per sync.
    let mut requested: HashSet<[u8; 32]> = HashSet::new();
    let mut wanted: VecDeque<[u8; 32]> = VecDeque::new();

    // Records received but not yet insertable (parents still missing).
    let mut pending: HashMap<[u8; 32], ClaimRecord> = HashMap::new();

    // Tip walk (§6.6 pagination): start at cursor zero and repeat with
    // the last hash of each full page until a short page ends the
    // iteration.
    let mut cursor = ZERO_HASH;
    let mut unknown_tips = 0usize;
    loop {
        let (op, payload) = client
            .request(opcode::GET_TIPS, &proto::encode_get_tips(&cursor))
            .await?;
        if op != opcode::TIPS_RESP {
            return Err(unexpected(opcode::TIPS_RESP, op, payload));
        }
        let tips = proto::decode_tips_resp(&payload)?;
        let tip_count = tips.len();
        let last_tip = tips.last().copied();
        outcome.tips += tip_count;

        {
            let inv = inventory.lock().await;
            for tip in tips {
                // §4.5: policy-rejected hashes are permanently
                // unavailable — never re-request them.
                if !inv.contains(&tip) && !inv.is_pow_rejected(&tip) && requested.insert(tip) {
                    wanted.push_back(tip);
                    unknown_tips += 1;
                }
            }
        }
        // Tip hardening (§6.6): endless fabricated tip pages cannot
        // balloon the request set past this bound.
        let hit_tip_cap = unknown_tips >= MAX_SYNC_TIPS;

        // Ingest everything outstanding: `ingest` retries internally and
        // returns the records whose parents are still unknown.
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
            let cap_remaining = MAX_SYNC_RECORDS.saturating_sub(outcome.fetched_total());
            for record in records.into_iter().take(cap_remaining) {
                pending.insert(record.record_hash(), record);
            }
            if outcome.fetched_total() >= MAX_SYNC_RECORDS {
                outcome.capped = true;
                break;
            }

            {
                let mut inv = inventory.lock().await;
                let feed: Vec<ClaimRecord> = pending.values().cloned().collect();
                let result = inv.ingest(feed);
                outcome.inserted += result.inserted;
                outcome.rejected += result.rejected;
                pending = result
                    .leftovers
                    .into_iter()
                    .map(|record| (record.record_hash(), record))
                    .collect();
            }

            // Queue the unknown parents of stuck records for the next batch.
            {
                let inv = inventory.lock().await;
                for record in pending.values() {
                    for parent in [record.parent_a, record.parent_b] {
                        // §4.5: a policy-rejected parent is permanently
                        // unavailable — do not chase it; the record will
                        // be rejected transitively when it arrives.
                        if parent != ZERO_HASH
                            && !inv.contains(&parent)
                            && !inv.is_pow_rejected(&parent)
                            && !pending.contains_key(&parent)
                            && requested.insert(parent)
                        {
                            wanted.push_back(parent);
                        }
                    }
                }
            }
        }

        if outcome.capped || hit_tip_cap {
            outcome.capped = true;
            break;
        }
        if tip_count < frame::MAX_TIP_HASHES {
            break; // short page: the iteration is complete
        }
        let last = last_tip.expect("a full page is non-empty");
        if last == cursor {
            break; // no forward progress: misbehaving peer
        }
        cursor = last;
    }

    outcome.unresolved = pending.len();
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

/// One full gossip cycle against every configured peer: sync the DAG,
/// then pull endpoint records for every block the inventory now knows.
/// Default per-peer I/O timeout for one gossip cycle (§6.6): a peer that
/// stalls is skipped and retried next cycle.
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
        // One bounded attempt per peer: connect, sync the DAG, pull
        // endpoints — all under the I/O timeout (§6.6).
        let attempt = async {
            let mut client = Client::connect_unverified(*peer, own_key).await?;
            let outcome = sync_dag(&mut client, inventory).await?;
            let blocks = inventory.lock().await.known_blocks();
            let applied = pull_endpoint_records(&mut client, &blocks, inventory, endpoints).await;
            // §6.6 tip push: hand the peer our own claim's tip so its
            // sync can discover us even when it does not list us as a
            // peer. Fire and forget — the receiver accepts an
            // unsolicited TIPS_RESP without replying.
            let own_tip = {
                let public_key = own_key.verifying_key().to_bytes();
                inventory
                    .lock()
                    .await
                    .record_from(&public_key)
                    .map(|record| record.record_hash())
            };
            if let Some(tip) = own_tip {
                let _ = push_tip(&mut client, tip).await;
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
        total.unresolved += outcome.unresolved;
        total.tips += outcome.tips;
        total.capped |= outcome.capped;
        applied += applied_now.unwrap_or(0);
    }
    (total, applied)
}

/// Push one freshly minted tip to the peer as unsolicited `TIPS_RESP`
/// gossip (§6.6). The peer does not answer on this session.
pub async fn push_tip(client: &mut Client, tip: [u8; 32]) -> Result<(), NetError> {
    let payload = proto::encode_tips_resp(&[tip])?;
    client.send(opcode::TIPS_RESP, &payload).await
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
