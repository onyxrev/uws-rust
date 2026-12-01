//! Loopback integration tests (SPEC Milestone 3 gate): Noise_XX key
//! rejection on mismatch, NUDGE_BATCH round trips, and multi-chunk
//! READ_RECT streaming.

use crate::client::Client;
use crate::endpoint::{EndpointCache, EndpointRecord};
use crate::error::NetError;
use crate::frame::{self, opcode};
use crate::gossip;
use crate::server::{start_server, ServerHandle, ServerOptions};
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::{timeout, Duration};
use uws_core::claim::{ClaimRecord, ZERO_HASH};
use uws_core::coords::BlockId;
use uws_core::dag::Inventory;
use uws_storage::BlockStore;

const TEST_TIMEOUT: Duration = Duration::from_secs(15);

struct TestDir(PathBuf);

impl TestDir {
    fn new(tag: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("uws-net-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        TestDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn b(x: i64, y: i64) -> BlockId {
    BlockId { x, y }
}

struct Node {
    handle: ServerHandle,
    store: Arc<BlockStore>,
    inventory: Arc<Mutex<Inventory>>,
    endpoints: Arc<Mutex<EndpointCache>>,
    verifying_key: VerifyingKey,
    signing_key: SigningKey,
    block: BlockId,
    _dir: TestDir,
}

async fn spawn_node(tag: &str, seed: u8, max_den: u64) -> Node {
    spawn_node_with_pow(tag, seed, max_den, 0).await
}

/// [`spawn_node`] with an explicit §4.5 claim-difficulty threshold: the
/// node's inventory rejects records below `min_pow` bits, and its own
/// claim is minted (ground) to that threshold.
async fn spawn_node_with_pow(tag: &str, seed: u8, max_den: u64, min_pow: u32) -> Node {
    let dir = TestDir::new(tag);
    let store = Arc::new(BlockStore::open_with_max_den(dir.path(), max_den).expect("open store"));
    let signing_key = key(seed);
    // Self-certifying Block ID (§3.3): the block is derived, never chosen.
    let block = uws_core::claim::derive_block(&signing_key.verifying_key().to_bytes());
    let mut inventory = Inventory::with_min_pow(min_pow);
    let mut claim = ClaimRecord {
        parent_a: ZERO_HASH,
        parent_b: ZERO_HASH,
        block,
        public_key: signing_key.verifying_key().to_bytes(),
        pow_nonce: 0,
        previous: None,
        next: None,
        mirror_id: None,
        signature: [0; 64],
    };
    // §4.5: mint at the node's own threshold, or the inventory would
    // reject the node's own claim.
    claim
        .mine_pow(&signing_key, min_pow)
        .expect("grind to the threshold");
    inventory.insert(claim).expect("valid claim");
    let inventory = Arc::new(Mutex::new(inventory));
    let endpoints = Arc::new(Mutex::new(EndpointCache::default()));
    let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let handle = start_server(
        Arc::clone(&store),
        Arc::clone(&inventory),
        Arc::clone(&endpoints),
        ServerOptions {
            block,
            signing_key: signing_key.clone(),
            listen,
            ..ServerOptions::defaults()
        },
    )
    .await
    .expect("start server");
    Node {
        handle,
        store,
        inventory,
        endpoints,
        verifying_key: signing_key.verifying_key(),
        signing_key,
        block,
        _dir: dir,
    }
}

async fn connect(node: &Node) -> Client {
    timeout(
        TEST_TIMEOUT,
        Client::connect(node.handle.addr, &node.verifying_key, &key(200)),
    )
    .await
    .expect("timeout")
    .expect("connect")
}

#[tokio::test]
async fn announced_endpoint_record_uses_the_override() {
    // §5.1: the published route is operator policy. With no override the
    // record announces the bound socket address; an explicit host:port
    // (a hostname is fine) replaces it and is served verbatim over
    // RESOLVE_BLOCK, signature intact.
    let dir = TestDir::new("announce-override");
    let store = Arc::new(BlockStore::open_with_max_den(dir.path(), 32).expect("open store"));
    let signing_key = key(70);
    let block = uws_core::claim::derive_block(&signing_key.verifying_key().to_bytes());
    let mut inventory = Inventory::new();
    let mut claim = ClaimRecord {
        parent_a: ZERO_HASH,
        parent_b: ZERO_HASH,
        block,
        public_key: signing_key.verifying_key().to_bytes(),
        pow_nonce: 0,
        previous: None,
        next: None,
        mirror_id: None,
        signature: [0; 64],
    };
    claim.sign(&signing_key);
    inventory.insert(claim).expect("valid claim");
    let handle = start_server(
        store,
        Arc::new(Mutex::new(inventory)),
        Arc::new(Mutex::new(EndpointCache::default())),
        ServerOptions {
            block,
            signing_key: signing_key.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            announce_address: Some("uws.example.net:9400".into()),
            ..ServerOptions::defaults()
        },
    )
    .await
    .expect("start server");

    let mut client = timeout(
        TEST_TIMEOUT,
        Client::connect(handle.addr, &signing_key.verifying_key(), &key(200)),
    )
    .await
    .expect("timeout")
    .expect("connect");
    let record = timeout(TEST_TIMEOUT, client.resolve_block(block))
        .await
        .expect("timeout")
        .expect("resolve")
        .expect("own record cached");
    assert_eq!(record.addr(), "uws.example.net:9400");
    assert!(record.verify(&signing_key.verifying_key()));
    handle.shutdown().await;
}

#[tokio::test]
async fn banner_bytes_are_exact() {
    let node = spawn_node("banner", 1, 32).await;
    let mut raw = TcpStream::connect(node.handle.addr).await.unwrap();
    let mut buf = Vec::new();
    timeout(TEST_TIMEOUT, async {
        use tokio::io::AsyncReadExt;
        let mut byte = [0u8; 1];
        loop {
            raw.read_exact(&mut byte).await.unwrap();
            buf.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
    })
    .await
    .expect("timeout");
    assert_eq!(
        String::from_utf8(buf).unwrap(),
        crate::banner::banner_line()
    );
    node.handle.shutdown().await;
}

#[tokio::test]
async fn handshake_rejects_wrong_server_key() {
    let node = spawn_node("keymismatch", 2, 32).await;
    let wrong_key = key(201);
    let result = timeout(
        TEST_TIMEOUT,
        Client::connect(node.handle.addr, &wrong_key.verifying_key(), &key(202)),
    )
    .await
    .expect("timeout");
    assert!(matches!(result, Err(NetError::KeyMismatch)));
    node.handle.shutdown().await;
}

#[tokio::test]
async fn describe_returns_the_reference_document() {
    let node = spawn_node("describe", 3, 32).await;
    let mut client = connect(&node).await;
    let describe = timeout(TEST_TIMEOUT, client.describe())
        .await
        .expect("timeout")
        .expect("describe");
    // The descriptor matches the reference document for the derived
    // block, with a zero block hash on a freshly opened store.
    let expected = crate::proto::describe_payload(node.block, 32, 0, &[0; 32]);
    assert_eq!(describe, String::from_utf8(expected).unwrap());

    // A read-only node reports max_den 0.
    let ro = spawn_node("describe-ro", 4, 0).await;
    let mut client = connect(&ro).await;
    let describe = timeout(TEST_TIMEOUT, client.describe())
        .await
        .expect("timeout")
        .expect("describe");
    assert!(describe.contains("\"default_max_den\":0"), "{describe}");
    let expected = crate::proto::describe_payload(ro.block, 0, 0, &[0; 32]);
    assert_eq!(describe, String::from_utf8(expected).unwrap());
    node.handle.shutdown().await;
    ro.handle.shutdown().await;
}

#[tokio::test]
async fn nudge_batch_round_trip_and_reads() {
    let node = spawn_node("nudge", 5, 32).await;
    let mut client = connect(&node).await;

    let receipts = timeout(
        TEST_TIMEOUT,
        client.nudge_batch(&[(5, 5, 10), (5, 5, 7), (6, 6, -3), (500_000, 1, 42)]),
    )
    .await
    .expect("timeout")
    .expect("nudge");
    assert_eq!(receipts.len(), 4);
    assert!(receipts.iter().all(|r| r.status == frame::status::ACCEPTED));
    // Wire order: 10, then (10+7)/2 = 8, then -3, then 42.
    assert_eq!(receipts[0].new_head, 10);
    assert_eq!(receipts[1].new_head, 8);
    assert_eq!(receipts[2].new_head, -3);
    assert_eq!(receipts[3].new_head, 42);
    assert!(receipts.iter().all(|r| r.head_hash != [0; 32]));

    // Receipts chain: item 2's hash extends item 1's.
    assert_ne!(receipts[0].head_hash, receipts[1].head_hash);

    let heads = timeout(
        TEST_TIMEOUT,
        client.read_batch(&[(5, 5), (6, 6), (500_000, 1)]),
    )
    .await
    .expect("timeout")
    .expect("read");
    assert_eq!(heads, vec![8, -3, 42]);

    // The WAL chain tail matches the last receipt.
    assert_eq!(
        node.store.last_head_hash(5, 5).unwrap(),
        Some(receipts[1].head_hash)
    );
    node.handle.shutdown().await;
}

#[tokio::test]
async fn read_only_server_rejects_every_nudge() {
    let node = spawn_node("ro-nudge", 6, 0).await;
    let mut client = connect(&node).await;
    let receipts = timeout(TEST_TIMEOUT, client.nudge_batch(&[(1, 1, 5), (2, 2, -5)]))
        .await
        .expect("timeout")
        .expect("nudge");
    assert!(receipts.iter().all(|r| r.status == frame::status::REJECTED));
    assert!(receipts
        .iter()
        .all(|r| r.new_head == 0 && r.head_hash == [0; 32]));
    // Reads still work on a read-only node.
    let heads = timeout(TEST_TIMEOUT, client.read_batch(&[(1, 1), (2, 2)]))
        .await
        .expect("timeout")
        .expect("read");
    assert_eq!(heads, vec![0, 0]);
    node.handle.shutdown().await;
}

#[tokio::test]
async fn read_rect_streams_across_multiple_chunks() {
    let node = spawn_node("rect", 7, 32).await;
    let mut client = connect(&node).await;

    // A 128x128 slice of untouched weights: 16,384 zeros, streamed as
    // 16,376 + 8 across two chunks.
    let slice = timeout(TEST_TIMEOUT, client.read_rect(0, 0, 128, 128))
        .await
        .expect("timeout")
        .expect("rect");
    assert_eq!(slice.len(), 128 * 128);
    assert!(slice.iter().all(|&v| v == 0));

    // Content: nudge an 8x8 patch at (28, 28) straddling four micro-tiles,
    // then read it back row-major.
    let mut items = Vec::new();
    for y in 28u32..36 {
        for x in 28u32..36 {
            items.push((x, y, (y * 8 + x) as i32));
        }
    }
    let receipts = timeout(TEST_TIMEOUT, client.nudge_batch(&items))
        .await
        .expect("timeout")
        .expect("nudge");
    assert!(receipts.iter().all(|r| r.status == frame::status::ACCEPTED));

    let slice = timeout(TEST_TIMEOUT, client.read_rect(28, 28, 8, 8))
        .await
        .expect("timeout")
        .expect("rect");
    assert_eq!(slice.len(), 64);
    for (i, &got) in slice.iter().enumerate() {
        let x = 28 + (i % 8) as u32;
        let y = 28 + (i / 8) as u32;
        assert_eq!(got, (y * 8 + x) as i32, "index {i}");
    }
    node.handle.shutdown().await;
}

#[tokio::test]
async fn multi_chunk_streaming_shape_is_exact() {
    let node = spawn_node("chunks", 8, 32).await;
    let mut client = connect(&node).await;

    // Request a slice of exactly 16,384 weights: two chunks of
    // 16,376 + 8, with IS_FINAL only on the last (RFC-0001 §6.3).
    let payload = crate::proto::encode_read_rect(1, 0, 0, 128, 128);
    client.send(opcode::READ_RECT, &payload).await.unwrap();

    let mut chunks = 0;
    loop {
        let (op, payload) = timeout(TEST_TIMEOUT, client.recv())
            .await
            .expect("timeout")
            .expect("recv");
        assert_eq!(op, opcode::READ_RECT_CHUNK);
        let (stream_id, flags, weights) = crate::proto::decode_read_rect_chunk(&payload).unwrap();
        assert_eq!(stream_id, 1);
        chunks += 1;
        if flags & frame::IS_FINAL != 0 {
            // 16,384 = 16,376 + 8: the final chunk carries the remainder.
            assert_eq!(chunks, 2);
            assert_eq!(weights.len(), 8);
            break;
        }
        assert_eq!(weights.len(), frame::MAX_CHUNK_WEIGHTS);
    }

    // An exact multiple of the capacity ends with an empty IS_FINAL chunk.
    let payload = crate::proto::encode_read_rect(2, 0, 0, frame::MAX_CHUNK_WEIGHTS as u32, 1);
    client.send(opcode::READ_RECT, &payload).await.unwrap();
    let (op, payload) = timeout(TEST_TIMEOUT, client.recv())
        .await
        .expect("timeout")
        .expect("recv");
    assert_eq!(op, opcode::READ_RECT_CHUNK);
    let (_, flags, weights) = crate::proto::decode_read_rect_chunk(&payload).unwrap();
    assert_eq!(flags, 0);
    assert_eq!(weights.len(), frame::MAX_CHUNK_WEIGHTS);
    let (op, payload) = timeout(TEST_TIMEOUT, client.recv())
        .await
        .expect("timeout")
        .expect("recv");
    assert_eq!(op, opcode::READ_RECT_CHUNK);
    let (_, flags, weights) = crate::proto::decode_read_rect_chunk(&payload).unwrap();
    assert_eq!(flags, frame::IS_FINAL);
    assert!(weights.is_empty());
    node.handle.shutdown().await;
}

#[tokio::test]
async fn get_chain_returns_recent_entries_newest_first() {
    let node = spawn_node("chain", 9, 32).await;
    let mut client = connect(&node).await;
    let receipts = timeout(
        TEST_TIMEOUT,
        client.nudge_batch(&[(7, 8, 1), (7, 8, 2), (7, 8, 3)]),
    )
    .await
    .expect("timeout")
    .expect("nudge");
    assert!(receipts.iter().all(|r| r.status == frame::status::ACCEPTED));

    let tail = timeout(TEST_TIMEOUT, client.get_chain(7, 8, 2))
        .await
        .expect("timeout")
        .expect("chain");
    assert_eq!(tail.len(), 2);
    // Newest first, chain-continuous: the newer entry's prev_hash is the
    // older entry's hash.
    assert_eq!(tail[0].head, receipts[2].new_head);
    assert_eq!(tail[0].prev_hash, receipts[1].head_hash);
    assert_eq!(tail[0].prev_hash, tail[1].hash());

    let all = timeout(TEST_TIMEOUT, client.get_chain(7, 8, 10))
        .await
        .expect("timeout")
        .expect("chain");
    assert_eq!(all.len(), 3);
    assert_eq!(all[2].prev_hash, ZERO_HASH);
    node.handle.shutdown().await;
}

#[tokio::test]
async fn resolve_block_serves_the_signed_endpoint_record() {
    let node = spawn_node("resolve", 10, 32).await;
    let mut client = connect(&node).await;

    let record = timeout(TEST_TIMEOUT, client.resolve_block(node.block))
        .await
        .expect("timeout")
        .expect("resolve");
    let record = record.expect("own record is cached");
    assert!(record.verify(&node.verifying_key));
    assert_eq!(record.addr(), node.handle.addr.to_string());

    let missing = timeout(TEST_TIMEOUT, client.resolve_block(b(123, 456)))
        .await
        .expect("timeout")
        .expect("resolve");
    assert!(missing.is_none());
    node.handle.shutdown().await;
}

#[tokio::test]
async fn gossip_pulls_verified_endpoint_records_between_nodes() {
    let node_a = spawn_node("gossip-a", 11, 32).await;
    let node_b = spawn_node("gossip-b", 12, 32).await;

    // A learns B's claim (out of band here; in production via DAG sync).
    {
        let mut inv = node_a.inventory.lock().await;
        let mut claim = ClaimRecord {
            parent_a: ZERO_HASH,
            parent_b: ZERO_HASH,
            block: node_b.block,
            public_key: node_b.signing_key.verifying_key().to_bytes(),
            pow_nonce: 1,
            previous: None,
            next: None,
            mirror_id: None,
            signature: [0; 64],
        };
        claim.sign(&node_b.signing_key);
        inv.insert(claim).expect("valid claim");
    }

    let mut client = timeout(
        TEST_TIMEOUT,
        Client::connect_unverified(node_b.handle.addr, &node_a.signing_key),
    )
    .await
    .expect("timeout")
    .expect("connect");
    let applied = timeout(
        TEST_TIMEOUT,
        gossip::pull_endpoint_records(
            &mut client,
            &[node_b.block],
            &node_a.inventory,
            &node_a.endpoints,
        ),
    )
    .await
    .expect("timeout")
    .expect("pull");
    assert_eq!(applied, 1);
    {
        let cache = node_a.endpoints.lock().await;
        let record = cache.get(node_b.block).expect("record cached");
        assert!(record.verify(&node_b.verifying_key));
        assert_eq!(record.addr(), node_b.handle.addr.to_string());
    }

    // Re-pulling the same record does not change the cache (§5.2 rule 2).
    let applied = timeout(
        TEST_TIMEOUT,
        gossip::pull_endpoint_records(
            &mut client,
            &[node_b.block],
            &node_a.inventory,
            &node_a.endpoints,
        ),
    )
    .await
    .expect("timeout")
    .expect("pull");
    assert_eq!(applied, 0);

    node_a.handle.shutdown().await;
    node_b.handle.shutdown().await;
}

/// Teach `node`'s inventory the (already signed) claim of `other`, out
/// of band — in production the claim arrives via DAG sync (§6.6), which
/// is what makes an announced endpoint record verifiable at all
/// (§5.2 rule 1).
async fn learn_claim(node: &Node, other: &Node) {
    let mut inv = node.inventory.lock().await;
    let mut claim = ClaimRecord {
        parent_a: ZERO_HASH,
        parent_b: ZERO_HASH,
        block: other.block,
        public_key: other.signing_key.verifying_key().to_bytes(),
        pow_nonce: 1,
        previous: None,
        next: None,
        mirror_id: None,
        signature: [0; 64],
    };
    claim.sign(&other.signing_key);
    inv.insert(claim).expect("valid claim");
}

#[tokio::test]
async fn announce_endpoint_caches_a_verified_record() {
    // §5.2 rule 4: an unsolicited ANNOUNCE_ENDPOINT is cached under the
    // §5.2 rules and never answered — the resolver learns the new route
    // without polling RESOLVE_BLOCK.
    let node_a = spawn_node("announce-a", 40, 32).await;
    let node_b = spawn_node("announce-b", 41, 32).await;
    learn_claim(&node_a, &node_b).await;

    let mut client = connect(&node_a).await;
    let record = EndpointRecord {
        block: node_b.block,
        timestamp: 500,
        addr: "203.0.113.7:9000".into(),
    }
    .sign(&node_b.signing_key);
    timeout(
        TEST_TIMEOUT,
        gossip::announce_endpoint(&mut client, &record),
    )
    .await
    .expect("timeout")
    .expect("announce");

    // No answer frame was sent: the next frame this session receives is
    // the RESOLVE_RESP to the query below, carrying the pushed record.
    let resolved = timeout(TEST_TIMEOUT, client.resolve_block(node_b.block))
        .await
        .expect("timeout")
        .expect("resolve");
    let resolved = resolved.expect("pushed record is cached");
    assert_eq!(resolved.timestamp(), 500);
    assert_eq!(resolved.addr(), "203.0.113.7:9000");
    assert!(resolved.verify(&node_b.verifying_key));

    node_a.handle.shutdown().await;
    node_b.handle.shutdown().await;
}

#[tokio::test]
async fn announce_endpoint_drops_untrusted_and_stale_records_silently() {
    // §5.2 rule 4: a record whose block is unclaimed here, whose
    // signature fails, or whose timestamp loses to the cached one is
    // ignored WITHOUT an ERROR frame, and the session stays usable.
    let node_a = spawn_node("announce-drop-a", 42, 32).await;
    let node_b = spawn_node("announce-drop-b", 43, 32).await;
    learn_claim(&node_a, &node_b).await;

    let mut client = connect(&node_a).await;
    let push = |key: &ed25519_dalek::SigningKey, block, timestamp, addr: &str| {
        EndpointRecord {
            block,
            timestamp,
            addr: addr.into(),
        }
        .sign(key)
    };

    // A verified record first, so later drops are observable.
    let valid = push(&node_b.signing_key, node_b.block, 100, "10.0.0.1:9000");
    timeout(TEST_TIMEOUT, gossip::announce_endpoint(&mut client, &valid))
        .await
        .expect("timeout")
        .expect("announce");

    // Forged: a higher timestamp, but signed by the wrong key.
    let forged = push(&node_a.signing_key, node_b.block, 300, "10.9.9.9:1");
    // Unknown block: not claimed in A's inventory.
    let unknown = push(&node_b.signing_key, b(123, 456), 300, "10.9.9.9:2");
    // Stale: correctly signed, but not strictly higher than the cache.
    let stale = push(&node_b.signing_key, node_b.block, 50, "10.0.0.2:9000");
    for record in [forged, unknown, stale] {
        timeout(
            TEST_TIMEOUT,
            gossip::announce_endpoint(&mut client, &record),
        )
        .await
        .expect("timeout")
        .expect("announce is silently accepted");
    }

    // The cache kept the first verified record, unchanged.
    let resolved = timeout(TEST_TIMEOUT, client.resolve_block(node_b.block))
        .await
        .expect("timeout")
        .expect("resolve");
    let resolved = resolved.expect("cached");
    assert_eq!(resolved.timestamp(), 100);
    assert_eq!(resolved.addr(), "10.0.0.1:9000");

    // The session survived all three silent drops.
    let described = timeout(TEST_TIMEOUT, client.describe())
        .await
        .expect("timeout")
        .expect("describe");
    assert!(described.contains("UWS/1.0 RFC-0001"), "{described}");

    node_a.handle.shutdown().await;
    node_b.handle.shutdown().await;
}

#[tokio::test]
async fn malformed_announce_endpoint_is_recoverable() {
    // §6.4: a well-formed frame whose payload violates its opcode's
    // structure is a RECOVERABLE MALFORMED — answered with ERROR and the
    // session stays open. Trust failures (above) are silent; structure
    // failures are not.
    let node = spawn_node("announce-malformed", 44, 32).await;
    let mut client = connect(&node).await;

    let (op, payload) = timeout(
        TEST_TIMEOUT,
        client.request(opcode::ANNOUNCE_ENDPOINT, &[0xEE; 10]),
    )
    .await
    .expect("timeout")
    .expect("request");
    assert_eq!(op, opcode::ERROR);
    let (code, _) = crate::proto::decode_error(&payload).unwrap();
    assert_eq!(code, frame::error_code::MALFORMED);

    // The session continues.
    let described = timeout(TEST_TIMEOUT, client.describe())
        .await
        .expect("timeout")
        .expect("describe");
    assert!(described.contains("UWS/1.0 RFC-0001"), "{described}");
    node.handle.shutdown().await;
}

#[tokio::test]
async fn gossip_cycle_announces_the_own_endpoint_record() {
    // One full cycle (§6.6): B syncs its DAG with A, pulls endpoint
    // records, pushes its tip — and announces its OWN endpoint record
    // (§5.1), which is the only way A's cache can learn B's route here:
    // B's pull of its own block from A finds nothing.
    let node_a = spawn_node("cycle-announce-a", 45, 32).await;
    let node_b = spawn_node("cycle-announce-b", 46, 32).await;
    // A must know B's claim to verify B's announced record (§5.2 rule 1).
    learn_claim(&node_a, &node_b).await;

    let (_outcome, _applied) = timeout(
        TEST_TIMEOUT,
        gossip::gossip_cycle(
            &[node_a.handle.addr],
            &node_b.signing_key,
            &node_b.inventory,
            &node_b.endpoints,
        ),
    )
    .await
    .expect("timeout");

    // The announce is fire-and-forget: the cycle returns as soon as the
    // frame is written, so the record lands on A shortly after. Poll
    // until it does (yields let A's server task run).
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let record = loop {
        let cached = {
            let cache = node_a.endpoints.lock().await;
            cache.get(node_b.block)
        };
        if let Some(record) = cached {
            break record;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "A never cached B's announced record"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(record.verify(&node_b.verifying_key));
    assert_eq!(record.addr(), node_b.handle.addr.to_string());

    node_a.handle.shutdown().await;
    node_b.handle.shutdown().await;
}

#[tokio::test]
async fn sync_rejects_below_threshold_claims_and_never_rerequests() {
    // §4.5/§6.6: B enforces a claim threshold above A's claim
    // difficulty, so A's claim is rejected once — and its hash is
    // remembered: the second cycle does not fetch it again.
    let node_a = spawn_node("pow-sync-a", 60, 32).await;
    let a_difficulty = {
        let inv = node_a.inventory.lock().await;
        inv.owner(node_a.block).expect("own claim").pow_difficulty()
    };
    let node_b = spawn_node_with_pow("pow-sync-b", 61, 32, a_difficulty + 8).await;

    let mut client = timeout(
        TEST_TIMEOUT,
        Client::connect_unverified(node_a.handle.addr, &node_b.signing_key),
    )
    .await
    .expect("timeout")
    .expect("connect");

    // First cycle: A's tip is reported, fetched once, and rejected.
    let first = timeout(
        TEST_TIMEOUT,
        gossip::sync_dag(&mut client, &node_b.inventory),
    )
    .await
    .expect("timeout")
    .expect("sync");
    assert_eq!(first.tips, 1, "{first:?}");
    assert_eq!(first.fetched, 1, "{first:?}");
    assert_eq!(first.rejected, 1, "{first:?}");
    assert_eq!(first.inserted, 0, "{first:?}");
    {
        let inv = node_b.inventory.lock().await;
        assert_eq!(inv.len(), 1, "only B's own claim");
        assert!(inv.owner(node_a.block).is_none());
    }

    // Second cycle: the tip is still reported by A, but B remembers the
    // rejection and never re-requests it (§6.6).
    let second = timeout(
        TEST_TIMEOUT,
        gossip::sync_dag(&mut client, &node_b.inventory),
    )
    .await
    .expect("timeout")
    .expect("sync");
    assert_eq!(second.tips, 1, "{second:?}");
    assert_eq!(second.fetched, 0, "{second:?}");
    assert_eq!(second.rejected, 0, "{second:?}");

    node_a.handle.shutdown().await;
    node_b.handle.shutdown().await;
}

#[tokio::test]
async fn sync_rejects_descendants_of_policy_rejected_claims() {
    // §4.5 transitive rejection over the wire: A's claim is below B's
    // threshold, and A holds a legitimately mined child of it. B
    // rejects the parent (cycle 1, leaving the child unresolved), then
    // rejects the child by ancestry (cycle 2) and remembers it, and
    // never fetches either again (cycle 3).
    let node_a = spawn_node("pow-child-a", 62, 32).await;
    let (a_claim_hash, a_difficulty) = {
        let inv = node_a.inventory.lock().await;
        let claim = inv.owner(node_a.block).expect("own claim");
        (claim.record_hash(), claim.pow_difficulty())
    };
    let threshold = a_difficulty + 8;

    // A mined child of A's claim, claiming its own derived block, so
    // A's single tip is the child.
    let child_key = key(63);
    let mut child = ClaimRecord {
        parent_a: a_claim_hash,
        parent_b: ZERO_HASH,
        block: uws_core::claim::derive_block(&child_key.verifying_key().to_bytes()),
        public_key: child_key.verifying_key().to_bytes(),
        pow_nonce: 0,
        previous: None,
        next: None,
        mirror_id: None,
        signature: [0; 64],
    };
    child
        .mine_pow(&child_key, threshold)
        .expect("grind above B's threshold");
    let child_hash = child.record_hash();
    node_a
        .inventory
        .lock()
        .await
        .insert(child)
        .expect("A accepts its own child (threshold 0)");

    let node_b = spawn_node_with_pow("pow-child-b", 64, 32, threshold).await;
    let mut client = timeout(
        TEST_TIMEOUT,
        Client::connect_unverified(node_a.handle.addr, &node_b.signing_key),
    )
    .await
    .expect("timeout")
    .expect("connect");

    // Cycle 1: B fetches A's tip (the child) and chases its parent. The
    // parent is rejected below threshold, and ingest's dependency retry
    // then rejects the child by ancestry in the same pass — both hashes
    // are remembered.
    let first = timeout(
        TEST_TIMEOUT,
        gossip::sync_dag(&mut client, &node_b.inventory),
    )
    .await
    .expect("timeout")
    .expect("sync");
    assert_eq!(first.tips, 1, "{first:?}");
    assert_eq!(first.fetched, 2, "{first:?}"); // the child and its parent
    assert_eq!(first.rejected, 2, "{first:?}"); // parent below threshold, child by ancestry
    assert_eq!(first.unresolved, 0, "{first:?}");

    // Cycle 2: both hashes are remembered; nothing is fetched at all.
    let second = timeout(
        TEST_TIMEOUT,
        gossip::sync_dag(&mut client, &node_b.inventory),
    )
    .await
    .expect("timeout")
    .expect("sync");
    assert_eq!(second.tips, 1, "{second:?}");
    assert_eq!(second.fetched, 0, "{second:?}");
    assert_eq!(second.rejected, 0, "{second:?}");

    // B's inventory holds only its own claim; both hashes are remembered.
    {
        let inv = node_b.inventory.lock().await;
        assert_eq!(inv.len(), 1);
        assert!(inv.is_pow_rejected(&a_claim_hash));
        assert!(inv.is_pow_rejected(&child_hash));
    }

    node_a.handle.shutdown().await;
    node_b.handle.shutdown().await;
}

#[tokio::test]
async fn sync_accepts_claims_meeting_the_threshold() {
    // §4.5 interoperability: both nodes enforce 8 bits and both claims
    // are ground to 8, so each accepts the other's claim.
    let node_a = spawn_node_with_pow("pow-ok-a", 65, 32, 8).await;
    let node_b = spawn_node_with_pow("pow-ok-b", 66, 32, 8).await;

    let mut client_b = timeout(
        TEST_TIMEOUT,
        Client::connect_unverified(node_a.handle.addr, &node_b.signing_key),
    )
    .await
    .expect("timeout")
    .expect("connect");
    let outcome = timeout(
        TEST_TIMEOUT,
        gossip::sync_dag(&mut client_b, &node_b.inventory),
    )
    .await
    .expect("timeout")
    .expect("sync");
    assert_eq!(outcome.inserted, 1, "{outcome:?}");
    assert_eq!(outcome.rejected, 0, "{outcome:?}");
    assert!(node_b.inventory.lock().await.owner(node_a.block).is_some());

    let mut client_a = timeout(
        TEST_TIMEOUT,
        Client::connect_unverified(node_b.handle.addr, &node_a.signing_key),
    )
    .await
    .expect("timeout")
    .expect("connect");
    let outcome = timeout(
        TEST_TIMEOUT,
        gossip::sync_dag(&mut client_a, &node_a.inventory),
    )
    .await
    .expect("timeout")
    .expect("sync");
    assert_eq!(outcome.inserted, 1, "{outcome:?}");
    assert!(node_a.inventory.lock().await.owner(node_b.block).is_some());

    node_a.handle.shutdown().await;
    node_b.handle.shutdown().await;
}

#[tokio::test]
async fn semantic_errors_keep_the_session_alive() {
    let node = spawn_node("errors", 13, 32).await;
    let mut client = connect(&node).await;

    // Out-of-bounds rect: ERROR MALFORMED, session continues (§6.4).
    let err = timeout(TEST_TIMEOUT, client.read_rect(524_287, 0, 2, 2))
        .await
        .expect("timeout")
        .expect_err("bounds violation");
    assert!(
        matches!(&err, NetError::Server { code, .. } if *code == frame::error_code::MALFORMED),
        "{err:?}"
    );

    // Out-of-bounds coordinate in a read batch.
    let err = timeout(TEST_TIMEOUT, client.read_batch(&[(524_288, 0)]))
        .await
        .expect("timeout")
        .expect_err("bounds violation");
    assert!(matches!(&err, NetError::Server { code, .. } if *code == frame::error_code::MALFORMED));

    // Unknown opcode.
    let (op, payload) = timeout(TEST_TIMEOUT, client.request(0x77, &[]))
        .await
        .expect("timeout")
        .expect("reply");
    assert_eq!(op, opcode::ERROR);
    let (code, detail) = crate::proto::decode_error(&payload).unwrap();
    assert_eq!(code, frame::error_code::MALFORMED);
    assert!(detail.contains("unknown opcode"));

    // The session survived all of it.
    let describe = timeout(TEST_TIMEOUT, client.describe())
        .await
        .expect("timeout")
        .expect("describe");
    assert!(describe.contains(&format!("\"block\":[{},{}]", node.block.x, node.block.y)));
    node.handle.shutdown().await;
}

#[tokio::test]
async fn oversized_nudge_batch_is_rejected() {
    let node = spawn_node("bigbatch", 14, 32).await;
    let mut client = connect(&node).await;
    // Bypass the client-side guard: send a raw frame whose batch exceeds
    // the response-side item cap; the server must answer ERROR MALFORMED.
    let items: Vec<(u32, u32, i32)> = (0..=frame::MAX_NUDGE_ITEMS as u32)
        .map(|i| (i % 1_000, i / 1_000, 1))
        .collect();
    let payload = crate::proto::encode_nudge_batch(&items);
    let (op, resp) = timeout(TEST_TIMEOUT, client.request(opcode::NUDGE_BATCH, &payload))
        .await
        .expect("timeout")
        .expect("reply");
    assert_eq!(op, opcode::ERROR);
    let (code, detail) = crate::proto::decode_error(&resp).unwrap();
    assert_eq!(code, frame::error_code::MALFORMED);
    assert!(detail.contains("exceeds"), "{detail}");

    // The client-side guard rejects the same batch locally.
    let err = timeout(TEST_TIMEOUT, client.nudge_batch(&items))
        .await
        .expect("timeout")
        .expect_err("client guard");
    assert!(matches!(err, NetError::Malformed(_)));
    node.handle.shutdown().await;
}

#[tokio::test]
async fn server_shutdown_stops_accepting() {
    let node = spawn_node("shutdown", 15, 32).await;
    let addr = node.handle.addr;
    let mut client = connect(&node).await;
    timeout(TEST_TIMEOUT, client.describe())
        .await
        .expect("timeout")
        .expect("describe");
    node.handle.shutdown().await;
    // New connections fail once the accept loop is gone.
    let outcome = timeout(Duration::from_secs(5), TcpStream::connect(addr)).await;
    if let Ok(Ok(_)) = outcome {
        panic!("connection accepted after shutdown");
    }
}

#[tokio::test]
async fn garbage_after_handshake_closes_the_connection() {
    let node = spawn_node("garbage", 16, 32).await;
    let mut raw = TcpStream::connect(node.handle.addr).await.unwrap();
    crate::banner::read_banner(&mut raw).await.unwrap();
    let mut session = crate::noise::NoiseSession::handshake_initiator(
        &mut raw,
        &key(203),
        Some(crate::noise::static_public(&node.verifying_key)),
    )
    .await
    .unwrap();

    // A Noise message claiming to exceed the 65,535-byte limit: the server
    // must treat this as fatal framing garbage (§6.2 cap).
    use tokio::io::AsyncWriteExt;
    raw.write_all(&100_000u32.to_le_bytes()).await.unwrap();
    raw.write_all(&[0xEE; 1024]).await.unwrap();

    // The server drops us; the next read hits EOF or a dropped channel.
    timeout(TEST_TIMEOUT, async {
        while session.recv_frame(&mut raw).await.is_ok() {}
    })
    .await
    .expect("timeout");
    node.handle.shutdown().await;
}

/// Start a scripted misbehaving server: banner, Noise_XX handshake, then a
/// canned reply chain, for exercising client-side validation.
async fn scripted_server(replies: Vec<(u8, Vec<u8>)>) -> (std::net::SocketAddr, SigningKey) {
    let server_key = key(60);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sk = server_key.clone();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        crate::banner::write_banner(&mut sock).await.unwrap();
        let mut session = crate::noise::NoiseSession::handshake_responder(&mut sock, &sk)
            .await
            .unwrap();
        // Swallow the request, then send the scripted replies.
        let _ = session.recv_frame(&mut sock).await;
        for (op, payload) in replies {
            session.send_frame(&mut sock, op, &payload).await.unwrap();
        }
    });
    (addr, server_key)
}

#[tokio::test]
async fn read_rect_rejects_foreign_stream_ids() {
    // A chunk for a stream id the client never opened.
    let (addr, server_key) = scripted_server(vec![(
        opcode::READ_RECT_CHUNK,
        crate::proto::encode_read_rect_chunk(999, frame::IS_FINAL, &[1]).unwrap(),
    )])
    .await;
    let own = key(61);
    let mut client = timeout(
        TEST_TIMEOUT,
        Client::connect(addr, &server_key.verifying_key(), &own),
    )
    .await
    .expect("timeout")
    .expect("connect");
    let err = timeout(TEST_TIMEOUT, client.read_rect(0, 0, 1, 1))
        .await
        .expect("timeout")
        .expect_err("foreign stream");
    assert!(matches!(err, NetError::Malformed(_)), "{err:?}");
}

#[tokio::test]
async fn read_rect_rejects_unknown_chunk_flags() {
    let (addr, server_key) = scripted_server(vec![(
        opcode::READ_RECT_CHUNK,
        crate::proto::encode_read_rect_chunk(1, 0x02, &[1]).unwrap(),
    )])
    .await;
    let own = key(62);
    let mut client = timeout(
        TEST_TIMEOUT,
        Client::connect(addr, &server_key.verifying_key(), &own),
    )
    .await
    .expect("timeout")
    .expect("connect");
    let err = timeout(TEST_TIMEOUT, client.read_rect(0, 0, 1, 1))
        .await
        .expect("timeout")
        .expect_err("unknown flags");
    assert!(matches!(err, NetError::Malformed(_)), "{err:?}");
}

#[tokio::test]
async fn client_rejects_unexpected_response_opcodes() {
    // The client asks for DESCRIBE; the server answers with READ_RESP.
    let (addr, server_key) = scripted_server(vec![(opcode::READ_RESP, vec![])]).await;
    let own = key(63);
    let mut client = timeout(
        TEST_TIMEOUT,
        Client::connect(addr, &server_key.verifying_key(), &own),
    )
    .await
    .expect("timeout")
    .expect("connect");
    let err = timeout(TEST_TIMEOUT, client.describe())
        .await
        .expect("timeout")
        .expect_err("wrong opcode");
    assert!(matches!(err, NetError::Malformed(_)), "{err:?}");
}

#[tokio::test]
async fn client_rejects_non_utf8_descriptors() {
    let (addr, server_key) = scripted_server(vec![(opcode::DESCRIBE_RESP, vec![0xFF, 0xFE])]).await;
    let own = key(64);
    let mut client = timeout(
        TEST_TIMEOUT,
        Client::connect(addr, &server_key.verifying_key(), &own),
    )
    .await
    .expect("timeout")
    .expect("connect");
    let err = timeout(TEST_TIMEOUT, client.describe())
        .await
        .expect("timeout")
        .expect_err("bad utf8");
    assert!(matches!(err, NetError::Malformed(_)), "{err:?}");
}

#[tokio::test]
async fn client_guards_reject_oversized_batches_locally() {
    let node = spawn_node("guards", 17, 32).await;
    let mut client = connect(&node).await;
    let big_reads: Vec<(u32, u32)> = (0..=frame::MAX_READ_ITEMS as u32)
        .map(|i| (i % 1_000, i / 1_000))
        .collect();
    let err = timeout(TEST_TIMEOUT, client.read_batch(&big_reads))
        .await
        .expect("timeout")
        .expect_err("guard");
    assert!(matches!(err, NetError::Malformed(_)));
    // The oversized nudge guard is covered in the server-rejection test.
    node.handle.shutdown().await;
}

#[tokio::test]
async fn gossip_to_a_dead_peer_is_an_error() {
    // Nothing listens here in any sane environment.
    let dead: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let outcome = timeout(
        Duration::from_secs(5),
        Client::connect_unverified(dead, &key(65)),
    )
    .await
    .expect("timeout");
    assert!(
        matches!(outcome, Err(NetError::Io(_)) | Err(NetError::Closed)),
        "connect to a dead peer must fail"
    );
}

/// Build a chain of `len` claims on distinct blocks, all signed by the
/// node's key, and insert them into the node's inventory. Returns the
/// hashes oldest-first.
async fn insert_claim_chain(node: &Node, len: usize) -> Vec<[u8; 32]> {
    let mut hashes = Vec::new();
    let mut parent = ZERO_HASH;
    let mut inv = node.inventory.lock().await;
    for i in 0..len {
        // Each chain record is its own identity: its own key, and therefore
        // its own self-certifying block (§3.3).
        let claim_key = SigningKey::from_bytes(&[90 + i as u8; 32]);
        let block = uws_core::claim::derive_block(&claim_key.verifying_key().to_bytes());
        let mut claim = ClaimRecord {
            parent_a: parent,
            parent_b: ZERO_HASH,
            block,
            public_key: claim_key.verifying_key().to_bytes(),
            pow_nonce: i as u64,
            previous: None,
            next: None,
            mirror_id: None,
            signature: [0; 64],
        };
        claim.sign(&claim_key);
        parent = claim.record_hash();
        hashes.push(parent);
        inv.insert(claim).expect("valid claim");
    }
    hashes
}

#[tokio::test]
async fn dag_sync_fetches_chains_recursively() {
    let node = spawn_node("sync-chain", 20, 32).await;
    // The node already claims its own block; add a 3-record chain.
    let chain = insert_claim_chain(&node, 3).await;

    let mut client = connect(&node).await;
    let puller = tokio::sync::Mutex::new(Inventory::new());
    let outcome = timeout(TEST_TIMEOUT, gossip::sync_dag(&mut client, &puller))
        .await
        .expect("timeout")
        .expect("sync");

    // Two tips (the node's own claim and the chain head), four records.
    assert_eq!(outcome.tips, 2, "{outcome:?}");
    assert_eq!(outcome.fetched, 4, "{outcome:?}");
    assert_eq!(outcome.inserted, 4, "{outcome:?}");
    assert_eq!(outcome.rejected, 0);
    assert_eq!(outcome.unresolved, 0);

    // The pulled DAG has the full topology, oldest-first ancestry intact.
    let inv = puller.lock().await;
    assert!(inv.is_ancestor(chain[0], chain[2]));
    let head_block = inv.record(&chain[2]).expect("chain head synced").block;
    assert_eq!(
        inv.owner(head_block).map(|r| r.record_hash()),
        Some(chain[2])
    );
    assert_eq!(inv.tips(), {
        let mut t = vec![chain[2]];
        // The node's own claim is the other tip.
        let own = inv
            .owner(node.block)
            .map(|r| r.record_hash())
            .expect("own claim synced");
        t.push(own);
        t.sort_unstable();
        t
    });
    node.handle.shutdown().await;
}

#[tokio::test]
async fn get_tips_reports_dag_tips_only() {
    let node = spawn_node("sync-tips", 21, 32).await;
    let chain = insert_claim_chain(&node, 3).await;
    let mut client = connect(&node).await;

    // A new iteration starts at the zero cursor.
    let (op, payload) = timeout(
        TEST_TIMEOUT,
        client.request(opcode::GET_TIPS, &crate::proto::encode_get_tips(&ZERO_HASH)),
    )
    .await
    .expect("timeout")
    .expect("reply");
    assert_eq!(op, opcode::TIPS_RESP);
    let tips = crate::proto::decode_tips_resp(&payload).unwrap();
    // Tips: the chain head and the node's own claim — never interior nodes.
    assert_eq!(tips.len(), 2);
    assert!(tips.contains(&chain[2]));
    assert!(!tips.contains(&chain[0]));
    assert!(!tips.contains(&chain[1]));

    // Cursor pagination: a cursor at the highest tip yields nothing,
    // and a cursor below it yields the remainder.
    let highest = *tips.iter().max().unwrap();
    let lowest = *tips.iter().min().unwrap();
    let (op, payload) = timeout(
        TEST_TIMEOUT,
        client.request(opcode::GET_TIPS, &crate::proto::encode_get_tips(&highest)),
    )
    .await
    .expect("timeout")
    .expect("reply");
    assert_eq!(op, opcode::TIPS_RESP);
    assert!(crate::proto::decode_tips_resp(&payload).unwrap().is_empty());
    let (op, payload) = timeout(
        TEST_TIMEOUT,
        client.request(opcode::GET_TIPS, &crate::proto::encode_get_tips(&lowest)),
    )
    .await
    .expect("timeout")
    .expect("reply");
    assert_eq!(op, opcode::TIPS_RESP);
    assert_eq!(
        crate::proto::decode_tips_resp(&payload).unwrap(),
        vec![highest]
    );

    // A malformed cursor (empty payload) is a semantic error, and the
    // session survives it (§6.4).
    let (op, payload) = timeout(TEST_TIMEOUT, client.request(opcode::GET_TIPS, &[]))
        .await
        .expect("timeout")
        .expect("reply");
    assert_eq!(op, opcode::ERROR);
    let (code, _) = crate::proto::decode_error(&payload).unwrap();
    assert_eq!(code, frame::error_code::MALFORMED);
    let described = timeout(TEST_TIMEOUT, client.describe())
        .await
        .expect("timeout")
        .expect("session alive");
    assert!(described.contains("\"spec\""));
    node.handle.shutdown().await;
}

/// Insert `count` independent genesis claims (each its own derived
/// block, §3.3) into the node's inventory, so the DAG has many tips.
async fn insert_genesis_claims(node: &Node, count: usize) {
    let mut inv = node.inventory.lock().await;
    for i in 0..count {
        let claim_key = SigningKey::from_bytes(&[(i % 256) as u8; 32]);
        let block = uws_core::claim::derive_block(&claim_key.verifying_key().to_bytes());
        let mut claim = ClaimRecord {
            parent_a: ZERO_HASH,
            parent_b: ZERO_HASH,
            block,
            public_key: claim_key.verifying_key().to_bytes(),
            pow_nonce: i as u64,
            previous: None,
            next: None,
            mirror_id: None,
            signature: [0; 64],
        };
        claim.sign(&claim_key);
        inv.insert(claim).expect("valid claim");
    }
}

#[tokio::test]
async fn tip_pagination_reaches_every_tip() {
    // A flat DAG with more tips than one TIPS_RESP page (2,047): the
    // puller must walk the pages and fetch every claim (§6.6), instead
    // of silently losing everything past the first page.
    let node = spawn_node("sync-pages", 26, 32).await;
    // 2,050 roots + the node's own claim = 2,051 tips: 2,047 + 4.
    insert_genesis_claims(&node, 2050).await;

    let mut client = connect(&node).await;
    let puller = tokio::sync::Mutex::new(Inventory::new());
    let outcome = timeout(TEST_TIMEOUT * 4, gossip::sync_dag(&mut client, &puller))
        .await
        .expect("timeout")
        .expect("sync");
    assert_eq!(outcome.tips, 2051, "{outcome:?}");
    assert_eq!(outcome.inserted, 2051, "{outcome:?}");
    assert_eq!(outcome.rejected, 0);
    assert_eq!(outcome.unresolved, 0);
    assert!(!outcome.capped);
    assert_eq!(puller.lock().await.len(), 2051);
    node.handle.shutdown().await;
}

#[tokio::test]
async fn sync_caps_endless_tip_pages() {
    // A hostile peer keeps serving full 2,047-hash tip pages of
    // fabricated hashes and never any records: the puller stops after
    // MAX_SYNC_TIPS unknown tips and reports `capped` (§6.6 puller
    // hardening), without looping or ballooning the request set.
    let pages = gossip::MAX_SYNC_TIPS.div_ceil(frame::MAX_TIP_HASHES);
    let mut rounds: Vec<Vec<(u8, Vec<u8>)>> = Vec::new();
    for page in 0..pages {
        let hashes: Vec<[u8; 32]> = (0..frame::MAX_TIP_HASHES)
            .map(|i| {
                let mut hash = [0u8; 32];
                hash[..8]
                    .copy_from_slice(&((page * frame::MAX_TIP_HASHES + i) as u64).to_le_bytes());
                hash
            })
            .collect();
        rounds.push(vec![(
            opcode::TIPS_RESP,
            crate::proto::encode_tips_resp(&hashes).unwrap(),
        )]);
        // A full page of 2,047 unknown tips drains as 9 claim batches.
        for _ in 0..9 {
            rounds.push(vec![(
                opcode::CLAIMS_RESP,
                crate::proto::encode_claims_resp(&[]).unwrap(),
            )]);
        }
    }
    let (addr, _) = scripted_peer(rounds).await;
    let mut client = timeout(TEST_TIMEOUT, Client::connect_unverified(addr, &key(66)))
        .await
        .expect("timeout")
        .expect("connect");
    let puller = tokio::sync::Mutex::new(Inventory::new());
    let outcome = timeout(TEST_TIMEOUT * 8, gossip::sync_dag(&mut client, &puller))
        .await
        .expect("timeout")
        .expect("sync");
    assert!(outcome.capped, "{outcome:?}");
    assert_eq!(outcome.tips, pages * frame::MAX_TIP_HASHES);
    assert_eq!(outcome.inserted, 0);
    assert_eq!(outcome.rejected, 0);
    assert_eq!(puller.lock().await.len(), 0);
}

#[tokio::test]
async fn get_claims_omits_missing_hashes_without_error() {
    let node = spawn_node("sync-missing", 22, 32).await;
    let mut client = connect(&node).await;

    // A hash nobody has: omitted, count = 0, no ERROR (§6.6).
    let payload = crate::proto::encode_get_claims(&[[0x07; 32]]).unwrap();
    let (op, resp) = timeout(TEST_TIMEOUT, client.request(opcode::GET_CLAIMS, &payload))
        .await
        .expect("timeout")
        .expect("reply");
    assert_eq!(op, opcode::CLAIMS_RESP);
    assert_eq!(crate::proto::decode_claims_resp(&resp).unwrap().len(), 0);

    // Mixed batch: the found record is returned, the missing one omitted.
    let own_hash = node
        .inventory
        .lock()
        .await
        .owner(node.block)
        .map(|r| r.record_hash())
        .unwrap();
    let payload = crate::proto::encode_get_claims(&[[0x07; 32], own_hash]).unwrap();
    let (op, resp) = timeout(TEST_TIMEOUT, client.request(opcode::GET_CLAIMS, &payload))
        .await
        .expect("timeout")
        .expect("reply");
    assert_eq!(op, opcode::CLAIMS_RESP);
    let records = crate::proto::decode_claims_resp(&resp).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].record_hash(), own_hash);
    node.handle.shutdown().await;
}

#[tokio::test]
async fn get_claims_rejects_batches_beyond_the_cap() {
    let node = spawn_node("sync-cap", 23, 32).await;
    let mut client = connect(&node).await;
    // Hand-built payload: 256 hashes fits the frame but exceeds the batch
    // cap; the encoder guard would reject it locally, so the server must.
    let mut payload = (frame::MAX_CLAIM_BATCH as u32 + 1).to_le_bytes().to_vec();
    payload.extend_from_slice(&[0u8; 256 * 32]);
    let (op, resp) = timeout(TEST_TIMEOUT, client.request(opcode::GET_CLAIMS, &payload))
        .await
        .expect("timeout")
        .expect("reply");
    assert_eq!(op, opcode::ERROR);
    let (code, _) = crate::proto::decode_error(&resp).unwrap();
    assert_eq!(code, frame::error_code::MALFORMED);
    node.handle.shutdown().await;
}

#[tokio::test]
async fn unsolicited_tips_response_keeps_the_session_alive() {
    let node = spawn_node("sync-push", 24, 32).await;
    let mut client = connect(&node).await;

    // A freshly minted tip is pushed unsolicited (§6.6): no reply, no error.
    let chain = insert_claim_chain(&node, 1).await;
    timeout(TEST_TIMEOUT, gossip::push_tip(&mut client, chain[0]))
        .await
        .expect("timeout")
        .expect("push");

    // The session still serves requests afterwards.
    let describe = timeout(TEST_TIMEOUT, client.describe())
        .await
        .expect("timeout")
        .expect("describe");
    assert!(describe.contains(&format!("\"block\":[{},{}]", node.block.x, node.block.y)));

    // A malformed TIPS_RESP is a semantic error, not a silent pass.
    timeout(TEST_TIMEOUT, client.send(opcode::TIPS_RESP, &[0xFF, 0x00]))
        .await
        .expect("timeout")
        .expect("send");
    let (op, payload) = timeout(TEST_TIMEOUT, client.recv())
        .await
        .expect("timeout")
        .expect("reply");
    assert_eq!(op, opcode::ERROR);
    let (code, _) = crate::proto::decode_error(&payload).unwrap();
    assert_eq!(code, frame::error_code::MALFORMED);
    node.handle.shutdown().await;
}

/// A scripted peer: consumes one request, then answers with the frames of
/// the next round. Used to exercise sync_dag against misbehaving peers.
async fn scripted_peer(rounds: Vec<Vec<(u8, Vec<u8>)>>) -> (std::net::SocketAddr, SigningKey) {
    let server_key = key(80);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sk = server_key.clone();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        crate::banner::write_banner(&mut sock).await.unwrap();
        let mut session = crate::noise::NoiseSession::handshake_responder(&mut sock, &sk)
            .await
            .unwrap();
        for round in rounds {
            if session.recv_frame(&mut sock).await.is_err() {
                return;
            }
            for (op, payload) in round {
                if session.send_frame(&mut sock, op, &payload).await.is_err() {
                    return;
                }
            }
        }
    });
    (addr, server_key)
}

#[tokio::test]
async fn sync_reports_unresolvable_parents() {
    // A peer serving a valid record whose parent it does not have: the
    // puller requests the parent, gets nothing, and reports one
    // unresolved record (§6.6 recursive parent fetch).
    let orphan = {
        let orphan_key = key(80);
        let mut record = ClaimRecord {
            parent_a: [0x07; 32],
            parent_b: ZERO_HASH,
            block: uws_core::claim::derive_block(&orphan_key.verifying_key().to_bytes()),
            public_key: orphan_key.verifying_key().to_bytes(),
            pow_nonce: 1,
            previous: None,
            next: None,
            mirror_id: None,
            signature: [0; 64],
        };
        record.sign(&orphan_key);
        record
    };
    let tip = orphan.record_hash();
    let rounds = vec![
        vec![(
            opcode::TIPS_RESP,
            crate::proto::encode_tips_resp(&[tip]).unwrap(),
        )],
        vec![(
            opcode::CLAIMS_RESP,
            crate::proto::encode_claims_resp(std::slice::from_ref(&orphan)).unwrap(),
        )],
        vec![(
            opcode::CLAIMS_RESP,
            crate::proto::encode_claims_resp(&[]).unwrap(),
        )],
    ];
    let (addr, _peer_key) = scripted_peer(rounds).await;
    let mut client = timeout(TEST_TIMEOUT, Client::connect_unverified(addr, &key(81)))
        .await
        .expect("timeout")
        .expect("connect");
    let puller = tokio::sync::Mutex::new(Inventory::new());
    let outcome = timeout(TEST_TIMEOUT, gossip::sync_dag(&mut client, &puller))
        .await
        .expect("timeout")
        .expect("sync");
    assert_eq!(outcome.tips, 1);
    assert_eq!(outcome.fetched, 1);
    assert_eq!(outcome.inserted, 0);
    assert_eq!(outcome.rejected, 0);
    assert_eq!(outcome.unresolved, 1, "{outcome:?}");
    assert_eq!(puller.lock().await.len(), 0);
}

#[tokio::test]
async fn sync_rejects_forged_records() {
    // A peer pushing a record that does not verify: dropped and counted,
    // never inserted (§6.6: hostile peers cannot forge claims).
    let mut forged = ClaimRecord {
        parent_a: ZERO_HASH,
        parent_b: ZERO_HASH,
        block: uws_core::claim::derive_block(&key(80).verifying_key().to_bytes()),
        public_key: key(80).verifying_key().to_bytes(),
        pow_nonce: 1,
        previous: None,
        next: None,
        mirror_id: None,
        signature: [0; 64],
    };
    // Signed by the WRONG key.
    forged.sign(&key(82));
    let tip = forged.record_hash();
    let rounds = vec![
        vec![(
            opcode::TIPS_RESP,
            crate::proto::encode_tips_resp(&[tip]).unwrap(),
        )],
        vec![(
            opcode::CLAIMS_RESP,
            crate::proto::encode_claims_resp(&[forged]).unwrap(),
        )],
    ];
    let (addr, _) = scripted_peer(rounds).await;
    let mut client = timeout(TEST_TIMEOUT, Client::connect_unverified(addr, &key(81)))
        .await
        .expect("timeout")
        .expect("connect");
    let puller = tokio::sync::Mutex::new(Inventory::new());
    let outcome = timeout(TEST_TIMEOUT, gossip::sync_dag(&mut client, &puller))
        .await
        .expect("timeout")
        .expect("sync");
    assert_eq!(outcome.rejected, 1, "{outcome:?}");
    assert_eq!(outcome.inserted, 0);
    assert_eq!(outcome.unresolved, 0);
    assert_eq!(puller.lock().await.len(), 0);
}

#[tokio::test]
async fn sync_surfaces_error_replies() {
    // A peer answering GET_TIPS with ERROR: surfaced as NetError::Server.
    let rounds = vec![vec![(
        opcode::ERROR,
        crate::proto::encode_error(frame::error_code::INTERNAL, "no dag here"),
    )]];
    let (addr, _) = scripted_peer(rounds).await;
    let mut client = timeout(TEST_TIMEOUT, Client::connect_unverified(addr, &key(81)))
        .await
        .expect("timeout")
        .expect("connect");
    let puller = tokio::sync::Mutex::new(Inventory::new());
    let err = timeout(TEST_TIMEOUT, gossip::sync_dag(&mut client, &puller))
        .await
        .expect("timeout")
        .expect_err("error reply");
    assert!(
        matches!(err, NetError::Server { code, .. } if code == frame::error_code::INTERNAL),
        "{err:?}"
    );
}

#[tokio::test]
async fn gossip_cycle_skips_dead_peers() {
    // One dead peer and one live one: the cycle skips the dead address and
    // still syncs from the live node.
    let node = spawn_node("cycle-live", 25, 32).await;
    let dead: std::net::SocketAddr = "127.0.0.1:9".parse().unwrap();
    let endpoints = Arc::new(tokio::sync::Mutex::new(EndpointCache::default()));
    let inventory = Arc::new(tokio::sync::Mutex::new(Inventory::new()));
    let (outcome, applied) = timeout(
        TEST_TIMEOUT,
        gossip::gossip_cycle(&[dead, node.handle.addr], &key(83), &inventory, &endpoints),
    )
    .await
    .expect("timeout");
    // The live node's own claim synced; its endpoint record was pulled.
    assert_eq!(outcome.inserted, 1, "{outcome:?}");
    assert_eq!(outcome.failed, 1, "{outcome:?}");
    assert_eq!(applied, 1);
    let live_block = uws_core::claim::derive_block(&key(25).verifying_key().to_bytes());
    let blocks = inventory.lock().await.known_blocks();
    assert_eq!(blocks, vec![live_block]);
    let record = endpoints.lock().await.get(live_block).expect("record");
    assert_eq!(record.addr(), node.handle.addr.to_string());
    node.handle.shutdown().await;
}

#[tokio::test]
async fn frame_budget_sends_rate_limited_and_closes() {
    // A tiny budget: after 3 frames the session is cut off with
    // ERROR RATE_LIMITED (§6.7).
    let server_key = key(70);
    let store =
        Arc::new(BlockStore::open_with_max_den(TestDir::new("rate-limit").path(), 32).unwrap());
    let inventory = Arc::new(Mutex::new(Inventory::new()));
    let endpoints = Arc::new(Mutex::new(EndpointCache::default()));
    let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let handle = start_server(
        store,
        inventory,
        endpoints,
        ServerOptions {
            block: b(0, 0),
            signing_key: server_key.clone(),
            listen,
            frame_budget: 3,
            ..ServerOptions::defaults()
        },
    )
    .await
    .unwrap();
    let own = key(71);
    let mut client = timeout(
        TEST_TIMEOUT,
        Client::connect(handle.addr, &server_key.verifying_key(), &own),
    )
    .await
    .expect("timeout")
    .expect("connect");
    // Burn the budget, then hit the wall.
    for _ in 0..3 {
        let describe = client.describe().await.expect("within budget");
        assert!(describe.contains("\"spec\""));
    }
    let err = client.describe().await.expect_err("budget exhausted");
    assert!(
        matches!(&err, NetError::Server { code, .. } if *code == frame::error_code::RATE_LIMITED),
        "{err:?}"
    );
    // The session is closed afterwards: further requests see EOF.
    assert!(client.request(opcode::DESCRIBE, &[]).await.is_err());
    handle.shutdown().await;
}

#[tokio::test]
async fn connection_cap_refuses_excess_sessions() {
    let server_key = key(72);
    let store =
        Arc::new(BlockStore::open_with_max_den(TestDir::new("conn-cap").path(), 32).unwrap());
    let inventory = Arc::new(Mutex::new(Inventory::new()));
    let endpoints = Arc::new(Mutex::new(EndpointCache::default()));
    let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let handle = start_server(
        store,
        inventory,
        endpoints,
        ServerOptions {
            block: b(0, 0),
            signing_key: server_key.clone(),
            listen,
            max_connections: 1,
            ..ServerOptions::defaults()
        },
    )
    .await
    .unwrap();

    let own = key(73);
    // First session takes the only permit.
    let mut first = timeout(
        TEST_TIMEOUT,
        Client::connect(handle.addr, &server_key.verifying_key(), &own),
    )
    .await
    .expect("timeout")
    .expect("connect");
    assert!(first.describe().await.is_ok());

    // The second connection is accepted then refused: the banner never
    // arrives and the stream closes.
    let mut raw = TcpStream::connect(handle.addr).await.unwrap();
    use tokio::io::AsyncReadExt;
    let mut byte = [0u8; 1];
    let n = raw.read(&mut byte).await.unwrap();
    assert_eq!(n, 0, "connection beyond the cap must close immediately");

    drop(first);
    handle.shutdown().await;
}

#[tokio::test]
async fn sync_rejects_unrequested_records() {
    // A peer that pushes a record we never asked for: dropped and counted
    // (§6.6 puller hardening), never inserted.
    let mut unrequested = ClaimRecord {
        parent_a: ZERO_HASH,
        parent_b: ZERO_HASH,
        block: uws_core::claim::derive_block(&key(80).verifying_key().to_bytes()),
        public_key: key(80).verifying_key().to_bytes(),
        pow_nonce: 1,
        previous: None,
        next: None,
        mirror_id: None,
        signature: [0; 64],
    };
    unrequested.sign(&key(80));
    let tip = [0x11; 32]; // a hash we DO request
    let rounds = vec![
        vec![(
            opcode::TIPS_RESP,
            crate::proto::encode_tips_resp(&[tip]).unwrap(),
        )],
        vec![(
            opcode::CLAIMS_RESP,
            crate::proto::encode_claims_resp(&[unrequested]).unwrap(),
        )],
        vec![(
            opcode::CLAIMS_RESP,
            crate::proto::encode_claims_resp(&[]).unwrap(),
        )],
    ];
    let (addr, _) = scripted_peer(rounds).await;
    let mut client = timeout(TEST_TIMEOUT, Client::connect_unverified(addr, &key(74)))
        .await
        .expect("timeout")
        .expect("connect");
    let puller = tokio::sync::Mutex::new(Inventory::new());
    let outcome = timeout(TEST_TIMEOUT, gossip::sync_dag(&mut client, &puller))
        .await
        .expect("timeout")
        .expect("sync");
    assert_eq!(outcome.rejected, 1, "{outcome:?}");
    assert_eq!(outcome.inserted, 0);
    assert_eq!(outcome.fetched, 0);
    assert_eq!(puller.lock().await.len(), 0);
}

#[tokio::test]
async fn sync_caps_total_ingested_records() {
    // A hostile peer feeding an endless fabricated chain: the puller
    // stops at MAX_SYNC_RECORDS and reports `capped` (§6.6). Each round
    // advances the chain by one record and pushes 254 unrequested
    // fillers; both count against the cap.
    let rounds_needed = gossip::MAX_SYNC_RECORDS / 255 + 4;

    // An endless chain: record_k.parent = hash(record_{k+1}), never
    // resolving, so the puller keeps requesting the next link.
    let mut chain: Vec<ClaimRecord> = Vec::with_capacity(rounds_needed + 1);
    for i in 0..=rounds_needed {
        let key_i = SigningKey::from_bytes(&[200 + (i % 55) as u8; 32]);
        let block = uws_core::claim::derive_block(&key_i.verifying_key().to_bytes());
        let parent = if i == rounds_needed {
            [0xEE; 32] // fabricated: never available
        } else {
            // Filled in reverse below.
            [0; 32]
        };
        let mut record = ClaimRecord {
            parent_a: parent,
            parent_b: ZERO_HASH,
            block,
            public_key: key_i.verifying_key().to_bytes(),
            pow_nonce: 1,
            previous: None,
            next: None,
            mirror_id: None,
            signature: [0; 64],
        };
        record.sign(&key_i);
        chain.push(record);
    }
    // Link the chain from the deepest link upwards: re-signing changes a
    // record's hash, so each parent reference must be computed against the
    // already-final next link.
    for k in (0..rounds_needed).rev() {
        let next_hash = chain[k + 1].record_hash();
        let key_k = SigningKey::from_bytes(&[200 + (k % 55) as u8; 32]);
        let mut record = chain[k].clone();
        record.parent_a = next_hash;
        record.sign(&key_k);
        chain[k] = record;
    }
    let tip = chain[0].record_hash();

    // One unrequested filler record, cloned 254 times per round.
    let mut filler = ClaimRecord {
        parent_a: ZERO_HASH,
        parent_b: ZERO_HASH,
        block: uws_core::claim::derive_block(&key(79).verifying_key().to_bytes()),
        public_key: key(79).verifying_key().to_bytes(),
        pow_nonce: 1,
        previous: None,
        next: None,
        mirror_id: None,
        signature: [0; 64],
    };
    filler.sign(&key(79));

    let mut rounds: Vec<Vec<(u8, Vec<u8>)>> = vec![vec![(
        opcode::TIPS_RESP,
        crate::proto::encode_tips_resp(&[tip]).unwrap(),
    )]];
    for link in &chain[..rounds_needed] {
        let mut batch = vec![link.clone()];
        batch.extend(std::iter::repeat_n(filler.clone(), 254));
        rounds.push(vec![(
            opcode::CLAIMS_RESP,
            crate::proto::encode_claims_resp(&batch).unwrap(),
        )]);
    }
    let (addr, _) = scripted_peer(rounds).await;
    let mut client = timeout(TEST_TIMEOUT, Client::connect_unverified(addr, &key(76)))
        .await
        .expect("timeout")
        .expect("connect");
    let puller = tokio::sync::Mutex::new(Inventory::new());
    let outcome = timeout(TEST_TIMEOUT * 4, gossip::sync_dag(&mut client, &puller))
        .await
        .expect("timeout")
        .expect("sync");
    assert!(outcome.capped, "{outcome:?}");
    assert!(
        outcome.fetched + outcome.rejected >= gossip::MAX_SYNC_RECORDS,
        "{outcome:?}"
    );
}

#[tokio::test]
async fn gossip_cycle_times_out_stalled_peers() {
    // A scripted peer that accepts and handshakes but never answers
    // GET_TIPS: a short timeout skips it without hanging the cycle.
    let stalled_key = key(77);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sk = stalled_key.clone();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        crate::banner::write_banner(&mut sock).await.unwrap();
        let _session = crate::noise::NoiseSession::handshake_responder(&mut sock, &sk)
            .await
            .unwrap();
        // Stall: never reply to GET_TIPS.
        std::future::pending::<()>().await;
    });
    let inventory = Arc::new(Mutex::new(Inventory::new()));
    let endpoints = Arc::new(Mutex::new(EndpointCache::default()));
    let (outcome, applied) = timeout(
        TEST_TIMEOUT,
        gossip::gossip_cycle_with_timeout(
            &[addr],
            &key(78),
            &inventory,
            &endpoints,
            Duration::from_millis(200),
        ),
    )
    .await
    .expect("timeout");
    assert_eq!(outcome.tips, 0);
    assert_eq!(outcome.fetched, 0);
    assert_eq!(outcome.inserted, 0);
    assert_eq!(outcome.failed, 1, "the stalled peer must be counted");
    assert_eq!(applied, 0);
}
