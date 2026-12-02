#![forbid(unsafe_code)]

//! The `uws-node` CLI: wires the storage engine and the wire server into a
//! running block node, with a persistent Ed25519 identity and graceful
//! shutdown.

use ed25519_dalek::SigningKey;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use uws_core::claim::{derive_block, ClaimRecord};
use uws_core::coords::BlockId;
use uws_core::dag::Inventory;
use uws_core::ema::ALPHA_PPM_LIMIT;
use uws_net::endpoint::EndpointCache;
use uws_net::logging::LogLevel;
use uws_net::server::{start_server, ServerHandle, ServerOptions};
use uws_storage::{BlockStore, RollupTask, DEFAULT_ROLLUP_INTERVAL};

pub mod claims;
pub use claims::ClaimsFile;

/// Default bind address when `--listen` is not given.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:9000";

/// Default EMA weight (RFC-0001 §7.1): `alpha = 0.5`, in parts-per-million.
pub const DEFAULT_EMA_ALPHA_PPM: u64 = 500_000;

/// Parse an exact decimal `alpha` in `[0, 1]` (§7.1) into parts-per-
/// million — pure integer arithmetic, never a float. At most six
/// fractional digits; trailing digits beyond six are rejected rather
/// than silently rounded.
pub fn parse_alpha_ppm(value: &str) -> Option<u64> {
    let (whole, frac) = match value.split_once('.') {
        Some((w, f)) => (w, f),
        None => (value, ""),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if frac.len() > 6 {
        return None;
    }
    let whole: u64 = whole.parse().ok()?;
    let mut frac_digits = frac.to_string();
    while frac_digits.len() < 6 {
        frac_digits.push('0');
    }
    let frac: u64 = if frac_digits.is_empty() {
        0
    } else {
        frac_digits.parse().ok()?
    };
    let ppm = whole * 1_000_000 + frac;
    (ppm <= ALPHA_PPM_LIMIT).then_some(ppm)
}

/// Upper bound on `--min-claim-pow` (RFC-0001 §4.5): difficulty is the
/// leading zero bits of the claim's PoW hash, and a 64-bit nonce space
/// cannot reliably grind above 64 bits. The grind is one-time, so mint
/// at the highest difficulty you will ever need.
pub const MAX_CLAIM_POW: u32 = 64;

/// How often the node runs its gossip cycle (§6.6).
pub const DEFAULT_SYNC_INTERVAL: Duration = Duration::from_secs(60);

pub const USAGE: &str = "uws-node: serve one UWS block

--data-dir <path>   node data directory, created if missing [required]
--listen <addr>     bind address [default: 127.0.0.1:9000]
--announce-addr <host:port>
                    route published in the node's Endpoint Record (§5.1).
                    Unset, the record announces the bound socket
                    address — a wildcard bind announces 0.0.0.0:port,
                    useless as a route, so set this when binding an
                    any-interface address (a hostname is fine; at
                    most 255 bytes)
--mirror-id <hex>   32-byte mirror group identifier [optional; recorded
                    into the claim at first mint; changing it re-issues
                    the claim at seq + 1 (§4.2 supersession)]
--ema-alpha <x>     uniform EMA weight alpha in [0, 1] (§7.1), a
                    decimal with at most six fractional digits:
                    1 = every update replaces the weight entirely,
                    0.5 = blend half the gap (default), 0 = read-only
--log-level <level> runtime log verbosity: INFO logs connections and
                    every received/sent opcode frame; ERROR logs
                    failures only [default: error]
--min-claim-pow <bits>
                    minimum claim difficulty in leading zero bits of the
                    claim's PoW hash (§4.5): fresh claims are minted
                    (ground) at this difficulty, and records below it
                    are rejected from gossip/sync. 0..=64 [default: 0]
--durability <mode> WAL durability: durable (fsync per batch, default) or
                    relaxed (fsync at rollups; receipts may be lost on
                    power failure)
--peer <addr>       peer to sync the DAG and endpoint records with
                    (repeatable; the first cycle runs at startup)";

/// WAL durability mode (RFC-0001 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Durability {
    /// fsync the WAL before acknowledging each NUDGE_BATCH (default).
    Durable,
    /// Defer WAL syncs to rollups; receipts may be lost on power failure
    /// (process crashes remain safe).
    Relaxed,
}

impl Durability {
    pub fn is_durable(&self) -> bool {
        matches!(self, Durability::Durable)
    }
}

/// Parsed command-line flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub data_dir: PathBuf,
    pub listen: SocketAddr,
    /// Route published in the node's Endpoint Record (§5.1). `None`
    /// announces the bound socket address.
    pub announce_addr: Option<String>,
    pub mirror_id: Option<[u8; 32]>,
    pub ema_alpha_ppm: u64,
    /// Minimum claim difficulty (§4.5): fresh claims are minted at this
    /// difficulty and lower-difficulty records are rejected on ingest.
    pub min_claim_pow: u32,
    /// Runtime log level: `error` (default) or `info` (connections and
    /// opcode frames per session).
    pub log_level: LogLevel,
    pub durability: Durability,
    pub peers: Vec<SocketAddr>,
}

fn next_value<'a>(
    args: &mut impl Iterator<Item = &'a String>,
    flag: &str,
) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{flag} requires a value"))
        .cloned()
}

/// Parse the CLI flags (no external arg-parsing crate; the set is fixed).
pub fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut data_dir = None;
    let mut listen: SocketAddr = DEFAULT_LISTEN
        .parse()
        .expect("default listen address is valid");
    let mut announce_addr: Option<String> = None;
    let mut mirror_id = None;
    let mut ema_alpha_ppm = DEFAULT_EMA_ALPHA_PPM;
    let mut min_claim_pow = 0u32;
    let mut log_level = LogLevel::default();
    let mut durability = Durability::Durable;
    let mut peers = Vec::new();

    let mut args = argv.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => data_dir = Some(PathBuf::from(next_value(&mut args, arg)?)),
            "--listen" => {
                listen = next_value(&mut args, arg)?
                    .parse()
                    .map_err(|_| format!("{arg}: not a socket address"))?
            }
            "--announce-addr" => {
                let value = next_value(&mut args, arg)?;
                if value.is_empty() {
                    return Err(format!("{arg}: must be a non-empty host:port route"));
                }
                if value.len() > uws_net::frame::MAX_ADDR_LEN {
                    return Err(format!(
                        "{arg}: {} bytes exceeds the {}-byte addr cap (§5.1)",
                        value.len(),
                        uws_net::frame::MAX_ADDR_LEN
                    ));
                }
                if !value.contains(':') {
                    return Err(format!(
                        "{arg}: must be a host:port route (e.g. node.example.net:9000)"
                    ));
                }
                announce_addr = Some(value);
            }
            "--mirror-id" => {
                let hex = next_value(&mut args, arg)?;
                let bytes = from_hex(&hex).ok_or_else(|| format!("{arg}: not valid hex"))?;
                mirror_id = Some(
                    bytes
                        .try_into()
                        .map_err(|_| format!("{arg}: must be exactly 32 bytes of hex"))?,
                );
            }
            "--ema-alpha" => {
                let value = next_value(&mut args, arg)?;
                ema_alpha_ppm = parse_alpha_ppm(&value).ok_or_else(|| {
                    format!(
                        "{arg}: {value:?} is not an alpha in [0, 1] with at most six \
                             fractional digits (§7.1; 0 = read-only)"
                    )
                })?;
            }
            "--min-claim-pow" => {
                let value = next_value(&mut args, arg)?;
                min_claim_pow = value.parse().map_err(|_| format!("{arg}: not a uint"))?;
                if min_claim_pow > MAX_CLAIM_POW {
                    return Err(format!(
                        "{arg}: {min_claim_pow} exceeds the {MAX_CLAIM_POW}-bit ceiling — \
                         a 64-bit nonce space cannot reliably grind above it (§4.5)"
                    ));
                }
            }
            "--durability" => {
                durability = match next_value(&mut args, arg)?.as_str() {
                    "durable" => Durability::Durable,
                    "relaxed" => Durability::Relaxed,
                    other => {
                        return Err(format!("{arg}: unknown mode {other:?} (durable|relaxed)"))
                    }
                };
            }
            "--log-level" => {
                let value = next_value(&mut args, arg)?;
                log_level = LogLevel::parse(&value)
                    .ok_or_else(|| format!("{arg}: unknown level {value:?} (error|info)"))?;
            }
            "--peer" => peers.push(
                next_value(&mut args, arg)?
                    .parse()
                    .map_err(|_| format!("{arg}: not a socket address"))?,
            ),
            other => return Err(format!("unknown flag: {other}")),
        }
    }

    Ok(Args {
        data_dir: data_dir.ok_or("--data-dir is required")?,
        listen,
        announce_addr,
        mirror_id,
        ema_alpha_ppm,
        min_claim_pow,
        log_level,
        durability,
        peers,
    })
}

/// Load the node's Ed25519 identity from `<data-dir>/identity.key`,
/// creating a fresh random seed on first run.
///
/// Hygiene: the seed file is created owner-only and fsynced (with its
/// parent directory) so a crash cannot silently re-key the node, and a
/// pre-existing file with loose permissions is tightened on load.
pub fn load_or_create_identity(data_dir: &Path) -> Result<SigningKey, String> {
    let path = data_dir.join("identity.key");
    if path.exists() {
        let seed = std::fs::read(&path).map_err(|e| format!("reading {path:?}: {e}"))?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| format!("{path:?} must contain exactly 32 bytes"))?;
        tighten_identity_permissions(&path)?;
        Ok(SigningKey::from_bytes(&seed))
    } else {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|e| format!("entropy source: {e}"))?;
        let mut file =
            std::fs::File::create(&path).map_err(|e| format!("writing {path:?}: {e}"))?;
        file.write_all(&seed)
            .map_err(|e| format!("writing {path:?}: {e}"))?;
        tighten_identity_permissions(&path)?;
        file.sync_all()
            .map_err(|e| format!("syncing {path:?}: {e}"))?;
        #[cfg(unix)]
        std::fs::File::open(data_dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| format!("syncing {data_dir:?}: {e}"))?;
        Ok(SigningKey::from_bytes(&seed))
    }
}

/// Restrict the identity file to the owner (0600): the seed is the
/// node's identity — anyone who reads it owns the block.
#[cfg(unix)]
fn tighten_identity_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)
        .map_err(|e| format!("reading {path:?}: {e}"))?
        .permissions()
        .mode();
    if mode & 0o777 != 0o600 {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("tightening {path:?}: {e}"))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn tighten_identity_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Durable copy of the last-issued Endpoint Record timestamp (§5.1).
const ENDPOINT_TS_FILE: &str = "endpoint.ts";

/// The endpoint-record timestamp to announce next (§5.1 timestamp
/// discipline): `max(now, last + 1)`, never regressing — so a restart
/// within the same second cannot leave resolvers pinned to the stale
/// route by the strictly-higher rule (§5.2 rule 2).
fn next_endpoint_timestamp(data_dir: &Path) -> Result<i64, String> {
    let last = std::fs::read_to_string(data_dir.join(ENDPOINT_TS_FILE))
        .ok()
        .and_then(|s| s.trim().parse::<i64>().ok());
    let now = uws_net::server::unix_now();
    Ok(match last {
        Some(last) => now.max(last.saturating_add(1)),
        None => now,
    })
}

/// Persist the issued timestamp durably, before the record announcing it
/// goes out: if the node dies here, the timestamp may simply over-shoot
/// by one second, which is harmless.
fn persist_endpoint_timestamp(data_dir: &Path, timestamp: i64) -> Result<(), String> {
    let path = data_dir.join(ENDPOINT_TS_FILE);
    let mut file = std::fs::File::create(&path).map_err(|e| format!("writing {path:?}: {e}"))?;
    file.write_all(timestamp.to_string().as_bytes())
        .map_err(|e| format!("writing {path:?}: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("syncing {path:?}: {e}"))?;
    #[cfg(unix)]
    std::fs::File::open(data_dir)
        .and_then(|dir| dir.sync_all())
        .map_err(|e| format!("syncing {data_dir:?}: {e}"))?;
    Ok(())
}

/// Lowercase hex encoding.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Lowercase hex decoding.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if s.len().is_multiple_of(2) {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
            .collect()
    } else {
        None
    }
}

/// The periodic gossip cycle task (§6.6): sync the DAG with every
/// configured peer, then pull endpoint records for all known blocks.
/// Runs immediately at startup, then once per interval.
pub struct GossipTask {
    shutdown: Option<tokio::sync::watch::Sender<bool>>,
    join: tokio::task::JoinHandle<()>,
}

impl GossipTask {
    pub fn start(
        peers: Vec<SocketAddr>,
        own_key: SigningKey,
        inventory: Arc<Mutex<Inventory>>,
        endpoints: Arc<Mutex<EndpointCache>>,
        claims: Arc<std::sync::Mutex<ClaimsFile>>,
        interval: Duration,
    ) -> Self {
        let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let join = tokio::spawn(async move {
            let mut tick = tokio::time::interval(interval);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tick.tick() => {
                        let (outcome, applied) = uws_net::gossip::gossip_cycle(
                            &peers, &own_key, &inventory, &endpoints,
                        )
                        .await;
                        // Observability: a quiet cycle prints nothing;
                        // progress, caps, and peer failures are logged.
                        if outcome.inserted > 0
                            || outcome.failed > 0
                            || applied > 0
                            || outcome.capped
                        {
                            eprintln!(
                                "uws gossip: peers={} hashes={} fetched={} inserted={} \
                                 rejected={} capped={} failed={} endpoints={}",
                                peers.len(),
                                outcome.hashes,
                                outcome.fetched,
                                outcome.inserted,
                                outcome.rejected,
                                outcome.capped,
                                outcome.failed,
                                applied
                            );
                        }
                        // Persist every claim learned this cycle so the DAG
                        // survives restarts. The std Mutex guard is never
                        // held across an await (inventory locks first).
                        let inv = inventory.lock().await;
                        if let Ok(mut claims) = claims.lock() {
                            claims.append_new_from(&inv);
                        }
                    }
                }
            }
        });
        GossipTask {
            shutdown: Some(shutdown),
            join,
        }
    }

    pub async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
        // Await by reference: the JoinHandle cannot move out of a type
        // that implements Drop.
        let _ = (&mut self.join).await;
    }
}

impl Drop for GossipTask {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(true);
        }
    }
}

/// A fully started node: server, store, and background tasks.
pub struct RunningNode {
    pub handle: ServerHandle,
    pub store: Arc<BlockStore>,
    pub inventory: Arc<Mutex<Inventory>>,
    pub endpoints: Arc<Mutex<EndpointCache>>,
    pub signing_key: SigningKey,
    pub block: BlockId,
    rollup: RollupTask,
    gossip: Option<GossipTask>,
}

impl RunningNode {
    /// Graceful shutdown: stop the gossip and rollup loops, then the server.
    pub async fn shutdown(self) {
        if let Some(gossip) = self.gossip {
            gossip.stop().await;
        }
        self.rollup.stop();
        self.handle.shutdown().await;
    }
}

/// Start a node: open the store, load the identity and persisted DAG,
/// (re)mint the block claim, announce the endpoint record, and bind.
pub async fn start(args: &Args) -> Result<RunningNode, String> {
    std::fs::create_dir_all(&args.data_dir).map_err(|e| format!("data dir: {e}"))?;
    let signing_key = load_or_create_identity(&args.data_dir)?;

    // Self-certifying Block ID (§3.3): derived from the identity, never
    // chosen. The same identity always lands on the same block.
    let block = derive_block(&signing_key.verifying_key().to_bytes());

    let store = Arc::new(
        BlockStore::open_with_alpha(&args.data_dir, args.ema_alpha_ppm)
            .map_err(|e| format!("opening the block store: {e}"))?,
    );

    // Reload the persisted DAG, then (re)mint our own claim.
    let (mut claims_file, loaded_claims) = ClaimsFile::open(&args.data_dir)?;
    let public_key = signing_key.verifying_key().to_bytes();

    // §4.2/§4.5: the guard judges the record that supersession makes
    // authoritative — the highest-`seq` claim of this key. The node
    // deliberately refuses to start rather than silently re-issuing
    // under a stricter policy; repair is an explicit operator decision
    // (lower the threshold back, or start fresh with a new identity).
    if let Some(own) = loaded_claims
        .iter()
        .filter(|record| record.public_key == public_key)
        .max_by_key(|record| record.seq)
    {
        let have = own.pow_difficulty();
        if have < args.min_claim_pow {
            return Err(format!(
                "persisted claim has a proof of work of {have} bits but --min-claim-pow is {}; \
                 this node will not silently re-issue under a stricter policy (RFC-0001 §4.5): \
                 lower --min-claim-pow to at most {have}, or start a fresh data directory \
                 (a new identity claims a different block)",
                args.min_claim_pow
            ));
        }
    }

    let mut inventory = Inventory::with_min_pow(args.min_claim_pow);
    inventory.ingest(loaded_claims);

    // §4.2: the same key always derives the same block. On first run we
    // mint at seq 0; on later runs we reuse the authoritative record —
    // UNLESS the CLI metadata changed, in which case the claim is
    // re-issued at seq + 1, the legitimate metadata-update path (§4.2,
    // §4.3). Each record must still meet the configured difficulty on
    // its own (§4.5), and restarts without a metadata change never
    // re-mint.
    let mint = |seq: u64, mirror_id: Option<[u8; 32]>| -> Result<ClaimRecord, String> {
        let mut claim = ClaimRecord {
            seq,
            block,
            public_key,
            pow_nonce: 0,
            previous: None,
            next: None,
            mirror_id,
            signature: [0; 64],
        };
        claim
            .mine_pow(&signing_key, args.min_claim_pow)
            .map_err(|e| format!("grinding the block claim: {e}"))?;
        Ok(claim)
    };
    match inventory
        .record_from(&public_key)
        .map(|auth| (auth.seq, auth.mirror_id))
    {
        None => {
            // First run for this identity: mint the claim at the
            // configured difficulty (§4.5) and persist it.
            let claim = mint(0, args.mirror_id)?;
            inventory
                .insert(claim.clone())
                .map_err(|e| format!("inserting the block claim: {e}"))?;
            claims_file.append(&claim);
        }
        Some((auth_seq, auth_mirror)) if auth_mirror != args.mirror_id => {
            // The mirror hint changed: re-issue at seq + 1 (§4.2); the
            // superseded record remains in the set (§4).
            let seq = auth_seq
                .checked_add(1)
                .ok_or("claim sequence exhausted (u64)")?;
            let claim = mint(seq, args.mirror_id)?;
            inventory
                .insert(claim.clone())
                .map_err(|e| format!("inserting the re-issued claim: {e}"))?;
            claims_file.append(&claim);
        }
        Some(_) => {
            // The persisted claim is reused unchanged.
        }
    }

    let inventory = Arc::new(Mutex::new(inventory));
    let endpoints = Arc::new(Mutex::new(EndpointCache::default()));
    // §5.1 timestamp discipline: persist BEFORE the record announcing
    // the timestamp goes out, so a crash cannot regress it.
    let endpoint_timestamp = next_endpoint_timestamp(&args.data_dir)?;
    persist_endpoint_timestamp(&args.data_dir, endpoint_timestamp)?;
    let handle = start_server(
        Arc::clone(&store),
        Arc::clone(&inventory),
        Arc::clone(&endpoints),
        ServerOptions {
            block,
            signing_key: signing_key.clone(),
            listen: args.listen,
            announce_address: args.announce_addr.clone(),
            log_level: args.log_level,
            endpoint_timestamp,
            sync_wal: args.durability.is_durable(),
            ..ServerOptions::defaults()
        },
    )
    .await
    .map_err(|e| format!("binding {}: {e}", args.listen))?;

    let rollup = RollupTask::start(Arc::clone(&store), DEFAULT_ROLLUP_INTERVAL);
    let gossip = (!args.peers.is_empty()).then(|| {
        GossipTask::start(
            args.peers.clone(),
            signing_key.clone(),
            Arc::clone(&inventory),
            Arc::clone(&endpoints),
            Arc::new(std::sync::Mutex::new(claims_file)),
            DEFAULT_SYNC_INTERVAL,
        )
    });
    Ok(RunningNode {
        handle,
        store,
        inventory,
        endpoints,
        signing_key,
        block,
        rollup,
        gossip,
    })
}

/// Full node lifecycle for the binary: start, print the identity and
/// address, then run until Ctrl-C.
pub async fn run(args: Args) -> Result<(), String> {
    let node = start(&args).await?;
    println!(
        "identity {}",
        to_hex(&node.signing_key.verifying_key().to_bytes())
    );
    println!("block {} {}", node.block.x, node.block.y);
    println!("listening {}", node.handle.addr);
    let _ = std::io::Write::flush(&mut std::io::stdout());

    let _ = tokio::signal::ctrl_c().await;
    println!("shutting down");
    node.shutdown().await;
    println!("stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("uws-node-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            TestDir(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn argv(rest: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = rest.iter().map(|s| s.to_string()).collect();
        v.insert(0, "--data-dir".into());
        v.insert(1, "/tmp/uws-node-test-data".into());
        v
    }

    #[test]
    fn args_parse_with_defaults() {
        let args = parse_args(&argv(&[])).unwrap();
        assert_eq!(args.data_dir, PathBuf::from("/tmp/uws-node-test-data"));
        assert_eq!(args.listen, DEFAULT_LISTEN.parse::<SocketAddr>().unwrap());
        assert_eq!(args.announce_addr, None);
        assert_eq!(args.mirror_id, None);
        assert_eq!(args.ema_alpha_ppm, DEFAULT_EMA_ALPHA_PPM);
        assert_eq!(args.min_claim_pow, 0);
        assert_eq!(args.log_level, LogLevel::default());
        assert!(args.peers.is_empty());
    }

    #[test]
    fn durability_flag_parses() {
        let args = parse_args(&argv(&["--durability", "relaxed"])).unwrap();
        assert_eq!(args.durability, Durability::Relaxed);
        assert!(!args.durability.is_durable());
        let args = parse_args(&argv(&["--durability", "durable"])).unwrap();
        assert_eq!(args.durability, Durability::Durable);
        // The default is durable: receipts survive power failure.
        let args = parse_args(&argv(&[])).unwrap();
        assert_eq!(args.durability, Durability::Durable);
        // Unknown modes are rejected.
        assert!(parse_args(&argv(&["--durability", "fast"])).is_err());
        assert!(parse_args(&argv(&["--durability"])).is_err());
    }

    #[test]
    fn block_coordinates_are_derived_not_parsed() {
        // The pre-§3.3 coordinate flags are gone: blocks are identities.
        assert!(parse_args(&argv(&["--block-x", "12"])).is_err());
        assert!(parse_args(&argv(&["--block-y", "-4"])).is_err());
    }

    #[test]
    fn args_parse_full_form() {
        let args = parse_args(&argv(&[
            "--listen",
            "127.0.0.1:9",
            "--announce-addr",
            "uws-bootstrap.danielconnor.com:9000",
            "--log-level",
            "info",
            "--mirror-id",
            "abababababababababababababababababababababababababababababababab",
            "--ema-alpha",
            "0.0625",
            "--min-claim-pow",
            "24",
            "--peer",
            "127.0.0.1:9001",
            "--peer",
            "127.0.0.1:9002",
        ]))
        .unwrap();
        assert_eq!(args.listen, "127.0.0.1:9".parse().unwrap());
        assert_eq!(
            args.announce_addr,
            Some("uws-bootstrap.danielconnor.com:9000".to_string())
        );
        assert_eq!(args.log_level, LogLevel::Info);
        assert_eq!(args.mirror_id, Some([0xAB; 32]));
        assert_eq!(args.ema_alpha_ppm, 62_500);
        assert_eq!(args.min_claim_pow, 24);
        assert_eq!(
            args.peers,
            vec![
                "127.0.0.1:9001".parse().unwrap(),
                "127.0.0.1:9002".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn log_level_is_bounded() {
        // §6.7-adjacent: the runtime log level is error (default, quiet)
        // or info (connections + opcode frames).
        assert_eq!(
            parse_args(&argv(&["--log-level", "info"]))
                .unwrap()
                .log_level,
            LogLevel::Info
        );
        assert_eq!(
            parse_args(&argv(&["--log-level", "error"]))
                .unwrap()
                .log_level,
            LogLevel::Error
        );
        let err = parse_args(&argv(&["--log-level", "debug"])).unwrap_err();
        assert!(err.contains("unknown level"), "{err}");
        assert!(parse_args(&argv(&["--log-level"])).is_err());
    }

    #[test]
    fn min_claim_pow_is_bounded() {
        // RFC-0001 §4.5: 0 (accept everything) through 64 (the u64 nonce
        // ceiling) are the valid range.
        assert_eq!(
            parse_args(&argv(&["--min-claim-pow", "64"]))
                .unwrap()
                .min_claim_pow,
            MAX_CLAIM_POW
        );
        assert_eq!(
            parse_args(&argv(&["--min-claim-pow", "0"]))
                .unwrap()
                .min_claim_pow,
            0
        );
        let err = parse_args(&argv(&["--min-claim-pow", "65"])).unwrap_err();
        assert!(err.contains("§4.5"), "{err}");
        assert!(parse_args(&argv(&["--min-claim-pow", "-1"])).is_err());
        assert!(parse_args(&argv(&["--min-claim-pow", "zz"])).is_err());
        assert!(parse_args(&argv(&["--min-claim-pow"])).is_err());
    }

    #[test]
    fn announce_addr_is_validated() {
        // §5.1: the published route must be a non-empty host:port string
        // of at most MAX_ADDR_LEN bytes.
        assert_eq!(
            parse_args(&argv(&["--announce-addr", "node.example.net:9000"]))
                .unwrap()
                .announce_addr,
            Some("node.example.net:9000".to_string())
        );
        // Exactly 255 bytes is the inclusive cap.
        let at_cap = "a".repeat(250) + ":9000";
        assert_eq!(at_cap.len(), 255);
        assert!(parse_args(&argv(&["--announce-addr", &at_cap])).is_ok());
        let over_cap = "a".repeat(251) + ":9000";
        assert_eq!(over_cap.len(), 256);
        let err = parse_args(&argv(&["--announce-addr", &over_cap])).unwrap_err();
        assert!(err.contains("255-byte addr cap"), "{err}");
        // No port, empty.
        let err = parse_args(&argv(&["--announce-addr", "node.example.net"])).unwrap_err();
        assert!(err.contains("host:port"), "{err}");
        assert!(parse_args(&argv(&["--announce-addr", ""])).is_err());
        assert!(parse_args(&argv(&["--announce-addr"])).is_err());
    }

    #[test]
    fn args_reject_missing_and_bad_values() {
        // Minimal valid form parses.
        assert!(parse_args(&argv(&[])).is_ok());
        // Legacy coordinate flags are unknown flags now.
        assert!(parse_args(&argv(&["--block-x", "x", "--block-y", "1"])).is_err());
        assert!(parse_args(&argv(&["--ema-alpha", "-1"])).is_err());
        assert!(parse_args(&argv(&["--mirror-id", "zz"])).is_err());
        assert!(parse_args(&argv(&["--mirror-id", &to_hex(&[0xAB; 31]),])).is_err());
        assert!(parse_args(&argv(&["--block-x", "1", "--block-y", "1", "--nonsense"])).is_err());
        assert!(parse_args(&argv(&["--listen", "nope"])).is_err());
        assert!(parse_args(&argv(&["--block-x", "1", "--block-y", "1", "--listen"])).is_err());
    }

    #[test]
    fn ema_alpha_parses_exactly() {
        // §7.1: alpha in [0, 1], at most six fractional digits, parsed
        // into parts-per-million with pure integer arithmetic.
        assert_eq!(parse_alpha_ppm("1"), Some(1_000_000));
        assert_eq!(parse_alpha_ppm("1.0"), Some(1_000_000));
        assert_eq!(parse_alpha_ppm("0.5"), Some(500_000));
        assert_eq!(parse_alpha_ppm("0.0625"), Some(62_500));
        assert_eq!(parse_alpha_ppm("0.000001"), Some(1));
        assert_eq!(parse_alpha_ppm("0"), Some(0));
        assert_eq!(parse_alpha_ppm("0.0"), Some(0));
        // Out of range or malformed.
        assert_eq!(parse_alpha_ppm("1.5"), None);
        assert_eq!(parse_alpha_ppm("2"), None);
        assert_eq!(parse_alpha_ppm("-0.5"), None);
        assert_eq!(parse_alpha_ppm("0.1234567"), None, "seven digits");
        assert_eq!(parse_alpha_ppm("zz"), None);
        assert_eq!(parse_alpha_ppm(""), None);
        assert_eq!(parse_alpha_ppm(".5"), None, "requires a whole part");

        // The CLI accepts the same values and defaults to 0.5.
        assert_eq!(
            parse_args(&argv(&["--ema-alpha", "1"]))
                .unwrap()
                .ema_alpha_ppm,
            1_000_000
        );
        assert_eq!(
            parse_args(&argv(&["--ema-alpha", "0"]))
                .unwrap()
                .ema_alpha_ppm,
            0
        );
        let err = parse_args(&argv(&["--ema-alpha", "1.5"])).unwrap_err();
        assert!(err.contains("not an alpha"), "{err}");
        assert!(parse_args(&argv(&["--ema-alpha", "0.1234567"])).is_err());
        assert!(parse_args(&argv(&["--ema-alpha"])).is_err());
        assert_eq!(
            parse_args(&argv(&[])).unwrap().ema_alpha_ppm,
            DEFAULT_EMA_ALPHA_PPM
        );
    }

    #[test]
    fn identity_persists_across_restarts() {
        let dir = TestDir::new("identity");
        let key = load_or_create_identity(dir.0.as_path()).unwrap();
        assert!(dir.0.join("identity.key").exists());
        // Re-loading yields the same key.
        let again = load_or_create_identity(dir.0.as_path()).unwrap();
        assert_eq!(key.to_bytes(), again.to_bytes());
        // A corrupt identity file is an error, not a silent re-key.
        std::fs::write(dir.0.join("identity.key"), [0u8; 7]).unwrap();
        assert!(load_or_create_identity(dir.0.as_path()).is_err());
    }

    #[test]
    fn identity_file_permissions_are_owner_only() {
        let dir = TestDir::new("identity-perms");
        let _ = load_or_create_identity(dir.0.as_path()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.0.join("identity.key");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "fresh identity must be 0600");
            // A loose pre-existing file (e.g. restored from a backup) is
            // tightened on load rather than trusted.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            let _ = load_or_create_identity(dir.0.as_path()).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "loose identity must be re-tightened");
        }
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(to_hex(&[0x00, 0xAB, 0xFF]), "00abff");
        assert_eq!(from_hex("00abff").unwrap(), vec![0x00, 0xAB, 0xFF]);
        assert_eq!(from_hex(""), Some(vec![]));
        assert_eq!(from_hex("0"), None);
        assert_eq!(from_hex("gg"), None);
    }

    #[tokio::test]
    async fn node_starts_serves_and_shuts_down() {
        let dir = TestDir::new("run");
        let args = Args {
            data_dir: dir.0.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            mirror_id: None,
            ema_alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
            durability: Durability::Durable,
            announce_addr: None,
            min_claim_pow: 0,
            log_level: LogLevel::default(),
            peers: vec![],
        };
        let node = start(&args).await.expect("node starts");
        // The block is the §3.3 derivation of the node identity.
        assert_eq!(
            node.block,
            uws_core::claim::derive_block(&node.signing_key.verifying_key().to_bytes())
        );

        // A client can connect, pin the identity, and describe the node.
        let client_key = SigningKey::from_bytes(&[9; 32]);
        let mut client = uws_net::client::Client::connect(
            node.handle.addr,
            &node.signing_key.verifying_key(),
            &client_key,
        )
        .await
        .expect("connect");
        let described = client.describe().await.expect("describe");
        assert!(
            described.contains(&format!("\"block\":[{},{}]", node.block.x, node.block.y)),
            "{described}"
        );

        // Nudging through the full stack works end to end.
        let receipts = client.nudge_batch(&[(1, 2, 5)]).await.expect("nudge");
        assert_eq!(receipts[0].new_head, 5);
        assert_eq!(node.store.read_point(1, 2).unwrap(), 5);

        let addr = node.handle.addr;
        node.shutdown().await;
        // After shutdown the port is closed again.
        assert!(tokio::net::TcpStream::connect(addr).await.is_err());
    }
}

#[cfg(test)]
mod sync_tests {
    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(tag: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("uws-node-sync-{tag}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            TestDir(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn restart_reuses_the_minted_claim_and_derives_the_same_block() {
        let dir = TestDir::new("restart");
        let args = Args {
            data_dir: dir.0.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            mirror_id: None,
            ema_alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
            durability: Durability::Durable,
            announce_addr: None,
            min_claim_pow: 0,
            log_level: LogLevel::default(),
            peers: vec![],
        };
        let node = start(&args).await.expect("first start");
        let public_key = node.signing_key.verifying_key().to_bytes();
        let block = uws_core::claim::derive_block(&public_key);
        assert_eq!(node.block, block);
        let first_claim_hash = node
            .inventory
            .lock()
            .await
            .owner(block)
            .map(|r| r.record_hash())
            .expect("claim minted");
        node.shutdown().await;

        // Second run on the same data directory: same identity, same block,
        // and the SAME claim record — not a re-mint.
        let node = start(&args).await.expect("second start");
        {
            let inv = node.inventory.lock().await;
            assert_eq!(inv.len(), 1, "no re-mint on restart");
            assert_eq!(
                inv.owner(block).map(|r| r.record_hash()),
                Some(first_claim_hash)
            );
        }
        assert_eq!(node.block, block);
        node.shutdown().await;

        // The claims file holds exactly one record.
        let bytes = std::fs::read(dir.0.join("claims.bin")).unwrap();
        assert_eq!(bytes.len(), 256);
    }

    #[tokio::test]
    async fn endpoint_timestamp_never_regresses_across_restarts() {
        // §5.1 timestamp discipline: an immediate restart — likely inside
        // the same epoch second — must still announce a strictly higher
        // timestamp, or §5.2 rule 2 would pin resolvers to the old route.
        let dir = TestDir::new("endpoint-ts");
        let args = Args {
            data_dir: dir.0.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            mirror_id: None,
            ema_alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
            durability: Durability::Durable,
            announce_addr: None,
            min_claim_pow: 0,
            log_level: LogLevel::default(),
            peers: vec![],
        };
        let node = start(&args).await.expect("first start");
        let ts1 = node
            .endpoints
            .lock()
            .await
            .get(node.block)
            .expect("own record cached")
            .timestamp();
        node.shutdown().await;

        let node = start(&args).await.expect("second start");
        let ts2 = node
            .endpoints
            .lock()
            .await
            .get(node.block)
            .expect("own record cached")
            .timestamp();
        assert!(ts2 > ts1, "ts {ts2} must strictly exceed {ts1}");
        node.shutdown().await;
    }

    #[tokio::test]
    async fn changing_mirror_id_re_issues_the_claim() {
        // §4.2: metadata updates are legitimate — the node re-issues at
        // seq + 1 when --mirror-id changes, the superseded record stays
        // in the set, and restarts without a change never re-mint.
        let dir = TestDir::new("reissue");
        let base = Args {
            data_dir: dir.0.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            announce_addr: None,
            mirror_id: Some([0xAB; 32]),
            ema_alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
            durability: Durability::Durable,
            min_claim_pow: 0,
            log_level: LogLevel::default(),
            peers: vec![],
        };
        let node = start(&base).await.expect("first start");
        let block = node.block;
        let (h0, block) = {
            let inv = node.inventory.lock().await;
            let auth = inv.owner(block).expect("own claim").clone();
            (auth.record_hash(), block)
        };
        assert_eq!(node.inventory.lock().await.len(), 1);
        node.shutdown().await;

        // Same data directory, mirror hint removed: re-issue at seq 1.
        let cleared = Args {
            mirror_id: None,
            ..base.clone()
        };
        let node = start(&cleared).await.expect("start with changed metadata");
        {
            let inv = node.inventory.lock().await;
            assert_eq!(inv.len(), 2, "the superseded record remains");
            let auth = inv.owner(block).expect("own claim");
            assert_eq!(auth.seq, 1);
            assert_eq!(auth.mirror_id, None);
            assert_ne!(auth.record_hash(), h0);
            // Mirror membership followed the authority.
            assert!(inv.mirror_group([0xAB; 32]).is_empty());
        }
        node.shutdown().await;

        // Restart with identical flags: no further re-issue (§4.2).
        let node = start(&cleared).await.expect("restart without change");
        {
            let inv = node.inventory.lock().await;
            assert_eq!(inv.len(), 2, "no further re-mint");
            assert_eq!(inv.owner(block).expect("own claim").seq, 1);
        }
        node.shutdown().await;
    }

    #[tokio::test]
    async fn peers_converge_via_record_sync_and_endpoint_gossip() {
        let dir_a = TestDir::new("a");
        let node_a = start(&Args {
            data_dir: dir_a.0.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            mirror_id: None,
            ema_alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
            durability: Durability::Durable,
            announce_addr: None,
            min_claim_pow: 0,
            log_level: LogLevel::default(),
            peers: vec![],
        })
        .await
        .expect("node a");

        // B syncs with A: the DAG claim and then the endpoint record for
        // A's block must arrive via B's startup gossip cycle (§6.6, §5.2).
        let dir_b = TestDir::new("b");
        let node_b = start(&Args {
            data_dir: dir_b.0.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            mirror_id: None,
            ema_alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
            durability: Durability::Durable,
            announce_addr: None,
            min_claim_pow: 0,
            log_level: LogLevel::default(),
            peers: vec![node_a.handle.addr],
        })
        .await
        .expect("node b");

        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let converged = {
                let inventory = node_b.inventory.lock().await;
                inventory.owner(node_a.block).is_some()
            };
            if converged {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "gossip did not converge: B never learned A's claim"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // With the claim synced, B could verify A's endpoint record.
        let record = {
            let cache = node_b.endpoints.lock().await;
            cache.get(node_a.block)
        };
        let record = record.expect("A's endpoint record cached on B");
        assert!(record.verify(&node_a.signing_key.verifying_key()));
        assert_eq!(record.addr(), node_a.handle.addr.to_string());

        node_b.shutdown().await;
        node_a.shutdown().await;
    }

    #[tokio::test]
    async fn claims_are_minted_at_the_configured_difficulty() {
        // §4.5: --min-claim-pow 4 grinds the minted claim to at least 4
        // bits, the descriptor advertises the threshold, and a restart
        // at the same threshold reuses the ground claim unchanged.
        let dir = TestDir::new("pow-mint");
        let args = Args {
            data_dir: dir.0.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            mirror_id: None,
            ema_alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
            durability: Durability::Durable,
            announce_addr: None,
            min_claim_pow: 4,
            log_level: LogLevel::default(),
            peers: vec![],
        };
        let node = start(&args).await.expect("node starts");
        let (claim_hash, difficulty) = {
            let inv = node.inventory.lock().await;
            let claim = inv.owner(node.block).expect("own claim");
            (claim.record_hash(), claim.pow_difficulty())
        };
        assert!(difficulty >= 4, "minted at only {difficulty} bits");

        // The threshold is advertised via DESCRIBE (§6.5).
        let mut client = uws_net::client::Client::connect(
            node.handle.addr,
            &node.signing_key.verifying_key(),
            &SigningKey::from_bytes(&[7; 32]),
        )
        .await
        .expect("connect");
        let described = client.describe().await.expect("describe");
        assert!(described.contains("\"min_claim_pow\":4"), "{described}");
        drop(client);
        node.shutdown().await;

        // Restart at the same threshold: the ground claim is reused,
        // not re-ground (the §4.5 permanence guard passes).
        let node = start(&args).await.expect("restart");
        {
            let inv = node.inventory.lock().await;
            assert_eq!(
                inv.owner(node.block).map(|r| r.record_hash()),
                Some(claim_hash),
                "the ground claim is reused"
            );
            assert_eq!(inv.len(), 1, "no re-mint on restart");
        }
        node.shutdown().await;
    }

    #[tokio::test]
    async fn raising_min_claim_pow_above_the_persisted_claim_refuses_to_start() {
        // §4.5: the guard judges the highest-`seq` claim of this key;
        // the node refuses to start rather than silently re-issuing
        // under the stricter policy. Repair is an explicit operator
        // decision (§4.2 supersession, §4.5 per-record difficulty).
        let dir = TestDir::new("pow-refuse");
        let base = Args {
            data_dir: dir.0.clone(),
            listen: "127.0.0.1:0".parse().unwrap(),
            mirror_id: None,
            ema_alpha_ppm: DEFAULT_EMA_ALPHA_PPM,
            durability: Durability::Durable,
            announce_addr: None,
            min_claim_pow: 0,
            log_level: LogLevel::default(),
            peers: vec![],
        };
        let node = start(&base).await.expect("first start");
        let persisted_difficulty = {
            let inv = node.inventory.lock().await;
            inv.owner(node.block).expect("own claim").pow_difficulty()
        };
        node.shutdown().await;

        let raised = Args {
            min_claim_pow: persisted_difficulty + 8,
            ..base.clone()
        };
        let err = start(&raised).await.err().expect("must refuse to start");
        assert!(err.contains("will not silently re-issue"), "{err}");
        assert!(err.contains("--min-claim-pow"), "{err}");

        // Lowering the threshold back is always fine.
        let node = start(&base)
            .await
            .expect("restart at the original threshold");
        node.shutdown().await;
    }
}
