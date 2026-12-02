//! The 1 TiB block store: 32x32 micro-tiled mmap HEAD array, WAL-ahead
//! nudges, sparse EMA index, and rollups with crash recovery
//! (RFC-0001 §7.2, §7.3).
//!
//! Layout: the 1 TiB file is packed in `32 x 32` `int32` micro-tiles
//! (4 KiB, one OS page each), so a disk-backed `READ_RECT` touches only the
//! tiles it overlaps.
//!
//! Concurrency: `HEAD` reads are lock-free atomic loads. Nudges serialize
//! per weight via sharded locks, and the WAL append + HEAD write + dirty
//! tile marking happen atomically under the global WAL lock, so a rollup
//! (all shards, then WAL lock) observes a quiescent point.
//!
//! Rollup order: rotate WAL -> flush dirty tiles + `fsync` -> atomically
//! write the EMA snapshot (covering the rotated generation) -> delete
//! superseded WALs. Every crash window inside that sequence recovers to a
//! consistent state via idempotent WAL replay.

use crate::error::StorageError;
use crate::mmap::HeadArray;
use crate::snapshot::{self, EmaSnapshot, SnapshotEntry};
use crate::wal::{self, Wal, WalEntry};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;
use uws_core::claim::ZERO_HASH;
use uws_core::ema::{EmaState, ALPHA_PPM_LIMIT, DEFAULT_EMA_ALPHA_PPM};

/// Block edge in weights: `2^19 = 524,288`.
pub const BLOCK_DIM: u32 = 1 << 19;
/// Micro-tile edge in weights: 32.
pub const TILE_DIM: u32 = 1 << 5;
/// Weights per micro-tile: `32 * 32 = 1024`.
pub const TILE_WEIGHTS: u32 = TILE_DIM * TILE_DIM;
/// Micro-tiles per block row: `2^19 / 32 = 16,384`.
pub const TILES_PER_ROW: u32 = BLOCK_DIM / TILE_DIM;
/// Bytes per micro-tile: 4096, one OS/NVMe page.
pub const TILE_BYTES: usize = (TILE_WEIGHTS as usize) * 4;
/// Weights per block: `2^38`.
pub const BLOCK_WEIGHTS: usize = (BLOCK_DIM as usize) * (BLOCK_DIM as usize);
/// Bytes per block: `2^40` = 1 TiB.
pub const BLOCK_BYTES: u64 = (BLOCK_WEIGHTS as u64) * 4;

/// The 60-second rollup cadence of RFC-0001 §7.3.
pub const DEFAULT_ROLLUP_INTERVAL: Duration = Duration::from_secs(60);

const BLOCK_FILE: &str = "block.bin";
const SHARD_COUNT: usize = 1024;

/// Per-weight `GET_CHAIN` retention in the active WAL generation: the
/// wire-side depth cap is `(65,514 - 4) / 68 = 963` (RFC-0001 §6.2), so
/// retaining the newest 963 byte offsets per weight serves every legal
/// `GET_CHAIN` while bounding index memory.
const CHAIN_RETAIN: usize = 963;

/// Record one WAL byte offset in the per-weight `GET_CHAIN` index,
/// retaining only the newest `CHAIN_RETAIN` offsets per weight.
fn index_chain_entry(
    index: &mut HashMap<(u32, u32), VecDeque<u64>>,
    coord: (u32, u32),
    offset: u64,
) {
    let deque = index.entry(coord).or_default();
    deque.push_back(offset);
    while deque.len() > CHAIN_RETAIN {
        deque.pop_front();
    }
}

/// Per-weight state kept in the sparse EMA index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WeightMeta {
    ema: EmaState,
    last_hash: [u8; 32],
}

/// Result of one accepted nudge (the `NUDGE_RESP` receipt, §7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NudgeReceipt {
    pub new_head: i32,
    pub head_hash: [u8; 32],
}

type Shard = HashMap<(u32, u32), WeightMeta>;

/// Linear micro-tile index of a coordinate.
fn tile_index(local_x: u32, local_y: u32) -> u64 {
    ((local_y >> 5) as u64) * (TILES_PER_ROW as u64) + ((local_x >> 5) as u64)
}

/// Slot of a weight inside the tiled HEAD array.
fn weight_slot(local_x: u32, local_y: u32) -> usize {
    (tile_index(local_x, local_y) as usize) * (TILE_WEIGHTS as usize)
        + ((local_y & 31) as usize) * (TILE_DIM as usize)
        + ((local_x & 31) as usize)
}

/// Shard index for a coordinate (deterministic Knuth-style mixing).
fn shard_of(local_x: u32, local_y: u32) -> usize {
    let h = (local_x as usize).wrapping_mul(2_654_435_761)
        ^ (local_y as usize).wrapping_mul(9_724_317_283);
    h % SHARD_COUNT
}

fn check_coord(x: u32, y: u32) -> Result<(), StorageError> {
    if x < BLOCK_DIM && y < BLOCK_DIM {
        Ok(())
    } else {
        Err(StorageError::CoordinateOutOfBounds { x, y })
    }
}

fn check_rect(x: u32, y: u32, width: u32, height: u32) -> Result<(), StorageError> {
    let in_bounds = x.checked_add(width).is_some_and(|e| e <= BLOCK_DIM)
        && y.checked_add(height).is_some_and(|e| e <= BLOCK_DIM);
    if in_bounds {
        Ok(())
    } else {
        Err(StorageError::RectOutOfBounds {
            x,
            y,
            width,
            height,
        })
    }
}

/// A node's local 1 TiB block: one per data directory.
///
/// Opening the same data directory twice concurrently is not supported.
pub struct BlockStore {
    dir: PathBuf,
    block_file: File,
    heads: HeadArray,
    shards: Vec<Mutex<Shard>>,
    wal: Mutex<Wal>,
    dirty: Mutex<HashSet<u64>>,
    /// Per-weight byte offsets into the active WAL generation, newest
    /// last, at most `CHAIN_RETAIN` per weight: the `GET_CHAIN` index
    /// that keeps a chain read O(depth) instead of O(WAL file).
    chain_index: Mutex<HashMap<(u32, u32), VecDeque<u64>>>,
    /// Uniform EMA weight in parts-per-million (§7.1). Node
    /// configuration, not persisted state: `0` declares the node
    /// read-only.
    ema_alpha_ppm: u64,
}

impl BlockStore {
    /// Open a block store at the default EMA weight (`alpha = 0.5`).
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, StorageError> {
        Self::open_with_alpha(dir, DEFAULT_EMA_ALPHA_PPM)
    }

    /// Open a block store with a uniform EMA weight (§7.1), in
    /// parts-per-million: `1_000_000` is `alpha = 1` (total
    /// replacement), `500_000` is `alpha = 0.5`.
    ///
    /// `alpha = 0` opens the node read-only: nudges are rejected, reads
    /// and the WAL hash chain remain available (§7.1). Any value above
    /// `1_000_000` is rejected — `alpha` has at most six fractional
    /// digits by construction.
    pub fn open_with_alpha(dir: impl AsRef<Path>, alpha_ppm: u64) -> Result<Self, StorageError> {
        if alpha_ppm > ALPHA_PPM_LIMIT {
            return Err(StorageError::InvalidEmaAlpha { alpha_ppm });
        }
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        snapshot::cleanup_tmp(&dir);

        let block_path = dir.join(BLOCK_FILE);
        let block_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            // Never truncate an existing block file on open.
            .truncate(false)
            .open(&block_path)?;
        let len = block_file.metadata()?.len();
        if len == 0 {
            // Sparse: untouched weights never touch the platter.
            block_file.set_len(BLOCK_BYTES)?;
        } else if len != BLOCK_BYTES {
            return Err(StorageError::BlockFileSize {
                actual: len,
                expected: BLOCK_BYTES,
            });
        }
        let heads = HeadArray::map(&block_file, BLOCK_WEIGHTS)?;

        let mut shards: Vec<Mutex<Shard>> = (0..SHARD_COUNT)
            .map(|_| Mutex::new(HashMap::new()))
            .collect();
        let mut dirty: HashSet<u64> = HashSet::new();

        // 1. The snapshot covers every WAL generation <= covered_wal_gen
        //    and carries the block hash as of that generation (§7.4).
        let mut covered_gen = 0;
        let mut block_hash = [0u8; 32];
        if let Some(snap) = snapshot::load(&dir)? {
            covered_gen = snap.covered_wal_gen;
            block_hash = snap.block_hash;
            for e in &snap.entries {
                let meta = WeightMeta {
                    ema: EmaState {
                        numerator: e.numerator,
                        denominator: e.denominator,
                        alpha_ppm,
                    },
                    last_hash: e.last_hash,
                };
                shards[shard_of(e.local_x, e.local_y)]
                    .get_mut()
                    .unwrap()
                    .insert((e.local_x, e.local_y), meta);
            }
        }

        // 2. Replay WAL files newer than the snapshot, ascending, folding
        //    each entry into the block hash in append order (§7.4). While
        //    replaying the generation that will stay active, rebuild the
        //    per-weight GET_CHAIN index (entry byte offsets).
        let files = wal::wal_files(&dir)?;
        let current_gen = files.last().map_or(covered_gen + 1, |(gen, _)| *gen);
        let mut chain_index: HashMap<(u32, u32), VecDeque<u64>> = HashMap::new();
        for (gen, path) in &files {
            if *gen > covered_gen {
                let mut offset = 0u64;
                for entry in wal::read_entries(path)? {
                    block_hash = wal::fold_block_hash(&block_hash, &entry);
                    if *gen == current_gen {
                        index_chain_entry(&mut chain_index, (entry.local_x, entry.local_y), offset);
                    }
                    replay_entry(&shards, &heads, &mut dirty, alpha_ppm, entry)?;
                    offset += wal::WAL_ENTRY_SIZE as u64;
                }
            }
        }

        // 3. The current WAL is the highest surviving generation.
        let wal = Wal::with_hash(&dir, current_gen, block_hash)?;

        // 4. WALs fully covered by the snapshot are dead weight.
        for (gen, path) in &files {
            if *gen <= covered_gen {
                let _ = fs::remove_file(path);
            }
        }

        Ok(BlockStore {
            dir,
            block_file,
            heads,
            shards,
            wal: Mutex::new(wal),
            dirty: Mutex::new(dirty),
            chain_index: Mutex::new(chain_index),
            ema_alpha_ppm: alpha_ppm,
        })
    }

    /// Apply one nudge (RFC-0001 §7.1) and append the WAL entry (§7.2).
    ///
    /// Items are processed strictly in call order; concurrent nudges to the
    /// same coordinate serialize on the shard lock, and the WAL append,
    /// HEAD write, and dirty-tile marking happen atomically under the WAL
    /// lock so rollups observe a quiescent point.
    pub fn nudge(
        &self,
        local_x: u32,
        local_y: u32,
        value: i32,
        timestamp: i64,
    ) -> Result<NudgeReceipt, StorageError> {
        check_coord(local_x, local_y)?;
        if self.ema_alpha_ppm == 0 {
            // Read-only node (RFC-0001 §7.1): reject without touching
            // the EMA state, the HEAD array, or the WAL.
            return Err(StorageError::ReadOnly);
        }
        let coord = (local_x, local_y);
        let slot = weight_slot(local_x, local_y);
        let tile = tile_index(local_x, local_y);

        let mut shard = self.shards[shard_of(local_x, local_y)].lock().unwrap();
        let mut wal = self.wal.lock().unwrap();

        // Compute the next EMA state without committing anything yet, so a
        // failed WAL append leaves no trace.
        let (ema, prev_hash) = match shard.get(&coord) {
            Some(meta) => {
                let mut ema = meta.ema;
                ema.nudge(value);
                (ema, meta.last_hash)
            }
            None => (EmaState::with_alpha(value, self.ema_alpha_ppm), ZERO_HASH),
        };
        let head = ema.head();
        let entry = WalEntry {
            prev_hash,
            local_x,
            local_y,
            numerator: ema.numerator,
            denominator: ema.denominator,
            head,
            timestamp,
        };
        let head_hash = entry.hash();

        // WAL-ahead: the entry is on disk before the HEAD write.
        let at = wal.append(&entry)?;

        // Commit: EMA metadata, HEAD, dirty tile, chain index.
        shard.insert(
            coord,
            WeightMeta {
                ema,
                last_hash: head_hash,
            },
        );
        self.heads.as_atomic_i32()[slot].store(head, Ordering::Relaxed);
        self.dirty.lock().unwrap().insert(tile);
        index_chain_entry(&mut self.chain_index.lock().unwrap(), coord, at);

        Ok(NudgeReceipt {
            new_head: head,
            head_hash,
        })
    }

    /// Lock-free single-weight read.
    pub fn read_point(&self, local_x: u32, local_y: u32) -> Result<i32, StorageError> {
        check_coord(local_x, local_y)?;
        Ok(self.heads.as_atomic_i32()[weight_slot(local_x, local_y)].load(Ordering::Relaxed))
    }

    /// Read a 2D slice in **row-major order**, exactly the wire order of
    /// `READ_RECT_CHUNK` (RFC-0001 §6.3).
    pub fn read_rect(
        &self,
        local_x: u32,
        local_y: u32,
        width: u32,
        height: u32,
    ) -> Result<Vec<i32>, StorageError> {
        check_rect(local_x, local_y, width, height)?;
        let heads = self.heads.as_atomic_i32();
        let mut out = Vec::with_capacity((width as usize) * (height as usize));
        for y in local_y..local_y + height {
            for x in local_x..local_x + width {
                out.push(heads[weight_slot(x, y)].load(Ordering::Relaxed));
            }
        }
        Ok(out)
    }

    /// Administrative HEAD swap under node sovereignty (RFC-0001 §7.2): a
    /// **sovereign reset** — a genesis-shaped WAL entry (`prev_hash = 0`,
    /// `numerator = head`, `denominator = 1`) committed through the same
    /// path as a nudge. Durable, folded into the block hash, and the
    /// weight's new EMA state, so later nudges build on it. Read-only
    /// nodes allow resets: `alpha = 0` gates the wire, not the operator.
    pub fn write_head(
        &self,
        local_x: u32,
        local_y: u32,
        head: i32,
        timestamp: i64,
    ) -> Result<NudgeReceipt, StorageError> {
        check_coord(local_x, local_y)?;
        let coord = (local_x, local_y);
        let slot = weight_slot(local_x, local_y);
        let tile = tile_index(local_x, local_y);

        let mut shard = self.shards[shard_of(local_x, local_y)].lock().unwrap();
        let mut wal = self.wal.lock().unwrap();

        let entry = WalEntry {
            prev_hash: ZERO_HASH, // genesis/reset: the chain restarts
            local_x,
            local_y,
            numerator: i64::from(head),
            denominator: 1,
            head,
            timestamp,
        };
        let head_hash = entry.hash();

        // WAL-ahead: the entry is on disk before the HEAD write.
        let at = wal.append(&entry)?;

        shard.insert(
            coord,
            WeightMeta {
                ema: EmaState {
                    numerator: i64::from(head),
                    denominator: 1,
                    alpha_ppm: self.ema_alpha_ppm,
                },
                last_hash: head_hash,
            },
        );
        self.heads.as_atomic_i32()[slot].store(head, Ordering::Relaxed);
        self.dirty.lock().unwrap().insert(tile);
        index_chain_entry(&mut self.chain_index.lock().unwrap(), coord, at);

        Ok(NudgeReceipt {
            new_head: head,
            head_hash,
        })
    }

    /// Current EMA state of a weight, or `None` if never nudged.
    pub fn ema_state(&self, local_x: u32, local_y: u32) -> Result<Option<EmaState>, StorageError> {
        check_coord(local_x, local_y)?;
        let shard = self.shards[shard_of(local_x, local_y)].lock().unwrap();
        Ok(shard.get(&(local_x, local_y)).map(|m| m.ema))
    }

    /// Hash of the most recent WAL update for a weight, or `None` if never
    /// nudged (the `GET_CHAIN` tail, RFC-0001 §6.2).
    pub fn last_head_hash(
        &self,
        local_x: u32,
        local_y: u32,
    ) -> Result<Option<[u8; 32]>, StorageError> {
        check_coord(local_x, local_y)?;
        let shard = self.shards[shard_of(local_x, local_y)].lock().unwrap();
        Ok(shard.get(&(local_x, local_y)).map(|m| m.last_hash))
    }

    /// Up to `max_depth` most recent WAL entries for a weight, newest
    /// first (the `GET_CHAIN` tail, RFC-0001 §6.2). Only entries of the
    /// active WAL generation are available; entries covered by earlier
    /// rollups are represented solely by the snapshot. The per-weight
    /// offset index makes this O(depth) reads instead of a full WAL scan.
    pub fn chain_tail(
        &self,
        local_x: u32,
        local_y: u32,
        max_depth: u32,
    ) -> Result<Vec<WalEntry>, StorageError> {
        check_coord(local_x, local_y)?;
        // Pin the active generation first: a rollup between the two lock
        // acquisitions clears the index, so this ordering can never mix
        // offsets from a superseded generation with a newer file.
        let gen = self.wal.lock().unwrap().gen();
        let offsets: Vec<u64> = {
            let index = self.chain_index.lock().unwrap();
            let deque = index.get(&(local_x, local_y)).cloned().unwrap_or_default();
            let start = deque.len().saturating_sub(max_depth as usize);
            deque.into_iter().skip(start).collect()
        };
        if offsets.is_empty() {
            return Ok(Vec::new());
        }
        // Read the retained entries back to front: newest first.
        let path = self.dir.join(wal::wal_filename(gen));
        let mut file = File::open(&path)?;
        let mut out = Vec::with_capacity(offsets.len());
        let mut buf = [0u8; wal::WAL_ENTRY_SIZE];
        for offset in offsets.iter().rev() {
            file.seek(SeekFrom::Start(*offset))?;
            file.read_exact(&mut buf)?;
            out.push(WalEntry::unpack(&buf));
        }
        Ok(out)
    }

    /// Generation of the currently active WAL file.
    pub fn current_wal_gen(&self) -> u64 {
        self.wal.lock().unwrap().gen()
    }

    /// The rolling block hash (RFC-0001 §7.4) as of the last accepted
    /// write — nudges and sovereign resets alike. Starts at zero.
    pub fn block_hash(&self) -> [u8; 32] {
        self.wal.lock().unwrap().block_hash()
    }

    /// Sync the WAL to stable storage (durable mode, §7.2). The server calls
    /// this once per accepted `NUDGE_BATCH` before acknowledging, so
    /// receipts never reference entries a power failure could lose.
    ///
    /// Group commit: the append lock is held only to duplicate the file
    /// handle; the `fsync` itself runs without it. Every `fsync` covers
    /// all appends that completed before it started, so concurrent
    /// batches may share one another's syncs while appends proceed.
    pub fn sync_wal(&self) -> Result<(), StorageError> {
        let handle = self
            .wal
            .lock()
            .unwrap()
            .sync_handle()
            .map_err(StorageError::Io)?;
        handle.sync_all().map_err(StorageError::Io)
    }

    /// The node's uniform EMA weight in parts-per-million; `0` for a
    /// read-only node (the `DESCRIBE` `default_ema_alpha` field, §6.5).
    pub fn ema_alpha_ppm(&self) -> u64 {
        self.ema_alpha_ppm
    }

    /// Whether the node rejects all nudges (`alpha = 0`).
    pub fn is_read_only(&self) -> bool {
        self.ema_alpha_ppm == 0
    }

    /// One rollup cycle: rotate the WAL, flush dirty tiles, persist the
    /// EMA snapshot covering the rotated generation, then delete the
    /// superseded WAL files.
    ///
    /// Crash consistency: the next WAL generation becomes active BEFORE
    /// the snapshot is written. If the snapshot write then fails at any
    /// point — including after its rename is already visible — the
    /// active generation is still strictly newer than every snapshot on
    /// disk, so recovery can never skip an entry appended after the
    /// failed rollup.
    pub fn rollup(&self) -> Result<(), StorageError> {
        let shard_guards: Vec<MutexGuard<Shard>> = self
            .shards
            .iter()
            .map(|shard| shard.lock().unwrap())
            .collect();
        let mut wal = self.wal.lock().unwrap();

        // 1. Rotate: capture the pre-rotation block hash, then swap in
        //    generation + 1 right away. Subsequent nudges land in the new
        //    generation, continuing the rolling block hash.
        let old_gen = wal.gen();
        let hash_at_old_gen = wal.block_hash();
        let new_wal = Wal::with_hash(&self.dir, old_gen + 1, hash_at_old_gen)?;
        *wal = new_wal;
        // The chain index refers to the rotated-out generation's offsets.
        self.chain_index.lock().unwrap().clear();

        // 2. Flush every dirty tile, then sync the block file.
        let dirty: HashSet<u64> = std::mem::take(&mut *self.dirty.lock().unwrap());
        for tile in &dirty {
            self.heads
                .flush_range((*tile as usize) * TILE_BYTES, TILE_BYTES)?;
        }
        self.block_file.sync_all()?;

        // 3. Persist the sparse EMA index, covering everything <= old_gen.
        //    All shards are locked, so no nudge can interleave: the
        //    snapshot covers exactly the entries folded into
        //    hash_at_old_gen.
        let mut entries = Vec::new();
        for guard in &shard_guards {
            for ((x, y), meta) in guard.iter() {
                entries.push(SnapshotEntry {
                    local_x: *x,
                    local_y: *y,
                    numerator: meta.ema.numerator,
                    denominator: meta.ema.denominator,
                    last_hash: meta.last_hash,
                });
            }
        }
        snapshot::write(
            &self.dir,
            &EmaSnapshot {
                covered_wal_gen: old_gen,
                block_hash: hash_at_old_gen,
                entries,
            },
        )?;

        // 4. Delete every superseded WAL file.
        drop(wal);
        for (gen, path) in wal::wal_files(&self.dir)? {
            if gen <= old_gen {
                let _ = fs::remove_file(&path);
            }
        }
        Ok(())
    }
}

/// Apply one replayed WAL entry. Idempotent: an entry whose hash equals the
/// known chain tail was already applied (snapshot overlap) and is skipped;
/// an entry extending the tail is applied; anything else is corruption.
fn replay_entry(
    shards: &[Mutex<Shard>],
    heads: &HeadArray,
    dirty: &mut HashSet<u64>,
    alpha_ppm: u64,
    entry: WalEntry,
) -> Result<(), StorageError> {
    let coord = (entry.local_x, entry.local_y);
    let entry_hash = entry.hash();
    let mut shard = shards[shard_of(entry.local_x, entry.local_y)]
        .lock()
        .unwrap();

    match shard.get(&coord).map(|m| m.last_hash) {
        Some(last) if entry.prev_hash == last => {}
        Some(last) if entry_hash == last => return Ok(()),
        Some(_) => {
            return Err(StorageError::WalCorruption(format!(
                "chain break at ({}, {}): prev_hash does not extend the known chain",
                entry.local_x, entry.local_y
            )));
        }
        None if entry.prev_hash == ZERO_HASH => {}
        None => {
            return Err(StorageError::WalCorruption(format!(
                "chain break at ({}, {}): first replayed entry has non-zero prev_hash",
                entry.local_x, entry.local_y
            )));
        }
    }

    shard.insert(
        coord,
        WeightMeta {
            ema: EmaState {
                numerator: entry.numerator,
                denominator: entry.denominator,
                alpha_ppm,
            },
            last_hash: entry_hash,
        },
    );
    heads.as_atomic_i32()[weight_slot(entry.local_x, entry.local_y)]
        .store(entry.head, Ordering::Relaxed);
    dirty.insert(tile_index(entry.local_x, entry.local_y));
    Ok(())
}

/// Background rollup loop: the 60-second cycle of RFC-0001 §7.3.
pub struct RollupTask {
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl RollupTask {
    /// Start rolling `store` up every `interval`.
    pub fn start(store: Arc<BlockStore>, interval: Duration) -> Self {
        let stop = Arc::new((Mutex::new(false), Condvar::new()));
        let wake = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("uws-rollup".into())
            .spawn(move || {
                let (lock, cv) = &*wake;
                let mut guard = lock.lock().unwrap();
                while !*guard {
                    let (g, wait) = cv
                        .wait_timeout_while(guard, interval, |stopped| !*stopped)
                        .unwrap();
                    guard = g;
                    if wait.timed_out() {
                        drop(guard);
                        if let Err(e) = store.rollup() {
                            eprintln!("uws rollup failed: {e}");
                        }
                        guard = lock.lock().unwrap();
                    }
                }
            })
            .expect("spawn rollup thread");
        RollupTask {
            stop,
            handle: Some(handle),
        }
    }

    /// Stop the loop and join the thread.
    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        let (lock, cv) = &*self.stop;
        {
            let mut guard = lock.lock().unwrap();
            *guard = true;
            cv.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RollupTask {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestDir;
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom, Write};

    fn read_file_at(path: &Path, offset: u64) -> [u8; 4] {
        let mut file = File::open(path).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut buf = [0u8; 4];
        file.read_exact(&mut buf).unwrap();
        buf
    }

    #[test]
    fn block_store_is_send_and_sync() {
        fn assert_shareable<T: Send + Sync>() {}
        assert_shareable::<BlockStore>();
        assert_shareable::<Arc<BlockStore>>();
    }

    #[test]
    fn untouched_weights_read_zero() {
        let dir = TestDir::new("untouched");
        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.read_point(0, 0).unwrap(), 0);
        assert_eq!(store.read_point(524_287, 524_287).unwrap(), 0);
        assert_eq!(store.read_rect(100, 100, 4, 4).unwrap(), vec![0; 16]);
    }

    #[test]
    fn nudge_updates_head_and_ema() {
        let dir = TestDir::new("nudge");
        let store = BlockStore::open(dir.path()).unwrap();
        let r1 = store.nudge(10, 20, 5, 1000).unwrap();
        assert_eq!(r1.new_head, 5);
        assert_eq!(store.read_point(10, 20).unwrap(), 5);
        assert_eq!(store.last_head_hash(10, 20).unwrap(), Some(r1.head_hash));

        let r2 = store.nudge(10, 20, 7, 1001).unwrap();
        // §7.1 alpha = 0.5: 5 + round_away(0.5 * (7 - 5)) = 6, den 1.
        assert_eq!(r2.new_head, 6);
        let ema = store.ema_state(10, 20).unwrap().unwrap();
        assert_eq!((ema.numerator, ema.denominator), (6, 1));
        assert_eq!(store.last_head_hash(10, 20).unwrap(), Some(r2.head_hash));
        assert_eq!(store.ema_state(999, 999).unwrap(), None);
        assert_eq!(store.last_head_hash(999, 999).unwrap(), None);
    }

    #[test]
    fn read_rect_row_major_across_tile_boundaries() {
        let dir = TestDir::new("rect");
        let store = BlockStore::open(dir.path()).unwrap();
        // An 8x8 rect at (28, 28) straddles four micro-tiles.
        for y in 28u32..36 {
            for x in 28u32..36 {
                store.nudge(x, y, (y * 8 + x) as i32, 5000).unwrap();
            }
        }
        let rect = store.read_rect(28, 28, 8, 8).unwrap();
        assert_eq!(rect.len(), 64);
        for (i, got) in rect.iter().enumerate() {
            let x = 28 + (i % 8) as u32;
            let y = 28 + (i / 8) as u32;
            assert_eq!(*got, (y * 8 + x) as i32, "index {i}");
        }
        // A wide thin rect across the first tile row.
        let row = store.read_rect(28, 32, 8, 1).unwrap();
        assert_eq!(
            row,
            (28u32..36).map(|x| (32 * 8 + x) as i32).collect::<Vec<_>>()
        );
    }

    #[test]
    fn file_layout_is_micro_tiled() {
        let dir = TestDir::new("layout");
        {
            let store = BlockStore::open(dir.path()).unwrap();
            store.nudge(0, 0, 0x0A0B0C0D, 1).unwrap();
            store.nudge(32, 32, 0x11223344, 1).unwrap();
            store.nudge(33, 34, 0x55667788, 1).unwrap();
            store.nudge(524_287, 524_287, -2, 1).unwrap();
            // block.bin bytes are durable only after a rollup flushes the
            // dirty tiles; before that, the WAL is the durable trail.
            store.rollup().unwrap();
        }
        let path = dir.path().join(BLOCK_FILE);
        assert_eq!(
            read_file_at(&path, 0),
            0x0A0B0C0Di32.to_le_bytes(),
            "weight (0, 0) at byte 0"
        );
        // (32, 32) starts tile (1, 1): linear tile index 1 * 16,384 + 1.
        let tile_11 = (TILES_PER_ROW as u64 + 1) * TILE_BYTES as u64;
        assert_eq!(read_file_at(&path, tile_11), 0x11223344i32.to_le_bytes());
        // (33, 34): same tile, within-tile row 2, column 1.
        let off = tile_11 + ((2 * 32) + 1) * 4;
        assert_eq!(read_file_at(&path, off), 0x55667788i32.to_le_bytes());
        // The very last weight lands at the very last int32 of the file.
        assert_eq!(read_file_at(&path, BLOCK_BYTES - 4), (-2i32).to_le_bytes());
    }

    #[test]
    fn wal_chain_survives_reopen() {
        let dir = TestDir::new("chain-reopen");
        let receipts = {
            let store = BlockStore::open(dir.path()).unwrap();
            (0..5)
                .map(|i| store.nudge(7, 8, i, 10_000 + i as i64).unwrap())
                .collect::<Vec<_>>()
        };
        // §7.1 alpha = 0.5: 0, 0->1, 1->2, 2->3, 3->4 (each step
        // closes half the gap, rounded away from zero — no stall).
        assert_eq!(
            receipts.iter().map(|r| r.new_head).collect::<Vec<_>>(),
            vec![0, 1, 2, 3, 4]
        );

        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(
            store.last_head_hash(7, 8).unwrap(),
            Some(receipts[4].head_hash)
        );
        assert_eq!(store.read_point(7, 8).unwrap(), 4);

        // The chain continues after recovery.
        let r = store.nudge(7, 8, 42, 20_000).unwrap();
        assert_ne!(r.head_hash, receipts[4].head_hash);
        assert_eq!(store.last_head_hash(7, 8).unwrap(), Some(r.head_hash));
    }

    #[test]
    fn crash_recovery_replays_unpruned_wal() {
        let dir = TestDir::new("crash");
        let nudges: Vec<(u32, u32, i32)> = (0..32u32)
            .map(|i| (i * 17, i * 31, (i as i32) - 16))
            .collect();
        {
            let store = BlockStore::open(dir.path()).unwrap();
            for &(x, y, v) in &nudges {
                store.nudge(x, y, v, 1).unwrap();
            }
        }
        // Crash: no rollup happened; everything must come back from the WAL.
        let store = BlockStore::open(dir.path()).unwrap();
        for &(x, y, v) in &nudges {
            assert_eq!(store.read_point(x, y).unwrap(), v);
            let ema = store.ema_state(x, y).unwrap().unwrap();
            assert_eq!((ema.numerator, ema.denominator), (v as i64, 1));
        }
        // The GET_CHAIN index was rebuilt from the active WAL generation
        // during recovery: each weight's genesis entry is reachable.
        let tail = store.chain_tail(0, 0, 1).unwrap();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].head, -16); // i = 0: v = -16
        assert_eq!(tail[0].prev_hash, ZERO_HASH);
        // Chains continue seamlessly after replay.
        for &(x, y, v) in &nudges {
            let r = store.nudge(x, y, v, 2).unwrap();
            assert_eq!(store.last_head_hash(x, y).unwrap(), Some(r.head_hash));
        }
        let store2 = BlockStore::open(dir.path()).unwrap();
        for &(x, y, v) in &nudges {
            assert_eq!(store2.read_point(x, y).unwrap(), v);
        }
    }

    #[test]
    fn failed_rollup_never_orphans_acked_nudges() {
        // The §7.3 crash window: the snapshot's rename becomes visible
        // and the write then fails (injected). With the rotate-first
        // order the active WAL generation is already newer than the
        // snapshot on disk, so nudges acked after the failed rollup —
        // including their fsync'd WAL entries and the block hash the
        // clients observed — must survive recovery exactly.
        let dir = TestDir::new("rollup-fail");
        let (receipt, live_hash) = {
            let store = BlockStore::open(dir.path()).unwrap();
            store.nudge(1, 1, 5, 1).unwrap();
            crate::snapshot::fail_after_rename_for(dir.path());
            assert!(store.rollup().is_err(), "injected snapshot failure");
            // The store keeps serving; every acked nudge stays durable.
            let receipt = store.nudge(1, 1, 7, 2).unwrap();
            assert_eq!(receipt.new_head, 6); // 5 + round_away(0.5 * 2)
            (receipt, store.block_hash())
        };
        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.read_point(1, 1).unwrap(), 6);
        let ema = store.ema_state(1, 1).unwrap().unwrap();
        assert_eq!((ema.numerator, ema.denominator), (6, 1)); // §7.1: den 1
        assert_eq!(store.last_head_hash(1, 1).unwrap(), Some(receipt.head_hash));
        // The block hash the client observed is exactly what recovery
        // recomputes (snapshot hash + the surviving WAL entry).
        assert_eq!(store.block_hash(), live_hash);
        // The chain continues seamlessly on top of the recovered state.
        let r = store.nudge(1, 1, 4, 3).unwrap();
        assert_eq!(store.last_head_hash(1, 1).unwrap(), Some(r.head_hash));
        assert_eq!(store.read_point(1, 1).unwrap(), 5); // 6 + away(0.5 * -2)
    }

    #[test]
    fn rollup_flushes_prunes_and_snapshots() {
        let dir = TestDir::new("rollup");
        let (first, second) = {
            let store = BlockStore::open(dir.path()).unwrap();
            let first = store.nudge(100, 200, 9, 1).unwrap();
            assert_eq!(first.new_head, 9); // genesis
            assert_eq!(store.current_wal_gen(), 1);

            store.rollup().unwrap();
            assert_eq!(store.current_wal_gen(), 2);
            // The rotated WAL is pruned; only the new (empty) one remains.
            let wals = wal::wal_files(dir.path()).unwrap();
            assert_eq!(wals.iter().map(|(g, _)| *g).collect::<Vec<_>>(), vec![2]);
            // Further nudges land in the new generation.
            let second = store.nudge(100, 200, 11, 2).unwrap();
            assert_eq!(second.new_head, 10); // 9 + away(0.5 * 2)
                                             // The new entry chains onto the pre-rollup tail.
            let entry = WalEntry {
                prev_hash: first.head_hash,
                local_x: 100,
                local_y: 200,
                numerator: 10,
                denominator: 1,
                head: 10,
                timestamp: 2,
            };
            assert_eq!(entry.hash(), second.head_hash);
            (first, second)
        };
        // Recovery: snapshot + flushed block file + the new-generation WAL.
        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.read_point(100, 200).unwrap(), 10);
        let ema = store.ema_state(100, 200).unwrap().unwrap();
        assert_eq!((ema.numerator, ema.denominator), (10, 1));
        // The chain tail is the latest entry, which lived in generation 2.
        assert_eq!(
            store.last_head_hash(100, 200).unwrap(),
            Some(second.head_hash)
        );
        let r = store.nudge(100, 200, 6, 3).unwrap();
        assert_eq!(store.last_head_hash(100, 200).unwrap(), Some(r.head_hash));
        assert_eq!(store.read_point(100, 200).unwrap(), 8); // 10 + away(0.5 * -4)
        assert_ne!(first.head_hash, second.head_hash);
    }

    #[test]
    fn recovery_tolerates_unpruned_wal_after_snapshot() {
        // Simulate a crash between snapshot rename and WAL deletion.
        let dir = TestDir::new("partial-rollup");
        let (saved, receipt) = {
            let store = BlockStore::open(dir.path()).unwrap();
            let r = store.nudge(5, 6, 3, 1).unwrap();
            let old = dir.path().join(wal::wal_filename(1));
            let bytes = fs::read(&old).unwrap();
            store.rollup().unwrap();
            (bytes, r)
        };
        // Crash point: the covered WAL file reappears alongside the new one.
        fs::write(dir.path().join(wal::wal_filename(1)), saved).unwrap();

        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.read_point(5, 6).unwrap(), 3);
        assert_eq!(store.last_head_hash(5, 6).unwrap(), Some(receipt.head_hash));
        // The covered file was tidied up on open.
        let wals = wal::wal_files(dir.path()).unwrap();
        assert!(wals.iter().all(|(g, _)| *g > 1));
        // Nudging still works on top of the recovered state.
        store.nudge(5, 6, 5, 2).unwrap();
        assert_eq!(store.read_point(5, 6).unwrap(), 4); // (3 + 5) / 2
    }

    #[test]
    fn torn_wal_tail_is_ignored() {
        let dir = TestDir::new("torn-tail");
        let receipt = {
            let store = BlockStore::open(dir.path()).unwrap();
            store.nudge(1, 2, 4, 1).unwrap()
        };
        // Simulate a torn append: 40 of 68 bytes made it to disk.
        let wal_path = dir.path().join(wal::wal_filename(1));
        let mut file = OpenOptions::new().append(true).open(&wal_path).unwrap();
        file.write_all(&[0xEE; 40]).unwrap();

        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.read_point(1, 2).unwrap(), 4);
        assert_eq!(store.last_head_hash(1, 2).unwrap(), Some(receipt.head_hash));
        store.nudge(1, 2, 8, 2).unwrap();
        assert_eq!(store.read_point(1, 2).unwrap(), 6); // (4 + 8) / 2
    }

    #[test]
    fn wal_chain_break_is_detected() {
        let dir = TestDir::new("wal-corrupt");
        {
            let store = BlockStore::open(dir.path()).unwrap();
            store.nudge(1, 1, 5, 1).unwrap();
            store.nudge(1, 1, 6, 2).unwrap();
        }
        // Corrupt the prev_hash of the second entry.
        let wal_path = dir.path().join(wal::wal_filename(1));
        let mut bytes = fs::read(&wal_path).unwrap();
        bytes[68] ^= 0xFF;
        fs::write(&wal_path, bytes).unwrap();

        let err = BlockStore::open(dir.path()).err().expect("must fail");
        assert!(matches!(err, StorageError::WalCorruption(_)));
    }

    #[test]
    fn wal_entry_for_unknown_weight_with_foreign_prev_is_corruption() {
        let dir = TestDir::new("orphan-prev");
        {
            let store = BlockStore::open(dir.path()).unwrap();
            store.nudge(1, 1, 5, 1).unwrap();
        }
        // A replayed entry for a never-nudged weight whose prev_hash is
        // neither zero nor a known chain tail.
        let orphan = WalEntry {
            prev_hash: [0xEE; 32],
            local_x: 2,
            local_y: 2,
            numerator: 1,
            denominator: 1,
            head: 1,
            timestamp: 9,
        };
        let wal_path = dir.path().join(wal::wal_filename(1));
        let mut file = OpenOptions::new().append(true).open(&wal_path).unwrap();
        file.write_all(&orphan.pack()).unwrap();

        let err = BlockStore::open(dir.path()).err().expect("must fail");
        assert!(matches!(err, StorageError::WalCorruption(_)));
    }

    #[test]
    fn block_file_as_directory_is_rejected() {
        let dir = TestDir::new("open-dir-block");
        fs::create_dir(dir.path().join(BLOCK_FILE)).unwrap();
        assert!(BlockStore::open(dir.path()).is_err());
    }

    #[test]
    fn open_under_a_file_path_fails() {
        let dir = TestDir::new("open-blocked");
        let blocker = dir.path().join("blocker");
        File::create(&blocker).unwrap();
        // create_dir_all under a regular file is not a directory error.
        assert!(matches!(
            BlockStore::open(blocker.join("sub")),
            Err(StorageError::Io(_))
        ));
    }

    #[test]
    fn wrong_block_file_size_is_rejected() {
        let dir = TestDir::new("bad-size");
        let file = File::create(dir.path().join(BLOCK_FILE)).unwrap();
        file.set_len(123).unwrap();
        file.sync_all().unwrap();
        let err = BlockStore::open(dir.path()).err().expect("must fail");
        assert!(matches!(
            err,
            StorageError::BlockFileSize {
                actual: 123,
                expected: BLOCK_BYTES
            }
        ));
    }

    #[test]
    fn out_of_bounds_coordinates_are_rejected() {
        let dir = TestDir::new("bounds");
        let store = BlockStore::open(dir.path()).unwrap();
        for (x, y) in [(BLOCK_DIM, 0), (0, BLOCK_DIM), (u32::MAX, u32::MAX)] {
            assert!(matches!(
                store.nudge(x, y, 1, 1),
                Err(StorageError::CoordinateOutOfBounds { .. })
            ));
            assert!(matches!(
                store.read_point(x, y),
                Err(StorageError::CoordinateOutOfBounds { .. })
            ));
            assert!(matches!(
                store.write_head(x, y, 1, 1),
                Err(StorageError::CoordinateOutOfBounds { .. })
            ));
            assert!(matches!(
                store.ema_state(x, y),
                Err(StorageError::CoordinateOutOfBounds { .. })
            ));
        }
        assert!(matches!(
            store.read_rect(BLOCK_DIM - 1, 0, 2, 1),
            Err(StorageError::RectOutOfBounds { .. })
        ));
        assert!(matches!(
            store.read_rect(0, BLOCK_DIM - 1, 1, 2),
            Err(StorageError::RectOutOfBounds { .. })
        ));
        assert!(matches!(
            store.read_rect(u32::MAX, 0, 1, 1),
            Err(StorageError::RectOutOfBounds { .. })
        ));
        // A rect touching the far corner in bounds is fine.
        assert!(store.read_rect(BLOCK_DIM - 1, BLOCK_DIM - 1, 1, 1).is_ok());
    }

    #[test]
    fn write_head_is_a_sovereign_reset() {
        let dir = TestDir::new("write-head");
        {
            let store = BlockStore::open(dir.path()).unwrap();
            // Some prior history at the weight...
            store.nudge(9, 9, 5, 100).unwrap();
            store.nudge(9, 9, 5, 101).unwrap();
            // ...then the operator resets it.
            let receipt = store.write_head(9, 9, 12_345, 1_000).unwrap();
            assert_eq!(receipt.new_head, 12_345);
            assert_eq!(store.read_point(9, 9).unwrap(), 12_345);

            // The reset is a genesis-shaped EMA state, not a raw poke:
            let ema = store.ema_state(9, 9).unwrap().unwrap();
            assert_eq!((ema.numerator, ema.denominator), (12_345, 1));
            assert_eq!(store.last_head_hash(9, 9).unwrap(), Some(receipt.head_hash));
            // The chain tail shows the explicit reset (prev_hash = 0).
            let tail = store.chain_tail(9, 9, 1).unwrap();
            assert_eq!(tail.len(), 1);
            assert_eq!(tail[0].prev_hash, ZERO_HASH);
            assert_eq!(tail[0].numerator, 12_345);
            assert_eq!(tail[0].denominator, 1);

            // Later nudges build ON the reset, rather than erasing it:
            // §7.1 alpha = 0.5, x = 12_345, v = 3 ->
            // 12_345 + round_away(0.5 * (3 - 12_345)) = 12_345 - 6_171 = 6_174.
            let r = store.nudge(9, 9, 3, 2_000).unwrap();
            assert_eq!(r.new_head, 6_174);
            assert_eq!(store.last_head_hash(9, 9).unwrap(), Some(r.head_hash));

            store.rollup().unwrap();
        }
        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.read_point(9, 9).unwrap(), 6_174);
        let ema = store.ema_state(9, 9).unwrap().unwrap();
        assert_eq!((ema.numerator, ema.denominator), (6_174, 1));
    }

    #[test]
    fn read_only_nodes_still_allow_sovereign_resets() {
        let dir = TestDir::new("ro-reset");
        let store = BlockStore::open_with_alpha(dir.path(), 0).unwrap();
        assert!(store.is_read_only());
        assert!(matches!(
            store.nudge(1, 1, 5, 1),
            Err(StorageError::ReadOnly)
        ));
        // alpha = 0 gates the wire, not the operator.
        let receipt = store.write_head(1, 1, 7, 1).unwrap();
        assert_eq!(receipt.new_head, 7);
        assert_eq!(store.read_point(1, 1).unwrap(), 7);
        let ema = store.ema_state(1, 1).unwrap().unwrap();
        assert_eq!((ema.numerator, ema.denominator), (7, 1));
        // The reset folds into the block hash: the block "changed".
        assert_ne!(store.block_hash(), [0; 32]);
    }

    #[test]
    fn block_hash_folds_deterministically_and_survives_restarts() {
        let values = [(1, 1, 10), (1, 1, 20), (2, 2, -5), (1, 1, 7)];
        // Two stores fed the same writes agree on the block hash.
        let mut hashes = Vec::new();
        for tag in ["fold-a", "fold-b"] {
            let dir = TestDir::new(tag);
            let store = BlockStore::open(dir.path()).unwrap();
            assert_eq!(store.block_hash(), [0; 32]); // genesis
            for &(i, x, v) in &values {
                store.nudge(x, x, v, i).unwrap();
            }
            hashes.push(store.block_hash());
        }
        assert_eq!(hashes[0], hashes[1]);
        assert_ne!(hashes[0], [0; 32]);

        // The hash survives restart without a rollup (WAL replay path)...
        let dir = TestDir::new("fold-restart");
        let live = {
            let store = BlockStore::open(dir.path()).unwrap();
            for &(ts, x, v) in &values {
                store.nudge(x, x, v, ts).unwrap();
            }
            store.block_hash()
        };
        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.block_hash(), live);

        // ...and with one (snapshot v2 path).
        let dir = TestDir::new("fold-rollup");
        let live = {
            let store = BlockStore::open(dir.path()).unwrap();
            for &(ts, x, v) in &values {
                store.nudge(x, x, v, ts).unwrap();
            }
            let hash = store.block_hash();
            store.rollup().unwrap();
            hash
        };
        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.block_hash(), live);
        // And it keeps folding after the rollup.
        store.nudge(3, 3, 1, 99).unwrap();
        assert_ne!(store.block_hash(), live);
    }

    #[test]
    fn concurrent_nudges_keep_the_chain_linear() {
        let dir = TestDir::new("concurrent");
        let store = Arc::new(BlockStore::open(dir.path()).unwrap());
        const THREADS: usize = 8;
        const PER_THREAD: usize = 16;

        let receipts: Arc<Mutex<Vec<[u8; 32]>>> = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::new();
        for _ in 0..THREADS {
            let store = Arc::clone(&store);
            let receipts = Arc::clone(&receipts);
            handles.push(std::thread::spawn(move || {
                for i in 0..PER_THREAD {
                    let r = store.nudge(3, 4, 7, i as i64).unwrap();
                    receipts.lock().unwrap().push(r.head_hash);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let receipts = receipts.lock().unwrap();
        assert_eq!(receipts.len(), THREADS * PER_THREAD);

        // Identical values: any interleaving matches the sequential EMA.
        let mut reference = EmaState::genesis(7);
        for _ in 1..THREADS * PER_THREAD {
            reference.nudge(7);
        }
        let ema = store.ema_state(3, 4).unwrap().unwrap();
        assert_eq!(ema, reference);
        let final_hash = store.last_head_hash(3, 4).unwrap().unwrap();
        assert!(receipts.contains(&final_hash));

        // Crash + recover: the interleaved chain must replay cleanly.
        drop(store);
        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.ema_state(3, 4).unwrap().unwrap(), reference);
        assert_eq!(store.last_head_hash(3, 4).unwrap(), Some(final_hash));
        assert_eq!(store.read_point(3, 4).unwrap(), reference.head());
    }

    #[test]
    fn out_of_range_alpha_is_rejected() {
        // §7.1: valid values are 0 (read-only) and 1..=1_000_000 ppm.
        let dir = TestDir::new("alpha-range");
        assert!(BlockStore::open_with_alpha(dir.path(), ALPHA_PPM_LIMIT).is_ok());
        assert!(BlockStore::open_with_alpha(dir.path(), 0).is_ok());
        assert!(matches!(
            BlockStore::open_with_alpha(dir.path(), ALPHA_PPM_LIMIT + 1),
            Err(StorageError::InvalidEmaAlpha { .. })
        ));
        assert!(matches!(
            BlockStore::open_with_alpha(dir.path(), u64::MAX),
            Err(StorageError::InvalidEmaAlpha { .. })
        ));
    }

    #[test]
    fn default_open_uses_the_rfc_default_alpha() {
        let dir = TestDir::new("alpha-default");
        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.ema_alpha_ppm(), 500_000);
        assert_eq!(store.ema_alpha_ppm(), DEFAULT_EMA_ALPHA_PPM);
        assert!(!store.is_read_only());
    }

    #[test]
    fn custom_alpha_drives_the_ema() {
        // alpha = 1/16: a slower blend than the default 0.5.
        let dir = TestDir::new("alpha-62500");
        let mut reference = EmaState::with_alpha(1, 62_500);
        {
            let store = BlockStore::open_with_alpha(dir.path(), 62_500).unwrap();
            assert_eq!(store.ema_alpha_ppm(), 62_500);
            assert!(!store.is_read_only());

            let r = store.nudge(10, 10, 1, 1).unwrap();
            assert_eq!(r.new_head, reference.head());
            for (i, &v) in [2, 3, 4, 5, 6].iter().enumerate() {
                reference.nudge(v);
                let r = store.nudge(10, 10, v, i as i64 + 2).unwrap();
                assert_eq!(r.new_head, reference.head(), "step {i}");
            }
        }
        // The weight is node configuration: reopen with the same
        // value to recover the identical EMA state from the WAL.
        let store = BlockStore::open_with_alpha(dir.path(), 62_500).unwrap();
        assert_eq!(store.ema_state(10, 10).unwrap().unwrap(), reference);
        assert_eq!(store.read_point(10, 10).unwrap(), reference.head());
    }

    #[test]
    fn fresh_read_only_node_rejects_every_nudge() {
        let dir = TestDir::new("readonly-fresh");
        let store = BlockStore::open_with_alpha(dir.path(), 0).unwrap();
        assert_eq!(store.ema_alpha_ppm(), 0);
        assert!(store.is_read_only());
        assert!(matches!(
            store.nudge(0, 0, 1, 1),
            Err(StorageError::ReadOnly)
        ));
        assert_eq!(store.read_point(0, 0).unwrap(), 0);
        assert_eq!(store.ema_state(0, 0).unwrap(), None);
    }

    #[test]
    fn read_only_nodes_reject_nudges_but_serve_reads() {
        let dir = TestDir::new("readonly");
        {
            let store = BlockStore::open(dir.path()).unwrap();
            store.nudge(4, 5, 21, 1).unwrap();
        }
        // Reopen the same block in read-only mode (alpha = 0).
        let store = BlockStore::open_with_alpha(dir.path(), 0).unwrap();
        assert!(matches!(
            store.nudge(4, 5, 8, 2),
            Err(StorageError::ReadOnly)
        ));
        // Historical state, the WAL hash chain, and sovereignty writes work.
        assert_eq!(store.read_point(4, 5).unwrap(), 21);
        let ema = store.ema_state(4, 5).unwrap().unwrap();
        assert_eq!((ema.numerator, ema.denominator), (21, 1));
        assert!(store.last_head_hash(4, 5).unwrap().is_some());
        store.write_head(6, 7, 3, 2).unwrap();
        assert_eq!(store.read_point(6, 7).unwrap(), 3);
        store.rollup().unwrap();

        // Reopen writable: nothing the read-only node rejected leaked in.
        let store = BlockStore::open(dir.path()).unwrap();
        assert_eq!(store.read_point(4, 5).unwrap(), 21);
        let ema = store.ema_state(4, 5).unwrap().unwrap();
        assert_eq!((ema.numerator, ema.denominator), (21, 1));
        assert_eq!(store.read_point(6, 7).unwrap(), 3); // sovereignty write persisted
    }

    #[test]
    fn ema_transitions_match_uws_core_reference() {
        let dir = TestDir::new("ema-ref");
        let store = BlockStore::open(dir.path()).unwrap();
        let values = [3, -7, 100, 0, -100, 5, 5, 5, 42, -42, 7, -7];

        let mut reference = EmaState::genesis(values[0]);
        let r = store.nudge(50, 60, values[0], 1).unwrap();
        assert_eq!(r.new_head, reference.head());
        for (i, &v) in values.iter().enumerate().skip(1) {
            reference.nudge(v);
            let r = store.nudge(50, 60, v, i as i64).unwrap();
            assert_eq!(r.new_head, reference.head(), "step {i}");
        }
        assert_eq!(store.ema_state(50, 60).unwrap().unwrap(), reference);
    }

    #[test]
    fn chain_tail_returns_recent_entries_newest_first() {
        let dir = TestDir::new("chain-tail");
        let store = BlockStore::open(dir.path()).unwrap();
        let receipts: Vec<_> = (0..5)
            .map(|i| store.nudge(7, 8, i, i as i64).unwrap())
            .collect();

        let tail = store.chain_tail(7, 8, 3).unwrap();
        assert_eq!(tail.len(), 3);
        // Newest first, chain-continuous: the newer entry's prev_hash is
        // the older entry's hash.
        assert_eq!(tail[0].head, receipts[4].new_head);
        assert_eq!(tail[0].prev_hash, receipts[3].head_hash);
        assert_eq!(tail[0].prev_hash, tail[1].hash());

        // Depth beyond history returns everything.
        let all = store.chain_tail(7, 8, 100).unwrap();
        assert_eq!(all.len(), 5);
        assert_eq!(all[4].prev_hash, ZERO_HASH);

        // Other weights have no entries.
        assert!(store.chain_tail(9, 9, 5).unwrap().is_empty());

        // After a rollup the pruned entries are no longer individually
        // retained (the snapshot keeps only the chain tail).
        store.rollup().unwrap();
        assert!(store.chain_tail(7, 8, 5).unwrap().is_empty());

        assert!(matches!(
            store.chain_tail(524_288, 0, 1),
            Err(StorageError::CoordinateOutOfBounds { .. })
        ));
    }

    #[test]
    fn rollup_task_runs_periodically_and_stops() {
        let dir = TestDir::new("task");
        let store = Arc::new(BlockStore::open(dir.path()).unwrap());
        let task = RollupTask::start(Arc::clone(&store), Duration::from_millis(40));

        store.nudge(1, 1, 8, 1).unwrap();
        // Poll instead of a fixed sleep: machine load varies wildly while
        // every test in the suite holds its own 1 TiB store open.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while store.current_wal_gen() <= 1 {
            assert!(
                std::time::Instant::now() < deadline,
                "rollups should have run"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        task.stop(); // joins the thread
        store.nudge(2, 2, 3, 2).unwrap();
        assert_eq!(store.read_point(2, 2).unwrap(), 3);
        assert_eq!(store.read_point(1, 1).unwrap(), 8);
    }

    #[test]
    fn rollup_task_survives_rollup_failures() {
        let dir = TestDir::new("task-fail");
        let store = Arc::new(BlockStore::open(dir.path()).unwrap());
        // Sabotage BEFORE the first rollup can run: occupy the next WAL
        // filename with a directory, so every rotation fails with EISDIR
        // deterministically (no filesystem race to fight).
        fs::create_dir(dir.path().join(wal::wal_filename(2))).unwrap();
        let task = RollupTask::start(Arc::clone(&store), Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(120));
        // The loop keeps running and stop() still joins cleanly.
        task.stop();
        // The store itself is unharmed: the failed rotations never swapped
        // the WAL, so nudges still land in generation 1.
        assert_eq!(store.current_wal_gen(), 1);
        store.nudge(2, 2, 3, 2).unwrap();
        assert_eq!(store.read_point(2, 2).unwrap(), 3);
    }
}
