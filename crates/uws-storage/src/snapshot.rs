//! The persistent sparse EMA index snapshot, written during rollups.
//!
//! The snapshot carries the `(numerator, denominator, last_hash)` state of
//! every nudged weight plus the highest WAL generation it covers. Recovery
//! loads the snapshot first, then replays WAL files with a newer
//! generation — so a crash between snapshot rename and WAL deletion is
//! harmless, and WAL entries already covered are skipped.

use crate::error::StorageError;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

/// Filename of the durable snapshot inside the data directory.
pub const SNAPSHOT_FILE: &str = "ema-snapshot.bin";
const SNAPSHOT_TMP: &str = "ema-snapshot.tmp";
const SNAPSHOT_MAGIC: &[u8; 8] = b"UWSSNAP2";
const HEADER_SIZE: usize = 56; // magic 8 + covered_wal_gen 8 + block_hash 32 + count 8
const ENTRY_SIZE: usize = 56; // local_x 4 + local_y 4 + numerator 8 + denominator 8 + last_hash 32

/// Test-only injection point for the §7.3 crash window: `write` fails
/// *after* the rename is already visible — the narrow failure that,
/// with a rotate-last rollup order, would leave a durable snapshot
/// covering a WAL generation that is still active. Keyed to one data
/// directory and one-shot, so parallel tests are unaffected.
#[cfg(test)]
pub(crate) static FAIL_AFTER_RENAME_FOR: std::sync::Mutex<Option<std::path::PathBuf>> =
    std::sync::Mutex::new(None);

/// Arm the post-rename failure for the next `write` targeting `dir`.
#[cfg(test)]
pub(crate) fn fail_after_rename_for(dir: &std::path::Path) {
    *FAIL_AFTER_RENAME_FOR.lock().unwrap() = Some(dir.to_path_buf());
}

/// EMA state for one weight, as persisted by a rollup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotEntry {
    pub local_x: u32,
    pub local_y: u32,
    pub numerator: i64,
    pub denominator: u64,
    pub last_hash: [u8; 32],
}

/// A full sparse EMA index snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmaSnapshot {
    /// Every WAL file with generation `<= covered_wal_gen` is represented.
    pub covered_wal_gen: u64,
    /// The rolling block hash (§7.4) as of the covered generation.
    pub block_hash: [u8; 32],
    pub entries: Vec<SnapshotEntry>,
}

impl EmaSnapshot {
    fn pack(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_SIZE + self.entries.len() * ENTRY_SIZE);
        out.extend_from_slice(SNAPSHOT_MAGIC);
        out.extend_from_slice(&self.covered_wal_gen.to_le_bytes());
        out.extend_from_slice(&self.block_hash);
        out.extend_from_slice(&(self.entries.len() as u64).to_le_bytes());
        for e in &self.entries {
            out.extend_from_slice(&e.local_x.to_le_bytes());
            out.extend_from_slice(&e.local_y.to_le_bytes());
            out.extend_from_slice(&e.numerator.to_le_bytes());
            out.extend_from_slice(&e.denominator.to_le_bytes());
            out.extend_from_slice(&e.last_hash);
        }
        out
    }

    fn unpack(bytes: &[u8]) -> Result<Self, StorageError> {
        let corrupt = |detail: &str| StorageError::SnapshotCorruption(detail.to_string());
        if bytes.len() < HEADER_SIZE || &bytes[0..8] != SNAPSHOT_MAGIC {
            return Err(corrupt("bad magic or truncated header"));
        }
        let covered_wal_gen = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
        let block_hash: [u8; 32] = bytes[16..48].try_into().expect("32 bytes");
        let count = u64::from_le_bytes(bytes[48..56].try_into().expect("8 bytes")) as usize;
        if bytes.len() != HEADER_SIZE + count * ENTRY_SIZE {
            return Err(corrupt("entry count does not match file length"));
        }
        let mut entries = Vec::with_capacity(count);
        let mut off = HEADER_SIZE;
        for _ in 0..count {
            entries.push(SnapshotEntry {
                local_x: u32::from_le_bytes(bytes[off..off + 4].try_into().expect("4 bytes")),
                local_y: u32::from_le_bytes(bytes[off + 4..off + 8].try_into().expect("4 bytes")),
                numerator: i64::from_le_bytes(
                    bytes[off + 8..off + 16].try_into().expect("8 bytes"),
                ),
                denominator: u64::from_le_bytes(
                    bytes[off + 16..off + 24].try_into().expect("8 bytes"),
                ),
                last_hash: bytes[off + 24..off + 56].try_into().expect("32 bytes"),
            });
            off += ENTRY_SIZE;
        }
        Ok(Self {
            covered_wal_gen,
            block_hash,
            entries,
        })
    }
}

/// Atomically write the snapshot: serialize to a temp file, `fsync`, rename,
/// then `fsync` the directory so the rename itself survives power loss.
pub fn write(dir: &Path, snapshot: &EmaSnapshot) -> io::Result<()> {
    let tmp_path = dir.join(SNAPSHOT_TMP);
    let mut file = File::create(&tmp_path)?;
    file.write_all(&snapshot.pack())?;
    file.sync_all()?;
    fs::rename(&tmp_path, dir.join(SNAPSHOT_FILE))?;
    // Simulated directory-fsync failure: the rename is already visible,
    // so the on-disk snapshot has advanced even though `write` fails.
    #[cfg(test)]
    {
        let mut armed = FAIL_AFTER_RENAME_FOR.lock().unwrap();
        if armed.as_deref() == Some(dir) {
            *armed = None; // one-shot
            return Err(io::Error::other("injected post-rename snapshot failure"));
        }
    }
    // Directory fsync: makes the rename durable (RFC-0001 §7.3).
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Load the snapshot, or `None` when no snapshot exists yet.
pub fn load(dir: &Path) -> Result<Option<EmaSnapshot>, StorageError> {
    let Ok(mut file) = File::open(dir.join(SNAPSHOT_FILE)) else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(EmaSnapshot::unpack(&bytes)?))
}

/// Remove a stale temp file left by a crash mid-write.
pub fn cleanup_tmp(dir: &Path) {
    let _ = fs::remove_file(dir.join(SNAPSHOT_TMP));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestDir;

    fn sample() -> EmaSnapshot {
        EmaSnapshot {
            covered_wal_gen: 7,
            block_hash: [0x55; 32],
            entries: vec![
                SnapshotEntry {
                    local_x: 1,
                    local_y: 2,
                    numerator: -9,
                    denominator: 4,
                    last_hash: [0x11; 32],
                },
                SnapshotEntry {
                    local_x: 524_287,
                    local_y: 0,
                    numerator: 31,
                    denominator: 32,
                    last_hash: [0x22; 32],
                },
            ],
        }
    }

    #[test]
    fn round_trip_through_disk() {
        let dir = TestDir::new("snap-round");
        write(dir.path(), &sample()).unwrap();
        assert_eq!(load(dir.path()).unwrap(), Some(sample()));
        // Writing again replaces atomically (tmp is consumed).
        write(dir.path(), &sample()).unwrap();
        assert_eq!(load(dir.path()).unwrap(), Some(sample()));
        assert!(!dir.path().join(SNAPSHOT_TMP).exists());
    }

    #[test]
    fn missing_file_loads_none() {
        let dir = TestDir::new("snap-missing");
        assert_eq!(load(dir.path()).unwrap(), None);
    }

    #[test]
    fn v1_snapshots_are_rejected() {
        // The pre-block-hash format is not readable; the draft takes a
        // clean break (no deployed networks to migrate).
        let dir = TestDir::new("snap-v1");
        let mut bytes = b"UWSSNAP1".to_vec();
        bytes.extend_from_slice(&[0u8; 40]);
        fs::write(dir.path().join(SNAPSHOT_FILE), bytes).unwrap();
        assert!(matches!(
            load(dir.path()),
            Err(StorageError::SnapshotCorruption(_))
        ));
    }

    #[test]
    fn bad_magic_is_corruption() {
        let dir = TestDir::new("snap-magic");
        fs::write(dir.path().join(SNAPSHOT_FILE), b"NOTSNAP1....").unwrap();
        assert!(matches!(
            load(dir.path()),
            Err(StorageError::SnapshotCorruption(_))
        ));
    }

    #[test]
    fn truncated_entries_are_corruption() {
        let dir = TestDir::new("snap-trunc");
        write(dir.path(), &sample()).unwrap();
        let path = dir.path().join(SNAPSHOT_FILE);
        let bytes = fs::read(&path).unwrap();
        fs::write(&path, &bytes[..bytes.len() - 10]).unwrap();
        assert!(matches!(
            load(dir.path()),
            Err(StorageError::SnapshotCorruption(_))
        ));
    }

    #[test]
    fn cleanup_tmp_removes_stale_temp() {
        let dir = TestDir::new("snap-tmp");
        fs::write(dir.path().join(SNAPSHOT_TMP), b"junk").unwrap();
        cleanup_tmp(dir.path());
        assert!(!dir.path().join(SNAPSHOT_TMP).exists());
    }

    #[test]
    fn write_to_a_missing_directory_fails() {
        let dir = TestDir::new("snap-write-fail");
        let missing = dir.path().join("gone");
        assert!(write(&missing, &sample()).is_err());
    }

    #[test]
    fn load_from_a_directory_is_an_io_error() {
        let dir = TestDir::new("snap-dir-read");
        // File::open on a directory succeeds on Unix; read_to_end fails.
        fs::create_dir(dir.path().join(SNAPSHOT_FILE)).unwrap();
        assert!(matches!(load(dir.path()), Err(StorageError::Io(_))));
    }
}
