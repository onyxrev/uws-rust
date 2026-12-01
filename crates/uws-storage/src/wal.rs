//! The append-only Write-Ahead Log (RFC-0001 §7.2): fixed 68-byte entries
//! forming a per-weight BLAKE3 hash chain, in generation-numbered files.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};

/// Serialized size of one WAL entry.
pub const WAL_ENTRY_SIZE: usize = 68;

const OFF_PREV_HASH: usize = 0;
const OFF_LOCAL_X: usize = 32;
const OFF_LOCAL_Y: usize = 36;
const OFF_NUMERATOR: usize = 40;
const OFF_DENOMINATOR: usize = 48;
const OFF_HEAD: usize = 56;
const OFF_TIMESTAMP: usize = 60;

/// One accepted weight update (68 bytes on disk, RFC-0001 §7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalEntry {
    pub prev_hash: [u8; 32],
    pub local_x: u32,
    pub local_y: u32,
    pub numerator: i64,
    pub denominator: u64,
    pub head: i32,
    pub timestamp: i64,
}

impl WalEntry {
    /// Serialize to the exact 68-byte little-endian layout.
    pub fn pack(&self) -> [u8; WAL_ENTRY_SIZE] {
        let mut b = [0u8; WAL_ENTRY_SIZE];
        b[OFF_PREV_HASH..OFF_PREV_HASH + 32].copy_from_slice(&self.prev_hash);
        b[OFF_LOCAL_X..OFF_LOCAL_X + 4].copy_from_slice(&self.local_x.to_le_bytes());
        b[OFF_LOCAL_Y..OFF_LOCAL_Y + 4].copy_from_slice(&self.local_y.to_le_bytes());
        b[OFF_NUMERATOR..OFF_NUMERATOR + 8].copy_from_slice(&self.numerator.to_le_bytes());
        b[OFF_DENOMINATOR..OFF_DENOMINATOR + 8].copy_from_slice(&self.denominator.to_le_bytes());
        b[OFF_HEAD..OFF_HEAD + 4].copy_from_slice(&self.head.to_le_bytes());
        b[OFF_TIMESTAMP..OFF_TIMESTAMP + 8].copy_from_slice(&self.timestamp.to_le_bytes());
        b
    }

    /// Parse a packed entry. The slice length is fixed, so parsing is total.
    pub fn unpack(bytes: &[u8; WAL_ENTRY_SIZE]) -> Self {
        Self {
            prev_hash: bytes[OFF_PREV_HASH..OFF_PREV_HASH + 32]
                .try_into()
                .expect("32 bytes"),
            local_x: u32::from_le_bytes(
                bytes[OFF_LOCAL_X..OFF_LOCAL_X + 4]
                    .try_into()
                    .expect("4 bytes"),
            ),
            local_y: u32::from_le_bytes(
                bytes[OFF_LOCAL_Y..OFF_LOCAL_Y + 4]
                    .try_into()
                    .expect("4 bytes"),
            ),
            numerator: i64::from_le_bytes(
                bytes[OFF_NUMERATOR..OFF_NUMERATOR + 8]
                    .try_into()
                    .expect("8 bytes"),
            ),
            denominator: u64::from_le_bytes(
                bytes[OFF_DENOMINATOR..OFF_DENOMINATOR + 8]
                    .try_into()
                    .expect("8 bytes"),
            ),
            head: i32::from_le_bytes(bytes[OFF_HEAD..OFF_HEAD + 4].try_into().expect("4 bytes")),
            timestamp: i64::from_le_bytes(
                bytes[OFF_TIMESTAMP..OFF_TIMESTAMP + 8]
                    .try_into()
                    .expect("8 bytes"),
            ),
        }
    }

    /// BLAKE3 hash over the packed 68 bytes: the `head_hash` returned to
    /// nudging clients, and the next entry's `prev_hash` (RFC-0001 §7.2).
    pub fn hash(&self) -> [u8; 32] {
        *blake3::hash(&self.pack()).as_bytes()
    }
}

/// Filename for WAL generation `gen`.
pub fn wal_filename(gen: u64) -> String {
    format!("wal-{gen:012}.bin")
}

/// Parse a WAL filename back into its generation, if it is one.
pub fn parse_wal_gen(file_name: &str) -> Option<u64> {
    let stem = file_name.strip_prefix("wal-")?.strip_suffix(".bin")?;
    stem.parse().ok()
}

/// All WAL files in `dir`, sorted by ascending generation.
pub fn wal_files(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if let Some(gen) = parse_wal_gen(name) {
            out.push((gen, entry.path()));
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// An open WAL file, positioned for appends. Carries the rolling block
/// hash (§7.4), folded on every append.
pub struct Wal {
    file: File,
    gen: u64,
    hash: [u8; 32],
    /// Byte offset of the next append: the file's length at open time,
    /// so a torn tail left by a crashed process is skipped, never
    /// overwritten (appends go to the file end regardless).
    offset: u64,
}

/// Fold one entry into the rolling block hash (RFC-0001 §7.4).
pub fn fold_block_hash(prev: &[u8; 32], entry: &WalEntry) -> [u8; 32] {
    let mut chain = Vec::with_capacity(64);
    chain.extend_from_slice(prev);
    chain.extend_from_slice(&entry.pack());
    *blake3::hash(&chain).as_bytes()
}

impl Wal {
    /// Open (creating if needed) the WAL file for generation `gen`, with a
    /// zero (genesis) block hash.
    pub fn create(dir: &Path, gen: u64) -> io::Result<Self> {
        Self::with_hash(dir, gen, [0; 32])
    }

    /// Open (creating if needed) the WAL file for generation `gen`,
    /// continuing the block hash from a snapshot or replay.
    pub fn with_hash(dir: &Path, gen: u64, hash: [u8; 32]) -> io::Result<Self> {
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(dir.join(wal_filename(gen)))?;
        let offset = file.metadata()?.len();
        Ok(Self {
            file,
            gen,
            hash,
            offset,
        })
    }

    /// The generation of this WAL file.
    pub fn gen(&self) -> u64 {
        self.gen
    }

    /// The rolling block hash as of the last appended entry (§7.4).
    pub fn block_hash(&self) -> [u8; 32] {
        self.hash
    }

    /// A duplicate of the WAL file handle for lock-free `fsync`
    /// (`BlockStore::sync_wal` group commit): the duplicate shares the
    /// same open file description, so `sync_all` on it flushes every
    /// append that completed before the call, including appends made
    /// through the original handle.
    pub fn sync_handle(&self) -> io::Result<File> {
        self.file.try_clone()
    }

    /// Append one 68-byte entry, folding the block hash. Returns the
    /// byte offset the entry landed at (the `GET_CHAIN` index).
    pub fn append(&mut self, entry: &WalEntry) -> io::Result<u64> {
        self.file.write_all(&entry.pack())?;
        let at = self.offset;
        self.offset += WAL_ENTRY_SIZE as u64;
        self.hash = fold_block_hash(&self.hash, entry);
        Ok(at)
    }
}

/// Read every intact entry from a WAL file. A torn trailing write (file
/// length not a multiple of 68) is the expected crash signature and is
/// ignored.
pub fn read_entries(path: &Path) -> io::Result<Vec<WalEntry>> {
    let mut reader = BufReader::new(File::open(path)?);
    let mut entries = Vec::new();
    let mut buf = [0u8; WAL_ENTRY_SIZE];
    loop {
        match reader.read_exact(&mut buf) {
            Ok(()) => entries.push(WalEntry::unpack(&buf)),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestDir;
    use std::fs;

    fn sample() -> WalEntry {
        WalEntry {
            prev_hash: [0xAB; 32],
            local_x: 123_456,
            local_y: 654_321,
            numerator: -7,
            denominator: 9,
            head: -3,
            timestamp: 1_700_000_123,
        }
    }

    #[test]
    fn packed_layout_matches_rfc_offsets() {
        let e = sample();
        let b = e.pack();
        assert_eq!(b.len(), 68);
        assert_eq!(&b[0..32], &[0xAB; 32]);
        assert_eq!(b[32..36], 123_456u32.to_le_bytes());
        assert_eq!(b[36..40], 654_321u32.to_le_bytes());
        assert_eq!(b[40..48], (-7i64).to_le_bytes());
        assert_eq!(b[48..56], 9u64.to_le_bytes());
        assert_eq!(b[56..60], (-3i32).to_le_bytes());
        assert_eq!(b[60..68], 1_700_000_123i64.to_le_bytes());
    }

    #[test]
    fn pack_unpack_round_trip() {
        let e = sample();
        assert_eq!(WalEntry::unpack(&e.pack()), e);
        assert_eq!(WalEntry::unpack(&e.pack()).pack(), e.pack());
    }

    #[test]
    fn hash_is_deterministic_and_sensitive() {
        let e = sample();
        assert_eq!(e.hash(), e.hash());
        let mut other = e.clone();
        other.head += 1;
        assert_ne!(e.hash(), other.hash());
    }

    #[test]
    fn filename_generation_round_trip() {
        for gen in [0u64, 1, 42, 9_999_999, u64::MAX] {
            assert_eq!(parse_wal_gen(&wal_filename(gen)), Some(gen));
        }
        assert_eq!(wal_filename(1), "wal-000000000001.bin");
        assert_eq!(parse_wal_gen("block.bin"), None);
        assert_eq!(parse_wal_gen("wal-1.tmp"), None);
        assert_eq!(parse_wal_gen("wal-abc.bin"), None);
        assert_eq!(parse_wal_gen("ema-snapshot.bin"), None);
    }

    #[test]
    fn wal_files_sorted_by_generation() {
        let dir = TestDir::new("wal-sort");
        for gen in [3u64, 1, 2] {
            Wal::create(dir.path(), gen).unwrap();
        }
        let files = wal_files(dir.path()).unwrap();
        assert_eq!(
            files.iter().map(|(g, _)| *g).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
    }

    #[test]
    fn append_and_read_entries_round_trip() {
        let dir = TestDir::new("wal-append");
        let mut wal = Wal::create(dir.path(), 1).unwrap();
        assert_eq!(wal.gen(), 1);
        let e1 = sample();
        let mut e2 = sample();
        e2.prev_hash = e1.hash();
        let at1 = wal.append(&e1).unwrap();
        let at2 = wal.append(&e2).unwrap();
        // Appends report their landing offsets, in file order.
        assert_eq!((at1, at2), (0, WAL_ENTRY_SIZE as u64));

        let path = dir.path().join(wal_filename(1));
        assert_eq!(fs::metadata(&path).unwrap().len(), 2 * 68);
        assert_eq!(read_entries(&path).unwrap(), vec![e1, e2]);
    }

    #[test]
    fn torn_tail_offsets_are_never_reused() {
        // A crashed process can leave a torn tail; the reopened WAL must
        // start counting offsets from the file end (garbage included),
        // so indexed offsets never collide with appended entries.
        let dir = TestDir::new("wal-torn-offset");
        let mut wal = Wal::create(dir.path(), 1).unwrap();
        let e1 = sample();
        wal.append(&e1).unwrap();
        let mut file = OpenOptions::new()
            .append(true)
            .open(dir.path().join(wal_filename(1)))
            .unwrap();
        file.write_all(&[0xEE; 40]).unwrap();
        drop(file);

        let mut wal = Wal::with_hash(dir.path(), 1, [7; 32]).unwrap();
        let at = wal.append(&e1).unwrap();
        assert_eq!(at, (68 + 40) as u64);
        assert!(wal.sync_handle().is_ok());
    }

    #[test]
    fn torn_tail_is_ignored() {
        let dir = TestDir::new("wal-torn");
        let mut wal = Wal::create(dir.path(), 1).unwrap();
        let e1 = sample();
        wal.append(&e1).unwrap();
        // Simulate a torn second append: 40 of 68 bytes made it to disk.
        let path = dir.path().join(wal_filename(1));
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[0xEE; 40]).unwrap();

        assert_eq!(read_entries(&path).unwrap(), vec![e1]);
    }

    #[test]
    fn read_entries_from_a_directory_fails() {
        let dir = TestDir::new("wal-dir-read");
        // Opening a directory succeeds on Unix; reading fails (EISDIR).
        let inner = dir.path().join(wal_filename(1));
        fs::create_dir(&inner).unwrap();
        assert!(read_entries(&inner).is_err());
    }

    #[test]
    fn create_in_a_missing_directory_fails() {
        let dir = TestDir::new("wal-missing-parent");
        let missing = dir.path().join("no-such-dir");
        assert!(Wal::create(&missing, 1).is_err());
    }

    // APFS rejects non-UTF-8 filenames outright, so this branch is only
    // reachable on filesystems such as ext4 that allow arbitrary bytes.
    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_filenames_are_skipped() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let dir = TestDir::new("wal-nonutf8");
        File::create(dir.path().join(OsStr::from_bytes(&[0xFF, 0xFE]))).unwrap();
        Wal::create(dir.path(), 5).unwrap();
        let files = wal_files(dir.path()).unwrap();
        assert_eq!(files.iter().map(|(g, _)| *g).collect::<Vec<_>>(), vec![5]);
    }
}
