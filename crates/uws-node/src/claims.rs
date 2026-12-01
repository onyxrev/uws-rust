//! The on-disk copy of the node's DAG: an append-only file of raw
//! 256-byte Claim Records (`claims.bin`).
//!
//! The file is a durability cache for the local inventory — every record
//! in it is self-verifying (Ed25519-signed, self-certifying block), so a
//! torn tail or bit rot only loses records that gossip re-fetches. Appends
//! are therefore plain `write_all` calls without per-append fsync.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use uws_core::claim::{ClaimRecord, RECORD_SIZE};

/// An append-only claims file plus the set of record hashes already in it.
#[derive(Debug)]
pub struct ClaimsFile {
    file: File,
    persisted: HashSet<[u8; 32]>,
}

impl ClaimsFile {
    /// Open (creating if needed) `<dir>/claims.bin`, returning the file plus
    /// every intact record it currently holds. A torn trailing write is
    /// ignored; structurally invalid 256-byte chunks are dropped.
    pub fn open(dir: &Path) -> Result<(Self, Vec<ClaimRecord>), String> {
        let path = dir.join("claims.bin");
        let bytes = fs::read(&path).unwrap_or_default();
        let mut loaded = Vec::new();
        let mut persisted = HashSet::new();
        for chunk in bytes.chunks(RECORD_SIZE) {
            if chunk.len() != RECORD_SIZE {
                break; // torn tail
            }
            let packed: [u8; RECORD_SIZE] = chunk.try_into().expect("chunk of exact record size");
            match ClaimRecord::unpack(&packed) {
                Ok(record) => {
                    persisted.insert(record.record_hash());
                    loaded.push(record);
                }
                Err(_) => continue, // corrupt chunk: skip, never re-append
            }
        }
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("opening {path:?}: {e}"))?;
        Ok((Self { file, persisted }, loaded))
    }

    /// Append one record (idempotent by hash).
    pub fn append(&mut self, record: &ClaimRecord) {
        let hash = record.record_hash();
        if self.persisted.insert(hash) {
            let _ = self.file.write_all(&record.pack());
        }
    }

    /// Append every inventory record not yet persisted. Returns how many
    /// records were appended.
    pub fn append_new_from(&mut self, inventory: &uws_core::dag::Inventory) -> usize {
        let mut appended = 0;
        for record in inventory.records() {
            let hash = record.record_hash();
            if self.persisted.insert(hash) {
                let _ = self.file.write_all(&record.pack());
                appended += 1;
            }
        }
        appended
    }

    /// Number of distinct records known to be persisted.
    pub fn len(&self) -> usize {
        self.persisted.len()
    }

    pub fn is_empty(&self) -> bool {
        self.persisted.is_empty()
    }
}
