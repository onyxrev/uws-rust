#![deny(unsafe_code)]

//! UWS block storage (RFC-0001 §7): the 1 TiB sparse, 32x32 micro-tiled
//! HEAD array, the append-only per-weight hash-chained WAL, the sparse EMA
//! index, and 60-second rollups with crash recovery.
//!
//! `mmap` is the sole module permitted to contain `unsafe` (SPEC
//! guardrail 1); everything else is `unsafe`-free by the crate-level deny.

pub mod error;
#[allow(unsafe_code)]
pub mod mmap;
pub mod snapshot;
pub mod store;
pub mod wal;

pub use error::StorageError;
pub use store::{BlockStore, NudgeReceipt, RollupTask, DEFAULT_ROLLUP_INTERVAL};
pub use wal::WalEntry;

#[cfg(test)]
pub(crate) mod testutil;
