//! The mmap-backed HEAD array.
//!
//! This is the ONLY file in the workspace permitted to contain `unsafe`
//! (SPEC guardrail 1): reinterpreting the mapped bytes as `[AtomicI32]`
//! and sharing the mapping across threads cannot be verified by the type
//! system alone.

use std::fs::File;
use std::io;
use std::sync::atomic::AtomicI32;

use memmap2::MmapMut;

/// A memory-mapped `int32` HEAD array with lock-free atomic access.
pub struct HeadArray {
    map: MmapMut,
    len_weights: usize,
}

// SAFETY: `MmapMut` owns the mapping; every access to the mapped bytes
// goes through `AtomicI32` loads and stores (never through a `&mut [u8]`
// view), so shared references from multiple threads are data-race free.
unsafe impl Sync for HeadArray {}

impl std::fmt::Debug for HeadArray {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeadArray")
            .field("len_weights", &self.len_weights)
            .finish()
    }
}

impl HeadArray {
    /// Map the whole file as a HEAD array of `len_weights` weights.
    pub fn map(file: &File, len_weights: usize) -> io::Result<Self> {
        // SAFETY: the caller opens the block file with write access and is
        // the only writer (one BlockStore per data directory, RFC-0001 §7);
        // no other handle modifies the file while the mapping is alive.
        let map = unsafe { MmapMut::map_mut(file) }?;
        let expected = len_weights
            .checked_mul(4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
        if map.len() != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("mapped {} bytes, expected {expected}", map.len()),
            ));
        }
        Ok(Self { map, len_weights })
    }

    /// The HEAD array as a lock-free atomic slice.
    ///
    /// The slice borrows `self`, so it cannot outlive the mapping.
    pub fn as_atomic_i32(&self) -> &[AtomicI32] {
        // SAFETY: the mapping starts at a page boundary, so the 4-byte
        // alignment of AtomicI32 holds; `len_weights` was validated against
        // the mapping length in `map`; the returned slice borrows `self`, so
        // it cannot be used after the mapping is dropped; and all access is
        // through atomics, so aliasing is race-free.
        unsafe {
            std::slice::from_raw_parts(self.map.as_ptr() as *const AtomicI32, self.len_weights)
        }
    }

    /// Flush one byte range of the mapping to disk (`msync`).
    ///
    /// `offset` and `len` must be page-aligned for the underlying `msync`.
    pub fn flush_range(&self, offset: usize, len: usize) -> io::Result<()> {
        self.map.flush_range(offset, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TestDir;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::sync::atomic::Ordering;

    #[test]
    fn atomic_reads_and_writes() {
        let dir = TestDir::new("mmap-rw");
        let path = dir.path().join("heads.bin");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        file.set_len(4096).unwrap();

        let heads = HeadArray::map(&file, 1024).unwrap();
        let debug = format!("{heads:?}");
        assert!(debug.contains("len_weights: 1024"), "got: {debug}");
        let slice = heads.as_atomic_i32();
        assert_eq!(slice.len(), 1024);
        assert_eq!(slice[0].load(Ordering::Relaxed), 0); // zero-initialized
        slice[0].store(42, Ordering::Relaxed);
        slice[1023].store(-7, Ordering::Relaxed);
        assert_eq!(slice[0].load(Ordering::Relaxed), 42);
        assert_eq!(slice[1023].load(Ordering::Relaxed), -7);
        // 4096 is page-aligned: flush is valid.
        heads.flush_range(0, 4096).unwrap();
    }

    #[test]
    fn size_mismatch_is_rejected() {
        let dir = TestDir::new("mmap-size");
        let path = dir.path().join("heads.bin");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        file.write_all(&[0u8; 8]).unwrap();
        // 8 bytes on disk, but 4 weights = 16 bytes expected.
        let err = HeadArray::map(&file, 4).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let err = HeadArray::map(&file, usize::MAX).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
