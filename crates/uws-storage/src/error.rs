//! Errors produced by the block store.

use core::fmt;
use std::io;

use super::store::BLOCK_DIM;

/// Errors from opening or operating a [`crate::BlockStore`].
#[derive(Debug)]
pub enum StorageError {
    /// Underlying filesystem or I/O failure.
    Io(io::Error),
    /// A single coordinate is outside `0 .. 2^19`.
    CoordinateOutOfBounds { x: u32, y: u32 },
    /// A rectangle exceeds the `2^19` block edge.
    RectOutOfBounds {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
    /// `block.bin` does not have the expected 1 TiB logical size.
    BlockFileSize { actual: u64, expected: u64 },
    /// A WAL entry does not extend the per-weight hash chain.
    WalCorruption(String),
    /// The EMA snapshot file is malformed.
    SnapshotCorruption(String),
    /// The node is read-only (`max_den = 0`); nudges are rejected.
    ReadOnly,
    /// `max_den` is neither `0` (read-only) nor within `1 ..= 2^31`
    /// (RFC-0001 §7.1); larger values can overflow the int64 EMA
    /// numerator.
    InvalidMaxDen { max_den: u64 },
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "storage I/O failure: {e}"),
            Self::CoordinateOutOfBounds { x, y } => {
                write!(f, "coordinate ({x}, {y}) outside 0 .. {BLOCK_DIM}")
            }
            Self::RectOutOfBounds {
                x,
                y,
                width,
                height,
            } => write!(
                f,
                "rect ({x}, {y}) + {width}x{height} exceeds the block edge"
            ),
            Self::BlockFileSize { actual, expected } => {
                write!(f, "block file is {actual} bytes, expected {expected}")
            }
            Self::WalCorruption(detail) => write!(f, "WAL corruption: {detail}"),
            Self::SnapshotCorruption(detail) => write!(f, "EMA snapshot corruption: {detail}"),
            Self::ReadOnly => write!(f, "nudge rejected: node is read-only (max_den = 0)"),
            Self::InvalidMaxDen { max_den } => write!(
                f,
                "max_den {max_den} out of range: 0 (read-only) or 1..=2^31 (RFC-0001 §7.1)"
            ),
        }
    }
}

impl std::error::Error for StorageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for StorageError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn display_messages_are_stable() {
        let oob = StorageError::CoordinateOutOfBounds { x: 1, y: 2 };
        assert_eq!(oob.to_string(), "coordinate (1, 2) outside 0 .. 524288");
        let rect = StorageError::RectOutOfBounds {
            x: 1,
            y: 2,
            width: 3,
            height: 4,
        };
        assert_eq!(rect.to_string(), "rect (1, 2) + 3x4 exceeds the block edge");
        let size = StorageError::BlockFileSize {
            actual: 123,
            expected: crate::store::BLOCK_BYTES,
        };
        assert_eq!(
            size.to_string(),
            format!(
                "block file is 123 bytes, expected {}",
                crate::store::BLOCK_BYTES
            )
        );
        assert_eq!(
            StorageError::WalCorruption("boom".into()).to_string(),
            "WAL corruption: boom"
        );
        assert_eq!(
            StorageError::SnapshotCorruption("snap".into()).to_string(),
            "EMA snapshot corruption: snap"
        );
        assert_eq!(
            StorageError::ReadOnly.to_string(),
            "nudge rejected: node is read-only (max_den = 0)"
        );
        assert_eq!(
            StorageError::InvalidMaxDen {
                max_den: 1u64 << 40
            }
            .to_string(),
            "max_den 1099511627776 out of range: 0 (read-only) or 1..=2^31 (RFC-0001 §7.1)"
        );
        let io_err = StorageError::Io(io::Error::new(io::ErrorKind::NotFound, "gone"));
        assert_eq!(io_err.to_string(), "storage I/O failure: gone");
    }

    #[test]
    fn io_errors_convert_and_carry_a_source() {
        let err = StorageError::from(io::Error::new(io::ErrorKind::PermissionDenied, "nope"));
        assert!(matches!(err, StorageError::Io(_)));
        assert!(err.source().is_some());
        assert!(err.source().unwrap().to_string().contains("nope"));
        assert!(StorageError::WalCorruption("x".into()).source().is_none());
    }
}
