//! Errors produced by the wire protocol.

use core::fmt;
use std::io;
use uws_storage::StorageError;

/// Errors from the transport, framing, or protocol layers.
#[derive(Debug)]
pub enum NetError {
    /// Underlying socket or I/O failure.
    Io(io::Error),
    /// The identification banner was malformed or unexpected (§6.1).
    Banner(String),
    /// The Noise handshake or a transport message failed to decrypt.
    Handshake(String),
    /// The server's static key did not match the inventory key (§6.1).
    KeyMismatch,
    /// A frame or payload violated protocol structure.
    Malformed(String),
    /// The peer closed the connection.
    Closed,
    /// The peer replied with an `ERROR` frame.
    Server { code: u8, detail: String },
    /// Storage-layer failure.
    Storage(StorageError),
    /// An endpoint record failed inventory verification (§5.2).
    UntrustedEndpoint(String),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "network I/O failure: {e}"),
            Self::Banner(detail) => write!(f, "bad identification banner: {detail}"),
            Self::Handshake(detail) => write!(f, "noise handshake failure: {detail}"),
            Self::KeyMismatch => write!(
                f,
                "server static key does not match the Global Inventory key"
            ),
            Self::Malformed(detail) => write!(f, "malformed frame: {detail}"),
            Self::Closed => write!(f, "peer closed the connection"),
            Self::Server { code, detail } => write!(f, "server error 0x{code:02X}: {detail}"),
            Self::Storage(e) => write!(f, "storage failure: {e}"),
            Self::UntrustedEndpoint(detail) => write!(f, "untrusted endpoint record: {detail}"),
        }
    }
}

impl std::error::Error for NetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Storage(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for NetError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Self::Closed
        } else {
            Self::Io(e)
        }
    }
}

impl From<StorageError> for NetError {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

impl From<uws_core::error::CoreError> for NetError {
    fn from(e: uws_core::error::CoreError) -> Self {
        Self::Malformed(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn display_messages_are_stable() {
        assert_eq!(
            NetError::KeyMismatch.to_string(),
            "server static key does not match the Global Inventory key"
        );
        assert_eq!(NetError::Closed.to_string(), "peer closed the connection");
        let err = NetError::Server {
            code: 0x01,
            detail: "bad rect".into(),
        };
        assert_eq!(err.to_string(), "server error 0x01: bad rect");
        let err = NetError::Malformed("short header".into());
        assert_eq!(err.to_string(), "malformed frame: short header");
    }

    #[test]
    fn all_display_variants_and_conversions() {
        use uws_storage::StorageError;
        assert_eq!(
            NetError::Banner("weird".into()).to_string(),
            "bad identification banner: weird"
        );
        assert_eq!(
            NetError::Handshake("bad".into()).to_string(),
            "noise handshake failure: bad"
        );
        let untrusted = NetError::UntrustedEndpoint("forged".into());
        assert_eq!(untrusted.to_string(), "untrusted endpoint record: forged");
        assert!(untrusted.source().is_none());
        let io_err = NetError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "pipe gone"));
        assert_eq!(io_err.to_string(), "network I/O failure: pipe gone");
        assert_eq!(NetError::Closed.to_string(), "peer closed the connection");
        // Storage errors convert and render with their own message.
        let storage: NetError = StorageError::ReadOnly.into();
        assert!(matches!(storage, NetError::Storage(_)));
        assert_eq!(
            storage.to_string(),
            "storage failure: nudge rejected: node is read-only (max_den = 0)"
        );
        assert!(storage.source().is_some());
    }

    #[test]
    fn unexpected_eof_maps_to_closed() {
        let err: NetError = io::Error::new(io::ErrorKind::UnexpectedEof, "eof").into();
        assert!(matches!(err, NetError::Closed));
        let err: NetError = io::Error::new(io::ErrorKind::ConnectionRefused, "no").into();
        assert!(matches!(err, NetError::Io(_)));
        assert!(err.source().is_some());
    }
}
