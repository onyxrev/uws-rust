//! Error type shared by all UWS core operations.

use core::fmt;

/// Errors produced while validating or inserting Claim Records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreError {
    /// Claim Record `flags` uses bits reserved for future use (bits `3..63`).
    InvalidFlags,
    /// Non-zero bytes in a field that MUST be zero (non-canonical encoding).
    NonCanonical,
    /// Block coordinates outside the valid range `[-2^44, 2^44 - 1]`.
    BlockOutOfBounds,
    /// Ed25519 signature verification failed.
    InvalidSignature,
    /// A parent Claim Record is not present in the local DAG.
    UnknownParent([u8; 32]),
    /// `(block_x, block_y)` does not equal the self-certifying derivation
    /// of `public_key` (RFC-0001 §3.3).
    BlockNotDerived,
    /// The record's PoW hash has fewer leading zero bits than the local
    /// `min_claim_pow` threshold (RFC-0001 §4.5). `have` is the record's
    /// difficulty, `need` the enforced minimum.
    PowBelowMinimum { have: u32, need: u32 },
    /// A parent of the record was rejected by the local proof-of-work
    /// policy (RFC-0001 §4.5): the parent will never exist locally, so
    /// the record is permanently unresolvable and is rejected with it.
    PowAncestorRejected { parent: [u8; 32] },
    /// A PoW grind exhausted the 64-bit nonce space without meeting the
    /// target difficulty (RFC-0001 §4.5).
    GrindExhausted,
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFlags => write!(f, "claim record uses reserved flag bits"),
            Self::NonCanonical => write!(f, "claim record is not canonically encoded"),
            Self::BlockOutOfBounds => write!(f, "block coordinates out of bounds"),
            Self::InvalidSignature => write!(f, "invalid Ed25519 signature"),
            Self::UnknownParent(hash) => write!(
                f,
                "unknown parent record {}",
                hash.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ),
            Self::BlockNotDerived => write!(
                f,
                "block coordinates do not match the self-certifying derivation of public_key"
            ),
            Self::PowBelowMinimum { have, need } => write!(
                f,
                "claim proof of work has {have} leading zero bits, local policy requires {need}"
            ),
            Self::PowAncestorRejected { parent } => write!(
                f,
                "claim parent {} was rejected by local proof-of-work policy",
                parent
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
            Self::GrindExhausted => {
                write!(f, "proof-of-work grind exhausted the 64-bit nonce space")
            }
        }
    }
}

impl std::error::Error for CoreError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn display_messages_are_stable() {
        assert_eq!(
            CoreError::InvalidFlags.to_string(),
            "claim record uses reserved flag bits"
        );
        assert_eq!(
            CoreError::NonCanonical.to_string(),
            "claim record is not canonically encoded"
        );
        assert_eq!(
            CoreError::BlockOutOfBounds.to_string(),
            "block coordinates out of bounds"
        );
        assert_eq!(
            CoreError::InvalidSignature.to_string(),
            "invalid Ed25519 signature"
        );
        let unknown = CoreError::UnknownParent([0xAB; 32]);
        let msg = unknown.to_string();
        assert!(msg.starts_with("unknown parent record "));
        assert!(msg.contains("abababab"));
    }

    #[test]
    fn usable_as_std_error() {
        let boxed: Box<dyn std::error::Error> = Box::new(CoreError::InvalidSignature);
        assert_eq!(boxed.to_string(), "invalid Ed25519 signature");
        let err: CoreError = CoreError::UnknownParent([1; 32]);
        assert!(err.source().is_none());
    }

    #[test]
    fn pow_error_messages_are_stable() {
        let err = CoreError::PowBelowMinimum { have: 3, need: 8 };
        assert_eq!(
            err.to_string(),
            "claim proof of work has 3 leading zero bits, local policy requires 8"
        );
        let err = CoreError::PowAncestorRejected { parent: [0xAB; 32] };
        let msg = err.to_string();
        assert!(msg.starts_with("claim parent "));
        assert!(msg.contains("abababab"));
        assert_eq!(
            CoreError::GrindExhausted.to_string(),
            "proof-of-work grind exhausted the 64-bit nonce space"
        );
    }
}
