//! Signed Endpoint Records and the resolver cache (RFC-0001 §5).

use crate::error::NetError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::HashMap;
use std::sync::Arc;
use uws_core::coords::BlockId;
use uws_core::dag::Inventory;

/// §5.2 rule 2: resolvers refuse endpoint records dated more than this
/// many seconds ahead of their own clock, so a runaway or vandalized
/// timestamp cannot permanently brick resolution under the
/// strictly-higher rule — no legitimate later record could ever beat one
/// stamped arbitrarily far ahead.
pub const MAX_FUTURE_SKEW: i64 = 600;

/// The mutable location of one block: signed, timestamped, gossiped (§5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointRecord {
    pub block: BlockId,
    pub timestamp: i64,
    pub addr: String,
}

impl EndpointRecord {
    /// The §5.1 fields preceding the signature.
    fn signed_prefix(&self) -> Vec<u8> {
        let addr = self.addr.as_bytes();
        let mut out = Vec::with_capacity(26 + addr.len());
        out.extend_from_slice(&self.block.x.to_le_bytes());
        out.extend_from_slice(&self.block.y.to_le_bytes());
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&(addr.len() as u16).to_le_bytes());
        out.extend_from_slice(addr);
        out
    }

    /// Sign the record with the block owner's key.
    pub fn sign(&self, signing_key: &SigningKey) -> SignedEndpointRecord {
        let signature = signing_key.sign(&self.signed_prefix()).to_bytes();
        SignedEndpointRecord {
            record: self.clone(),
            signature,
        }
    }
}

/// An `EndpointRecord` plus its Ed25519 signature (§5.1).
#[derive(Clone, Debug)]
pub struct SignedEndpointRecord {
    record: EndpointRecord,
    signature: [u8; 64],
}

impl SignedEndpointRecord {
    pub fn block(&self) -> BlockId {
        self.record.block
    }

    pub fn timestamp(&self) -> i64 {
        self.record.timestamp
    }

    pub fn addr(&self) -> &str {
        &self.record.addr
    }

    pub fn record(&self) -> &EndpointRecord {
        &self.record
    }

    /// Full §5.1 wire encoding: signed fields followed by the signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.record.signed_prefix();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parse the §5.1 wire encoding, validating the exact length and
    /// the 255-byte `addr` cap.
    pub fn decode(bytes: &[u8]) -> Result<Self, NetError> {
        let malformed = |detail: &str| NetError::Malformed(format!("endpoint record: {detail}"));
        if bytes.len() < 26 + 64 {
            return Err(malformed("shorter than the fixed fields"));
        }
        let block = BlockId {
            x: i64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes")),
            y: i64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes")),
        };
        let timestamp = i64::from_le_bytes(bytes[16..24].try_into().expect("8 bytes"));
        let addr_len = u16::from_le_bytes(bytes[24..26].try_into().expect("2 bytes")) as usize;
        if addr_len > crate::frame::MAX_ADDR_LEN {
            return Err(malformed("addr_len exceeds the 255-byte cap (§5.1)"));
        }
        if bytes.len() != 26 + addr_len + 64 {
            return Err(malformed("addr_len does not match the record length"));
        }
        let addr = String::from_utf8(bytes[26..26 + addr_len].to_vec())
            .map_err(|_| malformed("addr is not UTF-8"))?;
        let signature: [u8; 64] = bytes[26 + addr_len..].try_into().expect("64 bytes");
        Ok(Self {
            record: EndpointRecord {
                block,
                timestamp,
                addr,
            },
            signature,
        })
    }

    /// Verify the signature under the given public key.
    pub fn verify(&self, public_key: &VerifyingKey) -> bool {
        let signature = Signature::from_bytes(&self.signature);
        public_key
            .verify(&self.record.signed_prefix(), &signature)
            .is_ok()
    }

    /// Verify the signature under a raw public key: an invalid curve point
    /// simply fails verification (§5.2 rule 1).
    pub fn verify_bytes(&self, public_key: &[u8; 32]) -> bool {
        VerifyingKey::from_bytes(public_key).is_ok_and(|key| self.verify(&key))
    }
}

/// A resolver cache of verified endpoint records, keyed by block.
#[derive(Debug, Default)]
pub struct EndpointCache {
    entries: HashMap<BlockId, Arc<SignedEndpointRecord>>,
}

impl EndpointCache {
    /// Apply §5.2 resolution rules: verify the signature against the block
    /// owner registered in the local inventory (rule 1), refuse records
    /// dated unreasonably far ahead, then replace the cached record only
    /// if the timestamp is strictly higher (rule 2). Returns whether the
    /// cache changed.
    pub fn apply(
        &mut self,
        record: SignedEndpointRecord,
        inventory: &Inventory,
    ) -> Result<bool, NetError> {
        let Some(owner) = inventory.owner(record.block()) else {
            return Err(NetError::UntrustedEndpoint(format!(
                "block {:?} is not claimed in the local inventory",
                record.block()
            )));
        };
        if !record.verify_bytes(&owner.public_key) {
            return Err(NetError::UntrustedEndpoint(
                "signature does not match the inventory owner".into(),
            ));
        }
        if record.timestamp() > crate::server::unix_now() + MAX_FUTURE_SKEW {
            // Refuse outright — don't cache, don't treat as seen: the
            // sender's next cycle (with a sane clock) retries.
            return Ok(false);
        }
        if let Some(existing) = self.entries.get(&record.block()) {
            if record.timestamp() <= existing.timestamp() {
                return Ok(false);
            }
        }
        self.entries.insert(record.block(), Arc::new(record));
        Ok(true)
    }

    /// Cache this node's own freshly signed record (we signed it ourselves;
    /// it is trusted by construction).
    pub fn insert_own(&mut self, record: SignedEndpointRecord) {
        self.entries.insert(record.block(), Arc::new(record));
    }

    pub fn get(&self, block: BlockId) -> Option<Arc<SignedEndpointRecord>> {
        self.entries.get(&block).cloned()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uws_core::claim::{derive_block, ClaimRecord};
    use uws_core::coords::BlockId;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn b(x: i64, y: i64) -> BlockId {
        BlockId { x, y }
    }

    /// An inventory that knows `block` is owned by `seed`'s key (the block
    /// must be the §3.3 derivation of that key).
    fn inventory_with_claim(seed: u8) -> Inventory {
        let mut inv = Inventory::new();
        let signing_key = key(seed);
        let block = derive_block(&signing_key.verifying_key().to_bytes());
        let mut claim = ClaimRecord {
            seq: 0,
            block,
            public_key: signing_key.verifying_key().to_bytes(),
            pow_nonce: 0,
            previous: None,
            next: None,
            mirror_id: None,
            signature: [0; 64],
        };
        claim.sign(&signing_key);
        inv.insert(claim).expect("valid claim");
        inv
    }

    #[test]
    fn record_round_trip_and_verification() {
        let record = EndpointRecord {
            block: b(3, -7),
            timestamp: 1_700_000_123,
            addr: "203.0.113.5:9000".into(),
        }
        .sign(&key(5));

        let bytes = record.encode();
        let parsed = SignedEndpointRecord::decode(&bytes).unwrap();
        assert_eq!(parsed.block(), b(3, -7));
        assert_eq!(parsed.timestamp(), 1_700_000_123);
        assert_eq!(parsed.addr(), "203.0.113.5:9000");
        assert_eq!(parsed.encode(), bytes);
        assert!(parsed.verify(&key(5).verifying_key()));
        assert!(!parsed.verify(&key(6).verifying_key()));
        // Raw-byte verification: valid key passes, garbage key fails.
        assert!(parsed.verify_bytes(&key(5).verifying_key().to_bytes()));
        assert!(!parsed.verify_bytes(&[0xFF; 32])); // not a curve point
    }

    #[test]
    fn decode_rejects_malformed_lengths() {
        let record = EndpointRecord {
            block: b(0, 0),
            timestamp: 1,
            addr: "[::1]:9000".into(),
        }
        .sign(&key(1));
        let bytes = record.encode();
        assert!(SignedEndpointRecord::decode(&bytes[..bytes.len() - 1]).is_err());
        // Corrupted addr_len.
        let mut bad = bytes.clone();
        bad[24] = 0xEE;
        assert!(SignedEndpointRecord::decode(&bad).is_err());
        assert!(SignedEndpointRecord::decode(&[]).is_err());
    }

    #[test]
    fn decode_rejects_non_utf8_addr() {
        // Valid header, addr_len = 2, but the addr bytes are not UTF-8.
        let mut bytes = vec![0u8; 26];
        bytes[24..26].copy_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&[0xFF, 0xFE]);
        bytes.extend_from_slice(&[0u8; 64]);
        assert!(SignedEndpointRecord::decode(&bytes).is_err());
    }

    #[test]
    fn accessors_expose_the_record_and_cache_size() {
        let record = EndpointRecord {
            block: b(3, 3),
            timestamp: 9,
            addr: "10.0.0.9:1".into(),
        }
        .sign(&key(4));
        assert_eq!(record.record().block, b(3, 3));
        assert_eq!(record.record().timestamp, 9);
        assert_eq!(record.record().addr, "10.0.0.9:1");

        let mut cache = EndpointCache::default();
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);
        cache.insert_own(record);
        assert!(!cache.is_empty());
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn decode_rejects_oversized_addr() {
        // §5.1: addr_len MUST NOT exceed 255. A record whose declared
        // addr_len is 256 bytes is malformed even when self-consistent.
        let mut bytes = vec![0u8; 26];
        bytes[24..26].copy_from_slice(&256u16.to_le_bytes());
        bytes.extend_from_slice(&vec![0u8; 256]);
        bytes.extend_from_slice(&[0u8; 64]);
        assert!(SignedEndpointRecord::decode(&bytes).is_err());

        // The maximum legal record parses: addr_len exactly 255.
        let long = "a".repeat(255);
        let record = EndpointRecord {
            block: b(1, 1),
            timestamp: 2,
            addr: long.clone(),
        }
        .sign(&key(2));
        let bytes = record.encode();
        assert_eq!(bytes.len(), crate::frame::MAX_ENDPOINT_RECORD);
        let parsed = SignedEndpointRecord::decode(&bytes).unwrap();
        assert_eq!(parsed.addr(), long);
    }

    #[test]
    fn future_dated_records_are_refused() {
        // §5.2 rule 2: a record more than MAX_FUTURE_SKEW seconds ahead
        // of the local clock is refused — not cached, not an error — so
        // a runaway or vandalized timestamp cannot permanently brick
        // resolution under the strictly-higher rule (no legitimate
        // later record could ever beat one stamped arbitrarily ahead).
        let inv = inventory_with_claim(21);
        let block = inv.known_blocks()[0];
        let mut cache = EndpointCache::default();
        let now = crate::server::unix_now();

        // Within the tolerance: cached normally.
        let within = EndpointRecord {
            block,
            timestamp: now + 60,
            addr: "10.0.0.6:9000".into(),
        }
        .sign(&key(21));
        assert!(cache
            .apply(within, &inv)
            .expect("within the skew tolerance"));
        assert_eq!(cache.get(block).unwrap().timestamp(), now + 60);

        // Far ahead: silently refused; the cache keeps the old record.
        let far = EndpointRecord {
            block,
            timestamp: now + 3600,
            addr: "10.9.9.9:9000".into(),
        }
        .sign(&key(21));
        assert!(!cache.apply(far, &inv).expect("refused silently"));
        assert_eq!(cache.get(block).unwrap().timestamp(), now + 60);

        // The refusal is not sticky: a sane record still applies.
        let sane = EndpointRecord {
            block,
            timestamp: now + 400,
            addr: "10.0.0.7:9000".into(),
        }
        .sign(&key(21));
        assert!(cache
            .apply(sane, &inv)
            .expect("strictly higher and within skew"));
    }

    #[test]
    fn cache_applies_section_5_2_rules() {
        let inv = inventory_with_claim(9);
        let block = inv.known_blocks()[0];
        let mut cache = EndpointCache::default();

        let v1 = EndpointRecord {
            block,
            timestamp: 100,
            addr: "10.0.0.1:9000".into(),
        }
        .sign(&key(9));
        assert!(cache.apply(v1.clone(), &inv).unwrap());
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(block).unwrap().addr(), "10.0.0.1:9000");

        // Rule 2: same-or-older timestamps are ignored.
        let stale = EndpointRecord {
            block,
            timestamp: 100,
            addr: "10.0.0.2:9000".into(),
        }
        .sign(&key(9));
        assert!(!cache.apply(stale, &inv).unwrap());
        assert_eq!(cache.get(block).unwrap().addr(), "10.0.0.1:9000");

        // Rule 1: the signature must verify against the inventory owner.
        let forged = EndpointRecord {
            block,
            timestamp: 200,
            addr: "10.0.0.3:9000".into(),
        }
        .sign(&key(8)); // different key
        assert!(matches!(
            cache.apply(forged, &inv),
            Err(NetError::UntrustedEndpoint(_))
        ));

        // Unclaimed blocks are rejected outright.
        let unknown = EndpointRecord {
            block: b(2, 2),
            timestamp: 300,
            addr: "10.0.0.4:9000".into(),
        }
        .sign(&key(9));
        assert!(matches!(
            cache.apply(unknown, &inv),
            Err(NetError::UntrustedEndpoint(_))
        ));

        // A newer verified record replaces the cached one.
        let v2 = EndpointRecord {
            block,
            timestamp: 200,
            addr: "10.0.0.5:9000".into(),
        }
        .sign(&key(9));
        assert!(cache.apply(v2, &inv).unwrap());
        assert_eq!(cache.get(block).unwrap().addr(), "10.0.0.5:9000");
        assert_eq!(cache.get(block).unwrap().timestamp(), 200);
    }
}
