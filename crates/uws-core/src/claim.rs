//! The fixed 256-byte Claim Record and its canonical wire encoding
//! (RFC-0001 §4.1, §4.2).

use crate::coords::{is_valid_block_id, BlockId};
use crate::error::CoreError;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Total serialized size of a Claim Record.
pub const RECORD_SIZE: usize = 256;

/// Number of leading record bytes covered by the Ed25519 signature.
pub const SIGNED_PREFIX: usize = 192;

/// Flag bit 0: `previous` field is present.
pub const FLAG_HAS_PREV: u64 = 1 << 0;
/// Flag bit 1: `next` field is present.
pub const FLAG_HAS_NEXT: u64 = 1 << 1;
/// Flag bit 2: `mirror_id` field is present.
pub const FLAG_HAS_MIRROR_ID: u64 = 1 << 2;

/// Bits `3..63` of `flags` are reserved and MUST be zero.
const KNOWN_FLAGS: u64 = FLAG_HAS_PREV | FLAG_HAS_NEXT | FLAG_HAS_MIRROR_ID;

/// The all-zero BLAKE3 hash; marks an absent parent (genesis / single tip).
pub const ZERO_HASH: [u8; 32] = [0; 32];

/// The 45-bit mask of the self-certifying derivation (§3.3).
const DERIVE_MASK: u64 = 0x1FFF_FFFF_FFFF;

/// Derive the self-certifying Block ID for an Ed25519 public key
/// (RFC-0001 §3.3): BLAKE3(pk), two little-endian 48-bit words, masked to
/// 45 bits and sign-extended.
pub fn derive_block(public_key: &[u8; 32]) -> BlockId {
    let hash = blake3::hash(public_key);
    let bytes = hash.as_bytes();
    BlockId {
        x: derive_component(&bytes[0..6]),
        y: derive_component(&bytes[6..12]),
    }
}

fn derive_component(bytes: &[u8]) -> i64 {
    let mut word = [0u8; 8];
    word[..6].copy_from_slice(bytes);
    let value = u64::from_le_bytes(word) & DERIVE_MASK;
    // Sign-extend the 45-bit value: bit 44 becomes the sign.
    ((value << 19) as i64) >> 19
}

// Fixed little-endian field offsets (RFC-0001 §4.1).
// Offsets 8..OFF_BLOCK_X are reserved and MUST be zero on the wire.
const OFF_SEQ: usize = 0;
const OFF_BLOCK_X: usize = 64;
const OFF_BLOCK_Y: usize = 72;
const OFF_PUBLIC_KEY: usize = 80;
const OFF_POW_NONCE: usize = 112;
const OFF_FLAGS: usize = 120;
const OFF_PREVIOUS: usize = 128;
const OFF_NEXT: usize = 144;
const OFF_MIRROR_ID: usize = 160;
const OFF_SIGNATURE: usize = 192;

/// A cryptographically signed claim binding a Block ID to an
/// Ed25519 public key. Stored records are never mutated; an owner
/// supersedes earlier records with a higher `seq` (§4.2).
///
/// Fields marked "MUST be zero" in the RFC are represented as `Option`s:
/// `None` always packs as zeros, and `unpack` rejects non-zero bytes when
/// the corresponding flag is unset (canonical encoding, §4.2 rule 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimRecord {
    /// Monotonic per-owner sequence (§4.2): `0` mints the block, and
    /// each owner re-issue increments it; the authoritative record for
    /// a block is the highest `seq`. Wire bytes 8..64 are reserved and
    /// always zero.
    pub seq: u64,
    pub block: BlockId,
    pub public_key: [u8; 32],
    /// Proof-of-work nonce (§4.5): an arbitrary value ground so the
    /// record's PoW hash meets the minter's target difficulty. Any
    /// value — including one yielding zero leading zero bits — is
    /// structurally valid; difficulty is enforced as node-local policy.
    pub pow_nonce: u64,
    pub previous: Option<BlockId>,
    pub next: Option<BlockId>,
    pub mirror_id: Option<[u8; 32]>,
    pub signature: [u8; 64],
}

impl ClaimRecord {
    /// Flags implied by the optional fields. Always canonical: the wire value
    /// is derived, never stored, so a record cannot carry inconsistent flags.
    pub fn flags(&self) -> u64 {
        let mut flags = 0;
        if self.previous.is_some() {
            flags |= FLAG_HAS_PREV;
        }
        if self.next.is_some() {
            flags |= FLAG_HAS_NEXT;
        }
        if self.mirror_id.is_some() {
            flags |= FLAG_HAS_MIRROR_ID;
        }
        flags
    }

    /// Serialize to the exact 256-byte little-endian layout of §4.1.
    pub fn pack(&self) -> [u8; RECORD_SIZE] {
        let mut b = [0u8; RECORD_SIZE];
        b[OFF_SEQ..OFF_SEQ + 8].copy_from_slice(&self.seq.to_le_bytes());
        // Bytes 8..64 are reserved and stay zero by construction.
        b[OFF_BLOCK_X..OFF_BLOCK_X + 8].copy_from_slice(&self.block.x.to_le_bytes());
        b[OFF_BLOCK_Y..OFF_BLOCK_Y + 8].copy_from_slice(&self.block.y.to_le_bytes());
        b[OFF_PUBLIC_KEY..OFF_PUBLIC_KEY + 32].copy_from_slice(&self.public_key);
        b[OFF_POW_NONCE..OFF_POW_NONCE + 8].copy_from_slice(&self.pow_nonce.to_le_bytes());
        b[OFF_FLAGS..OFF_FLAGS + 8].copy_from_slice(&self.flags().to_le_bytes());
        if let Some(prev) = self.previous {
            b[OFF_PREVIOUS..OFF_PREVIOUS + 8].copy_from_slice(&prev.x.to_le_bytes());
            b[OFF_PREVIOUS + 8..OFF_PREVIOUS + 16].copy_from_slice(&prev.y.to_le_bytes());
        }
        if let Some(next) = self.next {
            b[OFF_NEXT..OFF_NEXT + 8].copy_from_slice(&next.x.to_le_bytes());
            b[OFF_NEXT + 8..OFF_NEXT + 16].copy_from_slice(&next.y.to_le_bytes());
        }
        if let Some(mirror) = self.mirror_id {
            b[OFF_MIRROR_ID..OFF_MIRROR_ID + 32].copy_from_slice(&mirror);
        }
        b[OFF_SIGNATURE..OFF_SIGNATURE + 64].copy_from_slice(&self.signature);
        b
    }

    /// Parse a 256-byte record, enforcing the structural rules of §4.2:
    /// reserved regions MUST be zero and unset optional fields MUST be
    /// canonically zero.
    pub fn unpack(bytes: &[u8; RECORD_SIZE]) -> Result<Self, CoreError> {
        let flags =
            u64::from_le_bytes(bytes[OFF_FLAGS..OFF_FLAGS + 8].try_into().expect("8 bytes"));
        if flags & !KNOWN_FLAGS != 0 {
            return Err(CoreError::InvalidFlags);
        }
        // Canonical encoding (§4.2 rule 3): the reserved region MUST be
        // zero, as must every flag-gated field left unset below.
        ensure_zero(&bytes[8..OFF_BLOCK_X])?;

        let seq = u64::from_le_bytes(bytes[OFF_SEQ..OFF_SEQ + 8].try_into().expect("8 bytes"));
        let block = BlockId {
            x: i64::from_le_bytes(
                bytes[OFF_BLOCK_X..OFF_BLOCK_X + 8]
                    .try_into()
                    .expect("8 bytes"),
            ),
            y: i64::from_le_bytes(
                bytes[OFF_BLOCK_Y..OFF_BLOCK_Y + 8]
                    .try_into()
                    .expect("8 bytes"),
            ),
        };
        let public_key: [u8; 32] = bytes[OFF_PUBLIC_KEY..OFF_PUBLIC_KEY + 32]
            .try_into()
            .expect("32 bytes");
        let pow_nonce = u64::from_le_bytes(
            bytes[OFF_POW_NONCE..OFF_POW_NONCE + 8]
                .try_into()
                .expect("8 bytes"),
        );

        let previous: Option<BlockId> = if flags & FLAG_HAS_PREV == 0 {
            ensure_zero(&bytes[OFF_PREVIOUS..OFF_NEXT])?;
            None
        } else {
            Some(BlockId {
                x: i64::from_le_bytes(
                    bytes[OFF_PREVIOUS..OFF_PREVIOUS + 8]
                        .try_into()
                        .expect("8 bytes"),
                ),
                y: i64::from_le_bytes(
                    bytes[OFF_PREVIOUS + 8..OFF_PREVIOUS + 16]
                        .try_into()
                        .expect("8 bytes"),
                ),
            })
        };
        let next: Option<BlockId> = if flags & FLAG_HAS_NEXT == 0 {
            ensure_zero(&bytes[OFF_NEXT..OFF_MIRROR_ID])?;
            None
        } else {
            Some(BlockId {
                x: i64::from_le_bytes(bytes[OFF_NEXT..OFF_NEXT + 8].try_into().expect("8 bytes")),
                y: i64::from_le_bytes(
                    bytes[OFF_NEXT + 8..OFF_NEXT + 16]
                        .try_into()
                        .expect("8 bytes"),
                ),
            })
        };
        let mirror_id: Option<[u8; 32]> = if flags & FLAG_HAS_MIRROR_ID == 0 {
            ensure_zero(&bytes[OFF_MIRROR_ID..OFF_SIGNATURE])?;
            None
        } else {
            Some(
                bytes[OFF_MIRROR_ID..OFF_MIRROR_ID + 32]
                    .try_into()
                    .expect("32 bytes"),
            )
        };
        let signature: [u8; 64] = bytes[OFF_SIGNATURE..OFF_SIGNATURE + 64]
            .try_into()
            .expect("64 bytes");

        Ok(Self {
            seq,
            block,
            public_key,
            pow_nonce,
            previous,
            next,
            mirror_id,
            signature,
        })
    }

    /// BLAKE3 record hash over all 256 serialized bytes (§4.1).
    pub fn record_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.pack()).as_bytes()
    }

    /// The §4.5 PoW hash: BLAKE3 over the unsigned body, which is
    /// exactly the Ed25519 signed prefix. Because `pow_nonce` lies
    /// inside this region, the nonce cannot be mutated without
    /// invalidating the signature — no third party can re-grind a
    /// minted record into a duplicate hash.
    pub fn pow_hash(&self) -> [u8; 32] {
        let packed = self.pack();
        *blake3::hash(&packed[..SIGNED_PREFIX]).as_bytes()
    }

    /// The record's §4.5 difficulty: leading zero bits of `pow_hash`.
    pub fn pow_difficulty(&self) -> u32 {
        leading_zero_bits(&self.pow_hash())
    }

    /// Grind `pow_nonce` (starting from 0, deterministic) until the
    /// §4.5 PoW hash carries at least `min_bits` leading zero bits,
    /// then sign exactly once. Returns the nonce used. The grind is a
    /// pure BLAKE3 loop over the fixed 192-byte unsigned body — the
    /// signature is not recomputed per attempt — so verification by
    /// receivers stays one BLAKE3 pass plus the usual §4.2 checks.
    ///
    /// `min_bits = 0` accepts the first nonce (nonce 0); values above
    /// what a 64-bit nonce space can plausibly reach fail with
    /// [`CoreError::GrindExhausted`] after the full sweep.
    pub fn mine_pow(&mut self, signing_key: &SigningKey, min_bits: u32) -> Result<u64, CoreError> {
        // The unsigned body is fixed for the whole grind: only the 8
        // nonce bytes at offset 112 change between attempts.
        let mut body = [0u8; SIGNED_PREFIX];
        body.copy_from_slice(&self.pack()[..SIGNED_PREFIX]);
        let mut nonce: u64 = 0;
        loop {
            body[OFF_POW_NONCE..OFF_POW_NONCE + 8].copy_from_slice(&nonce.to_le_bytes());
            let hash = blake3::hash(&body);
            if leading_zero_bits(hash.as_bytes()) >= min_bits {
                self.pow_nonce = nonce;
                self.sign(signing_key);
                return Ok(nonce);
            }
            nonce = nonce.checked_add(1).ok_or(CoreError::GrindExhausted)?;
        }
    }

    /// Sign bytes `[0..191]` with the given key and store the signature.
    pub fn sign(&mut self, signing_key: &SigningKey) {
        let bytes = self.pack();
        self.signature = signing_key.sign(&bytes[..SIGNED_PREFIX]).to_bytes();
    }

    /// Verify the Ed25519 signature over bytes `[0..191]` under `public_key`.
    pub fn verify_signature(&self) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.public_key) else {
            return false;
        };
        let signature = Signature::from_bytes(&self.signature);
        let bytes = self.pack();
        key.verify(&bytes[..SIGNED_PREFIX], &signature).is_ok()
    }

    /// Check Block ID bounds (§4.2 rule 2). Structural encoding rules are
    /// enforced by `unpack`; signature verification is `verify_signature`.
    pub fn validate(&self) -> Result<(), CoreError> {
        if is_valid_block_id(self.block) {
            Ok(())
        } else {
            Err(CoreError::BlockOutOfBounds)
        }
    }
}

fn ensure_zero(bytes: &[u8]) -> Result<(), CoreError> {
    if bytes.iter().any(|&b| b != 0) {
        Err(CoreError::NonCanonical)
    } else {
        Ok(())
    }
}

/// Leading zero bits of a 256-bit hash, byte-major (§4.5): 0 for a hash
/// starting with a set bit, 8 per leading zero byte, 256 for the
/// all-zero hash.
pub fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut bits = 0;
    for &byte in hash {
        if byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coords::BLOCK_BOUND;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    /// A record exercising every optional field.
    fn sample_record() -> ClaimRecord {
        let mut r = ClaimRecord {
            seq: 12,
            block: BlockId { x: -3, y: 7 },
            public_key: key(9).verifying_key().to_bytes(),
            pow_nonce: 0x0123_4567_89AB_CDEF,
            previous: Some(BlockId { x: -4, y: 5 }),
            next: Some(BlockId { x: 99, y: -99 }),
            mirror_id: Some([7; 32]),
            signature: [0; 64],
        };
        r.sign(&key(9));
        r
    }

    /// A bare genesis record with no optional fields.
    fn minimal_record() -> ClaimRecord {
        let mut r = ClaimRecord {
            seq: 0,
            block: BlockId { x: 0, y: 0 },
            public_key: key(1).verifying_key().to_bytes(),
            pow_nonce: 1,
            previous: None,
            next: None,
            mirror_id: None,
            signature: [0; 64],
        };
        r.sign(&key(1));
        r
    }

    fn expect(bytes: &[u8], offset: usize, expected: &[u8]) {
        assert_eq!(
            &bytes[offset..offset + expected.len()],
            expected,
            "mismatch at offset {offset}"
        );
    }

    #[test]
    fn flags_derivation() {
        assert_eq!(
            sample_record().flags(),
            FLAG_HAS_PREV | FLAG_HAS_NEXT | FLAG_HAS_MIRROR_ID
        );
        assert_eq!(minimal_record().flags(), 0);
        let mut r = minimal_record();
        r.mirror_id = Some([9; 32]);
        assert_eq!(r.flags(), FLAG_HAS_MIRROR_ID);
        r.previous = Some(BlockId { x: 1, y: 2 });
        assert_eq!(r.flags(), FLAG_HAS_MIRROR_ID | FLAG_HAS_PREV);
    }

    #[test]
    fn pack_exact_layout() {
        let r = sample_record();
        let bytes = r.pack();
        assert_eq!(bytes.len(), RECORD_SIZE);

        expect(&bytes, 0, &r.seq.to_le_bytes()); // seq
                                                 // The reserved region MUST be zero (§4.1).
        assert!(bytes[8..64].iter().all(|&b| b == 0), "reserved region");
        expect(&bytes, 64, &(-3i64).to_le_bytes()); // block_x
        expect(&bytes, 72, &7i64.to_le_bytes()); // block_y
        expect(&bytes, 80, &r.public_key); // public_key
        expect(&bytes, 112, &r.pow_nonce.to_le_bytes()); // pow_nonce
        expect(&bytes, 120, &7u64.to_le_bytes()); // flags = 0b111
        expect(&bytes, 128, &(-4i64).to_le_bytes()); // previous.x
        expect(&bytes, 136, &5i64.to_le_bytes()); // previous.y
        expect(&bytes, 144, &99i64.to_le_bytes()); // next.x
        expect(&bytes, 152, &(-99i64).to_le_bytes()); // next.y
        expect(&bytes, 160, &[7u8; 32]); // mirror_id
        expect(&bytes, 192, &r.signature); // signature
    }

    #[test]
    fn pack_zeroes_absent_optional_fields() {
        let bytes = minimal_record().pack();
        // Reserved region and the absent optional fields are zero.
        assert!(bytes[8..64].iter().all(|&b| b == 0));
        assert!(bytes[128..192].iter().all(|&b| b == 0));
        expect(&bytes, 120, &0u64.to_le_bytes());
    }

    #[test]
    fn round_trip_full_record() {
        let r = sample_record();
        let bytes = r.pack();
        let parsed = ClaimRecord::unpack(&bytes).expect("unpack");
        assert_eq!(parsed, r);
        // Packing the parsed record reproduces the exact bytes.
        assert_eq!(parsed.pack(), bytes);
        assert_eq!(parsed.record_hash(), r.record_hash());
    }

    #[test]
    fn round_trip_minimal_record() {
        let r = minimal_record();
        let parsed = ClaimRecord::unpack(&r.pack()).expect("unpack");
        assert_eq!(parsed, r);
        assert_eq!(parsed.previous, None);
        assert_eq!(parsed.next, None);
        assert_eq!(parsed.mirror_id, None);
    }

    #[test]
    fn previous_block_zero_is_preserved_via_flag() {
        // Block (0, 0) is a real block: the flag, not the bytes, carries the
        // presence information.
        let mut r = minimal_record();
        r.previous = Some(BlockId { x: 0, y: 0 });
        r.sign(&key(1));
        let bytes = r.pack();
        assert!(bytes[128..144].iter().all(|&b| b == 0));
        expect(&bytes, 120, &FLAG_HAS_PREV.to_le_bytes());
        let parsed = ClaimRecord::unpack(&bytes).expect("unpack");
        assert_eq!(parsed.previous, Some(BlockId { x: 0, y: 0 }));
    }

    #[test]
    fn unpack_rejects_noncanonical_previous() {
        let mut bytes = sample_record().pack();
        // Drop HAS_PREV but keep the non-zero previous bytes.
        bytes[120..128].copy_from_slice(&(FLAG_HAS_NEXT | FLAG_HAS_MIRROR_ID).to_le_bytes());
        assert_eq!(ClaimRecord::unpack(&bytes), Err(CoreError::NonCanonical));
    }

    #[test]
    fn unpack_rejects_noncanonical_next() {
        let mut bytes = sample_record().pack();
        bytes[120..128].copy_from_slice(&(FLAG_HAS_PREV | FLAG_HAS_MIRROR_ID).to_le_bytes());
        assert_eq!(ClaimRecord::unpack(&bytes), Err(CoreError::NonCanonical));
    }

    #[test]
    fn unpack_rejects_noncanonical_mirror_id() {
        let mut bytes = sample_record().pack();
        bytes[120..128].copy_from_slice(&(FLAG_HAS_PREV | FLAG_HAS_NEXT).to_le_bytes());
        assert_eq!(ClaimRecord::unpack(&bytes), Err(CoreError::NonCanonical));
    }

    #[test]
    fn unpack_rejects_reserved_flag_bits() {
        for bad_flag in [1u64 << 3, 1u64 << 32, 1u64 << 63, u64::MAX] {
            let mut bytes = sample_record().pack();
            bytes[120..128].copy_from_slice(&bad_flag.to_le_bytes());
            assert_eq!(ClaimRecord::unpack(&bytes), Err(CoreError::InvalidFlags));
        }
    }

    #[test]
    fn sign_and_verify() {
        let mut r = ClaimRecord {
            seq: 1,
            block: BlockId { x: 0, y: 0 },
            public_key: key(1).verifying_key().to_bytes(),
            pow_nonce: 1,
            previous: None,
            next: None,
            mirror_id: None,
            signature: [0; 64],
        };
        assert!(!r.verify_signature()); // a zeroed signature cannot verify
        r.sign(&key(1));
        assert!(r.verify_signature());
    }

    #[test]
    fn unpack_rejects_noncanonical_reserved() {
        // §4.1: the 56 reserved bytes (offsets 8..64) MUST be zero.
        let mut bytes = sample_record().pack();
        bytes[40] ^= 0xEE;
        assert_eq!(ClaimRecord::unpack(&bytes), Err(CoreError::NonCanonical));
    }

    #[test]
    fn tampered_payload_fails_verification() {
        let mut bytes = sample_record().pack();
        bytes[112] ^= 0xFF; // flip a pow_nonce byte inside the signed prefix
        let r = ClaimRecord::unpack(&bytes).expect("structurally valid");
        assert!(!r.verify_signature());
    }

    #[test]
    fn tampered_signature_fails_verification() {
        let mut r = sample_record();
        r.signature[0] ^= 1;
        assert!(!r.verify_signature());
        r.signature = [0; 64];
        assert!(!r.verify_signature());
    }

    #[test]
    fn wrong_public_key_fails_verification() {
        let mut r = sample_record();
        r.public_key = key(42).verifying_key().to_bytes();
        assert!(!r.verify_signature());
    }

    #[test]
    fn non_curve_point_public_key_fails_verification() {
        // Find a 32-byte string that does not decompress to a curve point.
        let mut bad = [0u8; 32];
        for byte in 1u8..=255 {
            bad = [byte; 32];
            if VerifyingKey::from_bytes(&bad).is_err() {
                break;
            }
        }
        assert!(VerifyingKey::from_bytes(&bad).is_err());
        let mut r = sample_record();
        r.public_key = bad;
        assert!(!r.verify_signature());
    }

    #[test]
    fn record_hash_is_deterministic_and_payload_sensitive() {
        let r = sample_record();
        assert_eq!(r.record_hash(), r.record_hash());
        let mut other = r.clone();
        other.pow_nonce += 1;
        other.sign(&key(9)); // re-sign so only the payload differs meaningfully
        assert_ne!(r.record_hash(), other.record_hash());
    }

    #[test]
    fn validate_checks_block_bounds() {
        assert_eq!(sample_record().validate(), Ok(()));

        let mut r = minimal_record();
        r.block = BlockId {
            x: BLOCK_BOUND,
            y: 0,
        };
        assert_eq!(r.validate(), Err(CoreError::BlockOutOfBounds));
        // -(2^44) is the inclusive lower bound and remains valid.
        r.block = BlockId {
            x: -BLOCK_BOUND,
            y: 0,
        };
        assert_eq!(r.validate(), Ok(()));
        r.block = BlockId {
            x: -BLOCK_BOUND - 1,
            y: 0,
        };
        assert_eq!(r.validate(), Err(CoreError::BlockOutOfBounds));
        r.block = BlockId {
            x: 0,
            y: BLOCK_BOUND,
        };
        assert_eq!(r.validate(), Err(CoreError::BlockOutOfBounds));
        r.block = BlockId {
            x: BLOCK_BOUND - 1,
            y: -BLOCK_BOUND,
        };
        assert_eq!(r.validate(), Ok(()));
    }

    #[test]
    fn unpack_allows_out_of_bounds_blocks_but_validate_catches_them() {
        // Structural parsing (§4.2 rules 1 and 4) is separate from the bounds
        // rule 2, which is enforced by `validate` at DAG insertion.
        let mut r = minimal_record();
        r.block = BlockId {
            x: BLOCK_BOUND,
            y: 0,
        };
        r.sign(&key(1));
        let parsed = ClaimRecord::unpack(&r.pack()).expect("structurally valid");
        assert_eq!(parsed.validate(), Err(CoreError::BlockOutOfBounds));
    }

    // ------------------------------------------------------------ §4.5 PoW

    #[test]
    fn leading_zero_bits_counts_byte_major() {
        let mut hash = [0xFFu8; 32];
        assert_eq!(leading_zero_bits(&hash), 0);
        hash[0] = 0x80; // MSB set: still zero leading zero bits
        assert_eq!(leading_zero_bits(&hash), 0);
        hash[0] = 0x40;
        assert_eq!(leading_zero_bits(&hash), 1);
        hash[0] = 0x01;
        assert_eq!(leading_zero_bits(&hash), 7);
        hash[0] = 0;
        hash[1] = 0x40;
        assert_eq!(leading_zero_bits(&hash), 9);
        hash = [0; 32];
        assert_eq!(leading_zero_bits(&hash), 256);
        // Every intermediate byte counts 8.
        let mut hash = [0u8; 32];
        hash[3] = 0xFF;
        assert_eq!(leading_zero_bits(&hash), 24);
    }

    #[test]
    fn pow_hash_covers_the_signed_prefix_only() {
        // §4.5: pow_hash = BLAKE3(record[0..192]) — the signature bytes
        // do not influence it, and it is exactly the Ed25519 signed
        // region (§4.2 rule 1), so a mutated nonce breaks the signature.
        let r = sample_record();
        let pow = r.pow_hash();
        let packed = r.pack();
        assert_eq!(pow, *blake3::hash(&packed[..SIGNED_PREFIX]).as_bytes());

        // Changing only the signature leaves pow_hash unchanged...
        let mut other = r.clone();
        other.signature[0] ^= 1;
        assert_eq!(other.pow_hash(), pow);
        // ...while changing the nonce changes it and voids the signature.
        let mut other = r.clone();
        other.pow_nonce = other.pow_nonce.wrapping_add(1);
        assert_ne!(other.pow_hash(), pow);
        assert!(!other.verify_signature());
    }

    #[test]
    fn mine_pow_meets_the_target_and_signs_once() {
        // Grind a small target: the result carries at least the target
        // difficulty, verifies, and the nonce is reproducible from 0.
        let mut r = minimal_record();
        r.pow_nonce = 0;
        let nonce = r.mine_pow(&key(1), 8).expect("8 bits is ~256 attempts");
        assert_eq!(r.pow_nonce, nonce);
        assert!(r.pow_difficulty() >= 8);
        assert!(r.verify_signature());

        // Deterministic: the same fields grind to the same first nonce.
        let mut again = minimal_record();
        again.pow_nonce = 0;
        assert_eq!(again.mine_pow(&key(1), 8).expect("mine"), nonce);

        // Difficulty 0 accepts the very first nonce.
        let mut zero = minimal_record();
        assert_eq!(zero.mine_pow(&key(1), 0).expect("mine"), 0);
        assert!(zero.verify_signature());
    }

    #[test]
    fn mine_pow_survives_a_round_trip() {
        let mut r = sample_record();
        r.mine_pow(&key(9), 10).expect("10 bits is ~1024 attempts");
        let parsed = ClaimRecord::unpack(&r.pack()).expect("unpack");
        assert_eq!(parsed.pow_nonce, r.pow_nonce);
        assert_eq!(parsed.pow_difficulty(), r.pow_difficulty());
        assert!(parsed.pow_difficulty() >= 10);
        assert!(parsed.verify_signature());
    }

    /// Reference throughput benchmark for the §4.5 difficulty tiers.
    /// Ignored by default: run with
    /// `cargo test -p uws-core --lib -- --ignored --nocapture`.
    #[test]
    #[ignore = "benchmark: prints measured grind rates for RFC §4.5"]
    fn bench_claim_pow_grind() {
        for bits in [16u32, 20, 24] {
            let mut r = minimal_record();
            r.pow_nonce = 0;
            let start = std::time::Instant::now();
            let nonce = r.mine_pow(&key(1), bits).expect("grind");
            let elapsed = start.elapsed();
            let attempts = nonce as f64 + 1.0;
            println!(
                "{bits:>2} bits: {attempts:>10.0} attempts in {elapsed:>10.?} \
                 ({:.2} M hashes/s single-threaded)",
                attempts / elapsed.as_secs_f64() / 1e6
            );
            assert!(r.pow_difficulty() >= bits);
        }
    }
}
