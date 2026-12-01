//! The append-only record set of permanent block claims
//! (RFC-0001 §4), including ownership and mirror indexes.

use crate::claim::{derive_block, ClaimRecord};
use crate::coords::BlockId;
use crate::error::CoreError;
use std::collections::{HashMap, HashSet};

/// Result of inserting a Claim Record into the inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    /// First claim of a previously unclaimed block; the record is now
    /// authoritative.
    First,
    /// The record superseded the previous authoritative record (§4.2:
    /// higher `seq`, or equal `seq` with the lower record hash);
    /// `displaced` is the record hash it displaced.
    Won {
        /// Hash of the displaced record.
        displaced: [u8; 32],
    },
    /// The block already had an authoritative record this record did
    /// not supersede; `winner` is the authoritative hash.
    Lost {
        /// Hash of the record that retained authority.
        winner: [u8; 32],
    },
    /// The record hash was already present; nothing changed.
    Duplicate,
}

/// Result of `Inventory::ingest`.
#[derive(Debug, Default)]
pub struct IngestResult {
    /// Records newly inserted into the set.
    pub inserted: usize,
    /// Records dropped as invalid (signature, encoding, derivation, or
    /// bounds — anything, since every record is judged in isolation).
    pub rejected: usize,
}

/// The global inventory: the claim record set (§4) plus the derived
/// indexes `(block_x, block_y) -> authoritative record hash` and
/// `mirror_id -> [Block IDs]`.
#[derive(Debug, Default)]
pub struct Inventory {
    records: HashMap<[u8; 32], ClaimRecord>,
    /// Per-block authoritative record hash (§4.2): highest `seq`,
    /// ties breaking to the lower record hash. Always a record of a
    /// single key — block = derive(public_key).
    authority: HashMap<BlockId, [u8; 32]>,
    /// Mirror groups over authoritative records, keyed by `mirror_id`
    /// alone. Block IDs are key-derived (§3.3), so two blocks can never
    /// share a public key and a per-key group could only ever hold one
    /// block; the group is an untrusted discovery hint (§4.3).
    mirrors: HashMap<[u8; 32], Vec<BlockId>>,
    /// Local minimum claim difficulty in leading zero bits of the PoW
    /// hash (§4.5). `0` — the default — accepts every structurally
    /// valid record, so private clusters pay nothing.
    min_pow: u32,
    /// Hashes of records refused by the §4.5 policy: a fetch-suppression
    /// hint for the sync loop (§6.6), never a membership concept.
    pow_rejected: HashSet<[u8; 32]>,
}

/// Bound on the §4.5 rejection memory (1 MiB of hashes): on overflow it
/// is cleared and re-learned, degrading to one fetch per record per
/// cycle instead of unbounded growth against a hostile peer.
const MAX_POW_REJECTED: usize = 1 << 20;

impl Inventory {
    pub fn new() -> Self {
        Self::default()
    }

    /// An inventory enforcing a minimum claim difficulty (§4.5):
    /// records whose PoW hash carries fewer than `bits` leading zero
    /// bits are rejected — and remembered — before the Ed25519 check
    /// runs. Every record is judged in isolation (§4).
    pub fn with_min_pow(bits: u32) -> Self {
        Self {
            min_pow: bits,
            ..Self::default()
        }
    }

    /// The enforced minimum claim difficulty (§4.5), in leading zero
    /// bits; advertised via `DESCRIBE` as `min_claim_pow` (§6.5).
    pub fn min_pow(&self) -> u32 {
        self.min_pow
    }

    /// Whether the record hash was refused by the §4.5 policy: a
    /// fetch-suppression hint (§6.6) — a puller skips it instead of
    /// re-requesting it every cycle.
    pub fn is_pow_rejected(&self, hash: &[u8; 32]) -> bool {
        self.pow_rejected.contains(hash)
    }

    /// Remember a policy-refused hash (§4.5). The memory is bounded.
    fn remember_pow_rejected(&mut self, hash: [u8; 32]) {
        if self.pow_rejected.len() >= MAX_POW_REJECTED {
            self.pow_rejected.clear();
        }
        self.pow_rejected.insert(hash);
    }

    /// Number of records in the set.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Whether the record with the given hash is in the set.
    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.records.contains_key(hash)
    }

    /// The record with the given hash, if present.
    pub fn record(&self, hash: &[u8; 32]) -> Option<&ClaimRecord> {
        self.records.get(hash)
    }

    /// Hash of the record currently authoritative for the given block.
    pub fn owner_hash(&self, block: BlockId) -> Option<[u8; 32]> {
        self.authority.get(&block).copied()
    }

    /// All blocks currently owned in the inventory, sorted.
    pub fn known_blocks(&self) -> Vec<BlockId> {
        let mut blocks: Vec<BlockId> = self.authority.keys().copied().collect();
        blocks.sort_unstable();
        blocks
    }

    /// All record hashes in the set, sorted (§6.6): in the flat record
    /// set every record is an entry of the sync hash listing.
    pub fn record_hashes(&self) -> Vec<[u8; 32]> {
        let mut hashes: Vec<[u8; 32]> = self.records.keys().copied().collect();
        hashes.sort_unstable();
        hashes
    }

    /// The record currently authoritative for the given block.
    pub fn owner(&self, block: BlockId) -> Option<&ClaimRecord> {
        self.owner_hash(block).and_then(|h| self.records.get(&h))
    }

    /// Blocks in the mirror group `mirror_id`, sorted and deduplicated
    /// (§4.3). The group is an untrusted discovery hint: records from
    /// any keys may advertise the same `mirror_id`, and membership
    /// never implies a shared operator or a replica relationship.
    pub fn mirror_group(&self, mirror_id: [u8; 32]) -> Vec<BlockId> {
        let mut blocks = self.mirrors.get(&mirror_id).cloned().unwrap_or_default();
        blocks.sort_unstable();
        blocks.dedup();
        blocks
    }

    /// Insert a Claim Record, enforcing §4.2 validation (including the
    /// self-certifying derivation, §3.3) and the §4.2 supersession rule.
    pub fn insert(&mut self, record: ClaimRecord) -> Result<InsertOutcome, CoreError> {
        self.insert_inner(record, true)
    }

    /// Insert without enforcing the self-certifying derivation (§3.3).
    /// Test-only: valid records can no longer reach a hand-picked
    /// block, and supersession contests are same-key, so this bypass
    /// exists for fixture flexibility.
    #[cfg(test)]
    pub(crate) fn insert_trusting(
        &mut self,
        record: ClaimRecord,
    ) -> Result<InsertOutcome, CoreError> {
        self.insert_inner(record, false)
    }

    fn insert_inner(
        &mut self,
        record: ClaimRecord,
        enforce_derivation: bool,
    ) -> Result<InsertOutcome, CoreError> {
        record.validate()?;
        let hash = record.record_hash();
        // A byte-identical replay of a stored record is always a no-op
        // (stored records met the policy when they were accepted).
        if self.records.contains_key(&hash) {
            return Ok(InsertOutcome::Duplicate);
        }
        // §4.5: the PoW check precedes the Ed25519 verification, so a
        // flood of below-threshold records costs one BLAKE3 pass each
        // to dismiss. The hash is remembered — a fetch-suppression
        // hint for the sync loop.
        let difficulty = record.pow_difficulty();
        if difficulty < self.min_pow {
            self.remember_pow_rejected(hash);
            return Err(CoreError::PowBelowMinimum {
                have: difficulty,
                need: self.min_pow,
            });
        }
        if enforce_derivation && record.block != derive_block(&record.public_key) {
            return Err(CoreError::BlockNotDerived);
        }
        if !record.verify_signature() {
            return Err(CoreError::InvalidSignature);
        }

        // §4.2 supersession: authority over a block is contested only
        // by records of one key (block = derive(public_key)); the
        // highest `seq` wins, ties breaking to the lower record hash.
        let block = record.block;
        let previous = self.authority.get(&block).copied();
        let outcome = match previous {
            None => InsertOutcome::First,
            Some(prev_hash) => {
                let prev_seq = self
                    .records
                    .get(&prev_hash)
                    .expect("an authority hash always names a record")
                    .seq;
                if record.seq > prev_seq || (record.seq == prev_seq && hash < prev_hash) {
                    InsertOutcome::Won {
                        displaced: prev_hash,
                    }
                } else {
                    InsertOutcome::Lost { winner: prev_hash }
                }
            }
        };
        if matches!(outcome, InsertOutcome::First | InsertOutcome::Won { .. }) {
            if let Some(prev_hash) = previous {
                if let Some(mid) = self.records.get(&prev_hash).and_then(|prev| prev.mirror_id) {
                    self.unindex_mirror(mid, block);
                }
            }
            self.authority.insert(block, hash);
            if let Some(mid) = record.mirror_id {
                self.index_mirror(mid, block);
            }
        }
        self.records.insert(hash, record);
        Ok(outcome)
    }

    /// Ingest a batch of records in any order (§6.6): each record is
    /// judged in isolation, so arrival order cannot change the out-
    /// come (§4.2).
    pub fn ingest(&mut self, records: impl IntoIterator<Item = ClaimRecord>) -> IngestResult {
        let mut result = IngestResult::default();
        for record in records {
            match self.insert(record) {
                Ok(InsertOutcome::Duplicate) => {}
                Ok(_) => result.inserted += 1,
                Err(_) => result.rejected += 1,
            }
        }
        result
    }

    /// Iterate every stored record (arbitrary order).
    pub fn records(&self) -> impl Iterator<Item = &ClaimRecord> {
        self.records.values()
    }

    /// The record currently authoritative for the block derived from
    /// the given public key, if any.
    pub fn record_from(&self, public_key: &[u8; 32]) -> Option<&ClaimRecord> {
        let block = derive_block(public_key);
        self.owner(block)
            .filter(|record| record.public_key == *public_key)
    }

    /// Whether the authoritative record for the key's block was signed
    /// by that key.
    pub fn has_record_from(&self, public_key: &[u8; 32]) -> bool {
        self.record_from(public_key).is_some()
    }

    fn index_mirror(&mut self, mirror_id: [u8; 32], block: BlockId) {
        self.mirrors.entry(mirror_id).or_default().push(block);
    }

    fn unindex_mirror(&mut self, mirror_id: [u8; 32], block: BlockId) {
        let became_empty = self.mirrors.get_mut(&mirror_id).is_some_and(|blocks| {
            blocks.retain(|b| *b != block);
            blocks.is_empty()
        });
        if became_empty {
            self.mirrors.remove(&mirror_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coords::is_valid_block_id;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn b(x: i64, y: i64) -> BlockId {
        BlockId { x, y }
    }

    fn make_record(seed: u8, block: BlockId, seq: u64, mirror_id: Option<[u8; 32]>) -> ClaimRecord {
        let mut r = ClaimRecord {
            seq,
            block,
            public_key: key(seed).verifying_key().to_bytes(),
            pow_nonce: u64::from(seed),
            previous: None,
            next: None,
            mirror_id,
            signature: [0; 64],
        };
        r.sign(&key(seed));
        r
    }

    /// A record whose block equals the derivation of its own key.
    fn derived_record(seed: u8, seq: u64, mirror_id: Option<[u8; 32]>) -> ClaimRecord {
        let public_key = key(seed).verifying_key().to_bytes();
        let block = derive_block(&public_key);
        make_record(seed, block, seq, mirror_id)
    }

    /// An unground record (a fixture seed that was never mined) whose
    /// difficulty is below `bits` — deterministic per seed, found by
    /// construction rather than assumption.
    fn below_pow_record(bits: u32, block: BlockId) -> ClaimRecord {
        (1u8..=255)
            .map(|seed| make_record(seed, block, 0, None))
            .find(|r| r.pow_difficulty() < bits)
            .expect("some unground fixture has fewer than the required bits")
    }

    /// Another record of the same key and `seq` (a genuine §4.2
    /// supersession tie candidate) whose record hash is lower than
    /// `below`, found by sweeping the PoW nonce.
    fn same_key_lower_hash(
        key: &SigningKey,
        block: BlockId,
        seq: u64,
        below: [u8; 32],
        mirror_id: Option<[u8; 32]>,
    ) -> ClaimRecord {
        (0u64..=65_536)
            .map(|nonce| {
                let mut r = ClaimRecord {
                    seq,
                    block,
                    public_key: key.verifying_key().to_bytes(),
                    pow_nonce: nonce,
                    previous: None,
                    next: None,
                    mirror_id,
                    signature: [0; 64],
                };
                r.sign(key);
                r
            })
            .find(|r| r.record_hash() < below)
            .expect("a same-key lower-hash record exists within the sweep")
    }

    #[test]
    fn unindex_mirror_tolerates_absent_keys() {
        // Defensive contract of the private helper: a group that was
        // never indexed is a no-op. Not reachable through `insert`,
        // which always keeps an authority record's group indexed.
        let mut inv = Inventory::new();
        inv.unindex_mirror([0u8; 32], b(0, 0));
        assert!(inv.is_empty());
        assert!(inv.mirror_group([0u8; 32]).is_empty());
    }

    #[test]
    fn first_claim_owns_the_block() {
        let mut inv = Inventory::new();
        let r = make_record(1, b(3, 4), 0, None);
        let h = r.record_hash();
        assert_eq!(inv.insert_trusting(r.clone()), Ok(InsertOutcome::First));
        assert_eq!(inv.len(), 1);
        assert!(inv.contains(&h));
        assert_eq!(inv.record(&h), Some(&r));
        assert_eq!(inv.owner_hash(b(3, 4)), Some(h));
        assert_eq!(inv.owner(b(3, 4)), Some(&r));
        assert_eq!(inv.owner_hash(b(5, 6)), None);
    }

    #[test]
    fn duplicate_insert_is_a_noop() {
        let mut inv = Inventory::new();
        let r = make_record(1, b(3, 4), 0, None);
        assert_eq!(inv.insert_trusting(r.clone()), Ok(InsertOutcome::First));
        assert_eq!(inv.insert_trusting(r.clone()), Ok(InsertOutcome::Duplicate));
        assert_eq!(inv.len(), 1);
        assert_eq!(inv.owner_hash(b(3, 4)), Some(r.record_hash()));
    }

    #[test]
    fn invalid_signature_is_rejected() {
        let mut inv = Inventory::new();
        let mut r = make_record(1, b(1, 1), 0, None);
        r.signature[0] ^= 1;
        assert_eq!(inv.insert_trusting(r), Err(CoreError::InvalidSignature));

        let mut r = make_record(1, b(1, 1), 0, None);
        r.public_key = key(2).verifying_key().to_bytes();
        assert_eq!(inv.insert_trusting(r), Err(CoreError::InvalidSignature));
        assert!(inv.is_empty());
    }

    #[test]
    fn out_of_bounds_blocks_are_rejected() {
        let mut inv = Inventory::new();
        for block in [
            b(1 << 44, 0),
            b(0, 1 << 44),
            b(-(1 << 44) - 1, 0),
            b(0, -(1 << 44) - 1),
        ] {
            let r = make_record(1, block, 0, None);
            assert_eq!(inv.insert_trusting(r), Err(CoreError::BlockOutOfBounds));
        }
        // Valid extreme corners are accepted, including the -(2^44) block
        // that owns i64::MIN.
        let r = make_record(1, b((1 << 44) - 1, -(1 << 44)), 0, None);
        assert_eq!(inv.insert_trusting(r), Ok(InsertOutcome::First));
        let r = make_record(2, b(-(1 << 44), (1 << 44) - 1), 0, None);
        assert_eq!(inv.insert_trusting(r), Ok(InsertOutcome::First));
    }

    #[test]
    fn derived_claims_insert_and_derivation_is_enforced() {
        let mut inv = Inventory::new();
        // A self-certified record is accepted by the real insert path.
        let r = derived_record(50, 0, None);
        let block = r.block;
        inv.insert(r.clone()).expect("derived record is valid");
        assert_eq!(inv.owner_hash(block), Some(r.record_hash()));

        // A record with hand-picked coordinates is rejected outright:
        // stealing a block requires a 2^90 preimage (§3.3).
        let forged = make_record(51, b(71, 71), 0, None);
        assert_eq!(inv.insert(forged), Err(CoreError::BlockNotDerived));
    }

    #[test]
    fn derived_blocks_are_deterministic_and_always_in_bounds() {
        let mut saw_negative = false;
        let mut saw_nonnegative = false;
        let mut blocks = std::collections::HashSet::new();
        for seed in 0u8..=255u8 {
            let pk = key(seed).verifying_key().to_bytes();
            let block = derive_block(&pk);
            // Deterministic.
            assert_eq!(block, derive_block(&pk));
            // Never violates the §4.2 bounds rule.
            assert!(is_valid_block_id(block), "{block:?}");
            saw_negative |= block.x < 0 || block.y < 0;
            saw_nonnegative |= block.x >= 0 && block.y >= 0;
            blocks.insert(block);
        }
        // Sign-extension actually reaches both halves of the range.
        assert!(saw_negative && saw_nonnegative);
        // 256 keys land on distinct blocks (a collision would be a ~2^-82
        // event for 256 keys).
        assert_eq!(blocks.len(), 256);
    }

    // ------------------------------------------------- §4.2 supersession

    #[test]
    fn re_issue_at_higher_seq_supersedes() {
        // §4.2: the same key re-issues its claim at seq + 1 — the
        // legitimate metadata-update path. The new record becomes
        // authoritative; the old one remains in the set.
        let mirror_a: [u8; 32] = [0x11; 32];
        let mirror_b: [u8; 32] = [0x22; 32];
        let mut inv = Inventory::new();
        let r0 = derived_record(60, 0, Some(mirror_a));
        let block = r0.block;
        inv.insert(r0.clone()).expect("mint");

        let r1 = derived_record(60, 1, Some(mirror_b));
        let h0 = r0.record_hash();
        assert_eq!(
            inv.insert(r1.clone()),
            Ok(InsertOutcome::Won { displaced: h0 })
        );
        assert_eq!(inv.len(), 2, "superseded records remain in the set");
        assert_eq!(inv.owner(block), Some(&r1));
        assert_eq!(inv.owner_hash(block), Some(r1.record_hash()));
        // The mirror group followed the authoritative record.
        assert!(inv.mirror_group(mirror_a).is_empty());
        assert_eq!(inv.mirror_group(mirror_b), vec![block]);
        assert_eq!(inv.known_blocks(), vec![block]);
    }

    #[test]
    fn lower_seq_does_not_supersede() {
        let mut inv = Inventory::new();
        let r5 = derived_record(61, 5, None);
        let block = r5.block;
        let h5 = r5.record_hash();
        inv.insert(r5.clone()).expect("mint");
        assert_eq!(
            inv.insert(derived_record(61, 0, None)),
            Ok(InsertOutcome::Lost { winner: h5 })
        );
        assert_eq!(inv.owner_hash(block), Some(h5));
        assert_eq!(inv.len(), 2);
    }

    #[test]
    fn equal_seq_ties_break_to_lower_hash() {
        // §4.2: ties on equal `seq` resolve to the lowest record hash,
        // deterministically and independently of arrival order.
        let key = key(62);
        let block = derive_block(&key.verifying_key().to_bytes());
        let mut inv = Inventory::new();
        let r_first = same_key_lower_hash(&key, block, 3, [0xFF; 32], None);
        let h_first = r_first.record_hash();
        inv.insert(r_first.clone())
            .expect("insert higher-hash tie candidate");
        let r_lower = same_key_lower_hash(&key, block, 3, h_first, None);
        let h_lower = r_lower.record_hash();
        assert!(h_lower < h_first);
        assert_eq!(
            inv.insert(r_lower.clone()),
            Ok(InsertOutcome::Won { displaced: h_first })
        );
        assert_eq!(inv.owner_hash(block), Some(h_lower));

        // Arrival order cannot change the outcome.
        let mut inv = Inventory::new();
        inv.insert(r_lower.clone()).expect("insert lower first");
        inv.insert(r_first.clone()).expect("insert higher second");
        assert_eq!(inv.owner_hash(block), Some(h_lower));
    }

    #[test]
    fn re_issue_still_meets_the_policy() {
        // §4.5: supersession never relaxes validation — a re-issue
        // carries its own PoW difficulty and is refused if unground.
        let mirror: [u8; 32] = [0x33; 32];
        let mut inv = Inventory::with_min_pow(4);

        // The mint: ground to the threshold, inserts as First.
        let mut r0 = derived_record(80, 0, Some(mirror));
        r0.mine_pow(&key(80), 4).expect("grind the mint");
        let block = r0.block;
        let h0 = r0.record_hash();
        assert_eq!(inv.insert(r0.clone()), Ok(InsertOutcome::First));

        // An UNGROUND re-issue is refused on its own difficulty; the
        // authority is unchanged and the refused hash is remembered.
        let unground = derived_record(80, 1, None);
        assert_eq!(unground.seq, 1);
        let have = unground.pow_difficulty();
        assert_eq!(
            inv.insert(unground),
            Err(CoreError::PowBelowMinimum { have, need: 4 })
        );
        assert_eq!(inv.owner(block), Some(&r0), "authority unchanged");

        // ...and a properly ground re-issue supersedes.
        let mut r1 = derived_record(80, 1, Some(mirror));
        r1.mine_pow(&key(80), 4).expect("grind the re-issue");
        assert_eq!(
            inv.insert(r1.clone()),
            Ok(InsertOutcome::Won { displaced: h0 })
        );
        assert_eq!(inv.owner(block), Some(&r1));
    }

    // ------------------------------------------------------------ §4.3 mirrors

    #[test]
    fn mirror_groups_are_keyed_by_mirror_id_alone() {
        // §4.3: a mirror group is an untrusted discovery hint keyed by
        // `mirror_id` alone. Two blocks can never share a public key
        // (§3.3 derives the block from the key), so a per-key group
        // could only ever hold one block; records from DIFFERENT keys
        // advertising the same group are listed together — which proves
        // nothing about ownership or replication.
        let mut inv = Inventory::new();
        let mirror: [u8; 32] = [0xAB; 32];
        let other: [u8; 32] = [0xCD; 32];

        let r1 = make_record(1, b(1, 2), 0, Some(mirror));
        let r2 = make_record(2, b(5, 6), 0, Some(mirror));
        let r3 = make_record(3, b(7, 8), 0, Some(other));
        inv.insert_trusting(r1).unwrap();
        inv.insert_trusting(r2).unwrap();
        inv.insert_trusting(r3).unwrap();

        assert_eq!(inv.mirror_group(mirror), vec![b(1, 2), b(5, 6)]);
        assert_eq!(inv.mirror_group(other), vec![b(7, 8)]);
        // Unknown groups are empty.
        assert!(inv.mirror_group([0x77; 32]).is_empty());
    }

    #[test]
    fn records_without_mirror_id_are_not_indexed() {
        let mut inv = Inventory::new();
        let r = make_record(1, b(1, 1), 0, None);
        inv.insert_trusting(r).unwrap();
        assert!(inv.mirror_group([7; 32]).is_empty());
        assert!(inv.mirror_group([0; 32]).is_empty());
    }

    // ------------------------------------------------------------ §6.6 sync set

    #[test]
    fn record_hashes_lists_the_full_sorted_set() {
        let mut inv = Inventory::new();
        let mut expected = Vec::new();
        for seed in 1u8..=5 {
            let r = make_record(seed, b(seed as i64 * 3, 0), 0, None);
            expected.push(r.record_hash());
            inv.insert_trusting(r).unwrap();
        }
        expected.sort_unstable();
        assert_eq!(inv.record_hashes(), expected);
    }

    #[test]
    fn known_blocks_lists_authority_sorted() {
        let mut inv = Inventory::new();
        for seed in 1u8..=5 {
            let r = make_record(seed, b(seed as i64 * 3, 0), 0, None);
            inv.insert_trusting(r).unwrap();
        }
        assert_eq!(
            inv.known_blocks(),
            vec![b(3, 0), b(6, 0), b(9, 0), b(12, 0), b(15, 0)]
        );
    }

    #[test]
    fn records_iterator_and_record_from_authority() {
        let mut inv = Inventory::new();
        let a = derived_record(64, 0, None);
        let pk = a.public_key;
        inv.insert(a.clone()).unwrap();
        assert!(inv.has_record_from(&pk));
        assert!(!inv.has_record_from(&key(65).verifying_key().to_bytes()));

        // After a re-issue, record_from surfaces the authoritative
        // record, not an earlier one.
        let r1 = derived_record(64, 1, None);
        inv.insert(r1.clone()).unwrap();
        assert_eq!(inv.record_from(&pk), Some(&r1));
        let all: Vec<&ClaimRecord> = inv.records().collect();
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn ingest_is_order_independent_and_counts_outcomes() {
        let a = derived_record(60, 0, None);
        let forged = make_record(62, b(71, 71), 0, None);
        let records = vec![a.clone(), forged, a.clone()];

        let mut forwards = Inventory::new();
        let result = forwards.ingest(records.clone());
        assert_eq!(result.inserted, 1);
        assert_eq!(result.rejected, 1);
        assert_eq!(forwards.len(), 1);

        let mut reversed = Inventory::new();
        let result = reversed.ingest(records.into_iter().rev());
        assert_eq!(result.inserted, 1);
        assert_eq!(result.rejected, 1);
        assert_eq!(reversed.owner_hash(a.block), Some(a.record_hash()));
    }

    // ------------------------------------------------------------ §4.5 PoW

    #[test]
    fn pow_policy_rejects_below_threshold_and_remembers() {
        // §4.5: with_min_pow rejects records below the threshold —
        // before any Ed25519 work — and remembers their hashes as a
        // fetch-suppression hint. Every record is judged in isolation.
        let mut inv = Inventory::with_min_pow(4);
        let below = below_pow_record(4, b(1, 1));
        let have = below.pow_difficulty();
        assert!(have < 4);
        assert_eq!(
            inv.insert_trusting(below.clone()),
            Err(CoreError::PowBelowMinimum { have, need: 4 })
        );
        assert!(inv.is_empty());
        // The hash is remembered: a puller must never re-request it.
        assert!(inv.is_pow_rejected(&below.record_hash()));
        // Replays stay consistent (idempotent rejection).
        assert_eq!(
            inv.insert_trusting(below),
            Err(CoreError::PowBelowMinimum { have, need: 4 })
        );
    }

    #[test]
    fn pow_policy_accepts_stored_record_replays() {
        // A record accepted under the policy replays as a Duplicate —
        // the duplicate check precedes the policy, so idempotent
        // re-ingestion never re-pays or re-rejects.
        let mut inv = Inventory::with_min_pow(4);
        let mut claim = derived_record(80, 0, None);
        claim.mine_pow(&key(80), 4).expect("grind to the threshold");
        let block = claim.block;
        assert!(claim.pow_difficulty() >= 4);
        assert_eq!(inv.insert(claim.clone()), Ok(InsertOutcome::First));
        assert_eq!(inv.insert(claim), Ok(InsertOutcome::Duplicate));
        assert_eq!(inv.len(), 1);
        assert!(inv.owner(block).is_some());
    }

    #[test]
    fn default_inventory_accepts_zero_difficulty_records() {
        // §4.5: min_claim_pow 0 — the default — accepts every
        // structurally valid record, so private clusters pay nothing.
        let mut inv = Inventory::new();
        assert_eq!(inv.min_pow(), 0);
        let unground = (1u8..=255)
            .map(|seed| make_record(seed, b(3, 3), 0, None))
            .find(|r| r.pow_difficulty() == 0)
            .expect("an unground fixture with 0 bits exists");
        inv.insert_trusting(unground.clone()).expect("accepted");
        assert_eq!(inv.owner_hash(b(3, 3)), Some(unground.record_hash()));
        assert!(!inv.is_pow_rejected(&unground.record_hash()));
    }
}
