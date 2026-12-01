//! The append-only 2-parent Hash DAG of permanent block claims
//! (RFC-0001 §4), including ownership and mirror indexes.

use crate::claim::{derive_block, ClaimRecord, ZERO_HASH};
use crate::coords::BlockId;
use crate::error::CoreError;
use std::collections::{HashMap, HashSet};

/// Result of inserting a Claim Record into the inventory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    /// First claim of a previously unclaimed block; the record is now the owner.
    First,
    /// The winner changed because of this insertion (the record itself won,
    /// or it demoted the previous winner); `displaced` is the previous winner.
    Won {
        /// Hash of the displaced record.
        displaced: [u8; 32],
    },
    /// The block was already claimed; the existing record retained ownership.
    Lost {
        /// Hash of the record that retained ownership.
        winner: [u8; 32],
    },
    /// The record hash was already present; nothing changed.
    Duplicate,
}

/// Result of `Inventory::ingest`.
#[derive(Debug, Default)]
pub struct IngestResult {
    /// Records newly inserted into the DAG.
    pub inserted: usize,
    /// Records dropped as invalid (signature, encoding, derivation, or
    /// bounds — anything but missing parents).
    pub rejected: usize,
    /// Records whose parents are still unknown; feed them to a later
    /// `ingest` call when the parents arrive.
    pub leftovers: Vec<ClaimRecord>,
}

/// The global inventory: the claim DAG plus the derived indexes
/// `(block_x, block_y) -> public_key` and `mirror_id -> [Block IDs]`,
/// under a local minimum claim difficulty (§4.5).
#[derive(Debug, Default)]
pub struct Inventory {
    records: HashMap<[u8; 32], ClaimRecord>,
    winners: HashMap<BlockId, [u8; 32]>,
    /// Every valid claim per block, in arrival order (append-only).
    claimants: HashMap<BlockId, Vec<[u8; 32]>>,
    /// Mirror groups over current winners, keyed by `mirror_id` alone.
    /// Block IDs are key-derived (§3.3), so two blocks can never share
    /// a public key and a per-key group could only ever hold one
    /// block; the group is an untrusted discovery hint (§4.3).
    mirrors: HashMap<[u8; 32], Vec<BlockId>>,
    /// Local minimum claim difficulty in leading zero bits of the PoW
    /// hash (§4.5). `0` — the default — accepts every structurally
    /// valid record, so private clusters pay nothing.
    min_pow: u32,
    /// Hashes of records rejected by the §4.5 policy — directly or by
    /// descent: permanently unavailable parents, never re-requested.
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
    /// bits are rejected — and remembered, along with their
    /// descendants — before the Ed25519 check runs.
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

    /// Whether the record hash was rejected by the §4.5 policy,
    /// directly or by descent: permanently unavailable — a puller
    /// skips it instead of re-requesting it every cycle.
    pub fn is_pow_rejected(&self, hash: &[u8; 32]) -> bool {
        self.pow_rejected.contains(hash)
    }

    /// Remember a policy-rejected hash (§4.5). The memory is bounded.
    fn remember_pow_rejected(&mut self, hash: [u8; 32]) {
        if self.pow_rejected.len() >= MAX_POW_REJECTED {
            self.pow_rejected.clear();
        }
        self.pow_rejected.insert(hash);
    }

    /// Number of records in the DAG.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Whether the record with the given hash is in the DAG.
    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        self.records.contains_key(hash)
    }

    /// The record with the given hash, if present.
    pub fn record(&self, hash: &[u8; 32]) -> Option<&ClaimRecord> {
        self.records.get(hash)
    }

    /// Hash of the record currently owning the given block.
    pub fn owner_hash(&self, block: BlockId) -> Option<[u8; 32]> {
        self.winners.get(&block).copied()
    }

    /// All blocks currently owned in the inventory, sorted.
    pub fn known_blocks(&self) -> Vec<BlockId> {
        let mut blocks: Vec<BlockId> = self.winners.keys().copied().collect();
        blocks.sort_unstable();
        blocks
    }

    /// Current DAG tips: record hashes that are not the parent of any other
    /// stored record (RFC-0001 §4.4), sorted for determinism.
    pub fn tips(&self) -> Vec<[u8; 32]> {
        let mut referenced: HashSet<[u8; 32]> = HashSet::new();
        for record in self.records.values() {
            for parent in [record.parent_a, record.parent_b] {
                if parent != ZERO_HASH {
                    referenced.insert(parent);
                }
            }
        }
        let mut tips: Vec<[u8; 32]> = self
            .records
            .keys()
            .copied()
            .filter(|hash| !referenced.contains(hash))
            .collect();
        tips.sort_unstable();
        tips
    }

    /// The record currently owning the given block.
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

    /// Whether `ancestor` is a DAG ancestor of `descendant` (a record is not
    /// its own ancestor). Walks parent links with a visited set so diamond
    /// shapes terminate.
    pub fn is_ancestor(&self, ancestor: [u8; 32], descendant: [u8; 32]) -> bool {
        if ancestor == descendant || ancestor == ZERO_HASH {
            return false;
        }
        let mut visited: HashSet<[u8; 32]> = HashSet::new();
        let mut stack = vec![descendant];
        while let Some(current) = stack.pop() {
            let Some(record) = self.records.get(&current) else {
                continue;
            };
            for parent in [record.parent_a, record.parent_b] {
                if parent == ZERO_HASH {
                    continue;
                }
                if parent == ancestor {
                    return true;
                }
                if visited.insert(parent) {
                    stack.push(parent);
                }
            }
        }
        false
    }

    /// Insert a Claim Record, enforcing §4.2 validation (including the
    /// self-certifying derivation, §3.3) and the order-independent
    /// collision rule.
    pub fn insert(&mut self, record: ClaimRecord) -> Result<InsertOutcome, CoreError> {
        self.insert_inner(record, true)
    }

    /// Insert without enforcing the self-certifying derivation (§3.3).
    /// Test-only: valid records can no longer reach the §4.2 limit-case
    /// collision rule, so it is exercised through this bypass.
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
        // §4.5: the PoW hash is checked before the expensive Ed25519
        // verification, so a flood of below-threshold records costs one
        // BLAKE3 pass each to dismiss. The hash is remembered — the
        // record is permanently unavailable under this policy.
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
        // §4.5 transitive rejection: a parent rejected by policy will
        // never exist locally, so this record is permanently
        // unresolvable — reject and remember it too.
        for parent in [record.parent_a, record.parent_b] {
            if parent != ZERO_HASH && self.pow_rejected.contains(&parent) {
                self.remember_pow_rejected(hash);
                return Err(CoreError::PowAncestorRejected { parent });
            }
        }
        if record.parent_a != ZERO_HASH && !self.records.contains_key(&record.parent_a) {
            return Err(CoreError::UnknownParent(record.parent_a));
        }
        if record.parent_b != ZERO_HASH && !self.records.contains_key(&record.parent_b) {
            return Err(CoreError::UnknownParent(record.parent_b));
        }

        let block = record.block;
        self.records.insert(hash, record);
        self.claimants.entry(block).or_default().push(hash);

        // §4.2: the winner is the lowest record hash among claims with no
        // claiming ancestor — a function of the stored set alone.
        let previous_winner = self.winners.get(&block).copied();
        let new_winner = self
            .resolve_winner(block)
            .expect("a stored record always yields a winner");
        let outcome = match (previous_winner, new_winner) {
            (None, _) => InsertOutcome::First,
            (Some(prev), winner) if winner == prev => InsertOutcome::Lost { winner: prev },
            (Some(prev), _) => InsertOutcome::Won { displaced: prev },
        };

        if previous_winner != Some(new_winner) {
            if let Some(prev) = previous_winner {
                if let Some(key) = self.mirror_id_of(prev) {
                    self.unindex_mirror(key, block);
                }
            }
            self.winners.insert(block, new_winner);
            if let Some(key) = self.mirror_id_of(new_winner) {
                self.index_mirror(key, block);
            }
        }

        Ok(outcome)
    }

    /// §4.2 limit case: lowest record hash among claims of `block` that
    /// have no DAG ancestor also claiming `block`.
    fn resolve_winner(&self, block: BlockId) -> Option<[u8; 32]> {
        let claimants = self.claimants.get(&block)?;
        let mut best: Option<[u8; 32]> = None;
        for &claim in claimants {
            let dominated = claimants
                .iter()
                .any(|&other| other != claim && self.is_ancestor(other, claim));
            if dominated {
                continue; // an ancestor of this claim also claims the block
            }
            match best {
                Some(b) if b < claim => {}
                _ => best = Some(claim),
            }
        }
        best
    }

    /// Batch insertion with dependency retry (§6.6): records whose parents
    /// are still unknown are returned as leftovers; invalid records are
    /// dropped and counted. Insertion order does not matter.
    pub fn ingest(&mut self, records: impl IntoIterator<Item = ClaimRecord>) -> IngestResult {
        let mut leftovers: Vec<ClaimRecord> = records.into_iter().collect();
        let mut result = IngestResult::default();
        loop {
            let mut progress = false;
            leftovers.retain(|record| match self.insert(record.clone()) {
                Ok(InsertOutcome::Duplicate) => {
                    // Already present: drop without counting, but it is
                    // progress for the retry loop.
                    progress = true;
                    false
                }
                Ok(_) => {
                    result.inserted += 1;
                    progress = true;
                    false
                }
                Err(CoreError::UnknownParent(_)) => true,
                Err(_) => {
                    result.rejected += 1;
                    progress = true;
                    false
                }
            });
            if !progress {
                break;
            }
        }
        result.leftovers = leftovers;
        result
    }

    /// Iterate every stored record (arbitrary order).
    pub fn records(&self) -> impl Iterator<Item = &ClaimRecord> {
        self.records.values()
    }

    /// The first stored record signed by the given public key, if any.
    pub fn record_from(&self, public_key: &[u8; 32]) -> Option<&ClaimRecord> {
        self.records
            .values()
            .find(|record| record.public_key == *public_key)
    }

    /// Whether any stored record was signed by the given public key.
    pub fn has_record_from(&self, public_key: &[u8; 32]) -> bool {
        self.record_from(public_key).is_some()
    }

    fn mirror_id_of(&self, hash: [u8; 32]) -> Option<[u8; 32]> {
        self.records.get(&hash).and_then(|record| record.mirror_id)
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

    fn make_record(
        seed: u8,
        block: BlockId,
        parent_a: [u8; 32],
        parent_b: [u8; 32],
        mirror_id: Option<[u8; 32]>,
    ) -> ClaimRecord {
        let mut r = ClaimRecord {
            parent_a,
            parent_b,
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

    /// Find a concurrent challenger record (fresh key, given parents) whose
    /// BLAKE3 hash is strictly lower than `target_hash`.
    fn lower_hash_challenger(
        target_hash: [u8; 32],
        block: BlockId,
        parent_a: [u8; 32],
        parent_b: [u8; 32],
        mirror_id: Option<[u8; 32]>,
    ) -> ClaimRecord {
        (2u8..=255)
            .map(|seed| make_record(seed, block, parent_a, parent_b, mirror_id))
            .find(|r| r.record_hash() < target_hash)
            .expect("no challenger with a lower record hash found")
    }

    #[test]
    fn unindex_mirror_tolerates_absent_keys() {
        // Defensive contract of the private helper: a group that was
        // never indexed is a no-op. Not reachable through `insert`,
        // which always keeps the current owner's mirror key indexed.
        let mut inv = Inventory::new();
        inv.unindex_mirror([0u8; 32], b(0, 0));
        assert!(inv.is_empty());
        assert!(inv.mirror_group([0u8; 32]).is_empty());
    }

    /// A record whose block equals the derivation of its own key.
    fn derived_record(seed: u8, mirror_id: Option<[u8; 32]>) -> ClaimRecord {
        let public_key = key(seed).verifying_key().to_bytes();
        let block = derive_block(&public_key);
        make_record(seed, block, ZERO_HASH, ZERO_HASH, mirror_id)
    }

    #[test]
    fn derived_claims_insert_and_derivation_is_enforced() {
        let mut inv = Inventory::new();
        // A self-certified record is accepted by the real insert path.
        let r = derived_record(50, None);
        let block = r.block;
        inv.insert(r.clone()).expect("derived record is valid");
        assert_eq!(inv.owner_hash(block), Some(r.record_hash()));

        // A record with hand-picked coordinates is rejected outright:
        // stealing a block requires a 2^90 preimage (§3.3).
        let forged = make_record(51, b(71, 71), ZERO_HASH, ZERO_HASH, None);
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

    #[test]
    fn collision_rule_is_order_independent() {
        // The audit's divergence fixture: A, its descendant B, and
        // concurrent C with h(B) < h(C) < h(A). Pairwise rules cycle
        // (A beats B by ancestry, C beats A by hash, B beats C by hash),
        // so arrival order decided the winner under the old rule.
        let a = make_record(1, b(70, 70), ZERO_HASH, ZERO_HASH, None);
        let ha = a.record_hash();
        let children: Vec<ClaimRecord> = (2u8..=99)
            .map(|seed| make_record(seed, b(70, 70), ha, ZERO_HASH, None))
            .collect();
        let concurrents: Vec<ClaimRecord> = (100u8..=255)
            .map(|seed| make_record(seed, b(70, 70), ZERO_HASH, ZERO_HASH, None))
            .collect();
        let (rec_b, rec_c) = concurrents
            .iter()
            .flat_map(|c| {
                children
                    .iter()
                    .filter(move |child| child.record_hash() < c.record_hash())
                    .map(move |child| (child, c))
            })
            .find(|(_, c)| c.record_hash() < ha)
            .expect("fixture needs h(B) < h(C) < h(A); widen the seed ranges");
        let (hb, hc) = (rec_b.record_hash(), rec_c.record_hash());
        assert!(hb < hc && hc < ha);

        // The winner must be identical for every arrival order that the
        // system can actually observe (parents always precede children,
        // so B can never arrive before A; C may arrive anywhere).
        let records = [a.clone(), rec_b.clone(), rec_c.clone()];
        let mut winners = Vec::new();
        for order in [[0usize, 1, 2], [0, 2, 1], [2, 0, 1]] {
            let mut inv = Inventory::new();
            for &i in &order {
                inv.insert_trusting(records[i].clone())
                    .expect("valid record");
            }
            winners.push(inv.owner_hash(b(70, 70)).expect("owned"));
        }
        assert!(
            winners.iter().all(|w| *w == winners[0]),
            "winners diverge by arrival order"
        );
        // Roots are A and C (B descends from a claimant); C < A wins.
        assert_eq!(winners[0], hc);
    }

    #[test]
    fn ingest_handles_out_of_order_and_invalid_records() {
        let mut inv = Inventory::new();
        let a = derived_record(60, None);
        let ha = a.record_hash();
        // A child of A claiming its own derived block, fed BEFORE its
        // parent, plus a forged record.
        let child_pk = key(61).verifying_key().to_bytes();
        let mut child = ClaimRecord {
            parent_a: ha,
            parent_b: ZERO_HASH,
            block: derive_block(&child_pk),
            public_key: child_pk,
            pow_nonce: 2,
            previous: None,
            next: None,
            mirror_id: None,
            signature: [0; 64],
        };
        child.sign(&key(61));
        let forged = make_record(62, b(71, 71), ZERO_HASH, ZERO_HASH, None);

        let result = inv.ingest(vec![child.clone(), forged, a.clone()]);
        assert_eq!(
            result.inserted,
            2,
            "{:?} leftovers: {:?}",
            result.inserted,
            result.leftovers.len()
        );
        assert_eq!(result.rejected, 1);
        assert!(result.leftovers.is_empty());
        assert!(inv.has_record_from(&child_pk));
        assert_eq!(inv.owner_hash(child.block), Some(child.record_hash()));
        assert_eq!(inv.owner_hash(a.block), Some(ha));

        // Records with permanently missing parents stay as leftovers.
        let orphan_pk = key(63).verifying_key().to_bytes();
        let mut orphan = ClaimRecord {
            parent_a: [9; 32],
            parent_b: ZERO_HASH,
            block: derive_block(&orphan_pk),
            public_key: orphan_pk,
            pow_nonce: 3,
            previous: None,
            next: None,
            mirror_id: None,
            signature: [0; 64],
        };
        orphan.sign(&key(63));
        let result = inv.ingest(vec![orphan.clone()]);
        assert_eq!(result.inserted, 0);
        assert_eq!(result.leftovers.len(), 1);
        // Re-ingesting is idempotent for leftovers and rejects duplicates.
        assert_eq!(inv.ingest(vec![a]).inserted, 0); // already present
    }

    #[test]
    fn records_iterator_and_has_record_from() {
        let mut inv = Inventory::new();
        let a = derived_record(64, None);
        let pk = a.public_key;
        inv.insert(a).unwrap();
        assert!(inv.has_record_from(&pk));
        assert!(!inv.has_record_from(&key(65).verifying_key().to_bytes()));
        assert_eq!(inv.record_from(&pk).map(|r| r.public_key), Some(pk));
        assert!(inv
            .record_from(&key(65).verifying_key().to_bytes())
            .is_none());
        let all: Vec<&ClaimRecord> = inv.records().collect();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].public_key, pk);
    }

    #[test]
    fn tips_follow_dag_topology() {
        let mut inv = Inventory::new();
        // A lone record is its own tip.
        let a = make_record(1, b(1, 1), ZERO_HASH, ZERO_HASH, None);
        let ha = a.record_hash();
        inv.insert_trusting(a).unwrap();
        assert_eq!(inv.tips(), vec![ha]);

        // A <- B: only B is a tip now.
        let brec = make_record(2, b(2, 2), ha, ZERO_HASH, None);
        let hb = brec.record_hash();
        inv.insert_trusting(brec).unwrap();
        assert_eq!(inv.tips(), vec![hb]);

        // <- C: only C remains.
        let c = make_record(3, b(3, 3), hb, ZERO_HASH, None);
        let hc = c.record_hash();
        inv.insert_trusting(c).unwrap();
        assert_eq!(inv.tips(), vec![hc]);

        // A merge back onto A <- {B, C}: B and C are referenced, A's
        // descendants are consumed; the merge record is the only tip.
        let m = make_record(4, b(1, 1), hb, hc, None);
        let hm = m.record_hash();
        inv.insert_trusting(m).unwrap();
        assert_eq!(inv.tips(), vec![hm]);
    }

    #[test]
    fn known_blocks_lists_owners_sorted() {
        let mut inv = Inventory::new();
        for seed in 1u8..=5 {
            let block = b(i64::from(seed) * 3, 0);
            let r = make_record(seed, block, ZERO_HASH, ZERO_HASH, None);
            inv.insert_trusting(r).unwrap();
        }
        assert_eq!(
            inv.known_blocks(),
            vec![b(3, 0), b(6, 0), b(9, 0), b(12, 0), b(15, 0)]
        );
    }

    #[test]
    fn first_claim_owns_the_block() {
        let mut inv = Inventory::new();
        let r = make_record(1, b(3, 4), ZERO_HASH, ZERO_HASH, None);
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
        let r = make_record(1, b(3, 4), ZERO_HASH, ZERO_HASH, None);
        assert_eq!(inv.insert_trusting(r.clone()), Ok(InsertOutcome::First));
        assert_eq!(inv.insert_trusting(r.clone()), Ok(InsertOutcome::Duplicate));
        assert_eq!(inv.len(), 1);
        assert_eq!(inv.owner_hash(b(3, 4)), Some(r.record_hash()));
    }

    #[test]
    fn unknown_parent_is_rejected() {
        let mut inv = Inventory::new();
        let r = make_record(1, b(7, 7), [9; 32], ZERO_HASH, None);
        assert_eq!(
            inv.insert_trusting(r),
            Err(CoreError::UnknownParent([9; 32]))
        );
        assert!(inv.is_empty());

        let r = make_record(1, b(7, 7), ZERO_HASH, [9; 32], None);
        assert_eq!(
            inv.insert_trusting(r),
            Err(CoreError::UnknownParent([9; 32]))
        );
        assert!(inv.is_empty());
    }

    #[test]
    fn invalid_signature_is_rejected() {
        let mut inv = Inventory::new();
        let mut r = make_record(1, b(1, 1), ZERO_HASH, ZERO_HASH, None);
        r.signature[0] ^= 1;
        assert_eq!(inv.insert_trusting(r), Err(CoreError::InvalidSignature));

        let mut r = make_record(1, b(1, 1), ZERO_HASH, ZERO_HASH, None);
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
            let r = make_record(1, block, ZERO_HASH, ZERO_HASH, None);
            assert_eq!(inv.insert_trusting(r), Err(CoreError::BlockOutOfBounds));
        }
        // Valid extreme corners are accepted, including the -(2^44) block
        // that owns i64::MIN.
        let r = make_record(1, b((1 << 44) - 1, -(1 << 44)), ZERO_HASH, ZERO_HASH, None);
        assert_eq!(inv.insert_trusting(r), Ok(InsertOutcome::First));
        let r = make_record(2, b(-(1 << 44), (1 << 44) - 1), ZERO_HASH, ZERO_HASH, None);
        assert_eq!(inv.insert_trusting(r), Ok(InsertOutcome::First));
    }

    #[test]
    fn causal_precedence_beats_lower_hash() {
        // An ancestor claim retains ownership even against a challenger
        // with a lower record hash (§4.2: causal precedence first).
        let mut inv = Inventory::new();
        let a = make_record(1, b(5, 7), ZERO_HASH, ZERO_HASH, None);
        let ha = a.record_hash();
        assert_eq!(inv.insert_trusting(a.clone()), Ok(InsertOutcome::First));

        // Descendant challenger (parent_a = ha) with a strictly lower hash.
        let challenger = (2u8..=255)
            .map(|seed| make_record(seed, b(5, 7), ha, ZERO_HASH, None))
            .find(|r| r.record_hash() < ha)
            .expect("challenger with a lower hash");
        assert!(challenger.record_hash() < ha);
        assert_eq!(
            inv.insert_trusting(challenger.clone()),
            Ok(InsertOutcome::Lost { winner: ha })
        );
        // The challenger is still part of the DAG, just not the owner.
        assert!(inv.contains(&challenger.record_hash()));
        assert_eq!(inv.owner(b(5, 7)), Some(&a));
    }

    /// Expected outcome when `second` claims an owned block concurrently
    /// (no ancestry): the lower record hash wins. Called with both
    /// orderings so both arms are exercised deterministically.
    fn expected_second_outcome(second: [u8; 32], first: [u8; 32]) -> InsertOutcome {
        if second < first {
            InsertOutcome::Won { displaced: first }
        } else {
            InsertOutcome::Lost { winner: first }
        }
    }

    #[test]
    fn concurrent_collision_resolves_to_lower_hash_in_both_orders() {
        let a = make_record(1, b(5, 7), ZERO_HASH, ZERO_HASH, None);
        let c = make_record(2, b(5, 7), ZERO_HASH, ZERO_HASH, None);
        let ha = a.record_hash();
        let hc = c.record_hash();
        assert_ne!(ha, hc);
        let expected_winner = ha.min(hc);

        // Insert A then C.
        let mut inv1 = Inventory::new();
        assert_eq!(inv1.insert_trusting(a.clone()), Ok(InsertOutcome::First));
        let outcome1 = inv1.insert_trusting(c.clone()).unwrap();
        // Insert C then A.
        let mut inv2 = Inventory::new();
        assert_eq!(inv2.insert_trusting(c.clone()), Ok(InsertOutcome::First));
        let outcome2 = inv2.insert_trusting(a.clone()).unwrap();

        // Deterministic: both orders agree on the winner.
        assert_eq!(inv1.owner_hash(b(5, 7)), Some(expected_winner));
        assert_eq!(inv2.owner_hash(b(5, 7)), Some(expected_winner));

        // Outcomes match the hash comparison in each order.
        assert_eq!(outcome1, expected_second_outcome(hc, ha));
        assert_eq!(outcome2, expected_second_outcome(ha, hc));
        // Losers remain in the DAG.
        assert_eq!(inv1.len(), 2);
        assert_eq!(inv2.len(), 2);
    }

    #[test]
    fn winner_displacement_via_lower_hash_updates_owner() {
        let mut inv = Inventory::new();
        let first = make_record(1, b(9, 9), ZERO_HASH, ZERO_HASH, None);
        let hf = first.record_hash();
        assert_eq!(inv.insert_trusting(first), Ok(InsertOutcome::First));

        let challenger = lower_hash_challenger(hf, b(9, 9), ZERO_HASH, ZERO_HASH, None);
        assert!(challenger.record_hash() < hf);
        let hc = challenger.record_hash();
        assert_eq!(
            inv.insert_trusting(challenger.clone()),
            Ok(InsertOutcome::Won { displaced: hf })
        );
        assert_eq!(inv.owner_hash(b(9, 9)), Some(hc));
        assert_eq!(inv.owner(b(9, 9)), Some(&challenger));
        // The displaced record is still in the DAG.
        assert!(inv.contains(&hf));
        assert_eq!(inv.len(), 2);
    }

    #[test]
    fn two_parent_merge_record() {
        let mut inv = Inventory::new();
        let a = make_record(1, b(1, 1), ZERO_HASH, ZERO_HASH, None);
        let bb = make_record(2, b(2, 2), ZERO_HASH, ZERO_HASH, None);
        let ha = a.record_hash();
        let hb = bb.record_hash();
        assert_eq!(inv.insert_trusting(a), Ok(InsertOutcome::First));
        assert_eq!(inv.insert_trusting(bb), Ok(InsertOutcome::First));

        // C merges A and B but re-claims A's block: A wins by causal precedence.
        let c = make_record(3, b(1, 1), ha, hb, None);
        let hc = c.record_hash();
        assert_eq!(
            inv.insert_trusting(c),
            Ok(InsertOutcome::Lost { winner: ha })
        );
        assert!(inv.is_ancestor(ha, hc));
        assert!(inv.is_ancestor(hb, hc));
        assert_eq!(inv.owner_hash(b(1, 1)), Some(ha));
    }

    #[test]
    fn ancestry_is_transitive_and_directional() {
        let mut inv = Inventory::new();
        let a = make_record(1, b(1, 1), ZERO_HASH, ZERO_HASH, None);
        let ha = a.record_hash();
        inv.insert_trusting(a).unwrap();
        let brec = make_record(2, b(2, 2), ha, ZERO_HASH, None);
        let hb = brec.record_hash();
        inv.insert_trusting(brec).unwrap();
        let c = make_record(3, b(3, 3), hb, ZERO_HASH, None);
        let hc = c.record_hash();
        inv.insert_trusting(c).unwrap();

        assert!(inv.is_ancestor(ha, hb));
        assert!(inv.is_ancestor(hb, hc));
        assert!(inv.is_ancestor(ha, hc)); // transitive
        assert!(!inv.is_ancestor(hc, ha));
        assert!(!inv.is_ancestor(hb, ha));
        assert!(!inv.is_ancestor(hc, hc)); // not its own ancestor
    }

    #[test]
    fn is_ancestor_of_unknown_descendant_is_false() {
        let mut inv = Inventory::new();
        let a = make_record(1, b(1, 1), ZERO_HASH, ZERO_HASH, None);
        let ha = a.record_hash();
        inv.insert_trusting(a).unwrap();
        // A descendant hash that is not in the DAG at all.
        assert!(!inv.is_ancestor(ha, [7; 32]));
        // An ancestor hash that is not in the DAG.
        assert!(!inv.is_ancestor([7; 32], ha));
    }

    #[test]
    fn ancestry_walk_deduplicates_shared_parents() {
        // Diamond: A <- {M1, M2} <- C. The shared parent A is reachable
        // through both branches and must be walked only once.
        let mut inv = Inventory::new();
        let a = make_record(1, b(1, 1), ZERO_HASH, ZERO_HASH, None);
        let ha = a.record_hash();
        inv.insert_trusting(a).unwrap();
        let m1 = make_record(2, b(2, 2), ha, ZERO_HASH, None);
        let hm1 = m1.record_hash();
        inv.insert_trusting(m1).unwrap();
        let m2 = make_record(3, b(3, 3), ha, ZERO_HASH, None);
        let hm2 = m2.record_hash();
        inv.insert_trusting(m2).unwrap();
        let c = make_record(4, b(4, 4), hm1, hm2, None);
        let hc = c.record_hash();
        inv.insert_trusting(c).unwrap();

        assert!(inv.is_ancestor(ha, hc));
        assert!(inv.is_ancestor(hm1, hc));
        assert!(inv.is_ancestor(hm2, hc));

        // An unrelated genesis root forces a full walk over the diamond,
        // exercising the visited-set deduplication.
        let z = make_record(5, b(9, 9), ZERO_HASH, ZERO_HASH, None);
        let hz = z.record_hash();
        inv.insert_trusting(z).unwrap();
        assert!(!inv.is_ancestor(hz, hc));
    }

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

        let r1 = make_record(1, b(1, 2), ZERO_HASH, ZERO_HASH, Some(mirror));
        let r2 = make_record(2, b(5, 6), ZERO_HASH, ZERO_HASH, Some(mirror));
        let r3 = make_record(3, b(7, 8), ZERO_HASH, ZERO_HASH, Some(other));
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
        let r = make_record(1, b(1, 1), ZERO_HASH, ZERO_HASH, None);
        inv.insert_trusting(r).unwrap();
        assert!(inv.mirror_group([7; 32]).is_empty());
        assert!(inv.mirror_group([0; 32]).is_empty());
    }

    #[test]
    fn displacing_one_block_keeps_remaining_mirror_group_members() {
        let mut inv = Inventory::new();
        let mirror: [u8; 32] = [0x33; 32];

        let r1 = make_record(1, b(1, 2), ZERO_HASH, ZERO_HASH, Some(mirror));
        inv.insert_trusting(r1).unwrap();
        let r2 = make_record(2, b(3, 4), ZERO_HASH, ZERO_HASH, Some(mirror));
        let h2 = r2.record_hash();
        inv.insert_trusting(r2).unwrap();
        assert_eq!(inv.mirror_group(mirror), vec![b(1, 2), b(3, 4)]);

        // Displace only block (3, 4); the group keeps block (1, 2).
        let challenger = lower_hash_challenger(h2, b(3, 4), ZERO_HASH, ZERO_HASH, None);
        assert_eq!(
            inv.insert_trusting(challenger),
            Ok(InsertOutcome::Won { displaced: h2 })
        );
        assert_eq!(inv.mirror_group(mirror), vec![b(1, 2)]);
    }

    #[test]
    fn ownership_change_moves_blocks_between_mirror_groups() {
        let mut inv = Inventory::new();
        let mirror_a: [u8; 32] = [0x11; 32];
        let mirror_b: [u8; 32] = [0x22; 32];

        let first = make_record(1, b(9, 9), ZERO_HASH, ZERO_HASH, Some(mirror_a));
        let hf = first.record_hash();
        inv.insert_trusting(first).unwrap();
        assert_eq!(inv.mirror_group(mirror_a), vec![b(9, 9)]);

        // A concurrent claimant with a lower hash and a different mirror group.
        let challenger = lower_hash_challenger(hf, b(9, 9), ZERO_HASH, ZERO_HASH, Some(mirror_b));
        assert_eq!(
            inv.insert_trusting(challenger),
            Ok(InsertOutcome::Won { displaced: hf })
        );
        // The block moved out of the old group and into the new one.
        assert!(inv.mirror_group(mirror_a).is_empty());
        assert_eq!(inv.mirror_group(mirror_b), vec![b(9, 9)]);
    }

    // ------------------------------------------------------------- §4.5 PoW

    /// An unground record (a fixture seed that was never mined) whose
    /// difficulty is below `bits` — deterministic per seed, found by
    /// construction rather than assumption.
    fn below_pow_record(bits: u32, block: BlockId) -> ClaimRecord {
        (1u8..=255)
            .map(|seed| make_record(seed, block, ZERO_HASH, ZERO_HASH, None))
            .find(|r| r.pow_difficulty() < bits)
            .expect("some unground fixture has fewer than the required bits")
    }

    #[test]
    fn pow_policy_rejects_below_threshold_and_remembers() {
        // §4.5: with_min_pow rejects records below the threshold —
        // before any Ed25519 work — and remembers their hashes as
        // permanently unavailable.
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
    fn pow_policy_is_transitive_over_parents() {
        // §4.5: a fully valid, mined record whose parent was rejected
        // by policy is permanently unresolvable — rejected and
        // remembered with its ancestor.
        let mut inv = Inventory::with_min_pow(4);
        let below = below_pow_record(4, b(1, 1));
        let rejected_parent = below.record_hash();
        inv.insert_trusting(below).expect_err("below threshold");

        let mut child = make_record(9, b(2, 2), rejected_parent, ZERO_HASH, None);
        child.pow_nonce = 0;
        child
            .mine_pow(&key(9), 4)
            .expect("grind the child to the threshold");
        assert!(child.pow_difficulty() >= 4);
        assert!(child.verify_signature());
        assert_eq!(
            inv.insert_trusting(child.clone()),
            Err(CoreError::PowAncestorRejected {
                parent: rejected_parent
            })
        );
        assert!(inv.is_pow_rejected(&child.record_hash()));
        assert!(inv.is_empty());
    }

    #[test]
    fn pow_policy_accepts_stored_record_replays() {
        // A record accepted under the policy replays as a Duplicate —
        // the duplicate check precedes the policy, so idempotent
        // re-ingestion never re-pays or re-rejects.
        let mut inv = Inventory::with_min_pow(4);
        let mut claim = derived_record(80, None);
        claim.pow_nonce = 0;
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
            .map(|seed| make_record(seed, b(3, 3), ZERO_HASH, ZERO_HASH, None))
            .find(|r| r.pow_difficulty() == 0)
            .expect("an unground fixture with 0 bits exists");
        inv.insert_trusting(unground.clone()).expect("accepted");
        assert_eq!(inv.owner_hash(b(3, 3)), Some(unground.record_hash()));
        assert!(!inv.is_pow_rejected(&unground.record_hash()));
    }
}
