//! Last-writer-wins store of signed peer records (decision D4).
//!
//! This is pure logic: it performs no I/O and never reads a clock. Callers pass the
//! current `Instant` and the protocol configuration to every time-dependent call.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use qorynth_proto::verify_record;
use qorynth_proto::{NodeId, PeerRecordBody, ProtocolConfig, SignatureError, SignedRecord};
use thiserror::Error;

/// Tombstones are kept for this many multiples of `ProtocolConfig::record_ttl`.
///
/// A tombstone must outlive every copy of the records it supersedes, otherwise an old
/// signed record replayed after the tombstone is gone would resurrect the node. A record
/// lives at most `record_ttl` from the moment a server receives it, and servers re-share
/// records through sync, so a copy can survive roughly one TTL per hop. Five covers the
/// small, fully meshed signaling cluster of phase 1 with margin.
pub const TOMBSTONE_TTL_FACTOR: u32 = 5;

/// A peer record whose signature, SPKI-to-node-ID binding and body encoding were checked.
///
/// The only constructor is [`VerifiedRecord::verify`], so holding one proves verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedRecord {
    signed: SignedRecord,
    body: PeerRecordBody,
    body_hash: [u8; 32],
}

impl VerifiedRecord {
    /// Verify `signed` with [`qorynth_proto::verify_record`].
    pub fn verify(signed: SignedRecord) -> Result<Self, SignatureError> {
        let body = verify_record(&signed)?;
        let body_hash = signed.body_hash();
        Ok(Self {
            signed,
            body,
            body_hash,
        })
    }

    pub fn body(&self) -> &PeerRecordBody {
        &self.body
    }

    pub fn signed(&self) -> &SignedRecord {
        &self.signed
    }

    pub fn into_signed(self) -> SignedRecord {
        self.signed
    }

    pub fn node_id(&self) -> NodeId {
        self.body.node_id
    }

    pub fn seq(&self) -> u64 {
        self.body.seq
    }

    pub fn is_tombstone(&self) -> bool {
        self.body.tombstone
    }

    pub fn body_hash(&self) -> [u8; 32] {
        self.body_hash
    }
}

/// A verified record and the local time at which it stops being served.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredRecord {
    pub record: VerifiedRecord,
    pub expires_at: Instant,
}

impl StoredRecord {
    fn is_expired(&self, now: Instant) -> bool {
        self.expires_at <= now
    }
}

/// Why a record was refused.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ApplyError {
    #[error("record verification failed: {0}")]
    Verification(#[from] SignatureError),
    #[error("sequence jump from {current} to {new} exceeds the limit of {max}")]
    SeqJump { current: u64, new: u64, max: u64 },
    #[error("record expiry is not representable")]
    TtlOverflow,
}

/// Result of [`RecordStore::apply`].
#[derive(Debug)]
#[non_exhaustive]
pub enum ApplyOutcome {
    /// The record is now stored. `replaced` is the sequence of the live entry it displaced.
    Accepted { replaced: Option<u64> },
    /// A newer sequence is already stored.
    Stale,
    /// The identical record (same sequence and body hash) is already stored.
    Duplicate,
    /// Same sequence, different content. `kept` is that sequence; `incoming_won` tells
    /// whether the incoming record (larger body hash) replaced the stored one.
    ConflictResolved { kept: u64, incoming_won: bool },
    /// The record was refused and the store is unchanged.
    Rejected(ApplyError),
}

/// Records by node ID, resolved last-writer-wins on `seq`.
#[derive(Clone, Debug, Default)]
pub struct RecordStore {
    // BTreeMap keeps iteration, and therefore digests and expiry output, deterministic.
    records: BTreeMap<NodeId, StoredRecord>,
}

impl RecordStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply a signed record received at `now`.
    ///
    /// Rules, in order:
    /// 1. Verification failure → `Rejected`.
    /// 2. No live entry → accepted (there is no baseline for the jump check).
    /// 3. Lower `seq` → `Stale`.
    /// 4. Equal `seq`: equal body hash → `Duplicate` (the TTL is not refreshed, so a replay
    ///    cannot extend a record's life); otherwise the larger body hash wins, which every
    ///    server computes identically.
    /// 5. Higher `seq` → accepted unless it jumps more than `max_seq_jump` ahead; tombstones
    ///    are exempt so a node can always retire itself.
    ///
    /// An expired entry counts as absent. A record's lifetime starts at `now` (not at a
    /// signed timestamp), clamped to `record_ttl`; a tombstone is retained for
    /// `record_ttl * TOMBSTONE_TTL_FACTOR` regardless of its own `ttl_secs`.
    ///
    /// Final state is independent of arrival order, except that the `max_seq_jump` check
    /// is relative to whatever is stored at the time.
    pub fn apply(
        &mut self,
        record: SignedRecord,
        now: Instant,
        cfg: &ProtocolConfig,
    ) -> ApplyOutcome {
        let verified = match VerifiedRecord::verify(record) {
            Ok(verified) => verified,
            Err(error) => return ApplyOutcome::Rejected(error.into()),
        };
        let expires_at = match Self::expiry(&verified, now, cfg) {
            Some(expires_at) => expires_at,
            None => return ApplyOutcome::Rejected(ApplyError::TtlOverflow),
        };
        let id = verified.node_id();
        let new_seq = verified.seq();
        let incoming = StoredRecord {
            record: verified,
            expires_at,
        };

        let Some(existing) = self.records.get(&id).filter(|e| !e.is_expired(now)) else {
            self.records.insert(id, incoming);
            return ApplyOutcome::Accepted { replaced: None };
        };
        let current = existing.record.seq();
        if new_seq < current {
            return ApplyOutcome::Stale;
        }
        if new_seq == current {
            let (old_hash, new_hash) = (existing.record.body_hash(), incoming.record.body_hash());
            if old_hash == new_hash {
                return ApplyOutcome::Duplicate;
            }
            let incoming_won = new_hash > old_hash;
            if incoming_won {
                self.records.insert(id, incoming);
            }
            return ApplyOutcome::ConflictResolved {
                kept: current,
                incoming_won,
            };
        }
        if !incoming.record.is_tombstone() && new_seq - current > cfg.max_seq_jump {
            return ApplyOutcome::Rejected(ApplyError::SeqJump {
                current,
                new: new_seq,
                max: cfg.max_seq_jump,
            });
        }
        self.records.insert(id, incoming);
        ApplyOutcome::Accepted {
            replaced: Some(current),
        }
    }

    fn expiry(record: &VerifiedRecord, now: Instant, cfg: &ProtocolConfig) -> Option<Instant> {
        let ttl = if record.is_tombstone() {
            cfg.record_ttl.checked_mul(TOMBSTONE_TTL_FACTOR)?
        } else {
            Duration::from_secs(u64::from(record.body().ttl_secs)).min(cfg.record_ttl)
        };
        now.checked_add(ttl)
    }

    /// The live (unexpired, non-tombstone) record for `id`.
    pub fn get(&self, id: NodeId, now: Instant) -> Option<&VerifiedRecord> {
        self.get_any(id, now)
            .filter(|record| !record.is_tombstone())
    }

    /// The unexpired entry for `id`, including a tombstone.
    pub fn get_any(&self, id: NodeId, now: Instant) -> Option<&VerifiedRecord> {
        self.records
            .get(&id)
            .filter(|stored| !stored.is_expired(now))
            .map(|stored| &stored.record)
    }

    /// `(node, seq, tombstone, body_hash)` for every unexpired entry, ordered by node ID.
    pub fn digest(&self, now: Instant) -> Vec<(NodeId, u64, bool, [u8; 32])> {
        self.records
            .iter()
            .filter(|(_, stored)| !stored.is_expired(now))
            .map(|(id, stored)| {
                let record = &stored.record;
                (*id, record.seq(), record.is_tombstone(), record.body_hash())
            })
            .collect()
    }

    /// Remove expired entries and return their node IDs in order.
    pub fn expire(&mut self, now: Instant) -> Vec<NodeId> {
        let expired: Vec<NodeId> = self
            .records
            .iter()
            .filter(|(_, stored)| stored.is_expired(now))
            .map(|(id, _)| *id)
            .collect();
        for id in &expired {
            self.records.remove(id);
        }
        expired
    }

    /// Number of stored entries, including tombstones and not-yet-purged expired ones.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use qorynth_proto::{RecordSigner, RingSigner, Role, sign_record};

    use super::*;

    struct Node {
        signer: RingSigner,
        id: NodeId,
    }

    fn node() -> Node {
        let signer = RingSigner::generate().unwrap();
        let id = NodeId::from_spki(signer.spki_der());
        Node { signer, id }
    }

    fn body(node: &Node, seq: u64, ttl_secs: u32, tombstone: bool) -> PeerRecordBody {
        PeerRecordBody {
            node_id: node.id,
            role: Role::Node,
            seq,
            candidates: Vec::new(),
            ttl_secs,
            tombstone,
        }
    }

    fn record(node: &Node, seq: u64) -> SignedRecord {
        sign_record(&body(node, seq, 30, false), &node.signer).unwrap()
    }

    fn tombstone(node: &Node, seq: u64) -> SignedRecord {
        sign_record(&body(node, seq, 30, true), &node.signer).unwrap()
    }

    /// Same sequence as `record`, different content (ttl differs).
    fn variant(node: &Node, seq: u64, ttl_secs: u32) -> SignedRecord {
        sign_record(&body(node, seq, ttl_secs, false), &node.signer).unwrap()
    }

    fn cfg() -> ProtocolConfig {
        ProtocolConfig::default()
    }

    #[test]
    fn first_record_is_accepted_and_readable() {
        let (n, now, mut store) = (node(), Instant::now(), RecordStore::new());
        assert!(store.is_empty());
        let outcome = store.apply(record(&n, 5), now, &cfg());
        assert!(matches!(outcome, ApplyOutcome::Accepted { replaced: None }));
        assert_eq!(store.len(), 1);
        assert_eq!(store.get(n.id, now).unwrap().seq(), 5);
    }

    #[test]
    fn newer_seq_replaces_and_older_is_stale() {
        let (n, now, mut store) = (node(), Instant::now(), RecordStore::new());
        store.apply(record(&n, 5), now, &cfg());
        let outcome = store.apply(record(&n, 6), now, &cfg());
        assert!(matches!(
            outcome,
            ApplyOutcome::Accepted { replaced: Some(5) }
        ));
        assert!(matches!(
            store.apply(record(&n, 5), now, &cfg()),
            ApplyOutcome::Stale
        ));
        assert_eq!(store.get(n.id, now).unwrap().seq(), 6);
    }

    #[test]
    fn identical_record_is_duplicate_and_does_not_refresh_ttl() {
        let (n, now, mut store) = (node(), Instant::now(), RecordStore::new());
        let r = record(&n, 1);
        store.apply(r.clone(), now, &cfg());
        let later = now + Duration::from_secs(20);
        assert!(matches!(
            store.apply(r, later, &cfg()),
            ApplyOutcome::Duplicate
        ));
        // Original lifetime (30s) still governs.
        assert!(store.get(n.id, now + Duration::from_secs(31)).is_none());
    }

    #[test]
    fn same_seq_conflict_keeps_larger_body_hash_in_any_order() {
        let n = node();
        let (a, b) = (variant(&n, 3, 10), variant(&n, 3, 20));
        let winner = if a.body_hash() > b.body_hash() {
            &a
        } else {
            &b
        };
        let now = Instant::now();
        for order in [[&a, &b], [&b, &a]] {
            let mut store = RecordStore::new();
            store.apply(order[0].clone(), now, &cfg());
            let outcome = store.apply(order[1].clone(), now, &cfg());
            let incoming_should_win = order[1].body_hash() == winner.body_hash();
            assert!(matches!(
                outcome,
                ApplyOutcome::ConflictResolved { kept: 3, incoming_won } if incoming_won == incoming_should_win
            ));
            assert_eq!(
                store.get(n.id, now).unwrap().body_hash(),
                winner.body_hash()
            );
        }
    }

    #[test]
    fn invalid_records_are_rejected() {
        let (n, other, now) = (node(), node(), Instant::now());
        let mut store = RecordStore::new();

        let mut bad_sig = record(&n, 1);
        bad_sig.signature[0] ^= 0xff;
        assert!(matches!(
            store.apply(bad_sig, now, &cfg()),
            ApplyOutcome::Rejected(ApplyError::Verification(_))
        ));

        // Body claims `n` but the SPKI belongs to `other`.
        let mut wrong_key = record(&n, 1);
        wrong_key.spki = other.signer.spki_der().to_vec();
        assert!(matches!(
            store.apply(wrong_key, now, &cfg()),
            ApplyOutcome::Rejected(ApplyError::Verification(_))
        ));

        let mut garbage = record(&n, 1);
        garbage.body = vec![0xff; 3];
        assert!(matches!(
            store.apply(garbage, now, &cfg()),
            ApplyOutcome::Rejected(ApplyError::Verification(_))
        ));
        assert!(store.is_empty());
    }

    #[test]
    fn seq_jump_is_limited_except_for_tombstones() {
        let (n, now, mut store) = (node(), Instant::now(), RecordStore::new());
        let cfg = cfg();
        store.apply(record(&n, 10), now, &cfg);
        let limit = 10 + cfg.max_seq_jump;
        assert!(matches!(
            store.apply(record(&n, limit + 1), now, &cfg),
            ApplyOutcome::Rejected(ApplyError::SeqJump { current: 10, .. })
        ));
        assert_eq!(store.get(n.id, now).unwrap().seq(), 10);
        assert!(matches!(
            store.apply(record(&n, limit), now, &cfg),
            ApplyOutcome::Accepted { replaced: Some(10) }
        ));
        assert!(matches!(
            store.apply(tombstone(&n, u64::MAX), now, &cfg),
            ApplyOutcome::Accepted { replaced: Some(_) }
        ));
    }

    #[test]
    fn tombstone_hides_record_blocks_older_and_is_retained_longer() {
        let (n, now, mut store) = (node(), Instant::now(), RecordStore::new());
        let cfg = cfg();
        store.apply(record(&n, 1), now, &cfg);
        store.apply(tombstone(&n, 2), now, &cfg);
        assert!(store.get(n.id, now).is_none());
        assert!(store.get_any(n.id, now).unwrap().is_tombstone());
        assert!(matches!(
            store.apply(record(&n, 1), now, &cfg),
            ApplyOutcome::Stale
        ));

        // Past the ordinary TTL the tombstone still blocks resurrection...
        let t = now + cfg.record_ttl + Duration::from_secs(1);
        assert!(matches!(
            store.apply(record(&n, 1), t, &cfg),
            ApplyOutcome::Stale
        ));
        // ...but only up to TTL x factor.
        let end = now + cfg.record_ttl * TOMBSTONE_TTL_FACTOR;
        assert!(
            store
                .get_any(n.id, end - Duration::from_millis(1))
                .is_some()
        );
        assert!(store.get_any(n.id, end).is_none());
        assert_eq!(store.expire(end), vec![n.id]);
        assert!(store.is_empty());
    }

    #[test]
    fn ttl_expiry_is_enforced_by_get_digest_and_expire() {
        let (n, now, mut store) = (node(), Instant::now(), RecordStore::new());
        store.apply(record(&n, 1), now, &cfg());
        let before = now + Duration::from_secs(29);
        let after = now + Duration::from_secs(30);
        assert!(store.get(n.id, before).is_some());
        assert_eq!(store.digest(before).len(), 1);
        // Not yet purged, but not served.
        assert!(store.get(n.id, after).is_none());
        assert!(store.digest(after).is_empty());
        assert_eq!(store.len(), 1);
        assert_eq!(store.expire(before), Vec::<NodeId>::new());
        assert_eq!(store.expire(after), vec![n.id]);
        assert!(store.is_empty());
    }

    #[test]
    fn ttl_is_clamped_to_record_ttl() {
        let (n, now, mut store) = (node(), Instant::now(), RecordStore::new());
        let cfg = cfg();
        store.apply(variant(&n, 1, u32::MAX), now, &cfg);
        assert!(
            store
                .get(n.id, now + cfg.record_ttl - Duration::from_secs(1))
                .is_some()
        );
        assert!(store.get(n.id, now + cfg.record_ttl).is_none());
    }

    #[test]
    fn expired_entry_counts_as_absent() {
        let (n, now, mut store) = (node(), Instant::now(), RecordStore::new());
        store.apply(record(&n, 50), now, &cfg());
        let later = now + Duration::from_secs(31);
        // Lower seq and a huge jump are both fine once nothing live remains.
        assert!(matches!(
            store.apply(record(&n, 7), later, &cfg()),
            ApplyOutcome::Accepted { replaced: None }
        ));
    }

    fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
        if items.len() <= 1 {
            return vec![items.to_vec()];
        }
        let mut out = Vec::new();
        for i in 0..items.len() {
            let mut rest = items.to_vec();
            let head = rest.remove(i);
            for mut tail in permutations(&rest) {
                tail.insert(0, head.clone());
                out.push(tail);
            }
        }
        out
    }

    #[test]
    fn final_state_is_independent_of_application_order() {
        let (a, b) = (node(), node());
        let records = vec![
            record(&a, 1),
            record(&a, 2),
            variant(&a, 2, 11),
            tombstone(&a, 3),
            record(&b, 4),
            variant(&b, 4, 12),
            variant(&b, 4, 13),
        ];
        let (now, cfg) = (Instant::now(), cfg());
        let mut reference = None;
        for order in permutations(&records) {
            let mut store = RecordStore::new();
            for r in order {
                store.apply(r, now, &cfg);
            }
            let digest = store.digest(now);
            assert_eq!(digest.len(), 2);
            match &reference {
                None => reference = Some(digest),
                Some(expected) => assert_eq!(&digest, expected),
            }
        }
        // a ends as the seq 3 tombstone, b as the largest-hash seq 4 variant.
        let digest = reference.unwrap();
        let entry = |id| digest.iter().find(|d| d.0 == id).unwrap();
        assert_eq!((entry(a.id).1, entry(a.id).2), (3, true));
        let best = [record(&b, 4), variant(&b, 4, 12), variant(&b, 4, 13)]
            .iter()
            .map(SignedRecord::body_hash)
            .max()
            .unwrap();
        assert_eq!(entry(b.id).1, 4);
        assert_eq!(entry(b.id).3, best);
    }
}
