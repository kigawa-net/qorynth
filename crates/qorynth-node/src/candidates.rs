//! Scored connection candidates per peer.
//!
//! The book merges candidates from every source by address and orders them for the
//! connector: known addresses first, then host, reflexive and relay. Confidence is a
//! hint about reachability and never replaces mTLS authentication of the peer.

use std::{
    cmp::Ordering,
    collections::HashMap,
    net::SocketAddr,
    sync::{Mutex, MutexGuard, PoisonError},
    time::SystemTime,
};

use qorynth_proto::{Candidate, CandidateKind, NodeId};

/// Added to the confidence when a second, different source reports the same address.
const AGREEMENT_BONUS: f32 = 0.1;
/// Confidence kept after a failed attempt.
const FAIL_FACTOR: f32 = 0.5;

/// Where a candidate came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CandidateSource {
    /// The address of the last successful connection, kept in the state store.
    LastKnownGood,
    /// An address recorded from cluster membership or earlier Signaling.
    Membership,
    /// Seen in a record served by this Signal.
    Signal(NodeId),
    /// Local network interface.
    LocalNic,
    /// Fixed address from configuration.
    Static,
}

impl CandidateSource {
    /// Lower is stronger; used to pick the surviving source when candidates merge.
    fn rank(self) -> u8 {
        match self {
            Self::LastKnownGood => 0,
            Self::Membership => 1,
            Self::Static => 2,
            Self::Signal(_) => 3,
            Self::LocalNic => 4,
        }
    }

    /// Known addresses are dialed ahead of the host → reflexive → relay sequence.
    pub fn is_known_address(self) -> bool {
        matches!(self, Self::LastKnownGood | Self::Membership | Self::Static)
    }

    /// Sources whose candidate carries a trustworthy kind and scope (the known-address
    /// sources only guess them).
    fn describes_kind(self) -> bool {
        matches!(self, Self::Signal(_) | Self::LocalNic)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ScoredCandidate {
    pub candidate: Candidate,
    pub source: CandidateSource,
    pub last_ok: Option<SystemTime>,
    /// Expected reachability in `0.0..=1.0`.
    pub confidence: f32,
}

impl ScoredCandidate {
    pub fn new(candidate: Candidate, source: CandidateSource, confidence: f32) -> Self {
        Self {
            candidate,
            source,
            last_ok: None,
            confidence: confidence.clamp(0.0, 1.0),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.candidate.addr
    }

    /// 0 for known addresses, then 1 host, 2 reflexive, 3 relay.
    fn tier(&self) -> u8 {
        if self.source.is_known_address() {
            return 0;
        }
        match self.candidate.kind {
            CandidateKind::Host => 1,
            CandidateKind::Reflexive => 2,
            CandidateKind::Relay => 3,
        }
    }

    fn merge(&mut self, incoming: ScoredCandidate) {
        let differing = self.source != incoming.source;
        let mut candidate = self.candidate.clone();
        if !self.source.describes_kind() && incoming.source.describes_kind() {
            candidate = incoming.candidate.clone();
        }
        if candidate.observed_by.is_none() {
            candidate.observed_by = incoming.candidate.observed_by;
        }
        self.candidate = candidate;
        if incoming.source.rank() < self.source.rank() {
            self.source = incoming.source;
        }
        self.last_ok = self.last_ok.max(incoming.last_ok);
        let mut confidence = self.confidence.max(incoming.confidence);
        if differing {
            confidence += AGREEMENT_BONUS;
        }
        self.confidence = confidence.clamp(0.0, 1.0);
    }
}

fn order(a: &ScoredCandidate, b: &ScoredCandidate) -> Ordering {
    a.tier()
        .cmp(&b.tier())
        .then_with(|| b.confidence.total_cmp(&a.confidence))
        .then_with(|| b.last_ok.cmp(&a.last_ok))
        .then_with(|| a.addr().cmp(&b.addr()))
}

/// Thread-safe collection of candidates keyed by peer and address.
#[derive(Debug, Default)]
pub struct CandidateBook {
    peers: Mutex<HashMap<NodeId, HashMap<SocketAddr, ScoredCandidate>>>,
}

impl CandidateBook {
    pub fn new() -> Self {
        Self::default()
    }

    fn peers(&self) -> MutexGuard<'_, HashMap<NodeId, HashMap<SocketAddr, ScoredCandidate>>> {
        self.peers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Add a candidate, merging it with an existing one for the same address.
    pub fn upsert(&self, peer: NodeId, candidate: ScoredCandidate) {
        let mut peers = self.peers();
        let entries = peers.entry(peer).or_default();
        match entries.get_mut(&candidate.addr()) {
            Some(existing) => existing.merge(candidate),
            None => {
                entries.insert(candidate.addr(), candidate);
            }
        }
    }

    /// Candidates in connection order: known addresses, host, reflexive, relay. Within a
    /// tier, higher confidence and a more recent success come first. IPv4 and IPv6 mix.
    pub fn ordered(&self, peer: NodeId) -> Vec<ScoredCandidate> {
        let mut list: Vec<_> = self
            .peers()
            .get(&peer)
            .map(|entries| entries.values().cloned().collect())
            .unwrap_or_default();
        list.sort_by(order);
        list
    }

    /// Record a successful connection: raises confidence and stores the time.
    pub fn mark_ok(&self, peer: NodeId, addr: SocketAddr, at: SystemTime) {
        if let Some(entry) = self
            .peers()
            .get_mut(&peer)
            .and_then(|entries| entries.get_mut(&addr))
        {
            entry.last_ok = entry.last_ok.max(Some(at));
            entry.confidence = entry.confidence + (1.0 - entry.confidence) / 2.0;
        }
    }

    /// Record a failed attempt: halves the confidence.
    pub fn mark_fail(&self, peer: NodeId, addr: SocketAddr) {
        if let Some(entry) = self
            .peers()
            .get_mut(&peer)
            .and_then(|entries| entries.get_mut(&addr))
        {
            entry.confidence *= FAIL_FACTOR;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use qorynth_proto::CandidateScope;

    use super::*;

    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    fn cand(kind: CandidateKind, addr: &str) -> Candidate {
        Candidate {
            kind,
            scope: CandidateScope::Lan,
            addr: addr.parse().unwrap(),
            priority: 0,
            observed_by: None,
        }
    }

    fn scored(
        kind: CandidateKind,
        addr: &str,
        source: CandidateSource,
        conf: f32,
    ) -> ScoredCandidate {
        ScoredCandidate::new(cand(kind, addr), source, conf)
    }

    fn addrs(list: &[ScoredCandidate]) -> Vec<String> {
        list.iter().map(|c| c.addr().to_string()).collect()
    }

    #[test]
    fn orders_known_then_host_reflexive_relay() {
        let book = CandidateBook::new();
        let p = id(1);
        let sig = CandidateSource::Signal(id(9));
        book.upsert(p, scored(CandidateKind::Relay, "1.0.0.4:1", sig, 0.9));
        book.upsert(p, scored(CandidateKind::Reflexive, "1.0.0.3:1", sig, 0.9));
        book.upsert(p, scored(CandidateKind::Host, "[fd00::2]:1", sig, 0.9));
        book.upsert(
            p,
            scored(
                CandidateKind::Host,
                "1.0.0.1:1",
                CandidateSource::LastKnownGood,
                0.2,
            ),
        );
        book.upsert(
            p,
            scored(
                CandidateKind::Relay,
                "1.0.0.5:1",
                CandidateSource::Static,
                0.1,
            ),
        );
        assert_eq!(
            addrs(&book.ordered(p)),
            [
                "1.0.0.1:1",
                "1.0.0.5:1",
                "[fd00::2]:1",
                "1.0.0.3:1",
                "1.0.0.4:1"
            ]
        );
        assert!(book.ordered(id(2)).is_empty());
    }

    #[test]
    fn same_tier_sorts_by_confidence_then_last_ok() {
        let book = CandidateBook::new();
        let p = id(1);
        let sig = CandidateSource::Signal(id(9));
        book.upsert(p, scored(CandidateKind::Host, "10.0.0.1:1", sig, 0.5));
        book.upsert(p, scored(CandidateKind::Host, "10.0.0.2:1", sig, 0.8));
        book.upsert(p, scored(CandidateKind::Host, "10.0.0.3:1", sig, 0.5));
        let t = |s| UNIX_EPOCH + Duration::from_secs(s);
        book.mark_ok(p, "10.0.0.3:1".parse().unwrap(), t(100));
        // .3 now has higher confidence than .1/.2? 0.5 -> 0.75 < 0.8, so .2 stays first.
        assert_eq!(
            addrs(&book.ordered(p)),
            ["10.0.0.2:1", "10.0.0.3:1", "10.0.0.1:1"]
        );

        let book = CandidateBook::new();
        let mut a = scored(CandidateKind::Host, "10.0.0.1:1", sig, 0.5);
        let mut b = scored(CandidateKind::Host, "10.0.0.2:1", sig, 0.5);
        a.last_ok = Some(t(1));
        b.last_ok = Some(t(2));
        book.upsert(p, a);
        book.upsert(p, b);
        assert_eq!(addrs(&book.ordered(p)), ["10.0.0.2:1", "10.0.0.1:1"]);
    }

    #[test]
    fn merge_keeps_one_entry_and_raises_confidence() {
        let book = CandidateBook::new();
        let p = id(1);
        let mut lkg = scored(
            CandidateKind::Host,
            "10.0.0.1:1",
            CandidateSource::LastKnownGood,
            0.6,
        );
        lkg.last_ok = Some(UNIX_EPOCH + Duration::from_secs(5));
        book.upsert(p, lkg);
        let mut sig = scored(
            CandidateKind::Reflexive,
            "10.0.0.1:1",
            CandidateSource::Signal(id(9)),
            0.5,
        );
        sig.candidate.observed_by = Some(id(9));
        book.upsert(p, sig);
        let list = book.ordered(p);
        assert_eq!(list.len(), 1);
        let merged = &list[0];
        assert_eq!(merged.source, CandidateSource::LastKnownGood);
        // The Signal source knows the real kind; the guessed one is replaced.
        assert_eq!(merged.candidate.kind, CandidateKind::Reflexive);
        assert_eq!(merged.candidate.observed_by, Some(id(9)));
        assert_eq!(merged.last_ok, Some(UNIX_EPOCH + Duration::from_secs(5)));
        assert!((merged.confidence - 0.7).abs() < 1e-6);
        // Same source again: no bonus.
        book.upsert(
            p,
            scored(
                CandidateKind::Host,
                "10.0.0.1:1",
                CandidateSource::LastKnownGood,
                0.3,
            ),
        );
        assert!((book.ordered(p)[0].confidence - 0.7).abs() < 1e-6);
    }

    #[test]
    fn mark_ok_and_fail_update_confidence() {
        let book = CandidateBook::new();
        let p = id(1);
        let a: SocketAddr = "10.0.0.1:1".parse().unwrap();
        book.upsert(
            p,
            scored(
                CandidateKind::Host,
                "10.0.0.1:1",
                CandidateSource::Static,
                0.4,
            ),
        );
        book.mark_fail(p, a);
        assert!((book.ordered(p)[0].confidence - 0.2).abs() < 1e-6);
        let at = UNIX_EPOCH + Duration::from_secs(9);
        book.mark_ok(p, a, at);
        let entry = &book.ordered(p)[0];
        assert!((entry.confidence - 0.6).abs() < 1e-6);
        assert_eq!(entry.last_ok, Some(at));
        // Unknown addresses are ignored.
        book.mark_fail(p, "10.9.9.9:1".parse().unwrap());
        assert_eq!(book.ordered(p).len(), 1);
    }
}
