//! Sources of connection candidates for a peer.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
};

use qorynth_proto::{Candidate, CandidateKind, CandidateScope, NodeId, PeerRecordBody};
use qorynth_transport::PeerEndpoint;

use crate::{
    candidates::{CandidateSource, ScoredCandidate},
    signal_client::{CORROBORATED_REFLEXIVE_PRIORITY, FoundRecord, SignalSet},
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Confidence given to a reflexive address that two or more Signals observed identically.
pub const CONFIDENCE_CORROBORATED: f32 = 0.9;
/// Confidence of a reflexive address seen by a single Signal (provisional, D10).
pub const CONFIDENCE_SINGLE_OBSERVER: f32 = 0.4;
const CONFIDENCE_UNOBSERVED: f32 = 0.3;
const CONFIDENCE_HOST: f32 = 0.6;
const CONFIDENCE_RELAY: f32 = 0.5;
const CONFIDENCE_STATIC: f32 = 0.7;
const CONFIDENCE_LOCAL: f32 = 0.6;

pub trait Discovery: Send + Sync {
    fn candidates(&self, peer: NodeId) -> BoxFuture<'_, Vec<ScoredCandidate>>;
}

/// Classify an address for a [`Candidate`] scope.
pub fn scope_of(addr: IpAddr) -> CandidateScope {
    match addr.to_canonical() {
        IpAddr::V4(ip) if ip.is_loopback() => CandidateScope::Loopback,
        IpAddr::V4(ip) if ip.is_link_local() => CandidateScope::LinkLocal,
        IpAddr::V4(ip) if ip.is_private() => CandidateScope::Lan,
        IpAddr::V4(_) => CandidateScope::Global,
        IpAddr::V6(ip) if ip.is_loopback() => CandidateScope::Loopback,
        IpAddr::V6(ip) if (ip.segments()[0] & 0xffc0) == 0xfe80 => CandidateScope::LinkLocal,
        IpAddr::V6(ip) if (ip.segments()[0] & 0xfe00) == 0xfc00 => CandidateScope::Lan,
        IpAddr::V6(_) => CandidateScope::Global,
    }
}

fn host_candidate(addr: SocketAddr) -> Candidate {
    Candidate {
        kind: CandidateKind::Host,
        scope: scope_of(addr.ip()),
        addr,
        priority: 0,
        observed_by: None,
    }
}

/// Addresses from configuration, tried as known addresses.
pub struct StaticDiscovery {
    entries: BTreeMap<NodeId, Vec<SocketAddr>>,
}

impl StaticDiscovery {
    pub fn new(entries: impl IntoIterator<Item = (NodeId, Vec<SocketAddr>)>) -> Self {
        Self {
            entries: entries.into_iter().collect(),
        }
    }
}

impl Discovery for StaticDiscovery {
    fn candidates(&self, peer: NodeId) -> BoxFuture<'_, Vec<ScoredCandidate>> {
        let found = self
            .entries
            .get(&peer)
            .into_iter()
            .flatten()
            .map(|&addr| {
                ScoredCandidate::new(
                    host_candidate(addr),
                    CandidateSource::Static,
                    CONFIDENCE_STATIC,
                )
            })
            .collect();
        Box::pin(async move { found })
    }
}

/// Looks up a peer's signed record. [`SignalSet`] implements it; tests can fake it.
pub trait RecordLookup: Send + Sync {
    fn lookup(&self, id: NodeId) -> BoxFuture<'_, Option<FoundRecord>>;
}

impl RecordLookup for SignalSet {
    fn lookup(&self, id: NodeId) -> BoxFuture<'_, Option<FoundRecord>> {
        Box::pin(SignalSet::lookup(self, id))
    }
}

/// Candidates published in the peer's Signal record.
///
/// Reflexive candidates carry `observed_by`, the Signal that saw the address. An address
/// reported by two or more distinct Signals is corroborated and gets high confidence.
/// Heartbeats encode that agreement in the priority of one entry per address. An
/// address seen by a single Signal is kept as provisional (D10). Differing addresses from
/// different Signals stay separate provisional candidates. Signaling is untrusted: the
/// result only orders attempts and the peer is still authenticated by mTLS.
pub struct SignalDiscovery<L: RecordLookup = SignalSet> {
    lookup: std::sync::Arc<L>,
}

impl<L: RecordLookup> SignalDiscovery<L> {
    pub fn new(lookup: std::sync::Arc<L>) -> Self {
        Self { lookup }
    }
}

impl<L: RecordLookup + 'static> Discovery for SignalDiscovery<L> {
    fn candidates(&self, peer: NodeId) -> BoxFuture<'_, Vec<ScoredCandidate>> {
        Box::pin(async move {
            match self.lookup.lookup(peer).await {
                Some(found) if found.body.node_id == peer && !found.body.tombstone => {
                    score_record(&found.body)
                }
                _ => Vec::new(),
            }
        })
    }
}

/// Turn a record's candidates into scored candidates, merging duplicate addresses.
pub fn score_record(body: &PeerRecordBody) -> Vec<ScoredCandidate> {
    struct Group {
        candidate: Candidate,
        observers: BTreeSet<NodeId>,
    }
    let mut groups: BTreeMap<(SocketAddr, u8), Group> = BTreeMap::new();
    for candidate in &body.candidates {
        let kind = candidate.kind as u8;
        let group = groups
            .entry((candidate.addr, kind))
            .or_insert_with(|| Group {
                candidate: candidate.clone(),
                observers: BTreeSet::new(),
            });
        if let Some(observer) = candidate.observed_by {
            group.observers.insert(observer);
        }
    }
    groups
        .into_values()
        .map(
            |Group {
                 mut candidate,
                 observers,
             }| {
                let first = observers.iter().next().copied();
                candidate.observed_by = first;
                let confidence = match candidate.kind {
                    CandidateKind::Reflexive => match observers.len() {
                        1 if candidate.priority == CORROBORATED_REFLEXIVE_PRIORITY => {
                            CONFIDENCE_CORROBORATED
                        }
                        0 => CONFIDENCE_UNOBSERVED,
                        1 => CONFIDENCE_SINGLE_OBSERVER,
                        _ => CONFIDENCE_CORROBORATED,
                    },
                    CandidateKind::Host => CONFIDENCE_HOST,
                    CandidateKind::Relay => CONFIDENCE_RELAY,
                };
                // Records without an observer are attributed to their author.
                let source = CandidateSource::Signal(first.unwrap_or(body.node_id));
                ScoredCandidate::new(candidate, source, confidence)
            },
        )
        .collect()
}

/// Host candidates for this node's own addresses. Only answers for the local node.
pub struct LocalNicDiscovery {
    local: NodeId,
    addrs: Vec<SocketAddr>,
}

impl LocalNicDiscovery {
    /// `addrs` should be concrete (not unspecified) host addresses with their ports.
    pub fn new(local: NodeId, addrs: Vec<SocketAddr>) -> Self {
        Self { local, addrs }
    }

    /// Use the endpoint's bound address plus any configured extra host addresses.
    pub fn from_endpoint(endpoint: &PeerEndpoint, extra: Vec<SocketAddr>) -> Self {
        let mut addrs = extra;
        if let Ok(bound) = endpoint.local_addr()
            && !addrs.contains(&bound)
        {
            addrs.insert(0, bound);
        }
        Self::new(endpoint.local_peer_id(), addrs)
    }
}

impl Discovery for LocalNicDiscovery {
    fn candidates(&self, peer: NodeId) -> BoxFuture<'_, Vec<ScoredCandidate>> {
        let found = if peer == self.local {
            self.addrs
                .iter()
                .filter(|addr| !addr.ip().is_unspecified() && addr.port() != 0)
                .map(|&addr| {
                    ScoredCandidate::new(
                        host_candidate(addr),
                        CandidateSource::LocalNic,
                        CONFIDENCE_LOCAL,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        Box::pin(async move { found })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use qorynth_proto::{RecordSigner, RingSigner, Role, sign_record};

    use super::*;

    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    fn reflexive(addr: &str, by: Option<u8>) -> Candidate {
        Candidate {
            kind: CandidateKind::Reflexive,
            scope: CandidateScope::Global,
            addr: addr.parse().unwrap(),
            priority: 1,
            observed_by: by.map(id),
        }
    }

    fn body(candidates: Vec<Candidate>) -> PeerRecordBody {
        PeerRecordBody {
            node_id: id(1),
            role: Role::Node,
            seq: 1,
            candidates,
            ttl_secs: 60,
            tombstone: false,
        }
    }

    fn find<'a>(list: &'a [ScoredCandidate], addr: &str) -> &'a ScoredCandidate {
        list.iter().find(|c| c.addr().to_string() == addr).unwrap()
    }

    #[test]
    fn agreeing_signals_corroborate_reflexive() {
        let scored = score_record(&body(vec![
            reflexive("203.0.113.1:5000", Some(10)),
            reflexive("203.0.113.1:5000", Some(11)),
            reflexive("203.0.113.1:5000", Some(10)),
        ]));
        assert_eq!(scored.len(), 1);
        assert_eq!(scored[0].confidence, CONFIDENCE_CORROBORATED);
        assert_eq!(scored[0].candidate.observed_by, Some(id(10)));
        assert_eq!(scored[0].source, CandidateSource::Signal(id(10)));
    }

    #[test]
    fn single_or_conflicting_observations_stay_provisional() {
        let scored = score_record(&body(vec![
            reflexive("203.0.113.1:5000", Some(10)),
            reflexive("203.0.113.1:6000", Some(11)),
            reflexive("203.0.113.9:7000", None),
        ]));
        assert_eq!(scored.len(), 3);
        assert_eq!(
            find(&scored, "203.0.113.1:5000").confidence,
            CONFIDENCE_SINGLE_OBSERVER
        );
        assert_eq!(
            find(&scored, "203.0.113.1:6000").confidence,
            CONFIDENCE_SINGLE_OBSERVER
        );
        assert!(find(&scored, "203.0.113.9:7000").confidence < CONFIDENCE_SINGLE_OBSERVER);
        assert_eq!(
            find(&scored, "203.0.113.9:7000").source,
            CandidateSource::Signal(id(1))
        );
    }

    struct FakeLookup(Option<FoundRecord>);

    impl RecordLookup for FakeLookup {
        fn lookup(&self, _id: NodeId) -> BoxFuture<'_, Option<FoundRecord>> {
            let found = self.0.clone();
            Box::pin(async move { found })
        }
    }

    /// A record signed by a fresh key; the body's node ID is replaced by the signer's.
    fn found(mut body: PeerRecordBody) -> FoundRecord {
        let signer = RingSigner::generate().unwrap();
        body.node_id = NodeId::from_spki(signer.spki_der());
        let signed = sign_record(&body, &signer).unwrap();
        FoundRecord { body, signed }
    }

    #[tokio::test]
    async fn signal_discovery_uses_record_candidates_only_for_matching_peer() {
        let record = found(body(vec![reflexive("203.0.113.1:5000", Some(10))]));
        let owner = record.body.node_id;
        let discovery = SignalDiscovery::new(Arc::new(FakeLookup(Some(record))));
        assert_eq!(discovery.candidates(owner).await.len(), 1);
        // A record for a different node than requested is ignored.
        assert!(discovery.candidates(id(2)).await.is_empty());
        let none = SignalDiscovery::new(Arc::new(FakeLookup(None)));
        assert!(none.candidates(owner).await.is_empty());
        let mut tomb = body(vec![reflexive("203.0.113.1:5000", Some(10))]);
        tomb.tombstone = true;
        let tomb = found(tomb);
        let owner = tomb.body.node_id;
        let none = SignalDiscovery::new(Arc::new(FakeLookup(Some(tomb))));
        assert!(none.candidates(owner).await.is_empty());
    }

    #[tokio::test]
    async fn static_and_local_discovery() {
        let s = StaticDiscovery::new([(id(1), vec!["10.0.0.1:1".parse().unwrap()])]);
        let list = s.candidates(id(1)).await;
        assert_eq!(list[0].source, CandidateSource::Static);
        assert_eq!(list[0].candidate.scope, CandidateScope::Lan);
        assert!(s.candidates(id(2)).await.is_empty());

        let local = LocalNicDiscovery::new(
            id(5),
            vec![
                "0.0.0.0:4000".parse().unwrap(),
                "[::1]:4000".parse().unwrap(),
                "192.168.1.2:4000".parse().unwrap(),
                "8.8.8.8:4000".parse().unwrap(),
            ],
        );
        let list = local.candidates(id(5)).await;
        let scopes: Vec<_> = list.iter().map(|c| c.candidate.scope).collect();
        assert_eq!(
            scopes,
            [
                CandidateScope::Loopback,
                CandidateScope::Lan,
                CandidateScope::Global
            ]
        );
        assert!(local.candidates(id(6)).await.is_empty());
    }
}
