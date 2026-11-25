//! Map of push-channel subscribers keyed by node ID. Pure logic, generic over the handle.

use std::collections::HashMap;

use qorynth_proto::NodeId;

/// One subscriber per node. Each entry carries the generation of the connection that
/// registered it, so a stale connection cannot remove its successor's entry.
#[derive(Debug)]
pub struct Subscribers<S> {
    entries: HashMap<NodeId, (u64, S)>,
}

impl<S> Default for Subscribers<S> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl<S: Clone> Subscribers<S> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register `handle`, replacing and returning any previous subscriber of `id`.
    pub fn insert(&mut self, id: NodeId, generation: u64, handle: S) -> Option<S> {
        self.entries
            .insert(id, (generation, handle))
            .map(|(_, old)| old)
    }

    /// Remove the entry only if it still belongs to `generation`. Returns whether it did.
    pub fn remove(&mut self, id: NodeId, generation: u64) -> bool {
        match self.entries.get(&id) {
            Some((current, _)) if *current == generation => {
                self.entries.remove(&id);
                true
            }
            _ => false,
        }
    }

    pub fn get(&self, id: NodeId) -> Option<S> {
        self.entries.get(&id).map(|(_, handle)| handle.clone())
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

    fn id(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    #[test]
    fn insert_get_remove() {
        let mut s = Subscribers::new();
        assert!(s.insert(id(1), 1, "a").is_none());
        assert_eq!(s.get(id(1)), Some("a"));
        assert_eq!(s.get(id(2)), None);
        assert!(s.remove(id(1), 1));
        assert!(s.is_empty());
        assert!(!s.remove(id(1), 1));
    }

    #[test]
    fn replacement_returns_old_and_stale_generation_cannot_remove() {
        let mut s = Subscribers::new();
        s.insert(id(1), 1, "old");
        assert_eq!(s.insert(id(1), 2, "new"), Some("old"));
        assert!(!s.remove(id(1), 1));
        assert_eq!(s.get(id(1)), Some("new"));
        assert!(s.remove(id(1), 2));
        assert_eq!(s.len(), 0);
    }
}
