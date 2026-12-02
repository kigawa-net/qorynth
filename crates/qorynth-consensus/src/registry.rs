//! Membership state machine built on top of an [`AuthorizationSnapshot`].

use qorynth_proto::auth::{AuthorizationSnapshot, MemberStatus};

use crate::types::{MembershipCommand, MembershipResponse};

/// Deterministic state machine for the authorization snapshot.
#[derive(Clone, Debug)]
pub struct AuthRegistry {
    snapshot: AuthorizationSnapshot,
}

impl AuthRegistry {
    pub fn new(snapshot: AuthorizationSnapshot) -> Self {
        Self { snapshot }
    }

    pub fn snapshot(&self) -> &AuthorizationSnapshot {
        &self.snapshot
    }

    pub fn into_snapshot(self) -> AuthorizationSnapshot {
        self.snapshot
    }

    /// Apply one committed command. The caller provides the commit log id so that every
    /// replica derives identical `log_id` values.
    pub fn apply(&mut self, command: MembershipCommand, commit_log_id: u64) -> MembershipResponse {
        let applied = match command {
            MembershipCommand::Add(mut entry) => {
                entry.log_id = commit_log_id;
                let is_new = entry.status != MemberStatus::Revoked;
                self.snapshot
                    .entries
                    .retain(|existing| existing.fingerprint != entry.fingerprint);
                self.snapshot.entries.push(entry);
                is_new
            }
            MembershipCommand::Revoke { node_id, .. } => {
                let mut changed = false;
                for entry in &mut self.snapshot.entries {
                    if entry.node_id == node_id && entry.status != MemberStatus::Revoked {
                        entry.status = MemberStatus::Revoked;
                        entry.log_id = commit_log_id;
                        changed = true;
                    }
                }
                changed
            }
            MembershipCommand::RevokeFingerprint { fingerprint, .. } => {
                let mut changed = false;
                for entry in &mut self.snapshot.entries {
                    if entry.fingerprint == fingerprint && entry.status != MemberStatus::Revoked {
                        entry.status = MemberStatus::Revoked;
                        entry.log_id = commit_log_id;
                        changed = true;
                    }
                }
                changed
            }
        };
        self.snapshot.log_id = self.snapshot.log_id.max(commit_log_id);
        MembershipResponse {
            log_id: self.snapshot.log_id,
            applied,
        }
    }

    /// Expire entries whose certificate validity has ended.
    pub fn expire(&mut self, now_epoch_secs: u64) -> bool {
        let mut changed = false;
        for entry in &mut self.snapshot.entries {
            if entry.status == MemberStatus::Active && entry.not_after_epoch_secs < now_epoch_secs {
                entry.status = MemberStatus::Revoked;
                changed = true;
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use qorynth_proto::{
        NodeId,
        auth::{AuthorizationEntry, CertFingerprint, CertRole, ClusterId, MemberStatus},
    };

    use super::*;

    fn entry(id: u8, status: MemberStatus) -> AuthorizationEntry {
        AuthorizationEntry {
            node_id: NodeId::from_bytes([id; 32]),
            role: CertRole::Node,
            status,
            fingerprint: CertFingerprint([id; 32]),
            not_after_epoch_secs: u64::MAX,
            added_at: 0,
            log_id: 0,
        }
    }

    fn registry() -> AuthRegistry {
        AuthRegistry::new(AuthorizationSnapshot {
            cluster: ClusterId::new("test").unwrap(),
            log_id: 0,
            entries: Vec::new(),
            issued_at_epoch_secs: 0,
        })
    }

    #[test]
    fn add_and_revoke_are_deterministic() {
        let mut a = registry();
        let mut b = registry();
        let commands = vec![
            MembershipCommand::Add(entry(1, MemberStatus::Active)),
            MembershipCommand::Add(entry(2, MemberStatus::Active)),
            MembershipCommand::Revoke {
                node_id: NodeId::from_bytes([1; 32]),
                log_id: 0,
            },
        ];
        for (index, command) in commands.into_iter().enumerate() {
            let log_id = index as u64 + 1;
            assert_eq!(a.apply(command.clone(), log_id), b.apply(command, log_id));
        }
        assert_eq!(a.snapshot(), b.snapshot());
        assert_eq!(a.snapshot().entries.len(), 2);
        assert_eq!(a.snapshot().log_id, 3);
        let revoked = a.snapshot().get(&NodeId::from_bytes([1; 32])).unwrap();
        assert_eq!(revoked.status, MemberStatus::Revoked);
        assert_eq!(revoked.log_id, 3);
    }

    #[test]
    fn revoke_by_fingerprint_only_affects_that_certificate() {
        let mut registry = registry();
        registry.apply(MembershipCommand::Add(entry(1, MemberStatus::Active)), 1);
        let mut renewed = entry(1, MemberStatus::Active);
        renewed.fingerprint = CertFingerprint([9; 32]);
        registry.apply(MembershipCommand::Add(renewed), 2);
        registry.apply(
            MembershipCommand::RevokeFingerprint {
                fingerprint: CertFingerprint([9; 32]),
                log_id: 0,
            },
            3,
        );
        let mut statuses: Vec<_> = registry
            .snapshot()
            .entries
            .iter()
            .map(|entry| (entry.fingerprint, entry.status))
            .collect();
        statuses.sort_by_key(|(fingerprint, _)| fingerprint.0);
        assert_eq!(
            statuses,
            vec![
                (CertFingerprint([1; 32]), MemberStatus::Active),
                (CertFingerprint([9; 32]), MemberStatus::Revoked),
            ]
        );
    }
}
