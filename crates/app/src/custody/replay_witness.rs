//! An in-memory comparison of two reads of the same authenticated audit chain.
use crate::{AppError, SignedEntry, sha256};
use sha2::{Digest, Sha256};

#[derive(Clone, Default)]
pub struct AuditReplayWitness(Sha256);

impl AuditReplayWitness {
    /// Record the entry only after validating its canonical hash and signature.
    pub fn accept_verified(&mut self, entry: &SignedEntry) {
        self.0.update(entry.hash);
        self.0.update((entry.sig.len() as u64).to_be_bytes());
        self.0.update(&entry.sig);
    }

    /// Check the payload of a replayed entry. The final comparison binds the
    /// order, signing keys and exact signature bytes to the first pass.
    pub fn accept_replayed(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        if sha256(&entry.canonical()) != entry.hash {
            return Err(AppError::InvalidChain(entry.seq));
        }
        self.accept_verified(entry);
        Ok(())
    }

    pub fn matches(self, authenticated: Self) -> bool {
        self.0.finalize() == authenticated.0.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use irmind_domain::{Actor, AuditEventKind};

    #[test]
    fn replay_binds_the_canonical_entry_and_the_original_signature() {
        let mut entry = SignedEntry {
            seq: 1,
            case_id: "synthetic-case".into(),
            at: 1,
            actor: Actor::Analyst,
            origin: "test".into(),
            kind: AuditEventKind::Prompt,
            payload: "synthetic payload".into(),
            evidence: None,
            prev: [0; 32],
            hash: [0; 32],
            sig: vec![1; 64],
            public_key: vec![2; 32],
        };
        entry.hash = sha256(&entry.canonical());

        let mut first = AuditReplayWitness::default();
        first.accept_verified(&entry);
        let mut unchanged = AuditReplayWitness::default();
        assert!(unchanged.accept_replayed(&entry).is_ok());
        assert!(unchanged.matches(first.clone()));
        assert!(!AuditReplayWitness::default().matches(first.clone()));

        entry.sig[0] ^= 1;
        let mut changed = AuditReplayWitness::default();
        assert!(changed.accept_replayed(&entry).is_ok());
        assert!(!changed.matches(first));

        entry.payload.push('!');
        assert!(matches!(
            AuditReplayWitness::default().accept_replayed(&entry),
            Err(AppError::InvalidChain(1))
        ));
    }
}
