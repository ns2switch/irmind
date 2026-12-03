use super::{HookAdmission, HookInvocation};
use crate::{Actor, AppError, AuditEventKind, CancellationToken, Engine, SignedEntry};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct HookJournal {
    admissions: BTreeSet<[u8; 32]>,
    invocations: BTreeMap<String, (u64, [u8; 32], u8, u8)>,
    status_invocations: usize,
    last_status_at: Option<u64>,
}

impl HookJournal {
    pub fn accept(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        if entry.kind != AuditEventKind::HookInvocationV1 {
            return Ok(());
        }
        let invalid = || AppError::InvalidChain(entry.seq);
        let receipt = HookInvocation::from_payload(&entry.payload).map_err(|_| invalid())?;
        if !matches!(entry.actor, Actor::Agent(_))
            || entry.origin != crate::AuditOrigin::Agent.as_str()
            || receipt.case_id != entry.case_id
            || entry.evidence.is_some()
        {
            return Err(invalid());
        }
        let admission = hex::decode(&receipt.admission)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(invalid)?;
        if self.admissions.len() == 512 && !self.admissions.contains(&admission) {
            return Err(invalid());
        }
        if receipt.phase == 2 {
            self.status_invocations += 1;
            if self.status_invocations > super::MAX_STATUS_EVALUATIONS_PER_CASE
                || self
                    .last_status_at
                    .is_some_and(|at| entry.at.saturating_sub(at) < 2)
            {
                return Err(invalid());
            }
            self.last_status_at = Some(entry.at);
        }
        self.admissions.insert(admission);
        if self
            .invocations
            .insert(
                receipt.invocation,
                (entry.seq, admission, receipt.phase, receipt.outcome),
            )
            .is_some()
        {
            return Err(invalid());
        }
        Ok(())
    }

    pub fn admissions(&self) -> &BTreeSet<[u8; 32]> {
        &self.admissions
    }

    pub fn verify_admissions(
        &self,
        admissions: &BTreeMap<[u8; 32], HookAdmission>,
    ) -> Result<(), AppError> {
        if self.admissions.len() != admissions.len() {
            return Err(AppError::InvalidChain(0));
        }
        for (seq, hash, phase, outcome) in self.invocations.values() {
            let admission = admissions.get(hash).ok_or(AppError::InvalidChain(*seq))?;
            let allowed = matches!((admission.mode, *phase), (0 | 1, 0) | (2, 1) | (3, 2));
            if !allowed || (*outcome == 2 && admission.mode != 0) {
                return Err(AppError::InvalidChain(*seq));
            }
        }
        Ok(())
    }

    pub(crate) fn verify_local(
        entries: &[SignedEntry],
        engine: &Engine<'_>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let mut journal = Self::default();
        for entry in entries {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            journal.accept(entry)?;
        }
        if journal.admissions.is_empty() {
            return Ok(());
        }
        let operations = engine.audit_log.global_operations()?;
        engine.verify_global_operation_entries(&operations)?;
        let analyst = engine.verifier.trusted_public_key(&Actor::Analyst)?;
        let mut admissions = BTreeMap::new();
        for operation in operations {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if journal.admissions.contains(&operation.hash) {
                let proof =
                    HookAdmission::authenticate(&operation, engine.verifier.as_ref(), &analyst)
                        .map_err(|_| AppError::InvalidChain(0))?;
                if admissions.insert(operation.hash, proof).is_some() {
                    return Err(AppError::InvalidChain(0));
                }
            }
        }
        journal.verify_admissions(&admissions)
    }
}
