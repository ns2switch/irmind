use super::Descriptor;
use crate::{
    Actor, AppError, AuditEventKind, AuditOrigin, CancellationToken, CaseId, Engine, SignedEntry,
    VerifiedIndexedCase,
};
use std::collections::BTreeSet;

pub fn registered_descriptors(entries: &[SignedEntry]) -> Result<Vec<Descriptor>, AppError> {
    let mut descriptors = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::CloudTrailAggregateV1)
    {
        let invalid = || AppError::InvalidChain(entry.seq);
        let first = entries.first().ok_or_else(invalid)?;
        if crate::case_format::case_root_version(first)?
            != crate::case_format::CLOUDTRAIL_AGGREGATE_CASE_VERSION
            || entry.actor != Actor::Analyst
            || entry.origin != AuditOrigin::Analyst.as_str()
            || entry.evidence.is_some()
        {
            return Err(invalid());
        }
        let descriptor = Descriptor::decode(entry.payload.as_bytes()).map_err(|_| invalid())?;
        if !seen.insert(crate::sha256(entry.payload.as_bytes()))
            || head_before(entries, entry.seq) != Some(descriptor.evidence_head.clone())
        {
            return Err(invalid());
        }
        descriptors.push(descriptor);
    }
    Ok(descriptors)
}

pub fn current_descriptors(entries: &[SignedEntry]) -> Result<Vec<Descriptor>, AppError> {
    let head = head_before(entries, u64::MAX);
    Ok(registered_descriptors(entries)?
        .into_iter()
        .filter(|descriptor| head.as_ref() == Some(&descriptor.evidence_head))
        .collect())
}

pub fn is_evidence_checkpoint(kind: AuditEventKind) -> bool {
    matches!(
        kind,
        AuditEventKind::SourceManifestV2
            | AuditEventKind::SourceRecordSetV1
            | AuditEventKind::MappingRunV1
            | AuditEventKind::ParquetArtifactV3
            | AuditEventKind::ParquetLayoutV1
            | AuditEventKind::IngestFileOutcomeV1
            | AuditEventKind::CaseScopeChanged
    )
}

fn head_before(entries: &[SignedEntry], seq: u64) -> Option<String> {
    let prefix = entries.partition_point(|entry| entry.seq < seq);
    entries[..prefix]
        .iter()
        .rfind(|entry| is_evidence_checkpoint(entry.kind))
        .map(|entry| crate::hex(&entry.hash))
}

impl Engine<'_> {
    pub(crate) fn check_cloudtrail_aggregates(
        &self,
        id: &CaseId,
        entries: &[SignedEntry],
    ) -> Result<(), AppError> {
        for descriptor in registered_descriptors(entries)? {
            let checked = self.graph.check_cloudtrail_aggregate(id, &descriptor);
            self.finish_cloudtrail_aggregate_check(id, &descriptor, checked)?;
        }
        Ok(())
    }

    pub(crate) fn verify_cloudtrail_aggregates(
        &self,
        case: &VerifiedIndexedCase<'_>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let descriptors = registered_descriptors(case.entries())?;
        if descriptors.is_empty() {
            return Ok(());
        }
        let scoped = self.guard.case_evidence_guard(case.id());
        let guard = scoped.as_deref().unwrap_or(self.guard.as_ref());
        for descriptor in descriptors {
            let checked = self
                .graph
                .verify_cloudtrail_aggregate(case, &descriptor, guard, cancel);
            self.finish_cloudtrail_aggregate_check(case.id(), &descriptor, checked)?;
        }
        Ok(())
    }

    fn finish_cloudtrail_aggregate_check(
        &self,
        id: &CaseId,
        descriptor: &Descriptor,
        checked: Result<(), AppError>,
    ) -> Result<(), AppError> {
        if matches!(checked, Err(AppError::EvidenceMismatch(_))) {
            self.record_operational_event_unlocked(
                id,
                &format!(
                    "cloudtrail-aggregate-discrepancy-v1 {}",
                    descriptor.content_sha256
                ),
            )?;
        }
        checked
    }

    /// Materialize a signed derivative of the acquired evidence.
    pub fn materialize_cloudtrail_aggregate(
        &self,
        id: &CaseId,
        interval: super::Interval,
        cancel: &CancellationToken,
    ) -> Result<Descriptor, AppError> {
        self.require_attended_analyst("materialize CloudTrail aggregate")?;
        let _lock = self.repo.lock_case(id)?;
        let case = self.repo.get_case(id)?;
        if !matches!(
            crate::CaseScope::parse(&case.scope),
            Ok(crate::CaseScope::LocalOnly)
        ) || self
            .policy
            .scope
            .as_ref()
            .is_some_and(|scope| *scope != crate::CaseScope::LocalOnly)
        {
            return Err(AppError::Policy(
                "CloudTrail aggregates require local case scope".into(),
            ));
        }
        let (entries, operations) = self.verify_indexed_read_prefix(id, cancel)?;
        let first = entries.first().ok_or(AppError::InvalidChain(0))?;
        let persists = crate::case_format::case_root_version(first)?
            == crate::case_format::CLOUDTRAIL_AGGREGATE_CASE_VERSION;
        let verified = VerifiedIndexedCase {
            id,
            entries: &entries,
            operations: &operations,
        };
        let scoped = self.guard.case_evidence_guard(id);
        let guard = scoped.as_deref().unwrap_or(self.guard.as_ref());
        let descriptor = self
            .graph
            .materialize_cloudtrail_aggregate(&verified, interval, guard, cancel)?;
        if !persists {
            self.record_operational_event_unlocked(
                id,
                &format!(
                    "cloudtrail-aggregate-recalculated-v1 {}",
                    descriptor.content_sha256
                ),
            )?;
            return Ok(descriptor);
        }
        if registered_descriptors(&entries)?.contains(&descriptor) {
            return Ok(descriptor);
        }
        if head_before(&entries, u64::MAX).as_deref() != Some(&descriptor.evidence_head) {
            return Err(AppError::InvalidChain(first.seq));
        }
        let payload = String::from_utf8(
            descriptor
                .encode()
                .map_err(|_| AppError::InvalidChain(first.seq))?,
        )
        .map_err(|_| AppError::InvalidChain(first.seq))?;
        self.audit(
            id,
            AuditOrigin::Analyst,
            AuditEventKind::CloudTrailAggregateV1,
            &payload,
            None,
        )?;
        Ok(descriptor)
    }
}
