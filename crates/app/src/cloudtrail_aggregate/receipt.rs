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
        if !crate::case_format::permits_cloudtrail_aggregate(crate::case_format::case_root_version(
            first,
        )?) || entry.actor != Actor::Analyst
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

const LOCAL_AGGREGATE_RETRY: &str = "The acquired evidence is intact. The CloudTrail aggregate is unavailable. Retry with cloudtrail-aggregate.";

const REMOTE_AGGREGATE_NOTICE: &str = "CloudTrail aggregates are unavailable for this scope because each aggregate covers the local case inventory.";

pub struct CloudTrailIngestCleanup<'a> {
    graph: &'a dyn crate::EvidenceGraph,
    case: &'a CaseId,
    entered: bool,
}

impl Drop for CloudTrailIngestCleanup<'_> {
    fn drop(&mut self) {
        if self.entered {
            self.graph.discard_cloudtrail_partials(self.case);
        }
    }
}

impl Engine<'_> {
    pub fn cloudtrail_ingest_cleanup<'a>(
        &'a self,
        case: &'a CaseId,
    ) -> CloudTrailIngestCleanup<'a> {
        CloudTrailIngestCleanup {
            graph: self.graph.as_ref(),
            case,
            entered: self.graph.begin_cloudtrail_partials(case),
        }
    }

    pub(crate) fn check_cloudtrail_aggregates(
        &self,
        case: &VerifiedIndexedCase<'_>,
    ) -> Result<(), AppError> {
        let head = head_before(case.entries(), u64::MAX);
        for mut descriptor in registered_descriptors(case.entries())? {
            let checked = self
                .graph
                .check_cloudtrail_aggregate(case.id(), &descriptor);
            self.finish_cloudtrail_aggregate_check(case.id(), &descriptor, checked)?;
            if head.as_ref() == Some(&descriptor.evidence_head) {
                self.graph
                    .bind_cloudtrail_aggregate_inventory(case, &mut descriptor)?;
            }
        }
        Ok(())
    }

    pub(crate) fn verify_cloudtrail_aggregates(
        &self,
        case: &VerifiedIndexedCase<'_>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let descriptors = registered_descriptors(case.entries())?;
        let current_head = head_before(case.entries(), u64::MAX);
        let scoped = (!descriptors.is_empty())
            .then(|| self.guard.case_evidence_guard(case.id()))
            .flatten();
        let guard = scoped.as_deref().unwrap_or(self.guard.as_ref());
        for descriptor in descriptors {
            let checked = if current_head.as_ref() == Some(&descriptor.evidence_head) {
                self.graph
                    .verify_cloudtrail_aggregate(case, &descriptor, guard, cancel)
            } else {
                self.graph
                    .check_cloudtrail_aggregate(case.id(), &descriptor)
            };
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

    pub(crate) fn cloudtrail_ingest_enabled(&self, id: &CaseId) -> Result<bool, AppError> {
        if !self.graph.cloudtrail_partials_active(id)
            || !self.allows_cloudtrail_aggregate(&self.repo.get_case(id)?)
        {
            return Ok(false);
        }
        let entries = self.audit_log.entries(id)?;
        let root = entries.first().ok_or(AppError::InvalidChain(0))?;
        Ok(crate::case_format::permits_cloudtrail_aggregate(
            crate::case_format::case_root_version(root)?,
        ))
    }

    /// Update the local derivative only after the operation has committed its
    /// signed evidence and outcome records. Its failure leaves those intact.
    pub fn finish_cloudtrail_ingest(
        &self,
        id: &CaseId,
        after_sequence: u64,
        cancel: &CancellationToken,
    ) -> Result<Option<&'static str>, AppError> {
        let entries = self.audit_log.entries(id)?;
        let Some(root) = entries.first() else {
            return Ok(None);
        };
        let format = crate::case_format::case_root_version(root)?;
        let legacy_evtx_notice = (format != crate::case_format::COMMON_EVENT_V2_CASE_VERSION
            && entries.iter().any(|entry| {
                entry.seq > after_sequence && entry.kind == AuditEventKind::EvtxIngestSummaryV1
            }))
        .then_some("This case format keeps existing Windows projections and omits the new Windows fields. Ingest the originals into a new case to use those fields.");
        if !Self::case_has_cloudtrail(&entries) {
            return Ok(legacy_evtx_notice);
        }
        let advances = entries
            .iter()
            .any(|entry| entry.seq > after_sequence && is_evidence_checkpoint(entry.kind));
        let case = self.repo.get_case(id)?;
        if !self.allows_cloudtrail_aggregate(&case) {
            return Ok(Some(REMOTE_AGGREGATE_NOTICE));
        }
        if !crate::case_format::permits_cloudtrail_aggregate(format) {
            return Ok(Some(if legacy_evtx_notice.is_some() {
                "This case format supports CloudTrail aggregation on demand. Ingest the Windows originals into a new case to use the new Windows fields."
            } else {
                "This case format supports CloudTrail aggregation on demand."
            }));
        }
        let interval = super::Interval::ALL_ACQUIRED;
        if current_descriptors(&entries)?
            .iter()
            .any(|descriptor| descriptor.coverage.requested == interval)
        {
            return Ok(legacy_evtx_notice);
        }
        if !advances {
            return Ok(Some(LOCAL_AGGREGATE_RETRY));
        }
        drop(entries);
        super::record_memory_phase("aggregate_initial_inspection");
        match self.build_cloudtrail_aggregate(id, interval, cancel, true) {
            Ok(_) => Ok(legacy_evtx_notice),
            Err(_) => Ok(Some(LOCAL_AGGREGATE_RETRY)),
        }
    }

    /// Explain why a case cannot use a stored `CloudTrail` aggregate.
    pub fn cloudtrail_aggregate_notice(
        &self,
        case: &crate::Case,
        entries: &[SignedEntry],
    ) -> Result<Option<&'static str>, AppError> {
        let local = self.allows_cloudtrail_aggregate(case);
        let Some(root) = entries.first() else {
            return Ok(None);
        };
        let version = crate::case_format::case_root_version(root)?;
        if local && crate::case_format::permits_cloudtrail_aggregate(version) {
            let exists = current_descriptors(entries)?
                .iter()
                .any(|descriptor| descriptor.coverage.requested == super::Interval::ALL_ACQUIRED);
            return Ok((!exists).then_some(LOCAL_AGGREGATE_RETRY));
        }
        Ok(Some(if local {
            "This case format supports CloudTrail aggregation on demand with irmind cloudtrail-aggregate."
        } else {
            REMOTE_AGGREGATE_NOTICE
        }))
    }

    pub(crate) fn allows_cloudtrail_aggregate(&self, case: &crate::Case) -> bool {
        matches!(
            crate::CaseScope::parse(&case.scope),
            Ok(crate::CaseScope::LocalOnly)
        ) && self
            .policy
            .scope
            .as_ref()
            .is_none_or(|scope| *scope == crate::CaseScope::LocalOnly)
    }

    /// Materialize a signed derivative of the acquired evidence.
    pub fn materialize_cloudtrail_aggregate(
        &self,
        id: &CaseId,
        interval: super::Interval,
        cancel: &CancellationToken,
    ) -> Result<Descriptor, AppError> {
        self.build_cloudtrail_aggregate(id, interval, cancel, false)
    }

    fn build_cloudtrail_aggregate(
        &self,
        id: &CaseId,
        interval: super::Interval,
        cancel: &CancellationToken,
        from_writer: bool,
    ) -> Result<Descriptor, AppError> {
        self.require_attended_analyst("materialize CloudTrail aggregate")?;
        let _lock = self.repo.lock_case(id)?;
        let case = self.repo.get_case(id)?;
        if !self.allows_cloudtrail_aggregate(&case) {
            return Err(AppError::Policy(
                "CloudTrail aggregates require local case scope".into(),
            ));
        }
        let (entries, operation_head) = self.verify_indexed_read_prefix(id, cancel)?;
        super::record_memory_phase("aggregate_verified_prefix");
        let first = entries.first().ok_or(AppError::InvalidChain(0))?;
        let persists = crate::case_format::permits_cloudtrail_aggregate(
            crate::case_format::case_root_version(first)?,
        );
        let verified = VerifiedIndexedCase {
            id,
            entries: &entries,
            operation_head,
        };
        let descriptor = if from_writer && persists {
            let previous = registered_descriptors(&entries)?
                .into_iter()
                .rev()
                .find(|item| item.coverage.requested == super::Interval::ALL_ACQUIRED);
            self.graph
                .assemble_cloudtrail_aggregate(&verified, previous, cancel)?
        } else {
            let scoped = self.guard.case_evidence_guard(id);
            let guard = scoped.as_deref().unwrap_or(self.guard.as_ref());
            self.graph
                .materialize_cloudtrail_aggregate(&verified, interval, guard, cancel)?
        };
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
