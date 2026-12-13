use crate::{
    Actor, AppError, AuditEventKind, BTreeMap, CaseId, Deserialize, Engine, Serialize, SignedEntry,
};
use irmind_domain::SourceManifestV1;
mod cited;
mod coverage;
pub use coverage::ResolvedReportCoverage;
mod document;
pub use document::*;
mod entity_details;
mod literal;
mod publication;
mod streamed;
pub use publication::*;
pub use streamed::{ReportReplay, verify_streamed_reports};
mod pdf;
mod render;
pub use entity_details::EntityDetails;
use literal::render_report_literal;
use pdf::render_text_pdf;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub kind: FindingKind,
    pub value: String,
    pub evidence_hash: String,
    pub confirmed: bool,
    #[serde(default)]
    pub dismissed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<EntityDetails>,
    #[serde(skip)]
    pub source_query_limited: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FindingDismissal {
    id: String,
    reason: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Ioc,
    Hypothesis,
    Technique,
    Timeline,
    Impact,
    Recommendation,
}

impl FindingKind {
    pub fn parse(value: &str) -> Result<Self, AppError> {
        match value {
            "ioc" => Ok(Self::Ioc),
            "hypothesis" => Ok(Self::Hypothesis),
            "technique" => Ok(Self::Technique),
            "timeline" => Ok(Self::Timeline),
            "impact" => Ok(Self::Impact),
            "recommendation" => Ok(Self::Recommendation),
            _ => Err(AppError::Fixed(
                crate::FixedAppError::PolicyInvalidFindingType,
            )),
        }
    }

    fn heading(self) -> &'static str {
        match self {
            Self::Ioc => "IOCs",
            Self::Hypothesis => "Hypotheses",
            Self::Technique => "ATT&CK techniques",
            Self::Timeline => "Timeline",
            Self::Impact => "Impact",
            Self::Recommendation => "Recommendations",
        }
    }
}

impl Finding {
    pub(crate) fn valid_for(&self, known_evidence: &std::collections::BTreeSet<String>) -> bool {
        known_evidence.contains(&self.evidence_hash)
            && self
                .details
                .as_ref()
                .is_none_or(|details| details.valid_for(self, known_evidence))
            && (self.kind != FindingKind::Timeline || self.details.is_some())
    }
}

fn replay_findings(
    entries: &[SignedEntry],
    known_evidence: &std::collections::BTreeSet<String>,
) -> Result<Vec<Finding>, AppError> {
    let mut replay = FindingReplay::default();
    for entry in entries {
        replay.accept(entry)?;
    }
    let notices = crate::source_queries::result_limit_notices(entries)?;
    let limited = notices
        .iter()
        .map(crate::source_queries::SourceQueryLimitNotice::capture_sha256)
        .collect();
    replay.finish(known_evidence, &limited)
}

/// State for validating finding transitions independently of the audit payloads.
#[derive(Clone, Default)]
pub(crate) struct FindingReplay(BTreeMap<String, (u64, Finding)>);

impl FindingReplay {
    pub(crate) fn accept(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        match entry.kind {
            AuditEventKind::FindingProposed => {
                let finding: Finding = serde_json::from_str(&entry.payload)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                if !matches!(entry.origin.as_str(), "analyst" | "model")
                    || (entry.origin == "analyst" && entry.actor != Actor::Analyst)
                    || finding.confirmed
                    || finding.dismissed
                    || uuid::Uuid::parse_str(&finding.id).is_err()
                    || finding.value.trim().is_empty()
                    || finding.value.len() > 2_000
                    || finding.value.contains('\0')
                    || entry.evidence.as_deref() != Some(finding.evidence_hash.as_str())
                    || self
                        .0
                        .insert(finding.id.clone(), (entry.seq, finding))
                        .is_some()
                {
                    return Err(AppError::InvalidChain(entry.seq));
                }
            }
            AuditEventKind::FindingConfirmed => {
                let (_, finding) = self
                    .0
                    .get_mut(&entry.payload)
                    .ok_or(AppError::InvalidChain(entry.seq))?;
                if entry.actor != Actor::Analyst
                    || finding.confirmed
                    || finding.dismissed
                    || entry.evidence.is_some()
                {
                    return Err(AppError::InvalidChain(entry.seq));
                }
                finding.confirmed = true;
            }
            AuditEventKind::FindingDismissed => {
                let event: FindingDismissal = serde_json::from_str(&entry.payload)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                let (_, finding) = self
                    .0
                    .get_mut(&event.id)
                    .ok_or(AppError::InvalidChain(entry.seq))?;
                if entry.actor != Actor::Analyst
                    || finding.confirmed
                    || finding.dismissed
                    || entry.evidence.is_some()
                    || event.reason.trim().is_empty()
                    || event.reason.len() > 500
                {
                    return Err(AppError::InvalidChain(entry.seq));
                }
                finding.dismissed = true;
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn finish(
        self,
        known_evidence: &std::collections::BTreeSet<String>,
        limited: &std::collections::BTreeSet<&str>,
    ) -> Result<Vec<Finding>, AppError> {
        self.0.into_values().map(|(seq, mut finding)| {
            let confirmed = finding.confirmed;
            finding.confirmed = false;
            if !finding.valid_for(known_evidence) {
                return Err(AppError::InvalidChain(seq));
            }
            finding.confirmed = confirmed;
            finding.source_query_limited = limited.contains(finding.evidence_hash.as_str())
                || matches!(&finding.details, Some(EntityDetails::Hypothesis { supporting_evidence, refuting_evidence })
                if supporting_evidence.iter().chain(refuting_evidence)
                    .any(|hash| limited.contains(hash.as_str())));
            Ok(finding)
        }).collect()
    }
}

impl Engine<'_> {
    pub fn add_finding(
        &self,
        id: &CaseId,
        kind: FindingKind,
        value: &str,
        evidence_hash: &str,
    ) -> Result<String, AppError> {
        self.require_attended_analyst("add case finding")?;
        let _case_lock = self.repo.lock_case(id)?;
        if self.repo.get_case(id)?.sealed {
            return Err(AppError::Sealed);
        }
        self.verify_unlocked(id)?;
        self.propose_finding_unlocked(
            id,
            kind,
            value,
            evidence_hash,
            None,
            crate::AuditOrigin::Analyst,
        )
    }

    pub fn add_entity(
        &self,
        id: &CaseId,
        kind: FindingKind,
        value: &str,
        evidence_hash: &str,
        details: EntityDetails,
    ) -> Result<String, AppError> {
        self.require_attended_analyst("add case entity")?;
        let _case_lock = self.repo.lock_case(id)?;
        if self.repo.get_case(id)?.sealed {
            return Err(AppError::Sealed);
        }
        self.verify_unlocked(id)?;
        self.propose_finding_unlocked(
            id,
            kind,
            value,
            evidence_hash,
            Some(details),
            crate::AuditOrigin::Analyst,
        )
    }

    pub(crate) fn propose_finding_unlocked(
        &self,
        id: &CaseId,
        kind: FindingKind,
        value: &str,
        evidence_hash: &str,
        details: Option<EntityDetails>,
        origin: crate::AuditOrigin,
    ) -> Result<String, AppError> {
        if value.trim().is_empty() || value.len() > 2_000 || value.contains('\0') {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyInvalidFindingValue,
            ));
        }
        let mut known_evidence = self.copied_evidence(id)?;
        if self
            .audit_log
            .visit_workspace_entries(id, &|_| true, &mut |entry| {
                Self::add_known_evidence(&mut known_evidence, &entry)
            })?
            .is_none()
        {
            for entry in self.audit_log.entries(id)? {
                Self::add_known_evidence(&mut known_evidence, &entry)?;
            }
        }
        if !known_evidence.contains(evidence_hash) {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyFindingEvidenceIsAbsentFromCase,
            ));
        }
        let finding = Finding {
            id: uuid::Uuid::new_v4().to_string(),
            kind,
            value: value.to_owned(),
            evidence_hash: evidence_hash.to_owned(),
            confirmed: false,
            dismissed: false,
            details,
            source_query_limited: false,
        };
        if !finding.valid_for(&known_evidence) {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyInvalidFindingValue,
            ));
        }
        if let Some(EntityDetails::Timeline {
            record_index: Some(index),
            ..
        }) = &finding.details
        {
            self.graph.raw_record(id, evidence_hash, *index)?;
        }
        self.audit(
            id,
            origin,
            AuditEventKind::FindingProposed,
            &serde_json::to_string(&finding).map_err(|e| AppError::Storage(e.to_string()))?,
            Some(evidence_hash),
        )?;
        Ok(finding.id)
    }

    pub fn confirm_finding(&self, id: &CaseId, finding_id: &str) -> Result<(), AppError> {
        self.require_attended_analyst("confirm case finding")?;
        let _case_lock = self.repo.lock_case(id)?;
        if self.repo.get_case(id)?.sealed {
            return Err(AppError::Sealed);
        }
        let findings = self.verified_findings_unlocked(id)?;
        if !findings
            .iter()
            .any(|finding| finding.id == finding_id && !finding.confirmed && !finding.dismissed)
        {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyUnconfirmedFindingNotFound,
            ));
        }
        self.audit(
            id,
            crate::AuditOrigin::Analyst,
            irmind_domain::AuditEventKind::FindingConfirmed,
            finding_id,
            None,
        )
    }

    pub fn dismiss_finding(
        &self,
        id: &CaseId,
        finding_id: &str,
        reason: &str,
    ) -> Result<(), AppError> {
        self.require_attended_analyst("dismiss case finding")?;
        if reason.trim().is_empty() || reason.len() > 500 {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyInvalidDismissalReason,
            ));
        }
        let _case_lock = self.repo.lock_case(id)?;
        if self.repo.get_case(id)?.sealed {
            return Err(AppError::Sealed);
        }
        let findings = self.verified_findings_unlocked(id)?;
        if !findings
            .iter()
            .any(|finding| finding.id == finding_id && !finding.confirmed && !finding.dismissed)
        {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyOpenFindingNotFound,
            ));
        }
        let event = FindingDismissal {
            id: finding_id.to_owned(),
            reason: reason.to_owned(),
        };
        self.audit(
            id,
            crate::AuditOrigin::Analyst,
            irmind_domain::AuditEventKind::FindingDismissed,
            &serde_json::to_string(&event).map_err(|error| AppError::Storage(error.to_string()))?,
            None,
        )
    }

    pub fn findings(&self, id: &CaseId) -> Result<Vec<Finding>, AppError> {
        let _case_lock = self.repo.lock_case(id)?;
        self.verified_findings_unlocked(id)
    }

    fn verified_findings_unlocked(&self, id: &CaseId) -> Result<Vec<Finding>, AppError> {
        if let Some(verified) =
            self.verify_bounded_case_unlocked(id, false, false, &crate::CancellationToken::new())?
        {
            return Ok(verified.snapshot.findings);
        }
        Ok(self
            .verified_case_unlocked(id, &crate::CancellationToken::new())?
            .findings)
    }

    pub(crate) fn findings_unlocked(
        &self,
        id: &CaseId,
        entries: &[SignedEntry],
    ) -> Result<Vec<Finding>, AppError> {
        let known_evidence = self.known_evidence(id, entries)?;
        replay_findings(entries, &known_evidence)
    }

    fn known_evidence(
        &self,
        id: &CaseId,
        entries: &[SignedEntry],
    ) -> Result<std::collections::BTreeSet<String>, AppError> {
        let mut hashes = self.copied_evidence(id)?;
        for entry in entries {
            Self::add_known_evidence(&mut hashes, entry)?;
        }
        Ok(hashes)
    }

    fn copied_evidence(&self, id: &CaseId) -> Result<std::collections::BTreeSet<String>, AppError> {
        Ok(self
            .evidence_store
            .evidence_hashes(id)?
            .into_iter()
            .collect())
    }

    fn add_known_evidence(
        hashes: &mut std::collections::BTreeSet<String>,
        entry: &SignedEntry,
    ) -> Result<(), AppError> {
        if let Some(source) = SourceManifestV1::decode_signed(entry.kind, &entry.payload)
            .map_err(|_| AppError::InvalidChain(entry.seq))?
        {
            hashes.insert(source.sha256.as_str().to_owned());
        }
        Ok(())
    }
}
