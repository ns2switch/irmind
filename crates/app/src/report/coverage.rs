use super::ReportLimitation;
use crate::{
    AppError, AuditEventKind, CancellationToken, CaseId, Engine, SignedEntry, SkillCompiler,
    SkillReceiptVerifier,
    source_queries::SourceQueryResultV1,
    v10_proofs::{
        ReportCoverageV2, ReportSkillLoad, ResolvedReportSkillGap, SigmaProofRead, SigmaV3Notice,
        V10AuditReference, V10SourceAvailability, V10SourceReference,
    },
};
use irmind_domain::{EvidenceHash, SourceManifestV2};
use std::collections::BTreeSet;

pub struct ResolvedReportCoverage {
    pub proof: ReportCoverageV2,
    unknown_sources: Vec<String>,
    skill_gaps: Vec<ResolvedReportSkillGap>,
    query_limits: Vec<EvidenceHash>,
    partial_sigma: Vec<SigmaV3Notice>,
    has_local_cloudtrail_aggregates: bool,
    folder: crate::ingest_outcome::FileOutcomeReview,
}

impl ResolvedReportCoverage {
    /// Collect coverage from the authenticated report prefix. The skill replay
    /// has already validated its admission, catalog proofs and branch chunks.
    pub fn resolve(
        entries: &[SignedEntry],
        skills: Option<(&SkillReceiptVerifier, &dyn SkillCompiler)>,
        mut read_sigma: impl FnMut(u8, [u8; 32]) -> Result<SigmaProofRead, AppError>,
    ) -> Result<Self, AppError> {
        let mut replay = CoverageReplay::default();
        for entry in entries {
            replay.accept(entry, &mut read_sigma)?;
        }
        replay.finish(entries.last().map_or(0, |entry| entry.seq), skills)
    }

    pub(super) fn limitations(&self) -> Vec<ReportLimitation<'_>> {
        self.unknown_sources
            .iter()
            .map(|source| ReportLimitation::SourceAvailabilityUnknown(source))
            .chain(
                self.folder
                    .limitations
                    .iter()
                    .map(ReportLimitation::FolderOutcome),
            )
            .chain(self.skill_gaps.iter().map(|gap| match &gap.load {
                ReportSkillLoad::Main(_) => ReportLimitation::SkillCoverage {
                    skill: &gap.skill,
                    gap: &gap.text,
                },
                ReportSkillLoad::Delegated { task_id, .. } => {
                    ReportLimitation::DelegatedSkillCoverage {
                        skill: &gap.skill,
                        gap: &gap.text,
                        task_id,
                    }
                }
            }))
            .chain(
                self.query_limits
                    .iter()
                    .map(|receipt| ReportLimitation::QueryLimit { receipt }),
            )
            .chain(
                self.partial_sigma
                    .iter()
                    .map(ReportLimitation::SigmaSourceClasses),
            )
            .chain(
                self.has_local_cloudtrail_aggregates
                    .then_some(ReportLimitation::LocalCloudTrailAggregates),
            )
            .collect()
    }
}

#[derive(Default)]
pub(super) struct CoverageReplay {
    proof: ReportCoverageV2,
    available_parsers: BTreeSet<String>,
    captures: BTreeSet<String>,
    uncopied: Vec<(V10SourceReference, String)>,
    query_limits: Vec<EvidenceHash>,
    partial_sigma: Vec<SigmaV3Notice>,
    has_local_cloudtrail_aggregates: bool,
    folder: crate::ingest_outcome::FileOutcomeReplay,
}

impl CoverageReplay {
    pub(super) fn accept(
        &mut self,
        entry: &SignedEntry,
        read_sigma: &mut impl FnMut(u8, [u8; 32]) -> Result<SigmaProofRead, AppError>,
    ) -> Result<Option<EvidenceHash>, AppError> {
        self.folder.accept(entry)?;
        match entry.kind {
            AuditEventKind::CloudTrailAggregateV1 => {
                crate::cloudtrail_aggregate::CombinationDescriptor::decode(
                    entry.payload.as_bytes(),
                )
                .map_err(|_| AppError::InvalidChain(entry.seq))?;
                self.has_local_cloudtrail_aggregates = true;
            }
            AuditEventKind::SigmaRunV2 => {
                let run = crate::v10_proofs::sigma_execution(entry)?;
                if run.status != crate::v10_proofs::SigmaRunStatusV1::Complete {
                    self.proof.partial_sigma_runs.push(audit_reference(entry));
                    self.partial_sigma
                        .push(SigmaV3Notice::resolve(entry, read_sigma)?);
                }
            }
            AuditEventKind::SourceQueryResultV1 => {
                let result = SourceQueryResultV1::decode(entry.payload.as_bytes())?;
                self.captures.insert(result.capture_identity().0.to_owned());
                if result.limit_notice().is_some() {
                    self.proof.query_limits.push(audit_reference(entry));
                    self.query_limits.push(EvidenceHash::from_bytes(entry.hash));
                }
            }
            AuditEventKind::SourceManifestV2 => {
                let manifest = SourceManifestV2::decode(&entry.payload)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                self.available_parsers.insert(manifest.parser_id);
                let source = manifest.source;
                if !source.copied {
                    let mut hash = [0; 32];
                    hex::decode_to_slice(source.sha256.as_str(), &mut hash)
                        .map_err(|_| AppError::InvalidChain(entry.seq))?;
                    self.uncopied.push((
                        V10SourceReference {
                            manifest: audit_reference(entry),
                            evidence_sha256: hash,
                        },
                        source.source,
                    ));
                }
                return Ok(Some(source.sha256));
            }
            _ => {}
        }
        Ok(None)
    }

    pub(super) fn finish(
        &self,
        through: u64,
        skills: Option<(&SkillReceiptVerifier, &dyn SkillCompiler)>,
    ) -> Result<ResolvedReportCoverage, AppError> {
        let mut unknown_sources = Vec::new();
        let mut proof = self.proof.clone();
        for (reference, name) in &self.uncopied {
            if !self
                .captures
                .contains(EvidenceHash::from_bytes(reference.evidence_sha256).as_str())
            {
                proof
                    .unavailable_sources
                    .push((*reference, V10SourceAvailability::Unknown));
                unknown_sources.push(name.clone());
            }
        }
        let skill_gaps = if let Some((replay, compiler)) = skills {
            replay.resolve_report_loads(compiler, through, &self.available_parsers)?
        } else {
            Vec::new()
        };
        for gap in &skill_gaps {
            if let ReportSkillLoad::Main(load) = gap.load {
                proof.skill_gaps.push((load, gap.index));
            } else if let Some(reference) = gap.delegated_reference() {
                proof.delegated_skill_gaps.push(reference);
            }
        }
        Ok(ResolvedReportCoverage {
            proof,
            unknown_sources,
            skill_gaps,
            query_limits: self.query_limits.clone(),
            partial_sigma: self.partial_sigma.clone(),
            has_local_cloudtrail_aggregates: self.has_local_cloudtrail_aggregates,
            folder: self.folder.snapshot(),
        })
    }
}

pub(crate) fn audit_reference(entry: &SignedEntry) -> V10AuditReference {
    V10AuditReference {
        sequence: entry.seq,
        entry_sha256: entry.hash,
    }
}

impl Engine<'_> {
    pub fn report_coverage(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<ReportCoverageV2, AppError> {
        let _lock = self.repo.lock_case(id)?;
        self.verify_unlocked_cancelable(id, cancel)?;
        let entries = self.audit_log.entries(id)?;
        Ok(self
            .resolve_cited_report_coverage(id, &entries, cancel)?
            .proof)
    }

    pub(super) fn resolve_cited_report_coverage(
        &self,
        id: &CaseId,
        entries: &[SignedEntry],
        cancel: &CancellationToken,
    ) -> Result<ResolvedReportCoverage, AppError> {
        let checked = self.checked_skill_receipts(entries, cancel, true)?;
        ResolvedReportCoverage::resolve(
            entries,
            self.skills
                .as_ref()
                .map(|services| (&checked, services.compiler.as_ref())),
            |kind, digest| self.read_sigma_notice_proof(id, kind, digest, cancel),
        )
    }
}
