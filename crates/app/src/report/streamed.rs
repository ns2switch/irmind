//! Rebuild a signed report using the authenticated prefix and exact citations.
use super::{cited::CitedReportMaterial, coverage::CoverageReplay, publication::ReportObjects};
use crate::{
    AppError, CancellationToken, Case, Engine, SignedEntry, SkillCompiler, SkillReceiptVerifier,
    v10_proofs::{
        CaseCheckpointV1, ReportCitationsV1, ReportPublishedV1, V10CheckpointView, V10Citation,
        V10RowReference,
    },
};
use irmind_domain::{AuditEventKind as Kind, EvidenceHash, ParquetArtifact, SourceRecordSetV1};
use std::collections::{BTreeMap, BTreeSet};

type ReportVisitor<'a> = dyn FnMut(&SignedEntry) -> Result<(), AppError> + 'a;
pub type ReportReplay<'a> =
    dyn for<'b> FnMut(&'b mut ReportVisitor<'b>) -> Result<(), AppError> + 'a;

struct ReportPrefix {
    references: BTreeSet<u64>,
    cited_sources: BTreeSet<EvidenceHash>,
    selected: Vec<SignedEntry>,
    source_sets: BTreeMap<String, SourceRecordSetV1>,
    known: BTreeSet<String>,
    found: super::FindingReplay,
    coverage: CoverageReplay,
    usage: crate::case_budget::UsageAccumulator,
    limited: BTreeSet<String>,
    unfinished: bool,
}

impl ReportPrefix {
    fn new(citations: &ReportCitationsV1, known: &BTreeSet<String>) -> Self {
        let mut references = BTreeSet::new();
        let mut cited_sources = BTreeSet::new();
        for selection in &citations.0 {
            references.insert(selection.confirmation.sequence);
            for citation in &selection.citations {
                let (source, artifact) = match citation {
                    V10Citation::Row(row) => (row.source, row.artifact),
                    V10Citation::Artifact { source, artifact } => (*source, *artifact),
                };
                references.insert(source.manifest.sequence);
                references.insert(artifact.entry.sequence);
                cited_sources.insert(EvidenceHash::from_bytes(source.evidence_sha256));
            }
        }
        Self {
            references,
            cited_sources,
            selected: Vec::new(),
            source_sets: BTreeMap::new(),
            known: known.clone(),
            found: super::FindingReplay::default(),
            coverage: CoverageReplay::default(),
            usage: crate::case_budget::UsageAccumulator::default(),
            limited: BTreeSet::new(),
            unfinished: false,
        }
    }

    fn accept(
        &mut self,
        entry: &SignedEntry,
        checkpoint: &CaseCheckpointV1,
    ) -> Result<(), AppError> {
        if entry.seq > checkpoint.sequence {
            return Ok(());
        }
        let invalid = || AppError::InvalidChain(entry.seq);
        // Verifying the head has already checked every mapping group. A
        // checkpoint must stop before a group begins or after its run commits.
        match entry.kind {
            Kind::SourceRecordSetV1 => {
                self.unfinished = true;
                if !self.cited_sources.is_empty() {
                    let set = SourceRecordSetV1::decode(&entry.payload).map_err(|_| invalid())?;
                    if self.cited_sources.contains(set.source()) {
                        let identity = set.identity().map_err(|_| invalid())?;
                        if self
                            .source_sets
                            .insert(identity.as_str().into(), set)
                            .is_some()
                        {
                            return Err(invalid());
                        }
                    }
                }
            }
            Kind::MappingProfileV1 => {
                if matches!(
                    irmind_domain::MappingProfileRecordV1::decode(&entry.payload)
                        .map_err(|_| invalid())?,
                    irmind_domain::MappingProfileRecordV1::Profile(_)
                ) {
                    self.unfinished = true;
                }
            }
            Kind::ParquetArtifactV3 => self.unfinished = true,
            Kind::MappingRunV1 => self.unfinished = false,
            Kind::SourceQueryResultV1 => {
                let receipt =
                    crate::source_queries::SourceQueryResultV1::decode(entry.payload.as_bytes())?;
                if let Some(notice) = receipt.limit_notice() {
                    self.limited.insert(notice.capture_sha256().into());
                }
            }
            Kind::ParquetLayoutV1 | Kind::EvtxIngestSummaryV1 | Kind::SigmaRunV2 => {
                return Err(invalid());
            }
            _ => {}
        }
        if let Some(hash) = self.coverage.accept(entry, &mut |_, _| Err(invalid()))? {
            self.known.insert(hash.as_str().to_owned());
        }
        self.found.accept(entry)?;
        self.usage.push(entry)?;
        if self.references.contains(&entry.seq) || entry.seq == checkpoint.sequence {
            self.selected.push(entry.clone());
        }
        Ok(())
    }

    fn verify(
        &mut self,
        title: &str,
        receipt: &ReportPublishedV1,
        objects: &ReportObjects,
        skills: Option<(&SkillReceiptVerifier, &dyn SkillCompiler)>,
        verify_row: impl FnMut(&ParquetArtifact, V10RowReference) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let checkpoint = &receipt.checkpoint;
        if self.unfinished {
            return Err(AppError::InvalidChain(checkpoint.sequence));
        }
        let view = V10CheckpointView::independent_report(
            &self.selected,
            checkpoint,
            std::mem::take(&mut self.source_sets),
        )?;
        let coverage = self.coverage.finish(checkpoint.sequence, skills)?;
        let limited = self.limited.iter().map(String::as_str).collect();
        let findings = self.found.clone().finish(&self.known, &limited)?;
        objects.verify(
            &CitedReportMaterial {
                title,
                checkpoint,
                view,
                findings: &findings,
                coverage: &coverage,
                usage: self.usage.finish(),
            },
            receipt,
            verify_row,
        )
    }
}

/// Verify report objects against an already authenticated ledger with
/// independent, validated mapping groups and no Sigma executions or layouts.
/// Each replay must authenticate the same head before the verification can
/// succeed. Reports without citations can share a replay, since their proof
/// objects are already addressed by the authenticated receipts and verifying
/// them reads no Parquet rows.
pub fn verify_streamed_reports(
    title: &str,
    reports: &[ReportPublishedV1],
    copied_evidence: &BTreeSet<String>,
    skills: Option<(&SkillReceiptVerifier, &dyn SkillCompiler)>,
    (mut read, visit_ledger): (
        impl FnMut(u8, [u8; 32]) -> Result<Vec<u8>, AppError>,
        &mut ReportReplay<'_>,
    ),
    mut verify_row: impl FnMut(&ParquetArtifact, V10RowReference) -> Result<(), AppError>,
    cancel: &CancellationToken,
) -> Result<BTreeSet<(u8, [u8; 32])>, AppError> {
    let mut referenced = BTreeSet::new();
    let empty = ReportCitationsV1(Vec::new());
    let empty_digest = crate::sha256(&empty.encode().map_err(|_| AppError::InvalidChain(0))?);
    let mut uncited: Vec<_> = reports
        .iter()
        .filter(|receipt| receipt.citations == empty_digest)
        .collect();
    uncited.sort_by_key(|receipt| receipt.checkpoint.sequence);
    if !uncited.is_empty() {
        let mut pending = uncited.into_iter().peekable();
        let mut prefix = ReportPrefix::new(&empty, copied_evidence);
        visit_ledger(&mut |entry| {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if let Some(receipt) = pending.peek() {
                prefix.accept(entry, &receipt.checkpoint)?;
            }
            while let Some(receipt) =
                pending.next_if(|receipt| receipt.checkpoint.sequence == entry.seq)
            {
                let objects = ReportObjects::read(receipt, &mut read, &mut referenced)?;
                if !objects.citations.0.is_empty() {
                    return Err(AppError::InvalidChain(entry.seq));
                }
                prefix.verify(title, receipt, &objects, skills, |_, _| {
                    Err(AppError::InvalidChain(entry.seq))
                })?;
            }
            prefix.selected.clear();
            Ok(())
        })?;
        if let Some(receipt) = pending.next() {
            return Err(AppError::InvalidChain(receipt.checkpoint.sequence));
        }
    }
    for receipt in reports
        .iter()
        .filter(|receipt| receipt.citations != empty_digest)
    {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let objects = ReportObjects::read(receipt, &mut read, &mut referenced)?;
        let mut prefix = ReportPrefix::new(&objects.citations, copied_evidence);
        visit_ledger(&mut |entry| prefix.accept(entry, &receipt.checkpoint))?;
        prefix.verify(title, receipt, &objects, skills, &mut verify_row)?;
    }
    Ok(referenced)
}

impl Engine<'_> {
    pub(crate) fn verify_workspace_reports(
        &self,
        case: &Case,
        head: &SignedEntry,
        reports: &[ReportPublishedV1],
        authenticated: &crate::AuditReplayWitness,
        copied: &[String],
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if reports.is_empty() {
            return Ok(());
        }
        let store = self
            .large_case_store
            .as_ref()
            .ok_or_else(super::publication::unavailable)?;
        let mut readers = (
            |kind, digest| store.read_report_proof(&case.id, kind, digest, cancel),
            |visitor: &mut ReportVisitor<'_>| {
                let mut witness = crate::AuditReplayWitness::default();
                let mut last = None;
                self.audit_log
                    .visit_workspace_entries(&case.id, &|_| true, &mut |entry| {
                        if cancel.is_cancelled() {
                            return Err(AppError::Cancelled);
                        }
                        witness.accept_replayed(&entry)?;
                        last = Some((entry.seq, entry.hash));
                        visitor(&entry)
                    })?
                    .ok_or(AppError::InvalidChain(head.seq))?;
                if last != Some((head.seq, head.hash)) || !witness.matches(authenticated.clone()) {
                    return Err(AppError::InvalidChain(head.seq));
                }
                Ok(())
            },
        );
        verify_streamed_reports(
            &case.title,
            reports,
            &copied.iter().cloned().collect(),
            None,
            (readers.0, &mut readers.1),
            |artifact, row| store.verify_report_row(&case.id, artifact, row, cancel),
            cancel,
        )?;
        Ok(())
    }
}
