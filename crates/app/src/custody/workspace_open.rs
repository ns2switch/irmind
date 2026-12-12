use super::streamed_evidence::EvidenceLinks;
use crate::{
    AppError, AuditEventKind as Kind, CancellationToken, Case, CaseWorkspaceSnapshot, Engine,
    SignedEntry, large_case::ManifestIndexBuilder,
};
use irmind_domain::{EvidenceHash, MappingProfileRecordV1};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Validate independent ingestion groups with the same full catalog validator.
/// Callers still authenticate the chain. Cross-group dependencies require the
/// complete catalog validator.
#[derive(Default)]
pub struct IngestionBatches {
    group: ManifestIndexBuilder,
    snapshots: BTreeMap<EvidenceHash, SignedEntry>,
    snapshot_bytes: usize,
    group_bytes: usize,
    catalog_checks_pending: bool,
    paths: HashSet<String>,
    artifact_ids: BTreeSet<EvidenceHash>,
    profile_ids: BTreeSet<EvidenceHash>,
    source_names: HashSet<String>,
    sources: BTreeSet<String>,
}

impl IngestionBatches {
    /// False means the caller must use the complete catalog validator.
    pub fn accept(&mut self, entry: &SignedEntry) -> Result<bool, AppError> {
        const MAX_GROUP_BYTES: usize = 32 * 1024 * 1024;
        if matches!(
            entry.kind,
            Kind::ParquetLayoutV1 | Kind::EvtxIngestSummaryV1
        ) {
            return Ok(false);
        }
        if !matches!(
            entry.kind,
            Kind::SourceManifestV2
                | Kind::SourceRecordSetV1
                | Kind::ParquetArtifactV3
                | Kind::MappingProfileV1
                | Kind::MappingRunV1
        ) {
            // The complete validator rejects other entries in a pending run.
            return Ok(self.group.accept(entry).is_ok());
        }
        self.group_bytes = self.group_bytes.saturating_add(entry.payload.len());
        if self.group_bytes > MAX_GROUP_BYTES || self.group.accept(entry).is_err() {
            return Ok(false);
        }
        match entry.kind {
            Kind::SourceManifestV2 | Kind::SourceRecordSetV1 | Kind::ParquetArtifactV3 => {
                self.catalog_checks_pending = true;
            }
            Kind::MappingProfileV1 => {
                let bad = || AppError::InvalidChain(entry.seq);
                match MappingProfileRecordV1::decode(&entry.payload).map_err(|_| bad())? {
                    MappingProfileRecordV1::Snapshot(snapshot) => {
                        let identity = snapshot.reference().map_err(|_| bad())?.snapshot().clone();
                        if !self.snapshots.contains_key(&identity) {
                            self.snapshot_bytes =
                                self.snapshot_bytes.saturating_add(entry.payload.len());
                            if self.snapshot_bytes > 4 * 1024 * 1024 {
                                return Ok(false);
                            }
                            self.snapshots.insert(identity, entry.clone());
                        }
                    }
                    MappingProfileRecordV1::Profile(profile) => {
                        if !self
                            .profile_ids
                            .insert(profile.identity().map_err(|_| bad())?)
                        {
                            return Ok(false);
                        }
                        self.catalog_checks_pending = true;
                    }
                }
            }
            Kind::MappingRunV1 => return self.finish_group(entry.seq),
            _ => {}
        }
        Ok(true)
    }

    pub const fn complete(&self) -> bool {
        !self.catalog_checks_pending
    }

    fn finish_group(&mut self, sequence: u64) -> Result<bool, AppError> {
        let mut independent = true;
        let result = std::mem::take(&mut self.group).visit_complete_batch(
            sequence,
            |source| {
                independent &= self.source_names.insert(source.source)
                    && self.sources.insert(source.sha256.as_str().to_owned());
            },
            |artifact| {
                if !self.paths.insert(artifact.core().path.clone())
                    || !self.artifact_ids.insert(
                        artifact
                            .identity()
                            .map_err(|_| AppError::InvalidChain(sequence))?,
                    )
                {
                    return Err(AppError::InvalidChain(sequence));
                }
                Ok(())
            },
        );
        if result.is_err() || !independent {
            return Ok(false);
        }
        self.group_bytes = self.snapshot_bytes;
        for snapshot in self.snapshots.values() {
            self.group.accept(snapshot)?;
        }
        self.catalog_checks_pending = false;
        Ok(true)
    }
}

#[derive(Default)]
struct WorkspaceHistory {
    latest_artifact: Option<SignedEntry>,
    entries: Vec<SignedEntry>,
}

impl WorkspaceHistory {
    fn accept(&mut self, entry: &SignedEntry) {
        match entry.kind {
            Kind::SourceRecordSetV1 | Kind::MappingProfileV1 | Kind::MappingRunV1 => {}
            Kind::ParquetArtifactV3 => self.latest_artifact = Some(entry.clone()),
            _ => self.entries.push(entry.clone()),
        }
    }

    fn finish(mut self, head: &SignedEntry) -> Vec<SignedEntry> {
        if let Some(artifact) = self.latest_artifact {
            let at = self
                .entries
                .partition_point(|entry| entry.seq < artifact.seq);
            self.entries.insert(at, artifact);
        }
        if self.entries.last().is_none_or(|entry| entry.seq < head.seq) {
            self.entries.push(head.clone());
        }
        self.entries
    }
}

/// Retain a small prefix only while it can serve a report checkpoint.
/// The report verifier receives the original entries of that prefix.
#[derive(Default)]
struct WorkspaceReports {
    prefix: Vec<SignedEntry>,
    prefix_bytes: usize,
    receipts: Vec<SignedEntry>,
    receipt_bytes: usize,
    last_checkpoint: u64,
    prefix_complete: bool,
}

impl WorkspaceReports {
    fn accept(&mut self, entry: &SignedEntry) -> Result<bool, AppError> {
        const MAX_PREFIX: usize = 32 * 1024 * 1024;
        const MAX_RECEIPTS: usize = 4 * 1024 * 1024;
        let size = super::owned_audit_bytes(entry);
        if entry.kind == Kind::ReportPublishedV1 {
            let receipt = crate::report_publication(entry)?;
            if self
                .prefix
                .last()
                .is_none_or(|tail| tail.seq < receipt.checkpoint.sequence)
            {
                return Ok(false);
            }
            self.last_checkpoint = self.last_checkpoint.max(receipt.checkpoint.sequence);
            self.receipt_bytes = self.receipt_bytes.saturating_add(size);
            if self.receipt_bytes > MAX_RECEIPTS {
                return Ok(false);
            }
            self.receipts.push(entry.clone());
        }
        if !self.prefix_complete {
            self.prefix_bytes = self.prefix_bytes.saturating_add(size);
            if self.prefix_bytes <= MAX_PREFIX {
                self.prefix.push(entry.clone());
            } else {
                self.prefix_complete = true;
            }
        }
        Ok(true)
    }

    fn verify(
        mut self,
        engine: &Engine<'_>,
        case: &Case,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if self.receipts.is_empty() {
            return Ok(());
        }
        let length = self
            .prefix
            .partition_point(|entry| entry.seq <= self.last_checkpoint);
        self.prefix.truncate(length);
        self.prefix.extend(
            self.receipts
                .into_iter()
                .filter(|entry| entry.seq > self.last_checkpoint),
        );
        let skills = engine.checked_skill_receipts(&self.prefix, cancel, true)?;
        engine.verify_report_publications(case, &self.prefix, &skills, cancel)?;
        Ok(())
    }
}

struct WorkspaceReplay {
    batches: IngestionBatches,
    evidence: EvidenceLinks,
    metadata: Option<crate::engine::CaseMetadataReplay>,
    budget: crate::engine::BudgetReplay,
    approvals: crate::approvals::ApprovalReplay,
    findings: crate::report::FindingReplay,
    outcomes: crate::ingest_outcome::FileOutcomeReplay,
    reports: WorkspaceReports,
    history: Option<WorkspaceHistory>,
}

impl WorkspaceReplay {
    fn new(case: &Case, with_history: bool, prepare_seal: bool) -> Self {
        Self {
            batches: IngestionBatches::default(),
            evidence: EvidenceLinks::new(case.sealed, prepare_seal),
            metadata: None,
            budget: crate::engine::BudgetReplay::default(),
            approvals: crate::approvals::ApprovalReplay::default(),
            findings: crate::report::FindingReplay::default(),
            outcomes: crate::ingest_outcome::FileOutcomeReplay::default(),
            reports: WorkspaceReports::default(),
            history: with_history.then(WorkspaceHistory::default),
        }
    }

    fn accepts_kind(kind: Kind) -> bool {
        matches!(
            kind,
            Kind::CaseCreated
                | Kind::CaseScopeChanged
                | Kind::CaseBudgetChanged
                | Kind::CaseSealed
                | Kind::SourceManifestV2
                | Kind::SourceRecordSetV1
                | Kind::ParquetArtifactV3
                | Kind::MappingProfileV1
                | Kind::MappingRunV1
                | Kind::IngestFileOutcomeV1
                | Kind::EvidenceIngested
                | Kind::Allowed
                | Kind::Denied
                | Kind::BinaryResultOmitted
                | Kind::BudgetExceeded
                | Kind::Cancelled
                | Kind::ConversationSummary
                | Kind::FinalAnswer
                | Kind::InjectionDetected
                | Kind::ModelError
                | Kind::ModelReply
                | Kind::ModelRequest
                | Kind::ModelSelected
                | Kind::ModelUsage
                | Kind::Prompt
                | Kind::Proposal
                | Kind::TaintDeclassified
                | Kind::ToolDispatch
                | Kind::ToolError
                | Kind::ToolResult
                | Kind::NeedsApproval
                | Kind::ApprovalGranted
                | Kind::ApprovalDenied
                | Kind::FindingProposed
                | Kind::FindingConfirmed
                | Kind::FindingDismissed
                | Kind::ReportPublishedV1
                | Kind::GuardActivated
                | Kind::PolicyActivated
                | Kind::ModulesActivated
        )
    }

    fn accept(
        &mut self,
        engine: &Engine<'_>,
        case: &Case,
        entry: &SignedEntry,
        has_reports: bool,
    ) -> Result<bool, AppError> {
        // The metadata preflight selects a verifier. Only authenticated
        // entries can be used to construct the workspace.
        if !Self::accepts_kind(entry.kind)
            || crate::mcp::McpJournal::requires_verification(entry)
            || !self.batches.accept(entry)?
            || ((has_reports || entry.kind == Kind::ReportPublishedV1)
                && !self.reports.accept(entry)?)
        {
            return Ok(false);
        }
        self.evidence.accept(entry)?;
        self.budget.accept(entry)?;
        self.approvals
            .accept(case, engine.verifier.as_ref(), entry)?;
        self.findings.accept(entry)?;
        self.outcomes.accept(entry)?;
        if let Some(metadata) = &mut self.metadata {
            metadata.accept(entry)?;
        } else {
            self.metadata = Some(crate::engine::CaseMetadataReplay::new(
                &case.title,
                case.severity,
                entry,
            )?);
        }
        if let Some(history) = &mut self.history {
            history.accept(entry);
        }
        Ok(true)
    }

    fn finish(
        self,
        engine: &Engine<'_>,
        case: Case,
        head: SignedEntry,
        count: usize,
        cancel: &CancellationToken,
    ) -> Result<Option<VerifiedWorkspace>, AppError> {
        if !self.batches.complete() {
            return Ok(None);
        }
        self.metadata
            .ok_or(AppError::InvalidChain(0))?
            .finish(&case.scope)?;
        self.budget.status(&engine.policy)?;
        engine.verify_mapping_events(
            self.batches
                .snapshots
                .values()
                .map(|entry| (entry.kind, entry.payload.as_str())),
        )?;
        let evidence =
            self.evidence
                .finish(engine, &case.id, &head, cancel, self.batches.sources)?;
        self.reports.verify(engine, &case, cancel)?;
        let mut operations = Vec::new();
        engine.visit_verified_operations(&case.id, cancel, |operation| {
            if self.history.is_some() {
                operations.push(operation);
            }
        })?;
        engine.check_streamed_head(&case.id, &head, cancel)?;
        let mapping_builds = crate::source_mapping::native_mapping_build_counts_from_snapshots(
            self.batches.snapshots.values(),
        )?;
        let snapshot = CaseWorkspaceSnapshot {
            case,
            approvals: self.approvals.finish(),
            findings: self.findings.finish(&evidence.known, &BTreeSet::new())?,
            hashes: evidence.copied,
            audit: self
                .history
                .map_or_else(Vec::new, |history| history.finish(&head)),
            operations,
        };
        Ok(Some(VerifiedWorkspace {
            snapshot,
            head,
            count,
            seal_manifest: evidence.manifest,
            mapping_builds,
            folder_outcomes: self.outcomes.finish(),
        }))
    }
}

pub(crate) struct VerifiedWorkspace {
    pub(crate) snapshot: CaseWorkspaceSnapshot,
    pub(crate) head: SignedEntry,
    pub(crate) count: usize,
    pub(crate) seal_manifest: Option<String>,
    pub(crate) mapping_builds: (usize, usize),
    pub(crate) folder_outcomes: crate::ingest_outcome::FileOutcomeReview,
}

impl Engine<'_> {
    pub(crate) fn verify_workspace_batched(
        &self,
        case: Case,
        with_history: bool,
        prepare_seal: bool,
        cancel: &CancellationToken,
    ) -> Result<Option<VerifiedWorkspace>, AppError> {
        let has_reports = Cell::new(false);
        let accepts_kind = |kind| {
            if kind == Kind::ReportPublishedV1 {
                has_reports.set(true);
            }
            WorkspaceReplay::accepts_kind(kind)
        };
        let mut replay = Some(WorkspaceReplay::new(&case, with_history, prepare_seal));
        let Some((head, count)) =
            self.visit_verified_case_entries(&case, cancel, Some(&accepts_kind), |entry| {
                if let Some(inner) = &mut replay
                    && !inner.accept(self, &case, entry, has_reports.get())?
                {
                    replay = None;
                }
                Ok(())
            })?
        else {
            return Ok(None);
        };
        let Some(replay) = replay else {
            return Ok(None);
        };
        replay.finish(self, case, head, count, cancel)
    }
}
