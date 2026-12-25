//! Attended publication and shared verification of exact report bytes.
use super::{
    ReportDocumentFormat, ReportDocumentLanguage, ResolvedReportCoverage,
    cited::CitedReportMaterial,
};
use crate::{
    Actor, AppError, AuditEventKind, AuditOrigin, CancellationToken, Case, CaseId, Engine,
    SignedEntry, SkillCompiler, SkillReceiptVerifier,
    v10_proofs::{
        CaseCheckpointV1, ReportAnalystSectionsV1, ReportCitationsV1, ReportCoverageV2,
        ReportLanguageV1, ReportMediaV1, ReportPublishedV1, SigmaProofRead, V10CheckpointView,
        V10ProofDescriptor, V10ProofFamily, V10RowReference, v10_proof_commitment,
    },
};
use irmind_domain::ParquetArtifact;
use std::collections::BTreeSet;

const RENDERER: &str = "irmind-report-renderer-v1";
const FAMILY: V10ProofFamily = V10ProofFamily::Report;

pub struct ReportPublicationPlan {
    pub checkpoint: CaseCheckpointV1,
    pub citations: ReportCitationsV1,
    pub analyst: Option<ReportAnalystSectionsV1>,
    pub language: ReportDocumentLanguage,
    pub format: ReportDocumentFormat,
}

/// Whether a signed prefix entry contributes to independent report replay.
pub const fn report_replay_needs(kind: AuditEventKind) -> bool {
    use AuditEventKind as Kind;
    match kind {
        // Coverage, including registered CloudTrail tables and folder dispositions.
        Kind::CloudTrailAggregateV1
        | Kind::IngestFileOutcomeV1
        | Kind::SigmaRunV2
        | Kind::SourceQueryResultV1
        | Kind::SourceManifestV2
        // UsageAccumulator.
        | Kind::Allowed
        | Kind::ModelReply
        | Kind::ModelRequest
        | Kind::ModelUsage
        | Kind::SubagentReservationV1
        | Kind::ToolDispatch
        // FindingReplay.
        | Kind::FindingConfirmed
        | Kind::FindingDismissed
        | Kind::FindingProposed
        // The signed case format admits the catalog's CommonEvent schema.
        | Kind::CaseCreated
        // Artifact catalog and source lineage.
        | Kind::EvtxIngestSummaryV1
        | Kind::MappingProfileV1
        | Kind::MappingRunV1
        | Kind::ParquetArtifactV3
        | Kind::ParquetLayoutV1
        | Kind::SourceRecordSetV1
        // Report and Sigma proofs also have receipt entries beyond their checkpoint.
        | Kind::ReportPublishedV1
        | Kind::SigmaCaseRunAdmissionV1 => true,
        Kind::ApprovalDenied
        | Kind::ApprovalGranted
        | Kind::BinaryResultOmitted
        | Kind::BudgetExceeded
        | Kind::Cancelled
        | Kind::CaseBudgetChanged
        | Kind::SourceQueryBudgetV1
        | Kind::SourceQueryPlanV1
        | Kind::SourceQueryApprovalV1
        | Kind::SourceQueryReservationV1
        | Kind::SourceQueryExecutionV1
        | Kind::SourceQuerySettlementV1
        | Kind::SourceQueryRecoveryV1
        | Kind::CaseScopeChanged
        | Kind::CaseSealed
        | Kind::Denied
        | Kind::EvidenceIngested
        | Kind::GuardActivated
        | Kind::InjectionDetected
        | Kind::ModelError
        | Kind::FinalAnswer
        | Kind::ConversationSummary
        | Kind::ModelSelected
        | Kind::ModulesActivated
        | Kind::NeedsApproval
        | Kind::PolicyActivated
        | Kind::Prompt
        | Kind::Proposal
        | Kind::ParserSelectionRequired
        | Kind::TaintDeclassified
        | Kind::ToolError
        | Kind::ToolResult
        | Kind::SkillSnapshotV2
        | Kind::SkillLoadV1
        | Kind::SubagentSourcePageV1
        | Kind::SubagentSourceSetV1
        | Kind::SubagentTypeSnapshotV1
        | Kind::SubagentPlanV1
        | Kind::SubagentPlanV2
        | Kind::ChildSourceQueryV1
        | Kind::SubagentPlanApprovalV1
        | Kind::SubagentCheckpointV1
        | Kind::SubagentResultV1
        | Kind::McpCallV1
        | Kind::HookInvocationV1 => false,
    }
}

pub fn report_publication(entry: &SignedEntry) -> Result<ReportPublishedV1, AppError> {
    let invalid = || AppError::InvalidChain(entry.seq);
    let receipt = ReportPublishedV1::decode(&entry.payload).map_err(|_| invalid())?;
    if entry.kind != AuditEventKind::ReportPublishedV1
        || entry.actor != Actor::Analyst
        || entry.origin != "analyst"
        || entry.evidence.is_some()
        || receipt.checkpoint.case_id.as_str() != entry.case_id
        || receipt.checkpoint.sequence >= entry.seq
        || receipt.renderer != RENDERER
        || receipt.reviewed_model_draft.is_some()
    {
        return Err(invalid());
    }
    Ok(receipt)
}

pub fn report_object_keys(receipt: &ReportPublishedV1) -> impl Iterator<Item = (u8, [u8; 32])> {
    [
        (0, Some(receipt.citations)),
        (1, receipt.analyst_sections),
        (2, Some(receipt.coverage)),
        (3, Some(receipt.rendered_sha256)),
    ]
    .into_iter()
    .filter_map(|(kind, digest)| digest.map(|digest| (kind, digest)))
}

impl Engine<'_> {
    pub fn publish_cited_report(
        &self,
        id: &CaseId,
        plan: ReportPublicationPlan,
        cancel: &CancellationToken,
    ) -> Result<ReportPublishedV1, AppError> {
        self.require_attended_analyst("publish signed report")?;
        let _lock = self.repo.lock_case(id)?;
        if self.repo.get_case(id)?.sealed {
            return Err(AppError::Sealed);
        }
        let mut verified = self.verified_case_unlocked(id, cancel)?;
        self.publish_verified_report(id, plan, &mut verified, cancel)
    }

    /// Prepare, publish and return the updated UI snapshot under one case lock.
    pub fn plan_and_publish_cited_report(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
        plan: impl Fn(&[SignedEntry], &[crate::Finding]) -> Result<ReportPublicationPlan, AppError>,
    ) -> Result<(ReportPublishedV1, crate::CaseWorkspaceSnapshot), AppError> {
        self.plan_and_publish_report_for_workspace(id, None, cancel, plan)
    }

    pub fn plan_and_publish_report_for_workspace(
        &self,
        id: &CaseId,
        audit_base: Option<[u8; 32]>,
        cancel: &CancellationToken,
        plan: impl Fn(&[SignedEntry], &[crate::Finding]) -> Result<ReportPublicationPlan, AppError>,
    ) -> Result<(ReportPublishedV1, crate::CaseWorkspaceSnapshot), AppError> {
        self.require_attended_analyst("publish signed report")?;
        let _lock = self.repo.lock_case(id)?;
        let case = self.repo.get_case(id)?;
        if case.sealed {
            return Err(AppError::Sealed);
        }
        let reuse_audit = audit_base.is_some()
            && self.audit_log.last_entry(id)?.map(|entry| entry.hash) == audit_base;
        let mut coverage = super::coverage::CoverageReplay::default();
        let mut usage = crate::case_budget::UsageAccumulator::default();
        if let Some(mut verified) =
            self.verify_workspace_while(case, !reuse_audit, false, cancel, |entry| {
                coverage.accept(entry, &mut |_, _| Err(AppError::InvalidChain(entry.seq)))?;
                usage.push(entry)?;
                Ok(())
            })?
            && !verified
                .snapshot
                .findings
                .iter()
                .any(|finding| finding.confirmed)
        {
            self.remember_verified_checkpoint(id, Some(&verified.head))?;
            let entries = std::slice::from_ref(&verified.head);
            let plan = plan(entries, &verified.snapshot.findings)?;
            if plan.citations.0.is_empty() {
                require_report_head(Some(&verified.head), &plan.checkpoint)?;
                let view = V10CheckpointView::independent_report(
                    entries,
                    &plan.checkpoint,
                    std::collections::BTreeMap::new(),
                )?;
                let coverage = coverage.finish(verified.head.seq, None)?;
                if reuse_audit {
                    if Some(verified.head.hash) != audit_base {
                        return Err(AppError::InvalidChain(verified.head.seq));
                    }
                    self.visit_verified_operations(id, cancel, |operation| {
                        verified.snapshot.operations.push(operation);
                    })?;
                    verified.snapshot.audit_base = audit_base;
                }
                let (receipt, entry) = self.render_and_commit_report(
                    &verified.snapshot.case,
                    plan,
                    view,
                    &verified.snapshot.findings,
                    (&coverage, usage.finish()),
                    cancel,
                )?;
                verified.snapshot.audit.push(entry);
                return Ok((receipt, verified.snapshot));
            }
        }
        let mut verified = self.verified_case_unlocked(id, cancel)?;
        if verified.case.sealed {
            return Err(AppError::Sealed);
        }
        let plan = plan(&verified.entries, &verified.findings)?;
        let receipt = self.publish_verified_report(id, plan, &mut verified, cancel)?;
        Ok((receipt, verified.into()))
    }

    fn publish_verified_report(
        &self,
        id: &CaseId,
        plan: ReportPublicationPlan,
        verified: &mut crate::custody::VerifiedCase,
        cancel: &CancellationToken,
    ) -> Result<ReportPublishedV1, AppError> {
        if verified.case.sealed {
            return Err(AppError::Sealed);
        }
        require_report_head(verified.entries.last(), &plan.checkpoint)?;
        let view = V10CheckpointView::resolve_report_catalog(
            &verified.entries,
            &plan.checkpoint,
            &mut verified.report_catalog,
        )?;
        let coverage = self.resolve_cited_report_coverage(id, view.entries(), cancel)?;
        let usage = crate::case_budget_usage(view.entries())?;
        let (receipt, entry) = self.render_and_commit_report(
            &verified.case,
            plan,
            view,
            &verified.findings,
            (&coverage, usage),
            cancel,
        )?;
        verified.entries.push(entry);
        Ok(receipt)
    }

    fn render_and_commit_report(
        &self,
        case: &crate::Case,
        plan: ReportPublicationPlan,
        view: V10CheckpointView<'_>,
        findings: &[crate::Finding],
        (coverage, usage): (
            &super::coverage::ResolvedReportCoverage,
            crate::CaseBudgetUsage,
        ),
        cancel: &CancellationToken,
    ) -> Result<(ReportPublishedV1, SignedEntry), AppError> {
        let id = &case.id;
        let store = self.large_case_store.as_ref().ok_or_else(unavailable)?;
        let material = CitedReportMaterial {
            title: &case.title,
            checkpoint: &plan.checkpoint,
            view,
            findings,
            coverage,
            usage,
        };
        let rendered = material.render(
            &plan.citations,
            plan.analyst.as_ref(),
            plan.language,
            plan.format,
            |artifact, row| store.verify_report_row(id, artifact, row, cancel),
        )?;
        let mut objects = vec![(0, plan.citations.encode().map_err(|_| unavailable())?)];
        if let Some(analyst) = &plan.analyst {
            objects.push((1, analyst.encode().map_err(|_| unavailable())?));
        }
        objects.push((2, coverage.proof.encode().map_err(|_| unavailable())?));
        objects.push((3, rendered));
        let descriptors = objects
            .iter()
            .map(|(kind, body)| {
                V10ProofDescriptor::from_body(FAMILY, *kind, body).map_err(|_| unavailable())
            })
            .collect::<Result<Vec<_>, _>>()?;
        let receipt = ReportPublishedV1 {
            checkpoint: plan.checkpoint,
            citations: descriptors[0].hash(),
            reviewed_model_draft: None,
            analyst_sections: descriptors
                .iter()
                .find(|object| object.kind() == 1)
                .map(|object| object.hash()),
            coverage: crate::sha256(&objects[objects.len() - 2].1),
            language: match plan.language {
                ReportDocumentLanguage::English => ReportLanguageV1::English,
                ReportDocumentLanguage::Spanish => ReportLanguageV1::Spanish,
            },
            renderer: RENDERER.into(),
            media: match plan.format {
                ReportDocumentFormat::Markdown => ReportMediaV1::Markdown,
                ReportDocumentFormat::Pdf => ReportMediaV1::Pdf,
            },
            rendered_length: objects.last().ok_or_else(unavailable)?.1.len() as u64,
            rendered_sha256: descriptors.last().ok_or_else(unavailable)?.hash(),
            proof_set: v10_proof_commitment(FAMILY, &descriptors).map_err(|_| unavailable())?,
        };
        let latest = self.audit_log.last_entry(id)?;
        require_report_head(latest.as_ref(), &receipt.checkpoint)?;
        let entry = self.signed_entry_after(
            id,
            latest.as_ref(),
            AuditOrigin::Analyst,
            AuditEventKind::ReportPublishedV1,
            &receipt.encode().map_err(|_| unavailable())?,
            None,
        )?;
        let bodies = descriptors
            .into_iter()
            .zip(objects.iter().map(|(_, body)| body.as_slice()))
            .collect::<Vec<_>>();
        store.commit_report_proofs(id, &bodies, &entry, cancel)?;
        Ok((receipt, entry))
    }

    pub(crate) fn verify_report_publications(
        &self,
        case: &Case,
        entries: &[SignedEntry],
        skills: &SkillReceiptVerifier,
        cancel: &CancellationToken,
    ) -> Result<crate::v10_proofs::ReportCheckpointCatalog, AppError> {
        let store = self.large_case_store.as_ref().ok_or_else(unavailable)?;
        let copied = self
            .evidence_store
            .evidence_hashes(&case.id)?
            .into_iter()
            .collect::<BTreeSet<_>>();
        verify_report_history_with_catalog(
            &case.title,
            entries,
            &copied,
            self.skills
                .as_ref()
                .map(|services| (skills, services.compiler.as_ref())),
            (
                |kind, digest| store.read_report_proof(&case.id, kind, digest, cancel),
                |kind, digest| store.read_sigma_proof(&case.id, kind, digest, cancel),
            ),
            |artifact, row| store.verify_report_row(&case.id, artifact, row, cancel),
            cancel,
        )
        .map(|(_, catalog)| catalog)
    }
}

fn require_report_head(
    entry: Option<&SignedEntry>,
    expected: &CaseCheckpointV1,
) -> Result<(), AppError> {
    if entry.is_some_and(|entry| {
        entry.case_id == expected.case_id.as_str()
            && entry.seq == expected.sequence
            && entry.hash == expected.entry_hash
    }) {
        Ok(())
    } else {
        Err(AppError::Policy(
            "Report preview is stale. Preview the case again before signing.".into(),
        ))
    }
}

/// The caller has authenticated the ledger, branch material and evidence
/// inventory. This function also verifies the exact artifact row and output.
pub fn verify_report_history(
    title: &str,
    entries: &[SignedEntry],
    copied_evidence: &BTreeSet<String>,
    skills: Option<(&SkillReceiptVerifier, &dyn SkillCompiler)>,
    readers: (
        impl FnMut(u8, [u8; 32]) -> Result<Vec<u8>, AppError>,
        impl FnMut(u8, [u8; 32]) -> Result<SigmaProofRead, AppError>,
    ),
    verify_row: impl FnMut(&ParquetArtifact, V10RowReference) -> Result<(), AppError>,
    cancel: &CancellationToken,
) -> Result<BTreeSet<(u8, [u8; 32])>, AppError> {
    verify_report_history_with_catalog(
        title,
        entries,
        copied_evidence,
        skills,
        readers,
        verify_row,
        cancel,
    )
    .map(|(referenced, _)| referenced)
}

type ReportHistory = (
    BTreeSet<(u8, [u8; 32])>,
    crate::v10_proofs::ReportCheckpointCatalog,
);

fn verify_report_history_with_catalog(
    title: &str,
    entries: &[SignedEntry],
    copied_evidence: &BTreeSet<String>,
    skills: Option<(&SkillReceiptVerifier, &dyn SkillCompiler)>,
    (mut read, mut read_sigma): (
        impl FnMut(u8, [u8; 32]) -> Result<Vec<u8>, AppError>,
        impl FnMut(u8, [u8; 32]) -> Result<SigmaProofRead, AppError>,
    ),
    mut verify_row: impl FnMut(&ParquetArtifact, V10RowReference) -> Result<(), AppError>,
    cancel: &CancellationToken,
) -> Result<ReportHistory, AppError> {
    let mut referenced = BTreeSet::new();
    let mut catalog = crate::v10_proofs::ReportCheckpointCatalog::default();
    for entry in entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::ReportPublishedV1)
    {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let receipt = report_publication(entry)?;
        let view =
            V10CheckpointView::resolve_report_catalog(entries, &receipt.checkpoint, &mut catalog)?;
        let coverage = ResolvedReportCoverage::resolve(view.entries(), skills, &mut read_sigma)?;
        let mut known = copied_evidence.clone();
        for evidence in view.entries() {
            if let Some(source) =
                crate::SourceManifestV1::decode_signed(evidence.kind, &evidence.payload)
                    .map_err(|_| AppError::InvalidChain(evidence.seq))?
            {
                known.insert(source.sha256.as_str().into());
            }
        }
        let findings = super::replay_findings(view.entries(), &known)?;
        let usage = crate::case_budget_usage(view.entries())?;
        let material = CitedReportMaterial {
            title,
            checkpoint: &receipt.checkpoint,
            view,
            findings: &findings,
            coverage: &coverage,
            usage,
        };
        verify_one_report(
            &material,
            &receipt,
            &mut read,
            &mut verify_row,
            &mut referenced,
        )?;
    }
    Ok((referenced, catalog))
}

fn verify_one_report(
    material: &CitedReportMaterial<'_>,
    receipt: &ReportPublishedV1,
    read: &mut impl FnMut(u8, [u8; 32]) -> Result<Vec<u8>, AppError>,
    verify_row: &mut impl FnMut(&ParquetArtifact, V10RowReference) -> Result<(), AppError>,
    referenced: &mut BTreeSet<(u8, [u8; 32])>,
) -> Result<(), AppError> {
    ReportObjects::read(receipt, read, referenced)?.verify(material, receipt, verify_row)
}

pub(super) struct ReportObjects {
    pub(super) citations: ReportCitationsV1,
    analyst: Option<ReportAnalystSectionsV1>,
    coverage: ReportCoverageV2,
    body: Vec<u8>,
}

impl ReportObjects {
    pub(super) fn read(
        receipt: &ReportPublishedV1,
        read: &mut impl FnMut(u8, [u8; 32]) -> Result<Vec<u8>, AppError>,
        referenced: &mut BTreeSet<(u8, [u8; 32])>,
    ) -> Result<Self, AppError> {
        let invalid = || AppError::InvalidChain(receipt.checkpoint.sequence);
        let mut proofs = Vec::new();
        let mut object = |kind, hash| {
            let body = read(kind, hash)?;
            let descriptor =
                V10ProofDescriptor::from_body(FAMILY, kind, &body).map_err(|_| invalid())?;
            if descriptor.hash() != hash {
                return Err(invalid());
            }
            proofs.push(descriptor);
            referenced.insert((kind, hash));
            Ok(body)
        };
        let citations =
            ReportCitationsV1::decode(&object(0, receipt.citations)?).map_err(|_| invalid())?;
        let analyst = receipt
            .analyst_sections
            .map(|hash| ReportAnalystSectionsV1::decode(&object(1, hash)?).map_err(|_| invalid()))
            .transpose()?;
        let coverage =
            ReportCoverageV2::decode(&object(2, receipt.coverage)?).map_err(|_| invalid())?;
        let body = object(3, receipt.rendered_sha256)?;
        if body.len() as u64 != receipt.rendered_length
            || v10_proof_commitment(FAMILY, &proofs).map_err(|_| invalid())? != receipt.proof_set
        {
            return Err(invalid());
        }
        Ok(Self {
            citations,
            analyst,
            coverage,
            body,
        })
    }

    pub(super) fn verify(
        &self,
        material: &CitedReportMaterial<'_>,
        receipt: &ReportPublishedV1,
        verify_row: impl FnMut(&ParquetArtifact, V10RowReference) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let invalid = || AppError::InvalidChain(receipt.checkpoint.sequence);
        if self.coverage != material.coverage.proof {
            return Err(invalid());
        }
        let rendered = material.render(
            &self.citations,
            self.analyst.as_ref(),
            match receipt.language {
                ReportLanguageV1::English => ReportDocumentLanguage::English,
                ReportLanguageV1::Spanish => ReportDocumentLanguage::Spanish,
            },
            match receipt.media {
                ReportMediaV1::Markdown => ReportDocumentFormat::Markdown,
                ReportMediaV1::Pdf => ReportDocumentFormat::Pdf,
            },
            verify_row,
        )?;
        if rendered != self.body {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(super) fn unavailable() -> AppError {
    AppError::Policy("Signed report proofs are unavailable or exceed their limits".into())
}
