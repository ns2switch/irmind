use super::SealPreview;
use crate::{
    Actor, AppError, CancellationToken, Case, CaseId, CaseMutation, CaseSeal, Engine, SignedEntry,
    SignedOperation, hex, seal_challenge, sha256, summarize_usage, verify_case_metadata,
};

type IndexedReadPrefix = (Vec<SignedEntry>, Option<(u64, [u8; 32])>);

pub(crate) struct VerifiedCase {
    pub case: Case,
    pub entries: Vec<SignedEntry>,
    pub operations: Vec<SignedOperation>,
    pub evidence_hashes: Vec<String>,
    pub approvals: Vec<crate::ApprovalRequest>,
    pub findings: Vec<crate::Finding>,
    pub budget: crate::CaseBudgetStatus,
    pub(crate) report_catalog: crate::v10_proofs::ReportCheckpointCatalog,
}

#[derive(Clone, Copy)]
enum AggregateVerification {
    AuthenticatedContent,
    Recalculate,
}

struct SealState {
    head: SignedEntry,
    manifest: String,
}

pub struct VerifiedCaseNotices {
    pub count: usize,
    pub query_limits: Vec<crate::source_queries::SourceQueryLimitNotice>,
    pub provisional_mappings: usize,
    pub release_mappings: usize,
    pub sigma_runs: Vec<crate::v10_proofs::SigmaV3Notice>,
    pub folder_outcomes: crate::ingest_outcome::FileOutcomeReview,
    pub evtx: Vec<(String, irmind_domain::EvtxIngestSummaryV1, u32)>,
}

impl Engine<'_> {
    /// Qualifies the streaming case-chain checks in isolation. This does not
    /// admit a case or update its verification checkpoint. Bound evidence,
    /// operational, aggregate and seal-inventory validation is separate.
    #[doc(hidden)]
    pub fn inspect_streamed_audit_signatures(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<usize, AppError> {
        let _lock = self.repo.lock_case(id)?;
        let case = self.repo.get_case(id)?;
        let (_, count) = self
            .visit_verified_case_entries(&case, cancel, None, |_| Ok(()))?
            .ok_or(AppError::InvalidChain(0))?;
        Ok(count)
    }

    /// Qualifies the approval, finding and budget reducers on the same head.
    /// Full opening still verifies the remaining custody journals before
    /// any projection can authorize an operation.
    #[doc(hidden)]
    pub fn inspect_streamed_case_views(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<super::StreamedCaseViews, AppError> {
        use crate::AuditEventKind;
        use std::collections::BTreeSet;

        let _lock = self.repo.lock_case(id)?;
        let case = self.repo.get_case(id)?;
        let mut approvals = crate::approvals::ApprovalReplay::default();
        let mut budget = crate::engine::BudgetReplay::default();
        let mut metadata: Option<crate::engine::CaseMetadataReplay> = None;
        let mut evidence = super::streamed_evidence::EvidenceReplay::new(case.sealed);
        let mut findings = crate::report::FindingReplay::default();
        let mut file_outcomes = crate::ingest_outcome::FileOutcomeReplay::default();
        let mut limited = BTreeSet::new();
        let (head, count) = self
            .visit_verified_case_entries(&case, cancel, None, |entry| {
                approvals.accept(&case, self.verifier.as_ref(), entry)?;
                budget.accept(entry)?;
                match &mut metadata {
                    Some(metadata) => metadata.accept(entry)?,
                    None => {
                        metadata = Some(crate::engine::CaseMetadataReplay::new(
                            &case.title,
                            case.severity,
                            entry,
                        )?);
                    }
                }
                evidence.accept(entry)?;
                file_outcomes.accept(entry)?;
                findings.accept(entry)?;
                if entry.kind == AuditEventKind::SourceQueryResultV1 {
                    let receipts =
                        crate::source_queries::result_limit_notices(std::slice::from_ref(entry))?;
                    limited.extend(
                        receipts
                            .iter()
                            .map(|notice| notice.capture_sha256().to_owned()),
                    );
                }
                Ok(())
            })?
            .ok_or(AppError::InvalidChain(0))?;
        metadata
            .ok_or(AppError::InvalidChain(0))?
            .finish(&case.scope)?;
        let evidence = evidence.finish(self, id, &head, cancel)?;
        self.visit_verified_operations(id, cancel, |_| {})?;
        self.check_streamed_head(id, &head, cancel)?;
        let limited = limited.iter().map(String::as_str).collect();
        Ok(super::StreamedCaseViews {
            head: head.hash,
            count,
            approvals: approvals.finish(),
            findings: findings.finish(&evidence, &limited)?,
            budget: budget.status(&self.policy)?,
            folder_outcomes: file_outcomes.finish(),
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "verify the complete chain and its head in one cursor"
    )]
    pub(crate) fn visit_verified_case_entries(
        &self,
        case: &Case,
        cancel: &CancellationToken,
        workspace: Option<&dyn Fn(crate::AuditEventKind) -> bool>,
        mut verified: impl FnMut(&SignedEntry) -> Result<(), AppError>,
    ) -> Result<Option<(SignedEntry, usize)>, AppError> {
        const MAX_WINDOW_BYTES: usize = 8 * 1024 * 1024;
        const MAX_WINDOW_ENTRIES: usize = 4_096;

        let id = &case.id;
        let old_head = self.previous_verified_head(id)?;
        let mut anchor_checked = old_head.is_none();
        let mut last: Option<SignedEntry> = None;
        let mut checked = 0;
        let mut bytes = 0usize;
        let mut window = Vec::new();
        let workers = self.repo.custody_worker_limit();
        let mut authenticate = |window: &mut Vec<SignedEntry>| -> Result<(), AppError> {
            if window.is_empty() {
                return Ok(());
            }
            let previous = last.as_ref().map_or([0; 32], |tail| tail.hash);
            super::check_case_window(
                window,
                previous,
                workers,
                512,
                cancel,
                |index, preceding, entry| {
                    self.verify_chain_entry(id, checked + index, preceding, entry)
                        .map(|_| ())
                },
            )?;
            let count = window.len();
            for entry in window.drain(..) {
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                if let Some(old) = old_head.filter(|head| head.seq == entry.seq) {
                    if old.hash != entry.hash {
                        return Err(AppError::InvalidChain(old.seq));
                    }
                    anchor_checked = true;
                }
                verified(&entry)?;
                last = Some(entry);
            }
            checked += count;
            Ok(())
        };
        let mut visit = |entry: SignedEntry| {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            // Isolate a large entry so the window does not change admission.
            let owned = super::owned_audit_bytes(&entry);
            if window.len() == MAX_WINDOW_ENTRIES || bytes.saturating_add(owned) > MAX_WINDOW_BYTES
            {
                authenticate(&mut window)?;
                bytes = 0;
            }
            bytes = bytes.saturating_add(owned);
            window.push(entry);
            Ok(())
        };
        let count = if let Some(accepts_kind) = workspace {
            let Some(count) =
                self.audit_log
                    .visit_workspace_entries(id, accepts_kind, &mut visit)?
            else {
                return Ok(None);
            };
            count
        } else {
            self.audit_log.visit_audit_prefix(id, &mut visit)?
        };
        authenticate(&mut window)?;
        if let Some(old) = old_head.filter(|_| !anchor_checked) {
            return Err(AppError::InvalidChain(old.seq));
        }
        let last = last.ok_or(AppError::InvalidChain(0))?;
        if checked != count {
            return Err(AppError::InvalidChain(last.seq));
        }
        if case.sealed {
            self.verify_seal_head(id, &last)?;
        }
        self.check_streamed_head(id, &last, cancel)?;
        Ok(Some((last, count)))
    }

    pub(super) fn check_streamed_head(
        &self,
        id: &CaseId,
        expected: &SignedEntry,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if self.audit_log.last_entry(id)?.map(|current| current.hash) != Some(expected.hash) {
            return Err(AppError::InvalidChain(expected.seq));
        }
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        Ok(())
    }

    pub fn seal(&self, id: &CaseId) -> Result<(), AppError> {
        self.require_attended_analyst("seal case")?;
        let _case_lock = self.repo.lock_case(id)?;
        let preview = self.prepare_seal_unlocked(id, &CancellationToken::new())?;
        self.commit_seal(id, &preview)
    }

    pub fn prepare_seal(&self, id: &CaseId) -> Result<SealPreview, AppError> {
        self.prepare_seal_cancelable(id, &CancellationToken::new())
    }

    pub fn prepare_seal_cancelable(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<SealPreview, AppError> {
        self.require_attended_analyst("seal case")?;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let _case_lock = self.repo.lock_case(id)?;
        self.prepare_seal_unlocked(id, cancel)
    }

    fn prepare_seal_unlocked(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<SealPreview, AppError> {
        let case = self.repo.get_case(id)?;
        if case.sealed {
            return Err(AppError::Sealed);
        }
        let SealState { head, manifest } = self.verified_seal_state(id, cancel)?;
        let entry = self.signed_entry_after(
            id,
            Some(&head),
            crate::AuditOrigin::Analyst,
            irmind_domain::AuditEventKind::CaseSealed,
            &manifest,
            None,
        )?;
        let seal = CaseSeal {
            seq: entry.seq,
            hash: entry.hash,
            sig: self
                .signer
                .sign(&seal_challenge(id, entry.seq, &entry.hash, &manifest))?,
            public_key: self.signer.public_key(),
            analyst_key_fingerprint: hex(&sha256(&self.signer.public_key())),
        };
        Ok(SealPreview { entry, seal })
    }

    pub fn seal_prepared(&self, preview: &SealPreview) -> Result<(), AppError> {
        self.require_attended_analyst("seal case")?;
        let id = CaseId::parse(&preview.entry.case_id).map_err(|_| AppError::InvalidCaseId)?;
        let _case_lock = self.repo.lock_case(&id)?;
        if self.repo.get_case(&id)?.sealed {
            return Err(AppError::Sealed);
        }
        let SealState {
            head: last,
            manifest,
        } = self.verified_seal_state(&id, &CancellationToken::new())?;
        if Some(preview.entry.seq) != last.seq.checked_add(1)
            || preview.entry.prev != last.hash
            || preview.entry.payload != manifest
            || preview.entry.actor != Actor::Analyst
            || preview.entry.public_key != self.signer.public_key()
            || sha256(&preview.entry.canonical()) != preview.entry.hash
            || preview.seal.hash != preview.entry.hash
        {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicySealPreviewIsStale,
            ));
        }
        self.commit_seal(&id, preview)
    }

    fn verified_seal_state(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<SealState, AppError> {
        let pending =
            || AppError::Fixed(crate::FixedAppError::PolicyResolvePendingApprovalsBeforeSealing);
        if let Some(verified) = self.verify_bounded_case_unlocked(id, false, true, cancel)? {
            // Subagent events make a case ineligible for this verification path.
            if !verified.snapshot.approvals.is_empty() {
                return Err(pending());
            }
            return Ok(SealState {
                head: verified.head,
                manifest: verified.seal_manifest.ok_or(AppError::InvalidChain(0))?,
            });
        }
        let mut snapshot = self.verified_case_unlocked(id, cancel)?;
        self.require_no_active_subagents(id)?;
        if !snapshot.approvals.is_empty() {
            return Err(pending());
        }
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let manifest = crate::artifact_catalog::seal_inventory_for_verified_catalog(
            &snapshot.entries,
            &snapshot.evidence_hashes,
        )?
        .join(",");
        let head = snapshot.entries.pop().ok_or(AppError::InvalidChain(0))?;
        Ok(SealState { head, manifest })
    }

    fn commit_seal(&self, id: &CaseId, preview: &SealPreview) -> Result<(), AppError> {
        self.audit_log.transact(
            &preview.entry,
            CaseMutation::Seal {
                id: id.clone(),
                seal: preview.seal.clone(),
            },
        )?;
        self.repo.write_seal_file(id, &preview.seal)
    }

    pub fn verify(&self, id: &CaseId) -> Result<usize, AppError> {
        self.verify_cancelable(id, &CancellationToken::new())
    }

    pub fn verify_cancelable(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<usize, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let _case_lock = self.repo.lock_case(id)?;
        self.verify_unlocked_cancelable(id, cancel)
    }

    /// Return capture warnings from the same verified snapshot as the entry count.
    pub fn verify_with_query_limits(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<(usize, Vec<crate::source_queries::SourceQueryLimitNotice>), AppError> {
        let _case_lock = self.repo.lock_case(id)?;
        if let Some(verified) = self.verify_bounded_case_unlocked(id, false, false, cancel)? {
            return Ok((verified.count, Vec::new()));
        }
        let count = self.verified_case_unlocked(id, cancel)?.entries.len();
        let notices = crate::source_queries::result_limit_notices(&self.audit_log.entries(id)?)?;
        Ok((count, notices))
    }

    /// Include identity profiles from the verified chain used for the count.
    pub fn verify_with_mapping_and_query_notices(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<VerifiedCaseNotices, AppError> {
        let _case_lock = self.repo.lock_case(id)?;
        self.verify_with_mapping_and_query_notices_unlocked(id, cancel)
    }

    pub(crate) fn verify_with_mapping_and_query_notices_unlocked(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<VerifiedCaseNotices, AppError> {
        if let Some(verified) = self.verify_bounded_case_unlocked(id, false, false, cancel)? {
            let (provisional_mappings, release_mappings) = verified.mapping_builds;
            return Ok(VerifiedCaseNotices {
                count: verified.count,
                query_limits: Vec::new(),
                provisional_mappings,
                release_mappings,
                sigma_runs: Vec::new(),
                folder_outcomes: verified.folder_outcomes,
                evtx: Vec::new(),
            });
        }
        let entries = self.verified_case_unlocked(id, cancel)?.entries;
        let count = entries.len();
        let query_limits = crate::source_queries::result_limit_notices(&entries)?;
        let (provisional_mappings, release_mappings) =
            crate::source_mapping::native_mapping_build_counts(&entries)?;
        let mut sigma_runs = Vec::new();
        for entry in entries
            .iter()
            .filter(|entry| entry.kind == crate::AuditEventKind::SigmaRunV2)
        {
            sigma_runs.push(crate::v10_proofs::SigmaV3Notice::resolve(
                entry,
                |kind, digest| self.read_sigma_notice_proof(id, kind, digest, cancel),
            )?);
        }
        Ok(VerifiedCaseNotices {
            count,
            query_limits,
            provisional_mappings,
            release_mappings,
            sigma_runs,
            folder_outcomes: crate::ingest_outcome::FileOutcomeReview::read(&entries)?,
            evtx: crate::engine::evidence_status::evtx_notices(&entries)?,
        })
    }

    /// Inspect signed history when an original is missing. This does not mark
    /// evidence or the case as verified and must only back a read-only view.
    pub fn inspect_signed_chain_only(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<usize, AppError> {
        let _case_lock = self.repo.lock_case(id)?;
        let case = self.repo.get_case(id)?;
        let entries = self.checked_case_entries(id, cancel)?;
        verify_case_metadata(&case.title, case.severity, &case.scope, &entries)?;
        self.verify_source_query_journal(&entries, cancel, false)?;
        crate::large_case::read_manifest_index(&entries)?;
        self.verify_seal_metadata(
            id,
            &case,
            &entries,
            &self.evidence_store.evidence_hashes(id)?,
        )?;
        self.pending_requests_unlocked(&case, &entries)?;
        self.findings_unlocked(id, &entries)?;
        summarize_usage(&entries)?;
        self.verify_operations_unlocked(id, cancel)?;
        Ok(entries.len())
    }

    fn verify_seal_metadata(
        &self,
        id: &CaseId,
        case: &Case,
        entries: &[SignedEntry],
        evidence_hashes: &[String],
    ) -> Result<(), AppError> {
        if !case.sealed {
            return Ok(());
        }
        let last = entries.last().ok_or(AppError::InvalidChain(0))?;
        self.verify_seal_head(id, last)?;
        if last.payload
            != crate::artifact_catalog::seal_inventory_for_verified_catalog(
                entries,
                evidence_hashes,
            )?
            .join(",")
        {
            return Err(AppError::InvalidChain(last.seq));
        }
        Ok(())
    }

    fn verify_seal_head(&self, id: &CaseId, last: &SignedEntry) -> Result<(), AppError> {
        let seal = self.repo.case_seal(id)?.ok_or(AppError::InvalidChain(0))?;
        if seal.seq != last.seq
            || seal.hash != last.hash
            || seal.public_key != last.public_key
            || (!seal.analyst_key_fingerprint.is_empty()
                && seal.analyst_key_fingerprint != hex(&sha256(&last.public_key)))
            || last.kind != irmind_domain::AuditEventKind::CaseSealed
            || last.actor != Actor::Analyst
        {
            return Err(AppError::InvalidChain(last.seq));
        }
        self.verifier
            .verify(
                &seal.public_key,
                &seal_challenge(id, seal.seq, &seal.hash, &last.payload),
                &seal.sig,
            )
            .map_err(|_| AppError::InvalidChain(last.seq))
    }

    pub(crate) fn verify_unlocked(&self, id: &CaseId) -> Result<usize, AppError> {
        self.verify_unlocked_cancelable(id, &CancellationToken::new())
    }

    pub(crate) fn verify_unlocked_cancelable(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<usize, AppError> {
        if let Some(verified) = self.verify_bounded_case_unlocked(id, false, false, cancel)? {
            return Ok(verified.count);
        }
        Ok(self.verified_case_unlocked(id, cancel)?.entries.len())
    }

    pub(crate) fn verify_bounded_case_unlocked(
        &self,
        id: &CaseId,
        with_history: bool,
        prepare_seal: bool,
        cancel: &CancellationToken,
    ) -> Result<Option<super::VerifiedWorkspace>, AppError> {
        self.clear_verified_checkpoint(id)?;
        let case = self.repo.get_case(id)?;
        let verified = self.verify_workspace_batched(case, with_history, prepare_seal, cancel)?;
        if let Some(verified) = &verified {
            self.remember_verified_checkpoint(id, Some(&verified.head))?;
        }
        Ok(verified)
    }

    pub(crate) fn verify_indexed_read_prefix(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<IndexedReadPrefix, AppError> {
        let case = self.repo.get_case(id)?;
        let entries = self.checked_case_entries(id, cancel)?;
        verify_case_metadata(&case.title, case.severity, &case.scope, &entries)?;
        let last = entries.last().ok_or(AppError::InvalidChain(0))?;
        self.audit_log.check_existing_head(id, last.into())?;
        if case.sealed {
            self.verify_seal_head(id, last)?;
        }
        let mut operation_head = None;
        self.visit_verified_operations(id, cancel, |entry| {
            operation_head = Some((entry.seq, entry.hash));
        })?;
        Ok((entries, operation_head))
    }

    fn checked_case_entries(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<Vec<SignedEntry>, AppError> {
        let entries = self.audit_log.entries(id)?;
        if let Some(old) = self.previous_verified_head(id)? {
            let index = usize::try_from(old.seq.saturating_sub(1))
                .map_err(|_| AppError::InvalidChain(old.seq))?;
            if entries
                .get(index)
                .is_none_or(|entry| entry.seq != old.seq || entry.hash != old.hash)
            {
                return Err(AppError::InvalidChain(old.seq));
            }
        }
        crate::check_case_prefix_entries(
            &entries,
            self.repo.custody_worker_limit(),
            cancel,
            |index, previous, entry| {
                self.verify_chain_entry(id, index, previous, entry)
                    .map(|_| ())
            },
        )?;
        Ok(entries)
    }

    pub(crate) fn verified_case_unlocked(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<VerifiedCase, AppError> {
        self.verified_case_with_aggregates(id, cancel, AggregateVerification::Recalculate)
    }

    pub(crate) fn verified_open_case_unlocked(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<VerifiedCase, AppError> {
        self.verified_case_with_aggregates(id, cancel, AggregateVerification::AuthenticatedContent)
    }

    pub(crate) fn verify_investigation_unlocked(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if self
            .verify_bounded_case_unlocked(id, false, false, cancel)?
            .is_none()
        {
            self.verified_open_case_unlocked(id, cancel)?;
        }
        Ok(())
    }

    fn verified_case_with_aggregates(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
        aggregate_verification: AggregateVerification,
    ) -> Result<VerifiedCase, AppError> {
        self.clear_verified_checkpoint(id)?;
        let case = self.repo.get_case(id)?;
        let entries = self.checked_case_entries(id, cancel)?;
        crate::mcp::McpJournal::verify_local(&entries, self, cancel)?;
        crate::hooks::HookJournal::verify_local(&entries, self, cancel)?;
        crate::ingest_outcome::FileOutcomeReview::read(&entries)?;
        crate::v10_proofs::verify_sigma_case_admission_pairs(&entries)?;
        if entries
            .iter()
            .any(|entry| entry.kind == crate::AuditEventKind::SigmaRunV2)
        {
            let store = self
                .large_case_store
                .as_ref()
                .ok_or(AppError::InvalidChain(0))?;
            store.verify_sigma_executions(
                id,
                &entries,
                &self.verifier.trusted_public_key(&Actor::Analyst)?,
                cancel,
            )?;
        }
        let budget = crate::engine::verified_case_budget(
            &case.title,
            case.severity,
            &case.scope,
            &entries,
            &self.policy,
        )?;
        self.verify_source_query_journal(&entries, cancel, true)?;
        self.verify_mapping_events(entries.iter().map(|e| (e.kind, e.payload.as_str())))?;
        let has_reports = entries
            .iter()
            .any(|entry| entry.kind == crate::AuditEventKind::ReportPublishedV1);
        let checked_skills = self.checked_skill_receipts(&entries, cancel, has_reports)?;
        let evidence_hashes = self.verify_bound_evidence(id, &entries, cancel)?;
        self.verify_seal_metadata(id, &case, &entries, &evidence_hashes)?;
        let approvals = self.pending_requests_unlocked(&case, &entries)?;
        let findings = self.findings_unlocked(id, &entries)?;
        let report_catalog = if has_reports {
            self.verify_report_publications(&case, &entries, &checked_skills, cancel)?
        } else {
            crate::v10_proofs::ReportCheckpointCatalog::default()
        };
        summarize_usage(&entries)?;
        let operations = self.verify_operations_unlocked(id, cancel)?;
        let verified = crate::VerifiedIndexedCase {
            id,
            entries: &entries,
            operation_head: operations.last().map(|entry| (entry.seq, entry.hash)),
        };
        match aggregate_verification {
            AggregateVerification::AuthenticatedContent => {
                self.check_cloudtrail_aggregates(&verified)?;
            }
            AggregateVerification::Recalculate => {
                self.verify_cloudtrail_aggregates(&verified, cancel)?;
            }
        }
        self.remember_verified_checkpoint(id, entries.last())?;
        Ok(VerifiedCase {
            case,
            entries,
            operations,
            evidence_hashes,
            approvals,
            findings,
            budget,
            report_catalog,
        })
    }

    fn verify_bound_evidence(
        &self,
        id: &CaseId,
        entries: &[SignedEntry],
        cancel: &CancellationToken,
    ) -> Result<Vec<String>, AppError> {
        let manifest = crate::large_case::read_manifest_index(entries)?;
        let source_hashes = manifest
            .sources
            .iter()
            .map(|source| source.sha256.as_str())
            .collect::<std::collections::HashSet<_>>();
        let evidence_hashes = self.evidence_store.evidence_hashes(id)?;
        let copied_hashes = evidence_hashes
            .iter()
            .map(String::as_str)
            .collect::<std::collections::HashSet<_>>();
        for entry in entries {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if let Some(hash) = &entry.evidence
                && !copied_hashes.contains(hash.as_str())
                && !source_hashes.contains(hash.as_str())
            {
                return Err(AppError::EvidenceMismatch(hash.clone()));
            }
        }
        for hash in &evidence_hashes {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let bytes = self.evidence_store.get_evidence(id, hash)?;
            if hex(&sha256(&bytes)) != *hash {
                return Err(AppError::EvidenceMismatch(hash.clone()));
            }
        }
        Ok(evidence_hashes)
    }

    pub(crate) fn verify_source_query_journal(
        &self,
        entries: &[SignedEntry],
        cancel: &CancellationToken,
        check_files: bool,
    ) -> Result<(), AppError> {
        if !entries.iter().any(|entry| {
            entry.kind.is_source_query_lifecycle()
                || entry.kind == crate::AuditEventKind::SubagentPlanV2
        }) {
            return Ok(());
        }
        let operations = self.audit_log.global_operations()?;
        self.verify_global_operation_entries(&operations)?;
        let journal = crate::source_queries::SourceQueryJournal::replay(
            entries,
            &operations,
            self.verifier.as_ref(),
            cancel,
        )?;
        journal.verify_source_links(entries)?;
        if check_files && journal.captures().len() > 0 {
            let store = self
                .large_case_store
                .as_deref()
                .ok_or(crate::source_queries::SourceQueryError::Unavailable)?;
            journal.verify_capture_files(store, cancel)?;
        }
        Ok(())
    }
}
