use super::{CASE_CREATION_VERSION, CaseCreatedEvent, ScopeChangedEvent};
use crate::{
    Actor, AppError, Arc, Case, CaseId, CaseMutation, CaseScope, Clock, Engine, EnginePorts,
    ExecutionMode, ModelPricing, PolicyRules, Severity, startup_check,
};

/// Coherent UI projection of the case authenticated at session opening.
pub struct CaseWorkspaceSnapshot {
    pub case: Case,
    pub approvals: Vec<crate::ApprovalRequest>,
    pub findings: Vec<crate::Finding>,
    pub hashes: Vec<String>,
    /// Verified presentation entries. Bulk mapping records are loaded by
    /// the purpose-specific custody readers rather than retained in the UI.
    pub audit: Vec<crate::SignedEntry>,
    /// When present, apply these entries only to a presentation at this head.
    pub audit_base: Option<[u8; 32]>,
    pub operations: Vec<crate::SignedOperation>,
    pub has_cloudtrail: bool,
}

impl From<crate::custody::VerifiedCase> for CaseWorkspaceSnapshot {
    fn from(verified: crate::custody::VerifiedCase) -> Self {
        Self {
            case: verified.case,
            approvals: verified.approvals,
            findings: verified.findings,
            hashes: verified.evidence_hashes,
            has_cloudtrail: Engine::case_has_cloudtrail(&verified.entries),
            audit: verified.entries,
            audit_base: None,
            operations: verified.operations,
        }
    }
}

impl<'a> Engine<'a> {
    pub fn source_query_allocation(
        &self,
        id: &CaseId,
    ) -> Result<(u64, crate::source_queries::SourceQueryAllocationV1), AppError> {
        let _lock = self.repo.lock_case(id)?;
        self.verify_unlocked(id)?;
        let entries = self.audit_log.entries(id)?;
        let first = entries.first().ok_or(AppError::InvalidChain(0))?;
        let initial = super::current_case_creation(first)?.source_queries;
        let mut replay = crate::source_queries::BudgetReplay::new(first, initial);
        for entry in entries.iter().skip(1) {
            replay.accept(entry)?;
        }
        Ok(replay.current())
    }

    pub fn open_case_verified(
        &self,
        id: &CaseId,
        cancel: &crate::CancellationToken,
    ) -> Result<Case, AppError> {
        let _case_lock = self.repo.lock_case(id)?;
        if let Some(snapshot) = self.try_open_case_batched(id, cancel, false)? {
            return Ok(snapshot.case);
        }
        Ok(self.open_case_unlocked(id, cancel)?.case)
    }

    pub fn open_case_workspace(
        &self,
        id: &CaseId,
        cancel: &crate::CancellationToken,
    ) -> Result<CaseWorkspaceSnapshot, AppError> {
        let _case_lock = self.repo.lock_case(id)?;
        if let Some(snapshot) = self.try_open_case_batched(id, cancel, true)? {
            return Ok(snapshot);
        }
        let snapshot = self.open_case_unlocked(id, cancel)?;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        Ok(snapshot.into())
    }

    /// Refresh the authenticated view without repeating session-open side effects.
    pub fn refresh_case_workspace(
        &self,
        id: &CaseId,
        cancel: &crate::CancellationToken,
    ) -> Result<CaseWorkspaceSnapshot, AppError> {
        let _lock = self.repo.lock_case(id)?;
        if let Some(verified) = self.verify_bounded_case_unlocked(id, true, false, cancel)? {
            return Ok(verified.snapshot);
        }
        Ok(self.verified_open_case_unlocked(id, cancel)?.into())
    }

    fn try_open_case_batched(
        &self,
        id: &CaseId,
        cancel: &crate::CancellationToken,
        with_history: bool,
    ) -> Result<Option<CaseWorkspaceSnapshot>, AppError> {
        self.clear_verified_checkpoint(id)?;
        let case = self.repo.get_case(id)?;
        if !case.sealed && !self.source_scopes.is_empty() {
            return Ok(None);
        }
        let Some(verified) = self.verify_workspace_batched(case, with_history, false, cancel)?
        else {
            return Ok(None);
        };
        self.remember_verified_checkpoint(id, Some(&verified.head))?;
        self.finish_case_open(&verified.snapshot.case, cancel)?;
        if self.audit_log.last_entry(id)?.map(|entry| entry.hash) != Some(verified.head.hash) {
            return Ok(None);
        }
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        Ok(Some(verified.snapshot))
    }

    fn open_case_unlocked(
        &self,
        id: &CaseId,
        cancel: &crate::CancellationToken,
    ) -> Result<crate::custody::VerifiedCase, AppError> {
        let mut snapshot = self.verified_open_case_unlocked(id, cancel)?;
        self.finish_case_open(&snapshot.case, cancel)?;
        if self.audit_log.last_entry(id)?.map(|entry| entry.hash)
            != snapshot.entries.last().map(|entry| entry.hash)
        {
            snapshot = self.verified_open_case_unlocked(id, cancel)?;
        }
        Ok(snapshot)
    }

    fn finish_case_open(
        &self,
        case: &Case,
        cancel: &crate::CancellationToken,
    ) -> Result<(), AppError> {
        let id = &case.id;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if !case.sealed
            && let Some(store) = &self.large_case_store
        {
            let removed = store.clean_orphan_spools(id)?;
            if removed != 0 {
                tracing::warn!(target: "irmind::operations", removed, "removed unreferenced files from interrupted case operations");
                let mut counts = self
                    .orphan_cleanup
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let count = counts.entry(id.clone()).or_default();
                *count = count.saturating_add(removed);
            }
        }
        self.select_original_case(id)?;
        self.record_source_scopes_unlocked(case)?;
        Ok(())
    }

    /// Local custody notice about the latest verified head.
    pub fn case_head_notice(&self, id: &CaseId) -> Option<&'static str> {
        self.case_head_notices
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id)
    }

    pub(crate) fn record_case_head_notice(
        &self,
        id: &CaseId,
        observation: crate::case_head::CaseHeadObservation,
    ) {
        use crate::case_head::CaseHeadObservation::{Current, First, Recovered, Unavailable};
        let message = match observation {
            Current => return,
            First => {
                "First local observation of this verified case head. This witness cannot detect truncation that occurred before this observation."
            }
            Recovered => {
                "The verified case head matches the interrupted write. The local witness has been restored."
            }
            Unavailable => {
                "Local case head witness unavailable. Chain and seal verification still apply. Restore keystore access before writing."
            }
        };
        self.case_head_notices
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), message);
    }

    /// Local diagnostic for this session, never part of the signed case.
    pub fn orphan_cleanup_notice(&self, id: &CaseId) -> Option<String> {
        self.orphan_cleanup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .map(|count| {
                format!("Removed {count} unreferenced case files left by interrupted operations.")
            })
    }

    pub fn new(
        ports: EnginePorts,
        mode: ExecutionMode,
        clock: Arc<dyn Clock>,
    ) -> Result<Engine<'a>, AppError> {
        startup_check(ports.guard.as_ref())?;
        if matches!(ports.signer.actor(), Actor::Agent(_)) && mode == ExecutionMode::Attended {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyAgentCannotRunInAttendedMode,
            ));
        }
        let engine = Engine {
            case_lifecycle: None,
            repo: ports.repo,
            evidence_store: ports.evidence_store,
            graph: ports.graph,
            source_evidence_reader: ports.source_evidence_reader,
            subagents: ports.subagents,
            source_queries: ports.source_queries,
            mcp_runtime: None,
            hook_runtime: None,
            subagent_runtime: Arc::default(),
            audit_log: ports.audit_log,
            signer: ports.signer,
            verifier: ports.verifier,
            guard: ports.guard,
            clock,
            mode,
            policy: PolicyRules {
                max_model_tokens_per_case: irmind_domain::MAX_CASE_MODEL_TOKENS,
                ..PolicyRules::default()
            },
            case_budget_defaults: None,
            policy_fingerprint: "builtin-v3".into(),
            module_fingerprint: "none".into(),
            source_scopes: crate::BTreeMap::new(),
            skills: None,
            forensic_methods_enabled: true,
            threat_intel: None,
            siems: Vec::new(),
            result_decoders: crate::BTreeMap::new(),
            cloud_audits: Vec::new(),
            edrs: Vec::new(),
            internal_intel: Vec::new(),
            object_sources: Vec::new(),
            large_case_store: None,
            streaming_parser: None,
            parser_catalog: None,
            pricing: None,
            verified_cases: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            case_head_notices: Arc::default(),
            object_progress: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            orphan_cleanup: Arc::default(),
        };
        engine.verify_global_operations()?;
        Ok(engine)
    }

    #[must_use]
    pub fn with_pricing(mut self, pricing: ModelPricing) -> Self {
        self.pricing = Some(pricing);
        self
    }

    pub fn with_policy(
        mut self,
        policy: PolicyRules,
        fingerprint: String,
    ) -> Result<Self, AppError> {
        policy
            .validate()
            .map_err(|_| AppError::Fixed(crate::FixedAppError::PolicyInvalidPolicyLimits))?;
        if fingerprint.len() != 64 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyInvalidPolicyFingerprint,
            ));
        }
        self.policy = policy;
        self.policy_fingerprint = fingerprint;
        Ok(self)
    }

    pub fn with_module_fingerprint(mut self, fingerprint: String) -> Result<Self, AppError> {
        if fingerprint.len() != 64 || !fingerprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyInvalidModuleFingerprint,
            ));
        }
        self.module_fingerprint = fingerprint;
        Ok(self)
    }

    pub fn create_case(&self, title: &str, scope: &str) -> Result<Case, AppError> {
        self.create_case_with_severity(title, Severity::Medium, scope)
    }

    pub fn create_case_with_severity(
        &self,
        title: &str,
        severity: Severity,
        scope: &str,
    ) -> Result<Case, AppError> {
        self.create_case_with_version(title, severity, scope, CASE_CREATION_VERSION, None)
    }

    /// Create a case whose signed root authorizes offline packet summaries.
    pub fn create_capture_case(
        &self,
        title: &str,
        severity: Severity,
        scope: &str,
    ) -> Result<Case, AppError> {
        self.create_case_with_version(
            title,
            severity,
            scope,
            crate::case_format::CAPTURE_CASE_VERSION,
            None,
        )
    }

    /// Allocate the chosen model tokens in the signed root before acquisition.
    pub fn create_case_with_model_budget(
        &self,
        title: &str,
        severity: Severity,
        scope: &str,
        capture: bool,
        model_tokens: u64,
    ) -> Result<Case, AppError> {
        let version = if capture {
            crate::case_format::CAPTURE_CASE_VERSION
        } else {
            CASE_CREATION_VERSION
        };
        self.create_case_with_version(title, severity, scope, version, Some(model_tokens))
    }

    /// Advice for a planned PCAP import.
    pub fn packet_import_notice(&self, id: &CaseId) -> Result<Option<&'static str>, AppError> {
        let entries = self.audit_log.entries(id)?;
        let root = entries.first().ok_or(AppError::InvalidChain(0))?;
        let version = crate::case_format::case_root_version(root)?;
        if crate::case_format::permits_packet_totals(version) {
            return Ok(None);
        }
        let case = self.repo.get_case(id)?;
        let scope = CaseScope::parse(&case.scope)
            .map_err(|_| AppError::Fixed(crate::FixedAppError::PolicyInvalidStructuredScope))?;
        Ok(Some(if scope == CaseScope::LocalOnly {
            r#"This case does not save capture totals. Network summaries can be partial for large captures. This case cannot be converted. Create a capture case with `irmind case new --capture "Network capture" --scope "local only"` and import the capture there."#
        } else {
            r#"This case has remote scope and cannot save capture totals. Network summaries can be partial for large captures. This case cannot be converted. Create a separate local capture case with `irmind case new --capture "Network capture" --scope "local only"` and import the capture there."#
        }))
    }

    fn create_case_with_version(
        &self,
        title: &str,
        severity: Severity,
        scope: &str,
        version: u8,
        model_tokens: Option<u64>,
    ) -> Result<Case, AppError> {
        self.require_attended_analyst("create case")?;
        if title.trim().is_empty()
            || title.len() > 200
            || scope.trim().is_empty()
            || scope.len() > 1000
        {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyTitleOrScopeIsInvalid,
            ));
        }
        let parsed_scope = CaseScope::parse(scope)
            .map_err(|_| AppError::Fixed(crate::FixedAppError::PolicyInvalidStructuredScope))?;
        if version == crate::case_format::CAPTURE_CASE_VERSION
            && parsed_scope != CaseScope::LocalOnly
        {
            return Err(AppError::Policy(
                "Packet capture cases require local-only scope.".into(),
            ));
        }
        self.validate_policy_ceiling(&parsed_scope)?;
        let budget = self.case_creation_budget(model_tokens)?;
        let id = CaseId::parse(&uuid::Uuid::new_v4().to_string())
            .map_err(|_| AppError::InvalidCaseId)?;
        let _case_lock = self.repo.lock_case(&id)?;
        let case = Case {
            id,
            title: title.to_owned(),
            severity,
            scope: scope.to_owned(),
            sealed: false,
        };
        let entry = self.signed_entry(
            &case.id,
            crate::AuditOrigin::System,
            irmind_domain::AuditEventKind::CaseCreated,
            &serde_json::to_string(&CaseCreatedEvent {
                version,
                title: title.to_owned(),
                severity: Some(severity.as_str().to_owned()),
                scope: scope.to_owned(),
                budget,
                source_queries: crate::source_queries::SourceQueryAllocationV1::default(),
            })
            .map_err(|error| AppError::Storage(error.to_string()))?,
            None,
        )?;
        self.audit_log
            .transact(&entry, CaseMutation::Create(case.clone()))?;
        if self.guard.provision_new_case(&case.id).is_err() {
            tracing::warn!("case email key unavailable; evidence uses opaque email masking");
        }
        self.select_original_case(&case.id)?;
        Ok(case)
    }

    pub fn change_scope(&self, id: &CaseId, new_scope: &str) -> Result<(), AppError> {
        self.require_attended_analyst("change case scope")?;
        if new_scope.trim().is_empty() || new_scope.len() > 1000 {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyInvalidCaseScope,
            ));
        }
        let parsed_scope = CaseScope::parse(new_scope)
            .map_err(|_| AppError::Fixed(crate::FixedAppError::PolicyInvalidCaseScope))?;
        self.validate_policy_ceiling(&parsed_scope)?;
        let _case_lock = self.repo.lock_case(id)?;
        self.verify_unlocked(id)?;
        let case = self.repo.get_case(id)?;
        if case.sealed {
            return Err(AppError::Sealed);
        }
        if case.scope == new_scope {
            return Ok(());
        }
        let payload = serde_json::to_string(&ScopeChangedEvent {
            version: 1,
            previous_scope: case.scope,
            new_scope: new_scope.to_owned(),
        })
        .map_err(|error| AppError::Storage(error.to_string()))?;
        let entry = self.signed_entry(
            id,
            crate::AuditOrigin::Analyst,
            irmind_domain::AuditEventKind::CaseScopeChanged,
            &payload,
            None,
        )?;
        self.audit_log.transact(
            &entry,
            CaseMutation::Scope {
                id: id.clone(),
                new_scope: new_scope.to_owned(),
            },
        )?;
        self.record_source_scopes_unlocked(&self.repo.get_case(id)?)
    }

    pub fn case_scope_exceeds_policy(&self, case: &Case) -> Result<bool, AppError> {
        let Some(ceiling) = &self.policy.scope else {
            return Ok(false);
        };
        let scope = CaseScope::parse(&case.scope)
            .map_err(|_| AppError::Fixed(crate::FixedAppError::PolicyInvalidCaseScope))?;
        Ok(!scope.is_within(ceiling))
    }

    /// Validates a proposed scope before the analyst submits the new-case form.
    pub fn validate_case_scope(&self, scope: &str) -> Result<(), AppError> {
        let parsed = CaseScope::parse(scope)
            .map_err(|_| AppError::Fixed(crate::FixedAppError::PolicyInvalidStructuredScope))?;
        self.validate_policy_ceiling(&parsed)
    }

    fn validate_policy_ceiling(&self, scope: &CaseScope) -> Result<(), AppError> {
        if self
            .policy
            .scope
            .as_ref()
            .is_some_and(|ceiling| !scope.is_within(ceiling))
        {
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyScopeExceedsOrganizationCeiling,
            ));
        }
        Ok(())
    }
}

impl Engine<'_> {
    fn select_original_case(&self, id: &CaseId) -> Result<(), AppError> {
        if let Some(reader) = &self.source_evidence_reader {
            reader.authorize_local_root(id, std::path::Path::new(""), &[])?;
        }
        Ok(())
    }
}
