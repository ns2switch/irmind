mod argument_feedback;
pub(crate) mod cloudtrail_aggregate;
mod error;
mod event_query;
mod evtx_fields;
mod evtx_result;
mod execution;
pub(crate) mod listing;
mod local;
pub(crate) mod object_read;
mod original;
mod raw_record_output;
mod remote;
mod result_source;

pub(crate) use error::public_tool_error;
pub use evtx_fields::{EvtxFieldResult, EvtxFields};
pub use evtx_result::{EvtxQueryAnswer, EvtxQueryRow, EvtxQueryStatus};
pub use raw_record_output::split_raw_record_display;
mod structured_json;
pub use structured_json::{StructuredRecord, StructuredRecordError};

use crate::{
    AppError, AuditEventKind, AuthorizedCall, BTreeMap, CancellationToken, Case, CaseId, Decision,
    Engine, PendingApproval, ProposedCall, Provenance, Screened, SourceKind, Tainted, Tool, hex,
    remote_tool_error, sha256,
};

fn invalid_structured_proposal(proposal: &ProposedCall) -> Option<&'static str> {
    use crate::cloudtrail_aggregate::selector;
    let searchable: &[&str] = match proposal.tool {
        Tool::EvidenceSearch | Tool::TextSearch => &["query"],
        Tool::EntityLookup | Tool::EntityTimeline | Tool::Neighbors => &["value"],
        Tool::GraphPath => &["from_value", "to_value"],
        Tool::EvtxQuery => &["channel", "provider", "system_value", "data_value"],
        _ => &[],
    };
    if searchable.iter().any(|key| {
        proposal
            .args
            .get(*key)
            .is_some_and(|value| selector::display_marker(value))
    }) {
        return Some(if proposal.tool == Tool::EvtxQuery {
            "Use an unmasked value in the Windows filter. To obtain it, remove that filter and project its field in a narrower time range. A masked value cannot establish absence."
        } else {
            selector::MASKED_HELP
        });
    }
    match proposal.tool {
        Tool::SourceQuery
            if crate::source_queries::SourceQueryV1::from_proposal(&proposal.args).is_err() =>
        {
            Some("source query arguments must match the bounded structured schema")
        }
        Tool::NetworkSummary
            if irmind_domain::network_summary::NetworkSummaryQuery::parse(&proposal.args)
                .is_err() =>
        {
            Some(
                "Use a network summary view from the schema. Supply both UTC time bounds or neither, and use comma-separated CIDRs for the internal ranges.",
            )
        }
        Tool::CloudTrailAggregate => cloudtrail_aggregate::argument_error(&proposal.args),
        Tool::EventQuery => crate::event_query::EventQuery::parse_with_argument_feedback(&proposal.args)
            .err()
            .map(|reason| {
                if [selector::MASKED_HELP, selector::ARN_MASKED_HELP].contains(&reason)
                    || proposal.args.get("parser").is_some_and(|parser| parser=="parser-json")
                {
                    reason
                } else {
                    concat!(
                        "Event query arguments must match the bounded typed schema. ",
                        "Use the declared common.* or source.* fields. ",
                        "Use the top-level type selector or common.event.type instead of common.event_type. ",
                        "For Linux authentication use parser-linux and source.sshd.user, source.sshd.method or source.sshd.verb.",
                    )
                }
            }),
        _ => None,
    }
}

/// A completed tool result or a policy response to an analyst request.
pub enum AnalystToolOutcome {
    Result(String),
    PolicyNotice(String),
    LocalCloudTrailKey(crate::case_aws_key::AnalystCloudTrailKey),
    ReportPublished {
        text: String,
        snapshot: Box<crate::CaseWorkspaceSnapshot>,
    },
}

impl AnalystToolOutcome {
    pub fn into_text(self) -> String {
        match self {
            Self::LocalCloudTrailKey(_) => "The key is available in the local analyst view.".into(),
            Self::Result(text) | Self::PolicyNotice(text) | Self::ReportPublished { text, .. } => {
                text
            }
        }
    }
}

#[derive(Clone)]
pub(crate) struct ToolFeedback {
    pub(crate) text: String,
    pub(crate) policy_notice: bool,
    pub(crate) outcome: crate::TurnToolOutcome,
    pub(crate) source_query_limit: Option<crate::source_queries::SourceQueryLimitNotice>,
}

impl From<String> for ToolFeedback {
    fn from(text: String) -> Self {
        Self {
            text,
            source_query_limit: None,
            policy_notice: false,
            outcome: crate::TurnToolOutcome::Completed(None),
        }
    }
}
impl From<&str> for ToolFeedback {
    fn from(text: &str) -> Self {
        text.to_owned().into()
    }
}

impl ToolFeedback {
    pub(crate) fn policy_notice(text: String, reason: &'static str) -> Self {
        Self {
            policy_notice: true,
            outcome: crate::TurnToolOutcome::NotExecuted(reason),
            ..text.into()
        }
    }
}

impl Engine<'_> {
    pub fn request_tool_as_analyst(
        &self,
        id: &CaseId,
        proposal: ProposedCall,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        crate::run_async(self.request_tool_as_analyst_cancelable(id, proposal, cancel))
            .map_err(public_tool_error)
    }

    pub fn request_tool_as_analyst_outcome(
        &self,
        id: &CaseId,
        proposal: ProposedCall,
        cancel: &CancellationToken,
    ) -> Result<AnalystToolOutcome, AppError> {
        crate::run_async(self.request_tool_as_analyst_outcome_cancelable(id, proposal, cancel))
            .map_err(public_tool_error)
    }

    pub async fn request_tool_as_analyst_cancelable(
        &self,
        id: &CaseId,
        proposal: ProposedCall,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        self.request_tool_as_analyst_outcome_cancelable(id, proposal, cancel)
            .await
            .map(AnalystToolOutcome::into_text)
            .map_err(public_tool_error)
    }

    async fn request_tool_as_analyst_outcome_cancelable(
        &self,
        id: &CaseId,
        proposal: ProposedCall,
        cancel: &CancellationToken,
    ) -> Result<AnalystToolOutcome, AppError> {
        if self.mode != irmind_domain::ExecutionMode::Attended
            || self.signer.actor() != irmind_domain::Actor::Analyst
        {
            return Err(AppError::Policy(
                "manual tool request requires an attended analyst".into(),
            ));
        }
        let id_owned = id.clone();
        let case_lock = self
            .blocking_local(move |local| local.repo.lock_case(&id_owned))
            .await?;
        let id_owned = id.clone();
        let local_cancel = cancel.clone();
        let case = self
            .blocking_local(move |local| {
                local.verify_unlocked_cancelable(&id_owned, &local_cancel)?;
                local.repo.get_case(&id_owned)
            })
            .await?;
        if case.sealed {
            return Err(AppError::Sealed);
        }
        let _case_lock = if proposal.tool == Tool::SourceQuery {
            drop(case_lock);
            None
        } else {
            Some(case_lock)
        };
        self.execute_proposal_from_origin(&case, proposal, crate::AuditOrigin::Analyst, cancel)
            .await
            .map(|feedback| {
                if feedback.policy_notice {
                    return AnalystToolOutcome::PolicyNotice(feedback.text);
                }
                let result = if let Some(notice) = feedback.source_query_limit {
                    format!("{}\n{}", notice.message(), feedback.text)
                } else {
                    feedback.text
                };
                AnalystToolOutcome::Result(result)
            })
    }

    pub(crate) async fn execute_proposal(
        &self,
        case: &Case,
        proposal: ProposedCall,
        cancel: &CancellationToken,
    ) -> Result<ToolFeedback, AppError> {
        self.execute_proposal_from_origin(case, proposal, crate::AuditOrigin::Model, cancel)
            .await
            .map_err(public_tool_error)
    }

    async fn execute_proposal_from_origin(
        &self,
        case: &Case,
        proposal: ProposedCall,
        origin: crate::AuditOrigin,
        cancel: &CancellationToken,
    ) -> Result<ToolFeedback, AppError> {
        let id = &case.id;
        let tool = proposal.tool.as_str();
        let (decision, quota_reached, argument_feedback) = self
            .evaluate_proposal_with_quota(case, proposal, origin)
            .await?;
        if cancel.is_cancelled() {
            self.audit_local(
                id,
                crate::AuditOrigin::System,
                AuditEventKind::Cancelled,
                tool,
                None,
            )
            .await?;
            return Err(AppError::Cancelled);
        }
        match decision {
            Decision::Deny(reason) => {
                self.proposal_denial(id, reason, quota_reached, argument_feedback)
                    .await
            }
            Decision::NeedsApproval(pending) => {
                if let Some(reason) = self.pending_unavailable_reason(&pending) {
                    self.audit_local(
                        id,
                        crate::AuditOrigin::Policy,
                        AuditEventKind::Denied,
                        reason,
                        None,
                    )
                    .await?;
                    return Ok(ToolFeedback::policy_notice(
                        format!("denied: {reason}"),
                        "denied by policy",
                    ));
                }
                let id_owned = id.clone();
                let mode = self.mode;
                let challenge_id = self
                    .blocking_local(move |local| local.audit_pending(&id_owned, &pending, mode))
                    .await?;
                Ok(ToolFeedback {
                    outcome: crate::TurnToolOutcome::ApprovalRequired(challenge_id.clone()),
                    ..ToolFeedback::policy_notice(
                        format!("approval pending: {challenge_id}; request was not executed"),
                        "analyst approval required",
                    )
                })
            }
            Decision::Allow(call) => {
                self.execute_allowed_proposal(id, &call, origin, cancel)
                    .await
            }
        }
    }

    async fn execute_allowed_proposal(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        origin: crate::AuditOrigin,
        cancel: &CancellationToken,
    ) -> Result<ToolFeedback, AppError> {
        if let Some(reason) = self.unavailable_reason(call) {
            self.audit_local(
                id,
                crate::AuditOrigin::Policy,
                AuditEventKind::Denied,
                reason,
                None,
            )
            .await?;
            return Ok(ToolFeedback::policy_notice(
                format!("denied: {reason}"),
                "denied by policy",
            ));
        }
        let (screened, hash) = match self.execute_authorized(id, call, false, cancel).await {
            Err(AppError::Mcp(error)) if error.is_admission_denial() => {
                let reason = error.to_string();
                self.audit_local(
                    id,
                    crate::AuditOrigin::Policy,
                    AuditEventKind::Denied,
                    &reason,
                    None,
                )
                .await?;
                return Ok(ToolFeedback::policy_notice(
                    format!("denied: {reason}"),
                    "denied by policy",
                ));
            }
            Err(error) if origin == crate::AuditOrigin::Model => {
                // Leave feedback for already recoverable failures unchanged.
                if let Some(message) = local::recoverable_tool_failure(&error) {
                    return Ok(ToolFeedback {
                        outcome: crate::TurnToolOutcome::Failed(message),
                        ..format!("Tool error: {message}").into()
                    });
                }
                let Some(reason) = error::model_policy_refusal(&error) else {
                    return Err(error);
                };
                let notice = format!("{} denied: {reason}.", call.tool().as_str());
                self.audit_local(
                    id,
                    crate::AuditOrigin::Policy,
                    AuditEventKind::Denied,
                    &notice,
                    None,
                )
                .await?;
                return Ok(ToolFeedback::policy_notice(notice, reason));
            }
            other => other?,
        };
        let outcome = if hash.is_empty() && call.tool() == &Tool::SourceQuery {
            crate::TurnToolOutcome::NotExecuted("analyst approval required")
        } else {
            crate::TurnToolOutcome::Completed((!hash.is_empty()).then(|| hash.clone()))
        };
        let source_query_limit = self
            .query_limit_for_tool_result(id, call.tool(), hash, cancel)
            .await?;
        Ok(ToolFeedback {
            text: screened,
            policy_notice: false,
            source_query_limit,
            outcome,
        })
    }

    async fn query_limit_for_tool_result(
        &self,
        id: &CaseId,
        tool: &Tool,
        hash: String,
        cancel: &CancellationToken,
    ) -> Result<Option<crate::source_queries::SourceQueryLimitNotice>, AppError> {
        if tool != &Tool::SourceQuery || hash.is_empty() {
            return Ok(None);
        }
        let case = id.clone();
        let cancel = cancel.clone();
        self.blocking_local(move |local| {
            let _lock = local.repo.lock_case(&case)?;
            let entries = local.audit_log.entries(&case)?;
            local.verify_source_query_journal(&entries, &cancel, false)?;
            let notices = crate::source_queries::result_limit_notices(&entries)?;
            Ok(notices
                .into_iter()
                .find(|notice| notice.capture_sha256() == hash))
        })
        .await
    }

    pub(crate) async fn evaluate_proposal(
        &self,
        case: &Case,
        proposal: ProposedCall,
        origin: crate::AuditOrigin,
    ) -> Result<Decision, AppError> {
        self.evaluate_proposal_with_quota(case, proposal, origin)
            .await
            .map(|(decision, _, _)| decision)
    }

    async fn proposal_denial(
        &self,
        id: &CaseId,
        reason: &'static str,
        quota_reached: bool,
        argument_feedback: Option<String>,
    ) -> Result<ToolFeedback, AppError> {
        self.audit_local(
            id,
            crate::AuditOrigin::Policy,
            AuditEventKind::Denied,
            reason,
            None,
        )
        .await?;
        let (text, status) = if quota_reached {
            let owned = id.clone();
            let notice = self
                .blocking_local(move |local| {
                    Ok(local
                        .case_budget_unlocked(&owned)?
                        .notice("case tool call limit"))
                })
                .await?;
            (
                format!("denied: {reason}. {notice}"),
                "tool budget exhausted",
            )
        } else {
            (
                argument_feedback.unwrap_or_else(|| format!("denied: {reason}")),
                "denied by policy",
            )
        };
        Ok(ToolFeedback::policy_notice(text, status))
    }

    async fn evaluate_proposal_with_quota(
        &self,
        case: &Case,
        proposal: ProposedCall,
        origin: crate::AuditOrigin,
    ) -> Result<(Decision, bool, Option<String>), AppError> {
        let proposal_payload = format!("{} {:?}", proposal.tool.as_str(), proposal.args);
        let case_owned = case.clone();
        self.blocking_local(move |local| {
            let id = &case_owned.id;
            let current = local.repo.get_case(id)?;
            if current.sealed {
                return Ok((Decision::Deny("case is sealed"), false, None));
            }
            if let Some(reason) = invalid_structured_proposal(&proposal) {
                return Ok((
                    Decision::Deny(reason),
                    false,
                    if origin == crate::AuditOrigin::Model {
                        argument_feedback::for_proposal(&proposal, Some(reason))
                    } else {
                        None
                    },
                ));
            }
            let policy = local.policy_for_case_unlocked(id)?;
            if proposal.tool == Tool::McpCall && local.mcp_runtime.is_some() {
                local.audit(
                    id,
                    crate::AuditOrigin::Policy,
                    AuditEventKind::PolicyActivated,
                    &local.policy_fingerprint,
                    None,
                )?;
            }
            local.audit(
                id,
                origin,
                irmind_domain::AuditEventKind::Proposal,
                &proposal_payload,
                None,
            )?;
            let completed_calls = local.completed_calls_unlocked(id)?;
            if let Err(denial) = policy.check_tool_admission(&proposal.tool, completed_calls) {
                return Ok((
                    Decision::Deny(denial.reason()),
                    denial == irmind_domain::ToolAdmissionDenial::CaseQuotaReached,
                    None,
                ));
            }
            let for_feedback = (origin == crate::AuditOrigin::Model
                && argument_feedback::supports(&proposal.tool))
            .then(|| proposal.clone());
            let decision = local.decide_admitted_proposal(
                &current,
                proposal,
                origin,
                &policy,
                &proposal_payload,
            )?;
            let feedback = if matches!(decision, Decision::Deny("invalid tool arguments")) {
                for_feedback
                    .as_ref()
                    .and_then(|proposal| argument_feedback::for_proposal(proposal, None))
            } else {
                None
            };
            Ok((decision, false, feedback))
        })
        .await
    }

    fn decide_admitted_proposal(
        &self,
        current: &Case,
        proposal: ProposedCall,
        origin: crate::AuditOrigin,
        policy: &crate::PolicyRules,
        proposal_payload: &str,
    ) -> Result<Decision, AppError> {
        let id = &current.id;
        let next_seq = self
            .audit_log
            .last_entry(id)?
            .map_or(1, |entry| entry.seq + 1);
        let now = self.clock.now()?;
        Ok(if origin == crate::AuditOrigin::Model {
            let tainted = Tainted::from_external(
                proposal,
                Provenance::new(
                    sha256(proposal_payload.as_bytes()),
                    None,
                    SourceKind::ModelProposal,
                ),
            );
            irmind_domain::evaluate_tainted_with_rules(
                current,
                tainted,
                next_seq,
                self.mode,
                self.turn_has_detections(id)?,
                now,
                policy,
            )
        } else {
            irmind_domain::evaluate_with_rules(current, proposal, next_seq, self.mode, now, policy)
        })
    }

    pub(crate) fn unavailable_reason(&self, call: &AuthorizedCall) -> Option<&'static str> {
        if call.tool() == &Tool::McpCall && self.mcp_runtime.is_none() {
            return Some("local MCP runtime unavailable");
        }
        if call.tool() == &Tool::DelegateTask {
            return Some("delegation is available only inside an attended model turn");
        }
        self.source_unavailable_reason(call.tool(), call.arg("source"))
            .or_else(|| {
                (call.tool() == &Tool::ThreatIntelExternal && self.threat_intel.is_none())
                    .then_some("external intelligence module unavailable")
            })
    }

    fn pending_unavailable_reason(&self, pending: &PendingApproval) -> Option<&'static str> {
        if pending.proposal().tool == Tool::SourceQuery {
            return Some("case policy denied source-query preflight");
        }
        self.source_unavailable_reason(
            &pending.proposal().tool,
            pending.proposal().args.get("source").map(String::as_str),
        )
    }

    fn source_unavailable_reason(&self, tool: &Tool, source: Option<&str>) -> Option<&'static str> {
        match tool {
            Tool::SourceQuery
                if !source.is_some_and(|source| {
                    self.source_queries
                        .as_ref()
                        .is_some_and(|ports| ports.available_source(source))
                }) =>
            {
                Some("source queries require a configured source-query module")
            }
            Tool::SiemSearch | Tool::SiemGetAlert if !self.siem_available(source) => {
                Some("SIEM source unavailable")
            }
            Tool::CloudAuditEvents | Tool::CloudIdentity if !self.cloud_available(source) => {
                Some("cloud audit source unavailable")
            }
            Tool::EdrHostInfo | Tool::EdrProcessTree | Tool::EdrDetections
                if !self.edr_available(source, tool) =>
            {
                Some("EDR source unavailable")
            }
            Tool::ThreatIntelInternal if !self.internal_intel_available(source) => {
                Some("internal intelligence source unavailable")
            }
            Tool::ObjectList | Tool::ObjectRead if !self.object_source_available(source) => {
                Some("object source unavailable")
            }
            Tool::ObjectRead
                if self.large_case_store.is_none() || self.streaming_parser.is_none() =>
            {
                Some("large case pipeline unavailable")
            }
            _ => None,
        }
    }

    pub(crate) fn turn_has_detections(&self, id: &CaseId) -> Result<bool, AppError> {
        for entry in self.audit_log.entries(id)?.iter().rev() {
            if entry.kind == irmind_domain::AuditEventKind::InjectionDetected {
                return Ok(true);
            }
            if entry.kind == irmind_domain::AuditEventKind::Prompt {
                break;
            }
        }
        Ok(false)
    }

    pub fn screen_and_audit(
        &self,
        id: &CaseId,
        text: &str,
        source: &str,
        evidence: Option<&str>,
    ) -> Result<Screened, AppError> {
        let screened = self.guard.screen(text)?;
        self.audit_screening(id, source, evidence, &screened)?;
        Ok(screened)
    }

    pub(crate) fn audit_screening(
        &self,
        id: &CaseId,
        source: &str,
        evidence: Option<&str>,
        screened: &Screened,
    ) -> Result<(), AppError> {
        let mut counts = BTreeMap::<&str, usize>::new();
        for rule in &screened.detections {
            *counts.entry(rule).or_default() += 1;
        }
        for (rule, count) in counts {
            self.audit(
                id,
                crate::AuditOrigin::Guard,
                irmind_domain::AuditEventKind::InjectionDetected,
                &format!("source={source};rule={rule};count={count}"),
                evidence,
            )?;
        }
        Ok(())
    }

    pub(crate) fn screen_model_result(
        &self,
        id: &CaseId,
        raw: &[u8],
        source: &str,
        evidence: Option<&str>,
    ) -> Result<String, AppError> {
        self.screen_model_result_with_record_pointer(id, raw, source, evidence, None)
    }

    fn screen_model_result_with_record_pointer(
        &self,
        id: &CaseId,
        raw: &[u8],
        source: &str,
        evidence: Option<&str>,
        pointer: Option<(&str, u64)>,
    ) -> Result<String, AppError> {
        let _tainted = Tainted::from_external(
            raw,
            Provenance::new(sha256(raw), None, SourceKind::ToolResult),
        );
        let Ok(text) = std::str::from_utf8(raw) else {
            self.audit(
                id,
                crate::AuditOrigin::Guard,
                irmind_domain::AuditEventKind::BinaryResultOmitted,
                source,
                evidence,
            )?;
            let message = "[BINARY RESULT OMITTED]";
            return Ok(message[..message.len().min(self.policy.max_model_result_bytes)].into());
        };
        let (prefix, text) = pointer.map_or(("", text), |(hash, index)| {
            split_raw_record_display(text, hash, index)
        });
        let mut preview_end = text.len().min(1_000_000 - prefix.len());
        while !text.is_char_boundary(preview_end) {
            preview_end -= 1;
        }
        let limit = self.policy.max_model_result_bytes;
        let schema = match pointer {
            Some((hash, _))
                if preview_end == text.len()
                    && raw_record_output::complete_structured_candidate(prefix, text) =>
            {
                raw_record_output::verified_record_schema(&self.audit_log.entries(id)?, hash)?
            }
            _ => None,
        };
        let excerpt = if let Some(schema) = schema {
            let scoped = self.guard.case_evidence_guard(id);
            let screened = scoped
                .as_deref()
                .unwrap_or(self.guard.as_ref())
                .screen_evidence_record(text, schema)?;
            let room = limit.saturating_sub(prefix.len());
            if screened.text.len() <= room {
                self.audit_screening(id, source, evidence, &screened)?;
                screened.text
            } else if schema == crate::GuardRecordSchema::CloudTrail {
                self.audit_screening(id, source, evidence, &screened)?;
                crate::event_query::cloudtrail_excerpt(&screened.text, room)
                    .unwrap_or_else(|| "[STRUCTURED_RECORD_LIMIT]".into())
            } else {
                self.screen_and_audit(id, text, source, evidence)?;
                "[STRUCTURED_RECORD_LIMIT]".into()
            }
        } else {
            self.screen_and_audit(id, &text[..preview_end], source, evidence)?
                .text
        };
        let mut visible = format!("{prefix}{excerpt}");
        if preview_end < text.len() || visible.len() > limit {
            let hint = "[TRUNCATED]";
            if limit.saturating_sub(hint.len()) < prefix.len() || limit <= hint.len() {
                if limit >= prefix.len() && !prefix.is_empty() {
                    return Ok(prefix.trim_end().into());
                }
                return Ok(hint[..limit.min(hint.len())].into());
            }
            let mut end = (limit - hint.len()).min(visible.len());
            while !visible.is_char_boundary(end) {
                end -= 1;
            }
            visible.truncate(end);
            visible.push_str(hint);
        }
        Ok(visible)
    }

    pub(crate) fn completed_calls_unlocked(&self, id: &CaseId) -> Result<usize, AppError> {
        let recorded = self
            .audit_log
            .entries(id)?
            .iter()
            .filter(|entry| {
                matches!(
                    entry.kind,
                    AuditEventKind::Allowed | AuditEventKind::ToolDispatch
                )
            })
            .count();
        let held = usize::try_from(self.subagent_holds_unlocked(id)?.calls)
            .map_err(|_| AppError::InvalidChain(0))?;
        recorded.checked_add(held).ok_or(AppError::InvalidChain(0))
    }
}
