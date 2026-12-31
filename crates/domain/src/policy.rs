pub mod cloudtrail_args;

use crate::{
    AuthorizedCall, Case, CaseScope, Decision, DomainError, ExecutionMode, PendingApproval,
    ProposedCall, Tainted,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PolicyContext {
    pub tainted_arguments: bool,
    pub turn_has_detections: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum RiskLevel {
    Read,
    Enrich,
    Contain,
}

pub const MAX_CASE_MODEL_TOKENS: u64 = 10_000_000;

/// Limits enforced in addition to the fixed risk rules. Unknown tools never become allowed.
#[derive(Clone, Debug)]
pub struct PolicyRules {
    pub denied_tools: Vec<Tool>,
    pub scope: Option<CaseScope>,
    pub max_tool_calls_per_case: usize,
    pub max_model_rounds_per_turn: usize,
    pub max_model_result_bytes: usize,
    pub max_model_tokens_per_case: u64,
    pub max_object_read_bytes: u64,
    pub max_object_bytes_per_case: u64,
    pub object_transfer_approval_bytes: u64,
}

impl Default for PolicyRules {
    fn default() -> Self {
        Self {
            denied_tools: Vec::new(),
            scope: None,
            max_tool_calls_per_case: 1_000,
            max_model_rounds_per_turn: 25,
            max_model_result_bytes: 10_000,
            max_model_tokens_per_case: 2_000_000,
            max_object_read_bytes: 1_073_741_824,
            max_object_bytes_per_case: 536_870_912_000,
            object_transfer_approval_bytes: 67_108_864,
        }
    }
}

/// Admission denial for limits configured by the organization or case.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToolAdmissionDenial {
    ToolDenied,
    CaseQuotaReached,
}

impl ToolAdmissionDenial {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::ToolDenied => "tool denied by policy",
            Self::CaseQuotaReached => "case tool call quota reached",
        }
    }
}

impl PolicyRules {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.max_tool_calls_per_case == 0
            || self.max_tool_calls_per_case > 10_000
            || self.max_model_rounds_per_turn == 0
            || self.max_model_rounds_per_turn > 100
            || self.max_model_result_bytes == 0
            || self.max_model_result_bytes > 100_000
            || self.max_model_tokens_per_case == 0
            || self.max_model_tokens_per_case > MAX_CASE_MODEL_TOKENS
            || self.max_object_read_bytes == 0
            || self.max_object_read_bytes > 1_073_741_824
            || self.max_object_bytes_per_case < self.max_object_read_bytes
            || self.max_object_bytes_per_case > 10_995_116_277_760
            || self.object_transfer_approval_bytes == 0
            || self.object_transfer_approval_bytes > self.max_object_read_bytes
        {
            return Err(DomainError::InvalidPolicy);
        }
        if let Some(scope) = &self.scope {
            let CaseScope::Remote { version, .. } = scope else {
                return Err(DomainError::InvalidPolicy);
            };
            if !matches!(*version, 1..=3)
                || scope
                    .to_current_string()
                    .ok()
                    .and_then(|encoded| CaseScope::parse(&encoded).ok())
                    .is_none()
            {
                return Err(DomainError::InvalidPolicy);
            }
        }
        Ok(())
    }

    pub fn permits(&self, tool: &Tool, completed_calls: usize) -> Result<(), &'static str> {
        self.check_tool_admission(tool, completed_calls)
            .map_err(ToolAdmissionDenial::reason)
    }

    pub fn check_tool_admission(
        &self,
        tool: &Tool,
        completed_calls: usize,
    ) -> Result<(), ToolAdmissionDenial> {
        if self.denied_tools.contains(tool) {
            return Err(ToolAdmissionDenial::ToolDenied);
        }
        if completed_calls >= self.max_tool_calls_per_case {
            return Err(ToolAdmissionDenial::CaseQuotaReached);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Tool {
    EvidenceSearch,
    EvidenceRead,
    GraphSummary,
    EntityLookup,
    Neighbors,
    EntityTimeline,
    GraphPath,
    TextSearch,
    RawRecords,
    EvtxQuery,
    EventQuery,
    CloudTrailAggregate,
    NetworkSummary,
    CaseAddFinding,
    SiemSearch,
    SiemGetAlert,
    CloudAuditEvents,
    CloudIdentity,
    EdrHostInfo,
    EdrProcessTree,
    EdrDetections,
    ThreatIntelInternal,
    ThreatIntelExternal,
    ObjectList,
    ObjectRead,
    SourceQuery,
    McpCall,
    SkillRead,
    DelegateTask,
}

mod evtx_query;
pub mod network_summary;
mod scope;
mod siem_query;
mod validation;
pub use evtx_query::{
    EvtxFieldPredicate, EvtxMatch, EvtxProjectionField, EvtxQuery, evtx_argument_errors,
};
pub use scope::event_query_interval;
use scope::{in_scope, scope_gate};
pub use siem_query::{SiemAggregation, SiemField, SiemOperator, SiemQuery};
pub use validation::valid_entity;
use validation::valid_tool_arguments;

impl Tool {
    pub fn parse(name: &str) -> Result<Self, DomainError> {
        match name {
            "evidence_search" => Ok(Self::EvidenceSearch),
            "evidence_read" => Ok(Self::EvidenceRead),
            "graph_summary" => Ok(Self::GraphSummary),
            "entity_lookup" => Ok(Self::EntityLookup),
            "neighbors" => Ok(Self::Neighbors),
            "entity_timeline" => Ok(Self::EntityTimeline),
            "path" | "graph_path" => Ok(Self::GraphPath),
            "text_search" => Ok(Self::TextSearch),
            "raw_records" => Ok(Self::RawRecords),
            "evtx_query" => Ok(Self::EvtxQuery),
            "event_query" => Ok(Self::EventQuery),
            "cloudtrail_aggregate" => Ok(Self::CloudTrailAggregate),
            "network_summary" => Ok(Self::NetworkSummary),
            "case_add_finding" => Ok(Self::CaseAddFinding),
            "siem_search" => Ok(Self::SiemSearch),
            "siem_get_alert" => Ok(Self::SiemGetAlert),
            "cloud_audit_events" => Ok(Self::CloudAuditEvents),
            "cloud_identity" => Ok(Self::CloudIdentity),
            "edr_host_info" => Ok(Self::EdrHostInfo),
            "edr_process_tree" => Ok(Self::EdrProcessTree),
            "edr_detections" => Ok(Self::EdrDetections),
            "ti_lookup_internal" => Ok(Self::ThreatIntelInternal),
            "ti_lookup_external" => Ok(Self::ThreatIntelExternal),
            "object_list" => Ok(Self::ObjectList),
            "object_read" => Ok(Self::ObjectRead),
            "source_query" => Ok(Self::SourceQuery),
            "mcp_call" => Ok(Self::McpCall),
            "skill_read" => Ok(Self::SkillRead),
            "delegate_task" => Ok(Self::DelegateTask),
            _ => Err(DomainError::UnknownTool),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::EvidenceSearch => "evidence_search",
            Self::EvidenceRead => "evidence_read",
            Self::GraphSummary => "graph_summary",
            Self::EntityLookup => "entity_lookup",
            Self::Neighbors => "neighbors",
            Self::EntityTimeline => "entity_timeline",
            Self::GraphPath => "path",
            Self::TextSearch => "text_search",
            Self::RawRecords => "raw_records",
            Self::EvtxQuery => "evtx_query",
            Self::EventQuery => "event_query",
            Self::CloudTrailAggregate => "cloudtrail_aggregate",
            Self::NetworkSummary => "network_summary",
            Self::CaseAddFinding => "case_add_finding",
            Self::SiemSearch => "siem_search",
            Self::SiemGetAlert => "siem_get_alert",
            Self::CloudAuditEvents => "cloud_audit_events",
            Self::CloudIdentity => "cloud_identity",
            Self::EdrHostInfo => "edr_host_info",
            Self::EdrProcessTree => "edr_process_tree",
            Self::EdrDetections => "edr_detections",
            Self::ThreatIntelInternal => "ti_lookup_internal",
            Self::ThreatIntelExternal => "ti_lookup_external",
            Self::ObjectList => "object_list",
            Self::ObjectRead => "object_read",
            Self::SourceQuery => "source_query",
            Self::McpCall => "mcp_call",
            Self::SkillRead => "skill_read",
            Self::DelegateTask => "delegate_task",
        }
    }

    pub fn risk(&self) -> RiskLevel {
        match self {
            Self::ThreatIntelExternal => RiskLevel::Enrich,
            _ => RiskLevel::Read,
        }
    }
}

/// The call token can only be made here. Risk is derived from the tool, never model input.
pub fn evaluate(
    case: &Case,
    proposal: ProposedCall,
    decision_seq: u64,
    mode: ExecutionMode,
    now: u64,
) -> Decision {
    evaluate_with_context(
        case,
        proposal,
        decision_seq,
        mode,
        PolicyContext::default(),
        now,
    )
}

pub fn evaluate_tainted(
    case: &Case,
    proposal: Tainted<ProposedCall>,
    decision_seq: u64,
    mode: ExecutionMode,
    turn_has_detections: bool,
    now: u64,
) -> Decision {
    evaluate_with_context(
        case,
        proposal.value,
        decision_seq,
        mode,
        PolicyContext {
            tainted_arguments: true,
            turn_has_detections,
        },
        now,
    )
}

pub fn evaluate_tainted_with_rules(
    case: &Case,
    proposal: Tainted<ProposedCall>,
    decision_seq: u64,
    mode: ExecutionMode,
    turn_has_detections: bool,
    now: u64,
    rules: &PolicyRules,
) -> Decision {
    if rules
        .scope
        .as_ref()
        .is_some_and(|scope| !in_scope(scope, &proposal.value))
    {
        return Decision::Deny("outside organization policy scope");
    }
    let transfer = transfer_gate(&proposal.value, rules);
    if let Gate::Deny(reason) = transfer {
        return Decision::Deny(reason);
    }
    let proposal_value = proposal.value.clone();
    let decision = evaluate_tainted(case, proposal, decision_seq, mode, turn_has_detections, now);
    apply_transfer_approval(case, proposal_value, decision_seq, now, transfer, decision)
}

pub fn evaluate_with_rules(
    case: &Case,
    proposal: ProposedCall,
    decision_seq: u64,
    mode: ExecutionMode,
    now: u64,
    rules: &PolicyRules,
) -> Decision {
    if rules
        .scope
        .as_ref()
        .is_some_and(|scope| !in_scope(scope, &proposal))
    {
        return Decision::Deny("outside organization policy scope");
    }
    let transfer = transfer_gate(&proposal, rules);
    if let Gate::Deny(reason) = transfer {
        return Decision::Deny(reason);
    }
    let proposal_value = proposal.clone();
    let decision = evaluate(case, proposal, decision_seq, mode, now);
    apply_transfer_approval(case, proposal_value, decision_seq, now, transfer, decision)
}

fn transfer_gate(proposal: &ProposedCall, rules: &PolicyRules) -> Gate {
    if proposal.tool != Tool::ObjectRead {
        return Gate::Continue;
    }
    let Some(bytes) = proposal
        .args
        .get("max_bytes")
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return Gate::Deny("invalid object transfer size");
    };
    if bytes > rules.max_object_read_bytes {
        Gate::Deny("object exceeds policy read limit")
    } else if bytes > rules.object_transfer_approval_bytes
        || proposal
            .args
            .get("copy_original")
            .is_some_and(|value| value == "true")
    {
        Gate::Approval
    } else {
        Gate::Continue
    }
}

fn apply_transfer_approval(
    case: &Case,
    proposal: ProposedCall,
    decision_seq: u64,
    now: u64,
    transfer: Gate,
    decision: Decision,
) -> Decision {
    if matches!(transfer, Gate::Approval) && matches!(decision, Decision::Allow(_)) {
        Decision::NeedsApproval(PendingApproval::new(
            case.id.clone(),
            proposal,
            decision_seq,
            now,
        ))
    } else {
        decision
    }
}

pub fn evaluate_with_context(
    case: &Case,
    proposal: ProposedCall,
    decision_seq: u64,
    mode: ExecutionMode,
    context: PolicyContext,
    now: u64,
) -> Decision {
    if case.sealed {
        return Decision::Deny("case is sealed");
    }
    if !valid_tool_arguments(&proposal) {
        return Decision::Deny("invalid tool arguments");
    }
    for gate in [
        scope_gate(case, &proposal),
        risk_gate(&proposal, mode, context),
    ] {
        match gate {
            Gate::Continue => {}
            Gate::Deny(reason) => return Decision::Deny(reason),
            Gate::Approval => {
                return Decision::NeedsApproval(PendingApproval::new(
                    case.id.clone(),
                    proposal,
                    decision_seq,
                    now,
                ));
            }
        }
    }
    Decision::Allow(AuthorizedCall {
        case_id: case.id.clone(),
        proposal,
        decision_seq,
    })
}

#[derive(Clone, Copy)]
pub(super) enum Gate {
    Continue,
    Deny(&'static str),
    Approval,
}

fn risk_gate(proposal: &ProposedCall, mode: ExecutionMode, context: PolicyContext) -> Gate {
    match proposal.tool.risk() {
        RiskLevel::Contain => Gate::Deny("containment outside MVP"),
        RiskLevel::Enrich
            if context.tainted_arguments
                || context.turn_has_detections
                || mode == ExecutionMode::Unattended =>
        {
            Gate::Approval
        }
        RiskLevel::Enrich => Gate::Approval,
        RiskLevel::Read => Gate::Continue,
    }
}
