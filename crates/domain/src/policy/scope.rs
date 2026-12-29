use super::Gate;
use crate::{Case, CaseScope, GraphQueryFilter, ProposedCall, Tool};

const SCOPED_TOOLS: &[Tool] = &[
    Tool::SiemSearch,
    Tool::SiemGetAlert,
    Tool::CloudAuditEvents,
    Tool::ThreatIntelInternal,
    Tool::CloudIdentity,
    Tool::EdrHostInfo,
    Tool::EdrProcessTree,
    Tool::EdrDetections,
    Tool::ObjectList,
    Tool::ObjectRead,
    Tool::SourceQuery,
];

fn is_scoped(tool: &Tool) -> bool {
    SCOPED_TOOLS.contains(tool)
}

fn is_filtered_graph(tool: &Tool) -> bool {
    matches!(
        tool,
        Tool::EntityLookup
            | Tool::Neighbors
            | Tool::EntityTimeline
            | Tool::GraphPath
            | Tool::TextSearch
    )
}

pub(super) fn scope_gate(case: &Case, proposal: &ProposedCall) -> Gate {
    if proposal.tool == Tool::CloudTrailAggregate
        && !matches!(CaseScope::parse(&case.scope), Ok(CaseScope::LocalOnly))
    {
        return Gate::Deny("CloudTrail aggregate requires local case scope");
    }
    if proposal.tool == Tool::NetworkSummary
        && !matches!(CaseScope::parse(&case.scope), Ok(CaseScope::LocalOnly))
    {
        return Gate::Deny("Network summary requires local case scope");
    }
    if is_filtered_graph(&proposal.tool)
        || matches!(proposal.tool, Tool::EvtxQuery | Tool::EventQuery)
    {
        let Ok(scope) = CaseScope::parse(&case.scope) else {
            return Gate::Deny("invalid case scope");
        };
        return if in_scope(&scope, proposal) {
            Gate::Continue
        } else {
            Gate::Deny("graph filter outside case scope")
        };
    }
    if !is_scoped(&proposal.tool) {
        return Gate::Continue;
    }
    let Ok(scope) = CaseScope::parse(&case.scope) else {
        return Gate::Deny("invalid case scope");
    };
    if in_scope(&scope, proposal) {
        Gate::Continue
    } else if proposal.tool == Tool::SourceQuery {
        Gate::Deny("query source outside case scope")
    } else if matches!(proposal.tool, Tool::ObjectList | Tool::ObjectRead) {
        Gate::Deny("object outside case scope")
    } else {
        Gate::Approval
    }
}

pub(super) fn in_scope(scope: &CaseScope, proposal: &ProposedCall) -> bool {
    if proposal.tool == Tool::EvtxQuery {
        return super::EvtxQuery::parse(&proposal.args)
            .is_ok_and(|query| query.time.within_scope(scope));
    }
    if matches!(
        proposal.tool,
        Tool::CloudTrailAggregate | Tool::NetworkSummary
    ) {
        return *scope == CaseScope::LocalOnly;
    }
    if proposal.tool == Tool::EventQuery {
        return event_query_interval(&proposal.args)
            .is_ok_and(|interval| interval.within_scope(scope));
    }
    if is_filtered_graph(&proposal.tool) {
        return GraphQueryFilter::from_args(&proposal.args)
            .is_ok_and(|filter| filter.within_scope(scope));
    }
    if !is_scoped(&proposal.tool) {
        return true;
    }
    match proposal.tool {
        Tool::SiemSearch | Tool::SiemGetAlert | Tool::CloudAuditEvents => {
            scoped_event(scope, proposal)
        }
        Tool::ThreatIntelInternal => proposal
            .args
            .get("source")
            .is_some_and(|source| scope.allows_source(source)),
        Tool::CloudIdentity => proposal
            .args
            .get("source")
            .zip(proposal.args.get("account"))
            .is_some_and(|(source, account)| scope.allows_account(source, account)),
        Tool::EdrHostInfo | Tool::EdrProcessTree | Tool::EdrDetections => {
            scoped_edr(scope, proposal)
        }
        Tool::ObjectList | Tool::ObjectRead => scoped_object(scope, proposal),
        Tool::SourceQuery => proposal
            .args
            .get("source")
            .is_some_and(|source| scope.allows_source(source)),
        _ => false,
    }
}

fn scoped_object(scope: &CaseScope, proposal: &ProposedCall) -> bool {
    let Some(source) = proposal.args.get("source") else {
        return false;
    };
    let Some(scheme) = proposal.args.get("scheme") else {
        return false;
    };
    let Some(container) = proposal.args.get("container") else {
        return false;
    };
    let Some(path) = proposal.args.get(if proposal.tool == Tool::ObjectList {
        "prefix"
    } else {
        "key"
    }) else {
        return false;
    };
    let (Some(from), Some(to)) = (proposal.args.get("from"), proposal.args.get("to")) else {
        return false;
    };
    let uri = format!("{scheme}://{container}/{path}");
    scope.allows_object(source, &uri, from, to)
}

fn scoped_event(scope: &CaseScope, proposal: &ProposedCall) -> bool {
    if proposal.tool == Tool::CloudAuditEvents
        && let Some(project) = proposal.args.get("project")
    {
        return proposal
            .args
            .get("source")
            .zip(proposal.args.get("from"))
            .zip(proposal.args.get("to"))
            .is_some_and(|((source, from), to)| scope.contains_project(source, project, from, to));
    }
    proposal
        .args
        .get("source")
        .zip(proposal.args.get("account"))
        .zip(proposal.args.get("from"))
        .zip(proposal.args.get("to"))
        .is_some_and(|(((source, account), from), to)| {
            scope.contains(source, Some(account), None, from, to)
        })
}

fn scoped_edr(scope: &CaseScope, proposal: &ProposedCall) -> bool {
    proposal
        .args
        .get("source")
        .zip(proposal.args.get("host"))
        .is_some_and(|(source, host)| {
            if proposal.tool == Tool::EdrDetections {
                proposal
                    .args
                    .get("from")
                    .zip(proposal.args.get("to"))
                    .is_some_and(|(from, to)| scope.contains(source, None, Some(host), from, to))
            } else {
                scope.allows_host(source, host)
            }
        })
}

/// Mandatory time scope for the structured local read. The application validates
/// the source-specific argument schema before evaluating or accessing evidence.
pub fn event_query_interval(
    args: &crate::BTreeMap<String, String>,
) -> Result<GraphQueryFilter, crate::DomainError> {
    let invalid = crate::DomainError::InvalidScope;
    let from = args.get("from").ok_or(invalid)?;
    let to = args.get("to").ok_or(crate::DomainError::InvalidScope)?;
    let utc = |value: &str| {
        if value.len() > 30 || !value.ends_with('Z') {
            return Err(crate::DomainError::InvalidScope);
        }
        let instant = crate::IndexedTime::from_rfc3339(value, false)?.instant();
        Ok(i128::from(instant.unix_micros()) * 1_000 + i128::from(instant.submicro_nanos()))
    };
    if !(1..=7 * 24 * 60 * 60 * 1_000_000_000).contains(&(utc(to)? - utc(from)?)) {
        return Err(crate::DomainError::InvalidScope);
    }
    GraphQueryFilter::parse(Some(from), Some(to), None, None, None)
}
