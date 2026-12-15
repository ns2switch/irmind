use crate::{AdapterPolicyError, AppError, DefinitionError, FixedAppError};

/// Keep adapter detail out of tool results and surfaced investigation failures.
/// Execution still decides whether the original failure is recoverable.
pub(crate) fn public_tool_error(error: AppError) -> AppError {
    match error {
        AppError::Storage(_) => AppError::Storage("tool or case storage failed".into()),
        AppError::Signature(_) => AppError::Signature("case custody verification failed".into()),
        AppError::Guard(_) => AppError::Guard("tool output screening failed".into()),
        AppError::Model(_) => AppError::Model("tool invocation failed".into()),
        AppError::Policy(_)
        | AppError::Fixed(FixedAppError::Definition(DefinitionError::InvalidFormat(_))) => {
            AppError::Policy("tool request could not be completed under case policy".into())
        }
        AppError::EvidenceMismatch(ref coordinate)
            if irmind_domain::EvidenceHash::parse(coordinate).is_err() =>
        {
            AppError::EvidenceMismatch("the referenced evidence changed".into())
        }
        AppError::PendingApproval(ref challenge) if uuid::Uuid::parse_str(challenge).is_err() => {
            FixedAppError::AdapterPolicy(AdapterPolicyError::ToolApprovalRequired).into()
        }
        AppError::ParserUnavailable { .. } => {
            FixedAppError::AdapterPolicy(AdapterPolicyError::ToolSourceDecoderUnavailable).into()
        }
        AppError::SourceFailure(_) => {
            FixedAppError::AdapterPolicy(AdapterPolicyError::ToolSourcePreparationRejected).into()
        }
        AppError::UnsupportedCompressedSource { format }
            if !matches!(format, "gzip" | "zip" | "zstd" | "bzip2" | "xz" | "7z") =>
        {
            FixedAppError::AdapterPolicy(AdapterPolicyError::ToolSourceCompressionUnsupported)
                .into()
        }
        AppError::ParserSelection { .. }
        | AppError::ParserTimeContextRequired { .. }
        | AppError::ParserClusterContextRequired { .. } => {
            FixedAppError::AdapterPolicy(AdapterPolicyError::ToolSourceNeedsAnalystConfirmation)
                .into()
        }
        AppError::CaseHeadCommitPending
        | AppError::CaseLifecycle(_)
        | AppError::SkillPackage(_)
        | AppError::SkillService(_)
        | AppError::SourceGroupExclusionLimit(_)
        | AppError::Fixed(_)
        | AppError::SecretMissing
        | AppError::Cancelled
        | AppError::RemoteTool
        | AppError::ProviderRejectedWithUsage { .. }
        | AppError::SourceQuery(_)
        | AppError::Mcp(_)
        | AppError::Hook(_)
        | AppError::CloudTransferLimit { .. }
        | AppError::PendingApproval(_)
        | AppError::UnsupportedCompressedSource { .. }
        | AppError::NonEventSource { .. }
        | AppError::ParserClusterUnsupported
        | AppError::ParserTimeUnsupported
        | AppError::InvalidCaseId
        | AppError::Sealed
        | AppError::InvalidChain(_)
        | AppError::EvidenceMismatch(_) => error,
    }
}

pub(super) fn policy_denial_text(origin: crate::AuditOrigin, tool: &str, reason: &str) -> String {
    if origin == crate::AuditOrigin::Model {
        format!("{tool} denied: {reason}")
    } else {
        format!("denied: {reason}")
    }
}

/// Recognize a refusal at the tool boundary. Free-text adapter errors are
/// never copied to the model or the audit receipt.
pub(super) fn model_policy_refusal(error: &AppError) -> Option<&'static str> {
    use crate::source_queries::SourceQueryError as Query;
    use AdapterPolicyError as Adapter;
    match error {
        AppError::Policy(_) => Some("case policy does not allow this request"),
        AppError::Fixed(FixedAppError::AdapterPolicy(Adapter::GraphQueryFileLimit)) => {
            Some("the query selected too many Parquet files. Narrow the source or time range")
        }
        AppError::Fixed(FixedAppError::AdapterPolicy(Adapter::GraphFilterOutsideCaseScope))
        | AppError::SourceQuery(Query::Scope) => Some("the request exceeds the approved scope"),
        AppError::Fixed(FixedAppError::AdapterPolicy(Adapter::GraphQueryDeadline)) => {
            Some("the local query reached its time limit. Narrow the source or time range")
        }
        AppError::SourceQuery(Query::Budget | Query::DispatchQuota | Query::Limit) => {
            Some("the source query reached its approved resource limit")
        }
        AppError::SourceQuery(Query::Disabled | Query::Unavailable | Query::Subagent) => {
            Some("this source query is unavailable in the current context")
        }
        AppError::SourceQuery(Query::Approval) => {
            Some("the source query requires matching approval")
        }
        AppError::Fixed(FixedAppError::PolicyToolResultExceeds5MB) => {
            Some("the tool output exceeds the size limit. Narrow the request")
        }
        AppError::Fixed(FixedAppError::AdapterPolicy(reason))
            if reason.to_string().starts_with("policy denied:") =>
        {
            Some("adapter policy does not allow this request")
        }
        AppError::Hook(crate::hooks::HookError::Blocked) => {
            Some("a required hook blocked the request")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_tool_errors_drop_adapter_paths_and_keep_typed_limits() {
        const PATHS: &str =
            r"/var/lib/irmind/parquet/test.parquet C:\irmind\data\test.parquet \\server\vault";
        for error in [
            AppError::Storage(PATHS.into()),
            AppError::Signature(PATHS.into()),
            AppError::Guard(PATHS.into()),
            AppError::Model(PATHS.into()),
            AppError::Policy(PATHS.into()),
            AppError::EvidenceMismatch(PATHS.into()),
            AppError::PendingApproval(PATHS.into()),
            AppError::ParserUnavailable {
                parser_id: PATHS.into(),
                reason: PATHS.into(),
            },
            AppError::ParserSelection {
                source_name: PATHS.into(),
                candidates: vec![(PATHS.into(), 100)],
            },
            AppError::UnsupportedCompressedSource { format: PATHS },
            AppError::Fixed(FixedAppError::Definition(DefinitionError::InvalidFormat(
                PATHS,
            ))),
        ] {
            let public = public_tool_error(error);
            let text = public.to_string();
            assert!(!text.contains('/') && !text.contains('\\'), "{text}");
            assert!(!format!("{public:?}").contains(PATHS));
            assert_eq!(public_tool_error(public).to_string(), text);
        }
        let timeout = AppError::from(FixedAppError::AdapterPolicy(
            crate::AdapterPolicyError::GraphQueryDeadline,
        ));
        assert!(matches!(
            public_tool_error(timeout),
            AppError::Fixed(FixedAppError::AdapterPolicy(
                crate::AdapterPolicyError::GraphQueryDeadline
            ))
        ));
        assert!(matches!(
            public_tool_error(AppError::InvalidChain(42)),
            AppError::InvalidChain(42)
        ));
    }
}
