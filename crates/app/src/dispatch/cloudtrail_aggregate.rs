use crate::{
    AppError, AuthorizedCall, CancellationToken, Engine, FixedAppError, VerifiedIndexedCase,
    cloudtrail_aggregate::{
        AggregateAnswer, CoverageStatus, Dimension, Interval, InvestigationQuery,
        current_descriptors,
    },
};
use serde::Serialize;

fn invalid() -> AppError {
    FixedAppError::PolicyInvalidLocalTool.into()
}

pub(super) fn arguments(
    args: &crate::BTreeMap<String, String>,
) -> Result<(Interval, InvestigationQuery, usize), AppError> {
    let get = |key| args.get(key).map(String::as_str).ok_or_else(invalid);
    if args
        .keys()
        .any(|key| !matches!(key.as_str(), "from" | "to" | "query" | "limit"))
    {
        return Err(invalid());
    }
    let interval = Interval::from_utc(get("from")?, get("to")?).map_err(|_| invalid())?;
    let query = InvestigationQuery::from_arguments(get("query")?).map_err(|_| invalid())?;
    let limit = args
        .get("limit")
        .map_or(Ok(8), |raw| raw.parse::<usize>().map_err(|_| invalid()))?;
    if !(1..=20).contains(&limit) || !query.valid_public_selector() {
        return Err(invalid());
    }
    Ok((interval, query, limit))
}

impl Engine<'_> {
    pub(super) fn execute_cloudtrail_aggregate(
        &self,
        call: &AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        let (interval, query, limit) = arguments(call.proposal_args())?;
        let id = call.case_id();
        let (entries, operations) = self.verify_indexed_read_prefix(id, cancel)?;
        let verified = VerifiedIndexedCase {
            id,
            entries: &entries,
            operations: &operations,
        };
        let descriptor = current_descriptors(verified.entries())?
            .into_iter()
            .rev()
            .find(|receipt| {
                receipt.coverage.requested.start <= interval.start
                    && receipt.coverage.requested.end >= interval.end
            })
            .ok_or_else(|| {
                AppError::Policy("No current CloudTrail aggregate covers this interval".into())
            })?;
        let aggregate = self.graph.read_cloudtrail_aggregate(id, descriptor)?;
        let answer = aggregate
            .investigate(interval, &query, limit)
            .map_err(|_| invalid())?;
        let claims_key_absence = matches!(
            query,
            InvestigationQuery::Absence {
                dimension: Dimension::AccessKey,
                ..
            }
        );
        render(answer, claims_key_absence)
    }
}

fn render(answer: AggregateAnswer<'_>, claims_key_absence: bool) -> Result<Vec<u8>, AppError> {
    use crate::cloudtrail_aggregate::{
        AggregateRow, ObservedIntervalLimits, ObservedRecords, SourceLimitation,
    };
    use std::collections::BTreeSet;
    #[derive(Serialize)]
    struct Presentation<'a> {
        specification: &'a str,
        evidence_head: &'a str,
        content_sha256: &'a str,
        acquired_coverage: &'static str,
        account_coverage: &'static str,
        interval: Interval,
        observed: ObservedRecords,
        outside_observed: ObservedIntervalLimits,
        rejected_records: u64,
        unavailable_files: u64,
        uninterpretable: std::collections::BTreeMap<Dimension, u64>,
        matches_in_acquired_sources: Option<u64>,
        absence_statement: Option<String>,
        source_count: usize,
        sources_without_certified_account_interval: usize,
        known_limitations: BTreeSet<SourceLimitation>,
        absence_in_acquired_sources: bool,
        export_limitation: Option<&'static str>,
        omitted_rows: bool,
        rows: Vec<AggregateRow>,
    }
    let coverage = match answer.status {
        CoverageStatus::CompleteAcquiredSources => "complete_acquired_sources",
        CoverageStatus::Partial => "partial",
    };
    serde_json::to_vec(&Presentation {
        specification: &answer.descriptor.specification,
        evidence_head: &answer.descriptor.evidence_head,
        content_sha256: &answer.descriptor.content_sha256,
        acquired_coverage: coverage,
        account_coverage: "unattested",
        interval: answer.coverage.requested,
        observed: answer.descriptor.observed,
        outside_observed: answer.descriptor.observed.outside(answer.coverage.requested),
        rejected_records: answer.rejected_records,
        unavailable_files: answer.coverage.unavailable_files,
        uninterpretable: answer.uninterpretable,
        matches_in_acquired_sources: answer.matches_in_acquired_sources,
        absence_statement: answer.absence_in_acquired_sources.then(|| {
            format!(
                "0 matches in the requested interval across {} acquired records. The observed endpoints are event timestamps. This does not establish absence in the account.",
                answer.descriptor.observed.records
            )
        }),
        source_count: answer.coverage.sources.len(),
        sources_without_certified_account_interval: answer.gaps.len(),
        known_limitations: answer
            .coverage
            .sources
            .values()
            .flat_map(|source| source.known_limitations.iter().copied())
            .collect(),
        absence_in_acquired_sources: answer.absence_in_acquired_sources,
        export_limitation: (claims_key_absence && answer.absence_in_acquired_sources)
            .then_some("Verifiable only in the local case"),
        omitted_rows: answer.omitted_rows,
        rows: answer.rows,
    })
    .map_err(|_| invalid())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{BTreeMap, ProposedCall, Tool};

    #[test]
    fn typed_tool_accepts_only_a_pseudonym_for_an_access_key() {
        let arguments_for = |value: &str| {
            BTreeMap::from([
                ("from".into(), "2022-01-01T00:00:00Z".into()),
                ("to".into(), "2022-01-02T00:00:00Z".into()),
                (
                    "query".into(),
                    serde_json::json!({
                        "operation": "activity", "pivot": "access_key", "value": value,
                    })
                    .to_string(),
                ),
            ])
        };
        assert!(arguments(&arguments_for("AKIA0000000000000000")).is_err());
        assert!(
            arguments(&arguments_for(
                "[AWSKEY_V1_00000000000000000000000000000000]"
            ))
            .is_ok()
        );
        let proposal = ProposedCall {
            tool: Tool::parse("cloudtrail_aggregate").unwrap(),
            args: arguments_for("[AWSKEY_V1_00000000000000000000000000000000]"),
        };
        assert_eq!(super::super::invalid_structured_proposal(&proposal), None);
    }
}
