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
) -> Result<(Option<Interval>, InvestigationQuery, usize), AppError> {
    let get = |key| args.get(key).map(String::as_str).ok_or_else(invalid);
    if args
        .keys()
        .any(|key| !matches!(key.as_str(), "from" | "to" | "query" | "limit"))
    {
        return Err(invalid());
    }
    let interval = match (args.get("from"), args.get("to")) {
        (None, None) => None,
        (Some(from), Some(to)) => Some(Interval::from_utc(from, to).map_err(|_| invalid())?),
        _ => return Err(invalid()),
    };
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
        let mut descriptors = current_descriptors(verified.entries())?;
        let descriptor = interval
            .and_then(|interval| {
                descriptors.iter().rposition(|receipt| {
                    receipt.coverage.requested.start <= interval.start
                        && receipt.coverage.requested.end >= interval.end
                })
            })
            .map(|index| descriptors.remove(index))
            .or_else(|| descriptors.pop())
            .ok_or_else(|| {
                AppError::Policy("No current CloudTrail aggregate is available".into())
            })?;
        let interval = interval.unwrap_or_else(|| {
            descriptor
                .observed
                .first
                .zip(descriptor.observed.last)
                .and_then(|(first, last)| {
                    Some(Interval {
                        start: first.0,
                        end: last.0.checked_add(1)?,
                    })
                })
                .unwrap_or(descriptor.coverage.requested)
        });
        let aggregate = self.graph.read_cloudtrail_aggregate(id, descriptor)?;
        let answer = aggregate
            .investigate(interval, &query, limit)
            .map_err(|_| invalid())?;
        render(answer, self.policy.max_model_result_bytes)
    }
}

fn render(answer: AggregateAnswer<'_>, max_bytes: usize) -> Result<Vec<u8>, AppError> {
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
        distinct_in_acquired_sources: Option<usize>,
        unresolved_hour_indices_utc: BTreeSet<i64>,
        outside_materialized_interval: bool,
        absence_statement: Option<String>,
        source_count: usize,
        sources_without_certified_account_interval: usize,
        known_limitations: BTreeSet<SourceLimitation>,
        absence_in_acquired_sources: bool,
        export_limitation: &'static str,
        omitted_rows: bool,
        omitted_by_dimension: std::collections::BTreeMap<Dimension, usize>,
        rows: Vec<AggregateRow>,
    }
    let coverage = match answer.status {
        CoverageStatus::CompleteAcquiredSources => "complete_acquired_sources",
        CoverageStatus::Partial => "partial",
    };
    let mut presentation = Presentation {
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
        distinct_in_acquired_sources: answer.distinct_in_acquired_sources,
        unresolved_hour_indices_utc: answer.unresolved_hours,
        outside_materialized_interval: answer.outside_materialized_interval,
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
        export_limitation: "Verifiable only in the local case",
        omitted_rows: answer.omitted_rows,
        omitted_by_dimension: answer.omitted_by_dimension,
        rows: answer.rows,
    };
    // Omit lower ranks across all dimensions first. Keep coverage and
    // omission counters in the result instead of clipping the serialized JSON.
    let mut ranks = std::collections::BTreeMap::<Dimension, usize>::new();
    let mut ranked: Vec<_> = presentation
        .rows
        .drain(..)
        .map(|row| {
            let rank = ranks.entry(row.dimension).or_default();
            *rank += 1;
            (*rank, row)
        })
        .collect();
    ranked.sort_unstable_by_key(|(rank, row)| (*rank, row.dimension));
    presentation.rows = ranked.into_iter().map(|(_, row)| row).collect();
    loop {
        let bytes = serde_json::to_vec(&presentation).map_err(|_| invalid())?;
        if bytes.len() <= max_bytes {
            return Ok(bytes);
        }
        let row = presentation.rows.pop().ok_or_else(invalid)?;
        *presentation
            .omitted_by_dimension
            .entry(row.dimension)
            .or_default() += 1;
        presentation.omitted_rows = true;
    }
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
