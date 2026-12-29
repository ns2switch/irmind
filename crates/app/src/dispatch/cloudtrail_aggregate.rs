use crate::{
    AdapterPolicyError, AppError, AuthorizedCall, CancellationToken, Engine, FixedAppError,
    VerifiedIndexedCase,
    cloudtrail_aggregate::{
        AggregateAnswer, AggregateCoordinate, CombinationQuery, CoverageStatus, Dimension,
        Interval, InvestigationQuery, current_descriptors,
    },
};
use serde::Serialize;

fn invalid() -> AppError {
    FixedAppError::AdapterPolicy(AdapterPolicyError::CloudTrailAggregateArguments).into()
}

mod arguments;
mod transfer;
pub(crate) use arguments::{DESCRIPTION, parameters};

pub(super) fn argument_error(args: &crate::BTreeMap<String, String>) -> Option<&'static str> {
    if args
        .get("operation")
        .is_some_and(|operation| operation == "transfer")
    {
        transfer::parse(args).err()
    } else {
        arguments::parse(args).err()
    }
}

impl Engine<'_> {
    pub(super) fn execute_cloudtrail_aggregate(
        &self,
        call: &AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        if call.arg("operation") == Some("transfer") {
            return self.execute_cloudtrail_transfer(call, cancel);
        }
        let (interval, query, limit) =
            arguments::parse(call.proposal_args()).map_err(|_| invalid())?;
        let id = call.case_id();
        let started = std::time::Instant::now();
        let (entries, operation_head) = self.verify_indexed_read_prefix(id, cancel)?;
        crate::cloudtrail_aggregate::record_query_phase("audit_prefix", started.elapsed());
        let verified = VerifiedIndexedCase {
            id,
            entries: &entries,
            operation_head,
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
        let requested_interval = interval;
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
        let aggregate = self.graph.read_cloudtrail_aggregate(
            &verified,
            descriptor,
            CombinationQuery {
                interval,
                operation: &query,
            },
            cancel,
        )?;
        let answer = aggregate
            .investigate(interval, &query, limit)
            .map_err(|_| invalid())?;
        render(
            answer,
            self.policy.max_model_result_bytes,
            &query,
            requested_interval,
        )
    }
}

use crate::cloudtrail_aggregate::{AggregateRow, DenialGrain, TupleRow};
use std::collections::{BTreeMap, BTreeSet};
#[derive(Serialize)]
struct PresentedRow<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    bucket: Option<String>,
    dimension: Dimension,
    value: &'a str,
    count: u64,
    maximum_possible: Option<u64>,
    first: Option<String>,
    last: Option<String>,
}

#[derive(Serialize)]
struct PresentedTuple<'a> {
    values: &'a crate::BTreeMap<Dimension, Option<String>>,
    count: u64,
    maximum_possible: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmed_events: Option<u64>,
    first: Option<String>,
    last: Option<String>,
}

fn timestamp(seconds: i64, nanos: u32) -> Option<String> {
    use irmind_domain::{IndexedInstant, IndexedTime, TimePrecision};
    let micros = seconds
        .checked_mul(1_000_000)?
        .checked_add(i64::from(nanos / 1_000))?;
    let instant = IndexedInstant::new(micros, (nanos % 1_000) as u16).ok()?;
    let precision = if nanos == 0 {
        TimePrecision::Second
    } else {
        TimePrecision::Nanosecond
    };
    Some(
        IndexedTime::new(instant, precision, false)
            .ok()?
            .to_rfc3339(),
    )
}

fn bucket(hour: i64, grain: DenialGrain) -> Option<String> {
    let time = timestamp(hour.checked_mul(3600)?, 0)?;
    Some(match grain {
        DenialGrain::Day => time.get(..10)?.to_owned(),
        DenialGrain::Hour => time,
    })
}

fn describe_query(query: &InvestigationQuery, interval: Option<Interval>) -> String {
    use InvestigationQuery::{AbsenceWhere, Activity, DenialTrend, DistinctTuple};
    let (operation, filters, missing) = match query {
        AbsenceWhere { filters, missing } => ("count".to_owned(), filters.clone(), missing.clone()),
        DistinctTuple {
            dimensions,
            rank_by_distinct,
            filters,
            missing,
            ..
        } => (
            format!(
                "rank by {}{}",
                dimensions
                    .iter()
                    .map(|d| d.name())
                    .collect::<Vec<_>>()
                    .join(", "),
                rank_by_distinct.map_or_else(String::new, |d| format!(" by distinct {}", d.name()))
            ),
            filters.clone(),
            missing.clone(),
        ),
        Activity { pivot, value } => (
            "activity".to_owned(),
            [(*pivot, value.clone())].into(),
            BTreeSet::default(),
        ),
        DenialTrend { grain, codes } => (
            format!(
                "denials by {} ({})",
                match grain {
                    DenialGrain::Day => "UTC day",
                    DenialGrain::Hour => "UTC hour",
                },
                codes.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
            BTreeMap::default(),
            BTreeSet::default(),
        ),
        _ => return String::new(),
    };
    let selectors = filters
        .iter()
        .map(|(d, value)| {
            format!(
                "{} = {}",
                d.name(),
                serde_json::Value::String(value.clone())
            )
        })
        .chain(missing.iter().map(|d| format!("{} absent", d.name())))
        .collect::<Vec<_>>();
    let window = interval
        .and_then(|i| {
            Some(format!(
                "[{}, {})",
                timestamp(i.start, 0)?,
                timestamp(i.end, 0)?
            ))
        })
        .unwrap_or_else(|| "all acquired events".to_owned());
    let selectors = if selectors.is_empty() {
        "none".into()
    } else {
        selectors.join(", ")
    };
    format!("Query: {operation}. Filters: {selectors}. Interval: {window}.")
}

#[derive(Serialize)]
struct Presentation<'a> {
    specification: &'a str,
    citations: Vec<String>,
    content_sha256: &'a str,
    acquired_coverage: &'static str,
    selected_denial_codes: Option<&'a BTreeSet<String>>,
    account_coverage: &'static str,
    interval: serde_json::Value,
    observed: serde_json::Value,
    outside_observed: serde_json::Value,
    rejected_records: u64,
    unavailable_files: u64,
    uninterpretable: crate::BTreeMap<Dimension, u64>,
    matches_in_acquired_sources: Option<u64>,
    count_bounds: serde_json::Value,
    #[serde(skip_serializing_if = "serde_json::Value::is_null")]
    group_count_bounds: serde_json::Value,
    leading_rank_certain: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_count_in_acquired_sources: Option<usize>,
    unresolved_hours: Vec<String>,
    outside_materialized_interval: bool,
    absence_statement: Option<String>,
    absence_in_acquired_sources: bool,
    export_limitation: &'static str,
    omitted_rows: bool,
    omitted_by_dimension: crate::BTreeMap<Dimension, usize>,
    rows: Vec<PresentedRow<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tuple_distinct_by: Option<Dimension>,
    tuple_rows: Vec<PresentedTuple<'a>>,
}

fn present_bounds(bounds: Option<&crate::cloudtrail_aggregate::CountBounds>) -> serde_json::Value {
    bounds.map_or(serde_json::Value::Null, |b| {
        serde_json::json!({
            "minimum_confirmed": b.minimum_confirmed, "maximum_possible": b.maximum_possible,
            "possibly_matching_unresolved_records": b.possibly_matching_unresolved_records,
        })
    })
}
fn describe_absence(answer: &AggregateAnswer<'_>, query: &InvestigationQuery) -> Option<String> {
    if answer.absence_in_acquired_sources {
        Some(format!(
            "0 matches in the requested interval across {} acquired records. The observed endpoints are event timestamps. This does not establish absence in the account.",
            answer.descriptor.observed.records
        ))
    } else if matches!(
        query,
        InvestigationQuery::Absence { .. } | InvestigationQuery::AbsenceWhere { .. }
    ) {
        answer.count_bounds.as_ref().and_then(|bounds| {
            bounds.maximum_possible.filter(|maximum| bounds.minimum_confirmed == 0 && *maximum > 0)
                .map(|maximum| format!("0 confirmed matches; at most {maximum} unresolved acquired records could match."))
        })
    } else {
        None
    }
}

fn summarize_answer(
    answer: &AggregateAnswer<'_>,
    query: &InvestigationQuery,
    tuple_distinct_by: Option<Dimension>,
) -> String {
    let covered = if answer.status == CoverageStatus::CompleteAcquiredSources {
        "acquired sources read completely; account coverage is unattested"
    } else {
        "partial acquired coverage; account coverage is unattested"
    };
    let total = if let Some(exact) = answer.matches_in_acquired_sources {
        format!("{exact} matching events")
    } else if let Some(bounds) = &answer.count_bounds {
        let minimum = bounds.minimum_confirmed;
        bounds.maximum_possible.map_or_else(
            || format!("{minimum} confirmed matching events; no verified upper bound"),
            |maximum| format!("{minimum} to {maximum} matching events"),
        )
    } else {
        "no verified total".to_owned()
    };
    let instant = |value: (i64, u32)| timestamp(value.0, value.1);
    if let InvestigationQuery::DenialTrend { grain, .. } = query {
        let leader = answer.rows.first().and_then(|row| {
            Some((
                bucket(row.hour_utc?, *grain)?,
                row.count,
                row.maximum_possible,
            ))
        });
        let position = if answer.leading_rank_certain == Some(true) {
            "Leading"
        } else {
            "Highest observed"
        };
        leader.map_or_else(
            || format!("{total} ({covered})."),
            |(when, count, max)| if max == Some(count) {
                format!("{position} UTC bucket {when}: {count} denials. Total: {total} ({covered}).")
            } else {
                format!("{position} UTC bucket {when}: {count} confirmed denials. Total: {total} ({covered}).")
            },
        )
    } else if matches!(query, InvestigationQuery::Activity { .. }) {
        let first = answer.activity_first.and_then(instant);
        let last = answer.activity_last.and_then(instant);
        format!(
            "First observation: {}. Last observation: {} ({covered}).",
            first.as_deref().unwrap_or("none"),
            last.as_deref().unwrap_or("none")
        )
    } else if let Some(top) = answer.tuple_rows.first() {
        summarize_rank(top, answer.leading_rank_certain, tuple_distinct_by, covered)
    } else {
        format!("{total} ({covered}).")
    }
}

fn summarize_rank(
    top: &TupleRow,
    leading_rank_certain: Option<bool>,
    tuple_distinct_by: Option<Dimension>,
    covered: &str,
) -> String {
    let group = top
        .values
        .iter()
        .map(|(d, v)| format!("{} = {}", d.name(), serde_json::json!(v)))
        .collect::<Vec<_>>()
        .join(", ");
    let position = if leading_rank_certain == Some(true) {
        "Leading group"
    } else {
        "Highest observed group"
    };
    let unit = tuple_distinct_by.map_or_else(
        || "events".to_owned(),
        |d| format!("distinct {} values in this group", d.name()),
    );
    let event_total = tuple_distinct_by.map_or_else(String::new, |_| {
        format!(" The group contains {} confirmed events.", top.event_count)
    });
    let minimum = top.count;
    top.maximum_possible.map_or_else(
        || format!("{position} ({group}): {minimum} confirmed {unit}; no verified upper bound ({covered}).{event_total}"),
        |maximum| if minimum == maximum {
            format!("{position} ({group}): {minimum} {unit} ({covered}).{event_total}")
        } else {
            format!("{position} ({group}): {minimum} to {maximum} {unit} ({covered}).{event_total}")
        },
    )
}

fn render(
    answer: AggregateAnswer<'_>,
    max_bytes: usize,
    query: &InvestigationQuery,
    requested: Option<Interval>,
) -> Result<Vec<u8>, AppError> {
    let absence_statement = describe_absence(&answer, query);
    let coverage = match answer.status {
        CoverageStatus::CompleteAcquiredSources => "complete_acquired_sources",
        CoverageStatus::Partial => "partial",
    };
    let instant = |value: (i64, u32)| timestamp(value.0, value.1);
    let tuple_distinct_by = match query {
        InvestigationQuery::DistinctTuple {
            rank_by_distinct, ..
        } => *rank_by_distinct,
        _ => None,
    };
    let summary = summarize_answer(&answer, query, tuple_distinct_by);
    let observed = answer.descriptor.observed;
    let outside = observed.outside(answer.coverage.requested);
    let grain = match query {
        InvestigationQuery::DenialTrend { grain, .. } => *grain,
        _ => DenialGrain::Hour,
    };
    let summary = format!("{} {summary}", describe_query(query, requested));
    let presentation = Presentation {
        citations: Vec::new(),
        specification: &answer.descriptor.specification,
        content_sha256: &answer.descriptor.content_sha256,
        acquired_coverage: coverage,
        selected_denial_codes: match query {
            InvestigationQuery::DenialTrend { codes, .. } => Some(codes),
            _ => None,
        },
        account_coverage: "unattested",
        interval: requested.map_or_else(
            || serde_json::json!("all acquired events"),
            |i| {
                serde_json::json!({
                    "from_inclusive": timestamp(i.start, 0), "to_exclusive": timestamp(i.end, 0),
                })
            },
        ),
        observed: serde_json::json!({"records": observed.records, "first": observed.first.and_then(instant), "last": observed.last.and_then(instant)}),
        outside_observed: serde_json::json!({"before_first": outside.before_first.and_then(instant), "after_last": outside.after_last.and_then(instant)}),
        rejected_records: answer.rejected_records,
        unavailable_files: answer.coverage.unavailable_files,
        uninterpretable: answer.uninterpretable,
        matches_in_acquired_sources: answer.matches_in_acquired_sources,
        count_bounds: present_bounds(answer.count_bounds.as_ref()),
        group_count_bounds: present_bounds(answer.distinct_bounds.as_ref()),
        leading_rank_certain: answer.leading_rank_certain,
        group_count_in_acquired_sources: answer.distinct_in_acquired_sources,
        unresolved_hours: answer
            .unresolved_hours
            .iter()
            .filter_map(|hour| bucket(*hour, DenialGrain::Hour))
            .collect(),
        outside_materialized_interval: answer.outside_materialized_interval,
        absence_statement,
        absence_in_acquired_sources: answer.absence_in_acquired_sources,
        export_limitation: "Verifiable only in the local case",
        omitted_rows: answer.omitted_rows,
        omitted_by_dimension: answer.omitted_by_dimension,
        rows: Vec::new(),
        tuple_distinct_by,
        tuple_rows: Vec::new(),
    };
    render_within_budget(
        presentation,
        max_bytes,
        &summary,
        grain,
        answer.rows.iter().collect(),
        answer.tuple_rows.iter().collect(),
    )
}

fn render_within_budget<'a>(
    mut presentation: Presentation<'a>,
    max_bytes: usize,
    summary: &str,
    grain: DenialGrain,
    mut rows: Vec<&'a AggregateRow>,
    mut tuple_rows: Vec<&'a TupleRow>,
) -> Result<Vec<u8>, AppError> {
    // Omit lower ranks across all dimensions first. Keep coverage and
    // omission counters in the result instead of clipping the serialized JSON.
    let mut ranks = std::collections::BTreeMap::<Dimension, usize>::new();
    let mut ranked: Vec<_> = rows
        .drain(..)
        .map(|row| {
            let rank = ranks.entry(row.dimension).or_default();
            *rank += 1;
            (*rank, row)
        })
        .collect();
    ranked.sort_unstable_by_key(|(rank, row)| (*rank, row.dimension));
    rows = ranked.into_iter().map(|(_, row)| row).collect();
    loop {
        let mut cited = BTreeSet::new();
        presentation.citations = std::iter::once(crate::citation_support::aggregate_citation(
            presentation.content_sha256,
        ))
        .chain(
            tuple_rows
                .iter()
                .flat_map(|row| [&row.first, &row.last])
                .chain(rows.iter().flat_map(|row| [&row.first, &row.last]))
                .filter_map(|coordinate| match coordinate {
                    AggregateCoordinate::Resolved(row) => {
                        Some(format!("[{}#{}]", row.original_sha256, row.record))
                    }
                    AggregateCoordinate::Indexed { .. } => None,
                })
                .filter(|cite| cited.insert(cite.clone()))
                .take(4),
        )
        .collect();
        // Keep the summary first in the model-visible result and the JSON
        // intact for the evaluator and the detail view.
        presentation.rows = rows
            .iter()
            .map(|row| PresentedRow {
                bucket: row.hour_utc.and_then(|hour| bucket(hour, grain)),
                dimension: row.dimension,
                value: &row.value,
                count: row.count,
                maximum_possible: row.maximum_possible,
                first: timestamp(row.first_seconds_utc, row.first_subsecond_nanos),
                last: timestamp(row.last_seconds_utc, row.last_subsecond_nanos),
            })
            .collect();
        presentation.tuple_rows = tuple_rows
            .iter()
            .map(|row| PresentedTuple {
                values: &row.values,
                count: row.count,
                maximum_possible: row.maximum_possible,
                confirmed_events: presentation.tuple_distinct_by.map(|_| row.event_count),
                first: timestamp(row.first_time.0, row.first_time.1),
                last: timestamp(row.last_time.0, row.last_time.1),
            })
            .collect();
        let mut bytes = format!("{summary}\n").into_bytes();
        serde_json::to_writer(&mut bytes, &presentation).map_err(|_| invalid())?;
        if bytes.len() <= max_bytes {
            return Ok(bytes);
        }
        if tuple_rows.len() > 1 || (tuple_rows.len() == 1 && rows.is_empty()) {
            tuple_rows.pop();
            presentation.omitted_rows = true;
            continue;
        }
        let row = rows.pop().ok_or_else(invalid)?;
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
    fn advertised_examples_execute_the_argument_parser() {
        let schema = parameters();
        for (example, operation) in DESCRIPTION
            .lines()
            .skip(1)
            .zip(["count", "rank", "denials", "activity"])
        {
            let args: BTreeMap<String, String> = serde_json::from_str(example).unwrap();
            assert_eq!(args["operation"], operation);
            for key in args.keys() {
                assert!(schema["properties"].get(key).is_some());
            }
            assert!(
                arguments::parse(&args).is_ok(),
                "invalid {operation} example"
            );
        }
        assert_eq!(DESCRIPTION.lines().count(), 5);
        assert!(
            argument_error(&BTreeMap::new())
                .unwrap()
                .contains("operation")
        );
        assert_eq!(schema["required"], serde_json::json!(["operation"]));
    }

    #[test]
    fn typed_tool_accepts_only_a_pseudonym_for_an_access_key() {
        let arguments_for = |value: &str| {
            BTreeMap::from([
                ("from".into(), "2022-01-01T00:00:00Z".into()),
                ("to".into(), "2022-01-02T00:00:00Z".into()),
                ("operation".into(), "activity".into()),
                (
                    "pivot".into(),
                    "aws.cloudtrail.user_identity.access_key_id".into(),
                ),
                ("value".into(), value.into()),
            ])
        };
        assert!(arguments::parse(&arguments_for("AKIA0000000000000000")).is_err());
        assert!(
            arguments::parse(&arguments_for(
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
