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

pub(super) fn argument_errors(args: &crate::BTreeMap<String, String>) -> Vec<&'static str> {
    use irmind_domain::cloudtrail_args::{FILTERS, OPERATIONS};
    let Some(primary) = argument_error(args) else {
        return Vec::new();
    };
    let get = |key| args.get(key).map(String::as_str);
    let mut errors = vec![primary];
    let operation = get("operation").filter(|operation| OPERATIONS.contains(operation));
    let interval = arguments::parse_interval(get("from"), get("to")).err();
    if let Some(help) = interval
        && !errors.contains(&help)
    {
        errors.push(help);
    }
    for (invalid, help) in [
        (
            get("limit")
                .is_some_and(|value| !value.parse::<usize>().is_ok_and(|n| (1..=20).contains(&n))),
            "limit must be an integer from 1 to 20.",
        ),
        (
            args.values().map(String::len).sum::<usize>() > 4096,
            "Use at most 4096 bytes across all argument values.",
        ),
        (
            operation.is_some_and(|op| arguments::validate_arguments(args, op).is_err()),
            "Remove arguments that do not belong to this operation. Consult the schema and the operation description.",
        ),
        (
            matches!(operation, Some("count" | "rank" | "transfer" | "denials"))
                && FILTERS
                    .iter()
                    .any(|(field, value)| get(field).is_some() != get(value).is_some()),
            "Send each filter_field with its filter_value using the same numeric suffix, or omit both.",
        ),
        (
            matches!(operation, Some("activity"))
                && (get("pivot").is_none() || get("value").is_none()),
            "activity requires both pivot and value.",
        ),
        (
            matches!(operation, Some("denials" | "transfer"))
                && get("grain").is_some_and(|value| !matches!(value, "hour" | "day")),
            "grain must be hour or day.",
        ),
    ] {
        if invalid && !errors.contains(&help) {
            errors.push(help);
        }
    }
    errors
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

use crate::cloudtrail_aggregate::{AggregateRow, DenialGrain, TupleRow, selector};
use std::collections::BTreeSet;
#[derive(Serialize)]
struct PresentedRow<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    action_filter: Option<&'a str>,
    distinct_identities: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bucket: Option<String>,
    dimension: Dimension,
    value: &'a str,
    count: u64,
    maximum_possible: Option<u64>,
    first: Option<String>,
    last: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    follow_up: Vec<serde_json::Value>,
    #[serde(flatten)]
    evidence: RowEvidence,
}

#[derive(Serialize)]
struct PresentedTuple<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    action_filter: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bucket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_match: Option<usize>,
    distinct_identities: Option<usize>,
    values: &'a crate::BTreeMap<Dimension, Option<String>>,
    count: u64,
    maximum_possible: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmed_events: Option<u64>,
    first: Option<String>,
    last: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    follow_up: Vec<serde_json::Value>,
    #[serde(flatten)]
    evidence: RowEvidence,
}

#[derive(Serialize)]
struct RowEvidence {
    first_citation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_citation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_record_query: Option<serde_json::Value>,
}

fn record_citation(coordinate: &AggregateCoordinate) -> Option<String> {
    match coordinate {
        AggregateCoordinate::Resolved(row) => {
            Some(format!("[{}#{}]", row.original_sha256, row.record))
        }
        AggregateCoordinate::Indexed { .. } => None,
    }
}

impl RowEvidence {
    fn new<'a>(
        first: &AggregateCoordinate,
        last: &AggregateCoordinate,
        first_time: (i64, u32),
        filters: impl Iterator<Item = (Dimension, &'a str)>,
        include_last: bool,
    ) -> Self {
        let first_citation = record_citation(first);
        let last_citation = include_last
            .then(|| record_citation(last))
            .flatten()
            .filter(|citation| Some(citation) != first_citation.as_ref());
        let first_record_query = if first_citation.is_none() {
            let (seconds, nanos) = first_time;
            let end = if nanos == 999_999_999 {
                seconds.checked_add(1).map(|next| (next, 0))
            } else {
                Some((seconds, nanos + 1))
            };
            end.and_then(|end| {
                let from = timestamp(seconds, nanos)?;
                let to = timestamp(end.0, end.1)?;
                let predicates = filters.filter_map(|(field, value)| {
                    let name = (field == Dimension::PrincipalArn).then(|| selector::iam_name(value)).flatten();
                    let value = name.as_deref().unwrap_or(value);
                    (!selector::display_marker(value) || field == Dimension::AccessKey)
                        .then(|| serde_json::json!({"field":field.event_query_field(),"op":"eq","value":value}))
                }).take(4).collect::<Vec<_>>();
                Some(serde_json::json!({
                    "parser":"parser-json","from":from,"to":to,"order":"asc","limit":"20",
                    "predicates":serde_json::to_string(&predicates).ok()?
                }))
            })
        } else {
            None
        };
        Self {
            first_citation,
            last_citation,
            first_record_query,
        }
    }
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
        DenialTrend {
            grain,
            codes,
            filters,
        } => (
            format!(
                "denials by {} ({})",
                match grain {
                    DenialGrain::Day => "UTC day",
                    DenialGrain::Hour => "UTC hour",
                },
                codes.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
            filters.clone(),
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
struct NamedAccounts<'a> {
    applied_selector: &'a str,
    distinct_accounts: Option<usize>,
    confirmed_accounts: usize,
    omitted_accounts: usize,
    rows: Vec<serde_json::Value>,
}

#[derive(Serialize)]
struct Presentation<'a> {
    specification: &'a str,
    citations: Vec<String>,
    content_sha256: &'a str,
    acquired_coverage: &'static str,
    selected_denial_codes: Option<&'a BTreeSet<String>>,
    account_coverage: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    named_identity: Option<NamedAccounts<'a>>,
    row_scope: &'static str,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    matching_records: Option<RowEvidence>,
    omitted_rows: bool,
    rows_omitted_from_display: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    more_rows: Option<&'static str>,
    omitted_by_dimension: crate::BTreeMap<Dimension, usize>,
    rows: Vec<PresentedRow<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tuple_distinct_by: Option<Dimension>,
    tuple_rows: Vec<PresentedTuple<'a>>,
    #[serde(skip)]
    action_filter: Option<&'a str>,
}

const MORE_ROWS: &str = "Narrow the time window or add exact filters to inspect omitted rows.";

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

fn omitted_rows(answer: &AggregateAnswer<'_>, query: &InvestigationQuery) -> usize {
    let rank_rows_omitted = answer
        .distinct_bounds
        .as_ref()
        .filter(|_| {
            matches!(
                query,
                InvestigationQuery::DistinctTuple { ranked: true, .. }
            )
        })
        .and_then(|bounds| usize::try_from(bounds.minimum_confirmed).ok())
        .map_or(0, |total| total.saturating_sub(answer.tuple_rows.len()));
    rank_rows_omitted + answer.omitted_by_dimension.values().sum::<usize>()
}

fn matching_records(
    answer: &AggregateAnswer<'_>,
    query: &InvestigationQuery,
) -> Option<RowEvidence> {
    answer.matching_witness.as_ref().map(|(first, last)| {
        RowEvidence::new(
            &first.coordinate,
            &last.coordinate,
            (first.seconds_utc, first.subsecond_nanos),
            query_filters(query),
            true,
        )
    })
}

fn add_identity_citations(
    summary: &mut String,
    query: &InvestigationQuery,
    hash: &str,
    matching_records: Option<&RowEvidence>,
) {
    let identity_count = matches!(
        query,
        InvestigationQuery::Count { .. }
            | InvestigationQuery::CountWhere { .. }
            | InvestigationQuery::AbsenceWhere { .. }
    ) && query_filters(query).any(|(field, _)| {
        matches!(
            field,
            Dimension::PrincipalArn | Dimension::PrincipalId | Dimension::AccessKey
        )
    });
    if identity_count {
        use std::fmt::Write as _;
        let cite = crate::citation_support::aggregate_citation(hash);
        let _ = write!(summary, " Summary citation: {cite}.");
        if let Some(record) = matching_records.and_then(|row| row.first_citation.as_ref()) {
            let _ = write!(summary, " First matching record: {record}.");
        }
    }
}

fn render(
    mut answer: AggregateAnswer<'_>,
    max_bytes: usize,
    query: &InvestigationQuery,
    requested: Option<Interval>,
) -> Result<Vec<u8>, AppError> {
    let named_identity = named_accounts(&answer, query);
    let split_accounts =
        named_identity.is_some() && !matches!(answer.named_account_count, Some(0 | 1));
    if split_accounts {
        answer.matches_in_acquired_sources = None;
        answer.count_bounds = None;
        answer.matching_witness = None;
        answer.rows.clear();
        answer.leading_rank_certain = None;
    }
    let summary = if let Some(identity) = &named_identity {
        let accounts = identity.distinct_accounts.map_or_else(
            || {
                format!(
                    "{} accounts confirmed; exact account count unverified",
                    identity.confirmed_accounts
                )
            },
            |count| format!("{count} distinct accounts matched"),
        );
        format!(
            "Applied name selector {}. {accounts}. Use the cited per-account results; account_match labels apply only to this response.",
            identity.applied_selector
        )
    } else {
        summarize_answer(&answer, query, distinct_dimension(query))
    };
    let grain = match query {
        InvestigationQuery::DenialTrend { grain, .. } => *grain,
        _ => DenialGrain::Hour,
    };
    let mut summary = format!("{} {summary}", describe_query(query, requested));
    let matching_records = matching_records(&answer, query);
    add_identity_citations(
        &mut summary,
        query,
        &answer.descriptor.content_sha256,
        matching_records.as_ref(),
    );
    let presentation =
        build_presentation(&answer, query, requested, named_identity, matching_records);
    render_within_budget(
        presentation,
        max_bytes,
        &summary,
        grain,
        answer.rows.iter().collect(),
        answer.tuple_rows.iter().collect(),
    )
}

fn distinct_dimension(query: &InvestigationQuery) -> Option<Dimension> {
    match query {
        InvestigationQuery::DistinctTuple {
            rank_by_distinct, ..
        } => *rank_by_distinct,
        _ => None,
    }
}

fn action_filter(query: &InvestigationQuery) -> Option<&str> {
    query_filters(query)
        .find_map(|(dimension, value)| (dimension == Dimension::EventName).then_some(value))
}

fn named_accounts<'a>(
    answer: &AggregateAnswer<'_>,
    query: &'a InvestigationQuery,
) -> Option<NamedAccounts<'a>> {
    let name = query.named_identity()?;
    let rows = answer
        .named_accounts
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let mut item = serde_json::json!({
                "account_match":index+1,
                "confirmed_events":row.matched_events,
                "first_confirmed":timestamp(row.first.seconds_utc, row.first.subsecond_nanos),
                "last_confirmed":timestamp(row.last.seconds_utc, row.last.subsecond_nanos),
                "first_citation":record_citation(&row.first.coordinate),
                "last_citation":record_citation(&row.last.coordinate),
            });
            if let Some(action) = action_filter(query) {
                item["action_filter"] = serde_json::json!(action);
            }
            item
        })
        .collect();
    Some(NamedAccounts {
        applied_selector: name,
        distinct_accounts: answer.named_account_count,
        confirmed_accounts: answer.named_account_rows,
        omitted_accounts: answer.named_accounts_omitted,
        rows,
    })
}

fn build_presentation<'a>(
    answer: &AggregateAnswer<'a>,
    query: &'a InvestigationQuery,
    requested: Option<Interval>,
    named_identity: Option<NamedAccounts<'a>>,
    matching_records: Option<RowEvidence>,
) -> Presentation<'a> {
    let coverage = match answer.status {
        CoverageStatus::CompleteAcquiredSources => "complete_acquired_sources",
        CoverageStatus::Partial => "partial",
    };
    let selected_denial_codes = match query {
        InvestigationQuery::DenialTrend { codes, .. } => Some(codes),
        _ => None,
    };
    let instant = |value: (i64, u32)| timestamp(value.0, value.1);
    let observed = answer.descriptor.observed;
    let outside = observed.outside(answer.coverage.requested);
    let absence_statement = describe_absence(answer, query);
    let omitted_for_selection = omitted_rows(answer, query) + answer.addresses_omitted;
    Presentation {
        citations: Vec::new(),
        specification: &answer.descriptor.specification,
        content_sha256: &answer.descriptor.content_sha256,
        acquired_coverage: coverage,
        selected_denial_codes,
        account_coverage: "unattested",
        named_identity,
        row_scope: "Counts and times use the filters, interval and row dimensions. Observed is acquisition-wide. Null identity counts are unverified.",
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
        uninterpretable: answer.uninterpretable.clone(),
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
        matching_records,
        omitted_rows: answer.omitted_rows || omitted_for_selection != 0,
        rows_omitted_from_display: omitted_for_selection,
        more_rows: (omitted_for_selection != 0).then_some(MORE_ROWS),
        omitted_by_dimension: answer.omitted_by_dimension.clone(),
        rows: Vec::new(),
        tuple_distinct_by: distinct_dimension(query),
        action_filter: action_filter(query),
        tuple_rows: Vec::new(),
    }
}

fn query_filters(query: &InvestigationQuery) -> impl Iterator<Item = (Dimension, &str)> {
    let (one, many) = match query {
        InvestigationQuery::Count { dimension, value }
        | InvestigationQuery::Absence { dimension, value }
        | InvestigationQuery::Activity {
            pivot: dimension,
            value,
        } => (Some((*dimension, value.as_str())), None),
        InvestigationQuery::CountWhere { filters, .. }
        | InvestigationQuery::AbsenceWhere { filters, .. }
        | InvestigationQuery::DistinctTuple { filters, .. }
        | InvestigationQuery::DenialTrend { filters, .. } => (None, Some(filters)),
        _ => (None, None),
    };
    one.into_iter().chain(
        many.into_iter()
            .flatten()
            .map(|(dim, value)| (*dim, value.as_str())),
    )
}

impl<'a> Presentation<'a> {
    fn set_optional_citations(
        &mut self,
        rows: &[&AggregateRow],
        tuples: &[&TupleRow],
        matching_last: Option<&String>,
        mut remaining: usize,
    ) {
        fn offer(evidence: &mut RowEvidence, cite: Option<String>, remaining: &mut usize) {
            if let Some(cite) = cite.filter(|cite| Some(cite) != evidence.first_citation.as_ref()) {
                // Appending one JSON property adds its encoded length minus the
                // two braces, plus a comma. Citation strings have fixed syntax.
                let extra = serde_json::json!({"last_citation": cite}).to_string().len() - 1;
                if let Some(left) = remaining.checked_sub(extra) {
                    *remaining = left;
                    evidence.last_citation = Some(cite);
                }
            }
        }
        if let Some(evidence) = &mut self.matching_records {
            offer(evidence, matching_last.cloned(), &mut remaining);
        }
        for (row, presented) in rows.iter().zip(&mut self.rows) {
            offer(
                &mut presented.evidence,
                record_citation(&row.last),
                &mut remaining,
            );
        }
        for (row, presented) in tuples.iter().zip(&mut self.tuple_rows) {
            offer(
                &mut presented.evidence,
                record_citation(&row.last),
                &mut remaining,
            );
        }
    }

    fn set_rows(&mut self, rows: &[&'a AggregateRow], tuples: &[&'a TupleRow], grain: DenialGrain) {
        self.rows = rows
            .iter()
            .map(|row| PresentedRow {
                distinct_identities: ((row.dimension == Dimension::PrincipalArn
                    && selector::arn_account(&row.value).is_some())
                    || row.pivot.as_ref().is_some_and(|(dimension, value)| {
                        *dimension == Dimension::PrincipalArn
                            && selector::arn_account(value).is_some()
                    }))
                .then_some(1),
                action_filter: self
                    .action_filter
                    .filter(|_| row.dimension != Dimension::EventName),
                bucket: row.hour_utc.and_then(|hour| bucket(hour, grain)),
                dimension: row.dimension,
                value: &row.value,
                count: row.count,
                maximum_possible: row.maximum_possible,
                first: timestamp(row.first_seconds_utc, row.first_subsecond_nanos),
                last: timestamp(row.last_seconds_utc, row.last_subsecond_nanos),
                follow_up: selector::follow_up_or_witness(
                    row.dimension,
                    &row.value,
                    record_citation(&row.first).as_deref(),
                )
                .into_iter()
                .collect(),
                evidence: RowEvidence::new(
                    &row.first,
                    &row.last,
                    (row.first_seconds_utc, row.first_subsecond_nanos),
                    row.pivot
                        .iter()
                        .map(|(field, value)| (*field, value.as_str()))
                        .chain(std::iter::once((row.dimension, row.value.as_str()))),
                    false,
                ),
            })
            .collect();
        self.tuple_rows = tuples
            .iter()
            .map(|row| PresentedTuple {
                action_filter: self
                    .action_filter
                    .filter(|_| !row.values.contains_key(&Dimension::EventName)),
                bucket: row.hour.and_then(|hour| bucket(hour, grain)),
                account_match: row.account_match,
                distinct_identities: row.distinct_identities,
                values: &row.values,
                count: row.count,
                maximum_possible: row.maximum_possible,
                confirmed_events: self.tuple_distinct_by.map(|_| row.event_count),
                first: timestamp(row.first_time.0, row.first_time.1),
                last: timestamp(row.last_time.0, row.last_time.1),
                follow_up: row
                    .values
                    .iter()
                    .filter_map(|(field, value)| {
                        selector::follow_up_or_witness(
                            *field,
                            value.as_deref()?,
                            record_citation(&row.first).as_deref(),
                        )
                    })
                    .collect(),
                evidence: RowEvidence::new(
                    &row.first,
                    &row.last,
                    row.first_time,
                    row.values
                        .iter()
                        .filter_map(|(field, value)| Some((*field, value.as_deref()?))),
                    false,
                ),
            })
            .collect();
    }

    fn render_bytes(&self, summary: &str) -> Result<Vec<u8>, AppError> {
        let mut bytes = format!("{summary}\n").into_bytes();
        serde_json::to_writer(&mut bytes, self).map_err(|_| invalid())?;
        Ok(bytes)
    }
}

fn displayed_citations(
    presentation: &Presentation<'_>,
    rows: &[&AggregateRow],
    tuples: &[&TupleRow],
) -> Vec<String> {
    let mut cited = BTreeSet::new();
    std::iter::once(crate::citation_support::aggregate_citation(
        presentation.content_sha256,
    ))
    .chain(
        presentation
            .matching_records
            .iter()
            .filter_map(|row| row.first_citation.clone())
            .chain(
                tuples
                    .iter()
                    .flat_map(|row| [&row.first, &row.last])
                    .chain(rows.iter().flat_map(|row| [&row.first, &row.last]))
                    .filter_map(record_citation),
            )
            .filter(|cite| cited.insert(cite.clone()))
            .take(4),
    )
    .collect()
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
    let matching_last = presentation
        .matching_records
        .as_mut()
        .and_then(|row| row.last_citation.take());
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
        presentation.citations = displayed_citations(&presentation, &rows, &tuple_rows);
        presentation.set_rows(&rows, &tuple_rows, grain);
        let bytes = presentation.render_bytes(summary)?;
        if let Some(remaining) = max_bytes.checked_sub(bytes.len()) {
            presentation.set_optional_citations(
                &rows,
                &tuple_rows,
                matching_last.as_ref(),
                remaining,
            );
            let enriched = presentation.render_bytes(summary)?;
            return Ok(if enriched.len() <= max_bytes {
                enriched
            } else {
                bytes
            });
        }
        presentation.omitted_rows = true;
        presentation.rows_omitted_from_display += 1;
        presentation.more_rows = Some(MORE_ROWS);
        if tuple_rows.len() > 1 || (tuple_rows.len() == 1 && rows.is_empty()) {
            tuple_rows.pop();
            continue;
        }
        if rows.is_empty()
            && let Some(identity) = presentation.named_identity.as_mut()
            && identity.rows.pop().is_some()
        {
            identity.omitted_accounts += 1;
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
    fn row_citation_uses_a_complete_original_coordinate() {
        let row = |record| {
            AggregateCoordinate::Resolved(crate::cloudtrail_aggregate::Coordinate {
                original_sha256: "a".repeat(64),
                parquet_sha256: "b".repeat(64),
                row: record,
                record,
            })
        };
        let evidence = RowEvidence::new(
            &row(2),
            &row(6),
            (1_739_000_000, 0),
            std::iter::empty(),
            true,
        );
        assert_eq!(
            evidence.first_citation,
            Some(format!("[{}#2]", "a".repeat(64)))
        );
        assert_eq!(
            evidence.last_citation,
            Some(format!("[{}#6]", "a".repeat(64)))
        );
        assert!(evidence.first_record_query.is_none());
        let same = RowEvidence::new(
            &row(2),
            &row(2),
            (1_739_000_000, 0),
            std::iter::empty(),
            true,
        );
        assert!(same.last_citation.is_none());
    }

    #[test]
    fn unresolved_row_supplies_a_parseable_narrow_record_query() {
        let row = AggregateCoordinate::Indexed {
            parquet: 0,
            row: 1,
            original: 0,
            record: 1,
        };
        let evidence = RowEvidence::new(
            &row,
            &row,
            (1_739_000_000, 0),
            [(Dimension::EventName, "DescribeInstances")].into_iter(),
            true,
        );
        assert!(evidence.first_citation.is_none());
        let value = evidence.first_record_query.unwrap();
        let args: BTreeMap<String, String> = serde_json::from_value(value.clone()).unwrap();
        assert!(
            crate::event_query::EventQuery::parse(&args).is_ok(),
            "{value}"
        );
        let predicate: serde_json::Value = serde_json::from_str(&args["predicates"]).unwrap();
        assert_eq!(predicate[0]["field"], "source.eventName");
    }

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
    #[test]
    fn typed_identity_count_presents_both_citations_without_using_masked_filters() {
        let arguments = |value: &str| {
            BTreeMap::from([
                ("operation".into(), "count".into()),
                (
                    "filter_field".into(),
                    "aws.cloudtrail.user_identity.arn".into(),
                ),
                ("filter_value".into(), value.into()),
            ])
        };
        assert_eq!(
            argument_error(&arguments("arn:aws:iam::<PHONE_aabbccdd>:role/Reader")),
            None,
        );
        let (_, query, _) =
            arguments::parse(&arguments("arn:aws:iam::<PHONE_aabbccdd>:role/Reader")).unwrap();
        assert_eq!(query.named_identity(), Some("name:role/Reader"));
        let hash = "ab".repeat(32);
        let citation = format!("[{hash}#17]");
        let witness = RowEvidence {
            first_citation: Some(citation.clone()),
            last_citation: None,
            first_record_query: None,
        };
        let mut summary = "3 events (complete acquired coverage).".to_owned();
        add_identity_citations(&mut summary, &query, &hash, Some(&witness));
        assert!(summary.contains("3 events (complete acquired coverage)."));
        assert!(summary.contains(&crate::citation_support::aggregate_citation(&hash)));
        assert!(summary.contains(&citation));
    }
}
