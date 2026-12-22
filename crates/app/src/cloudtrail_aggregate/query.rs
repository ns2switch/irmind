use super::{
    AggregateError, Coordinate, Coverage, Descriptor, Dimension, Group, HourlyAggregate, Interval,
    aws_key_alias,
};
use super::{SourceLimitation, Statistics};
use std::collections::{BTreeMap, BTreeSet};

const MAX_RESULT_ROWS: usize = 50;
const MAX_REQUEST_BYTES: usize = 4_096;
const DENIAL_CODES: &[&str] = &[
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "Client.UnauthorizedOperation",
];

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum InvestigationQuery {
    Activity { pivot: Dimension, value: String },
    AccessDenied {},
    Absence { dimension: Dimension, value: String },
    Count { dimension: Dimension, value: String },
    Top { dimension: Dimension },
    Distinct { dimension: Dimension },
}

impl InvestigationQuery {
    pub fn valid_public_selector(&self) -> bool {
        let (dimension, value) = match self {
            Self::Activity { pivot, value } => {
                if !matches!(
                    pivot,
                    Dimension::PrincipalArn | Dimension::SourceIp | Dimension::AccessKey
                ) {
                    return false;
                }
                (pivot, value)
            }
            Self::Absence { dimension, value } | Self::Count { dimension, value } => {
                (dimension, value)
            }
            Self::AccessDenied {} | Self::Top { .. } | Self::Distinct { .. } => return true,
        };
        if *dimension == Dimension::AccessKey {
            return value.is_empty() || aws_key_alias(value);
        }
        value.len() <= 512
            && !value.chars().any(char::is_control)
            && !value.as_bytes().windows(20).any(|part| {
                (part[..4].eq_ignore_ascii_case(b"AKIA") || part[..4].eq_ignore_ascii_case(b"ASIA"))
                    && part[4..].iter().all(u8::is_ascii_alphanumeric)
            })
    }

    pub fn from_arguments(args: &str) -> Result<Self, AggregateError> {
        if args.len() > MAX_REQUEST_BYTES {
            return Err(AggregateError::Limit);
        }
        let mut query: Self = serde_json::from_str(args).map_err(|_| AggregateError::Input)?;
        match &mut query {
            Self::Activity {
                pivot: Dimension::SourceIp,
                value,
            }
            | Self::Absence {
                dimension: Dimension::SourceIp,
                value,
            }
            | Self::Count {
                dimension: Dimension::SourceIp,
                value,
            } => {
                if let Ok(ip) = value.parse::<std::net::IpAddr>() {
                    *value = ip.to_string();
                }
            }
            _ => {}
        }
        Ok(query)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageStatus {
    CompleteAcquiredSources,
    Partial,
}

#[derive(Debug, Eq, PartialEq, serde::Serialize)]
pub struct AggregateRow {
    pub hour_utc: Option<i64>,
    pub pivot: Option<(Dimension, String)>,
    pub dimension: Dimension,
    pub value: String,
    pub count: u64,
    pub first_seconds_utc: i64,
    pub last_seconds_utc: i64,
    pub first_subsecond_nanos: u32,
    pub last_subsecond_nanos: u32,
    pub first: Coordinate,
    pub last: Coordinate,
}

pub struct AggregateAnswer<'a> {
    pub(super) query: InvestigationQuery,
    /// Include the canonical descriptor with an aggregate citation in a signed
    /// report so an independent verifier can identify all required inputs.
    pub descriptor: &'a Descriptor,
    pub coverage: Coverage,
    pub gaps: BTreeMap<String, Vec<Interval>>,
    pub status: CoverageStatus,
    pub rejected_records: u64,
    pub uninterpretable: BTreeMap<Dimension, u64>,
    pub matches_in_acquired_sources: Option<u64>,
    pub distinct_in_acquired_sources: Option<usize>,
    /// Hours where a group straddled a requested boundary.
    pub unresolved_hours: BTreeSet<i64>,
    /// Observed input extends into the requested interval beyond the derivative.
    pub outside_materialized_interval: bool,
    pub rows: Vec<AggregateRow>,
    /// A zero may be attested only relative to the covered acquisition.
    pub absence_in_acquired_sources: bool,
    pub omitted_rows: bool,
    pub omitted_by_dimension: BTreeMap<Dimension, usize>,
}

impl HourlyAggregate {
    /// Evaluate authenticated data and flag boundary groups that cannot be split.
    pub fn investigate(
        &self,
        interval: Interval,
        query: &InvestigationQuery,
        visible_rows: usize,
    ) -> Result<AggregateAnswer<'_>, AggregateError> {
        let captured = self.descriptor.coverage.requested;
        if !(1..=MAX_RESULT_ROWS).contains(&visible_rows) {
            return Err(AggregateError::Limit);
        }
        if !interval.valid() {
            return Err(AggregateError::Coverage);
        }
        let outside_materialized_interval = self
            .descriptor
            .observed
            .first
            .zip(self.descriptor.observed.last)
            .is_some_and(|(first, last)| {
                let relevant_start = (interval.start, 0).max(first);
                let relevant_end = (interval.end, 0);
                if relevant_start >= relevant_end || relevant_start > last {
                    return false;
                }
                relevant_start < (captured.start, 0)
                    || ((captured.end, 0) <= last && captured.end < interval.end)
            });
        self.validate_selector(query)?;
        let mut coverage = self.descriptor.coverage.clone();
        coverage.requested = interval;
        let gaps = coverage.gaps()?;
        let mut rows = BTreeMap::new();
        let by_hour = matches!(query, InvestigationQuery::AccessDenied {});
        let rejected_records = coverage.sources.values().try_fold(0u64, |sum, source| {
            sum.checked_add(source.rejected_records)
                .ok_or(AggregateError::Limit)
        })?;
        let mut uninterpretable = BTreeMap::<Dimension, u64>::new();
        let mut matched_records = 0u64;
        let mut unresolved_hours = BTreeSet::new();
        let first_hour = interval.start.div_euclid(3_600);
        let last_hour = (interval.end - 1).div_euclid(3_600);
        for (group, statistics) in &self.groups {
            if !(first_hour..=last_hour).contains(&group.hour_utc) {
                continue;
            }
            let applies = group.matches_query(query);
            let missing_pivot = group.is_missing_pivot(query);
            if !applies && !missing_pivot {
                continue;
            }
            let first = (
                statistics.first.seconds_utc,
                statistics.first.subsecond_nanos,
            );
            let last = (statistics.last.seconds_utc, statistics.last.subsecond_nanos);
            if last < (interval.start, 0) || first >= (interval.end, 0) {
                continue;
            }
            if first < (interval.start, 0) || last >= (interval.end, 0) {
                unresolved_hours.insert(group.hour_utc);
                continue;
            }
            if missing_pivot || (applies && group.value.is_none()) {
                let count = uninterpretable.entry(group.dimension).or_default();
                *count = count
                    .checked_add(statistics.count)
                    .ok_or(AggregateError::Limit)?;
            }
            if !applies {
                continue;
            }
            let Some(value) = &group.value else {
                continue;
            };
            if matches!(query, InvestigationQuery::AccessDenied {})
                && !DENIAL_CODES.contains(&value.as_str())
                || matches!(query, InvestigationQuery::Absence { value: sought, .. } | InvestigationQuery::Count { value: sought, .. } if value != sought)
            {
                continue;
            }
            if matches!(
                query,
                InvestigationQuery::Absence { .. } | InvestigationQuery::Count { .. }
            ) {
                matched_records = matched_records
                    .checked_add(statistics.count)
                    .ok_or(AggregateError::Limit)?;
            }
            let key = VisibleKey {
                hour: by_hour.then_some(group.hour_utc),
                pivot: group.pivot.as_ref(),
                dimension: group.dimension,
                value,
            };
            retain(&mut rows, key, statistics)?;
        }
        let status = if coverage.unavailable_files > 0
            || rejected_records > 0
            || coverage.sources.values().any(|source| {
                source
                    .known_limitations
                    .contains(&SourceLimitation::RecordsRejected)
            }) {
            CoverageStatus::Partial
        } else {
            CoverageStatus::CompleteAcquiredSources
        };
        let exact = status == CoverageStatus::CompleteAcquiredSources
            && uninterpretable.is_empty()
            && unresolved_hours.is_empty()
            && !outside_materialized_interval;
        let matches_in_acquired_sources = (matches!(
            query,
            InvestigationQuery::Absence { .. } | InvestigationQuery::Count { .. }
        ) && exact)
            .then_some(matched_records);
        let distinct_in_acquired_sources =
            (matches!(query, InvestigationQuery::Distinct { .. }) && exact).then_some(rows.len());
        if matches!(query, InvestigationQuery::Distinct { .. }) {
            rows.clear();
        }
        let mut ranked: Vec<_> = rows.into_iter().collect();
        ranked.sort_unstable_by(|(left_key, left), (right_key, right)| {
            left.dimension
                .cmp(&right.dimension)
                .then_with(|| right.count.cmp(&left.count))
                .then_with(|| left_key.cmp(right_key))
        });
        let mut omitted_by_dimension = BTreeMap::new();
        let mut used = BTreeMap::<Dimension, usize>::new();
        let rows = ranked
            .into_iter()
            .filter_map(|(_, row)| {
                let count = used.entry(row.dimension).or_default();
                if *count == visible_rows {
                    *omitted_by_dimension.entry(row.dimension).or_default() += 1;
                    None
                } else {
                    *count += 1;
                    Some(row)
                }
            })
            .collect();
        Ok(AggregateAnswer {
            query: query.clone(),
            descriptor: &self.descriptor,
            coverage,
            gaps,
            status,
            rows,
            rejected_records,
            uninterpretable,
            matches_in_acquired_sources,
            distinct_in_acquired_sources,
            unresolved_hours,
            outside_materialized_interval,
            absence_in_acquired_sources: matches!(query, InvestigationQuery::Absence { .. })
                && matches_in_acquired_sources == Some(0),
            omitted_rows: !omitted_by_dimension.is_empty(),
            omitted_by_dimension,
        })
    }

    fn validate_selector(&self, query: &InvestigationQuery) -> Result<(), AggregateError> {
        let selector = match query {
            InvestigationQuery::Activity { pivot, value } => {
                if !matches!(
                    pivot,
                    Dimension::PrincipalArn | Dimension::SourceIp | Dimension::AccessKey
                ) {
                    return Err(AggregateError::Input);
                }
                Some((*pivot, value.as_str()))
            }
            InvestigationQuery::Absence { dimension, value }
            | InvestigationQuery::Count { dimension, value } => Some((*dimension, value.as_str())),
            InvestigationQuery::Top { dimension } | InvestigationQuery::Distinct { dimension } => {
                if !self.descriptor.dimensions.contains(dimension) {
                    return Err(AggregateError::Input);
                }
                None
            }
            InvestigationQuery::AccessDenied {} => None,
        };
        if let Some((dimension, value)) = selector {
            if !self.descriptor.dimensions.contains(&dimension)
                || value.len() > 512
                || value.chars().any(char::is_control)
            {
                return Err(AggregateError::Input);
            }
            if dimension == Dimension::AccessKey
                && !value.is_empty()
                && (!aws_key_alias(value)
                    || !self.groups.keys().any(|group| {
                        group.pivot.is_none()
                            && group.dimension == dimension
                            && group.value.as_deref() == Some(value)
                    }))
            {
                return Err(AggregateError::Input);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct VisibleKey<'a> {
    hour: Option<i64>,
    pivot: Option<&'a (Dimension, String)>,
    dimension: Dimension,
    value: &'a str,
}

fn retain<'a>(
    rows: &mut BTreeMap<VisibleKey<'a>, AggregateRow>,
    key: VisibleKey<'a>,
    stats: &Statistics,
) -> Result<(), AggregateError> {
    if let Some(row) = rows.get_mut(&key) {
        row.count = row
            .count
            .checked_add(stats.count)
            .ok_or(AggregateError::Limit)?;
        let first = (row.first_seconds_utc, row.first_subsecond_nanos, &row.first);
        let last = (row.last_seconds_utc, row.last_subsecond_nanos, &row.last);
        if (
            stats.first.seconds_utc,
            stats.first.subsecond_nanos,
            &stats.first.coordinate,
        ) < first
        {
            row.first_seconds_utc = stats.first.seconds_utc;
            row.first_subsecond_nanos = stats.first.subsecond_nanos;
            row.first = stats.first.coordinate.clone();
        }
        if (
            stats.last.seconds_utc,
            stats.last.subsecond_nanos,
            &stats.last.coordinate,
        ) > last
        {
            row.last_seconds_utc = stats.last.seconds_utc;
            row.last_subsecond_nanos = stats.last.subsecond_nanos;
            row.last = stats.last.coordinate.clone();
        }
        return Ok(());
    }
    rows.insert(
        key,
        AggregateRow {
            hour_utc: key.hour,
            pivot: key.pivot.cloned(),
            dimension: key.dimension,
            value: key.value.into(),
            count: stats.count,
            first_seconds_utc: stats.first.seconds_utc,
            last_seconds_utc: stats.last.seconds_utc,
            first_subsecond_nanos: stats.first.subsecond_nanos,
            last_subsecond_nanos: stats.last.subsecond_nanos,
            first: stats.first.coordinate.clone(),
            last: stats.last.coordinate.clone(),
        },
    );
    Ok(())
}

impl Group {
    fn is_missing_pivot(&self, query: &InvestigationQuery) -> bool {
        let dimension = match query {
            InvestigationQuery::Activity { pivot, .. } => *pivot,
            InvestigationQuery::AccessDenied {} => Dimension::PrincipalArn,
            InvestigationQuery::Absence { .. }
            | InvestigationQuery::Count { .. }
            | InvestigationQuery::Top { .. }
            | InvestigationQuery::Distinct { .. } => return false,
        };
        self.pivot.is_none() && self.dimension == dimension && self.value.is_none()
    }

    fn matches_query(&self, query: &InvestigationQuery) -> bool {
        match query {
            InvestigationQuery::Activity { pivot, value } => self
                .pivot
                .as_ref()
                .is_some_and(|(dimension, key)| dimension == pivot && key == value),
            InvestigationQuery::AccessDenied {} => {
                self.pivot
                    .as_ref()
                    .is_some_and(|(dimension, _)| *dimension == Dimension::PrincipalArn)
                    && self.dimension == Dimension::ErrorCode
            }
            InvestigationQuery::Absence { dimension, .. }
            | InvestigationQuery::Count { dimension, .. }
            | InvestigationQuery::Top { dimension }
            | InvestigationQuery::Distinct { dimension } => {
                self.pivot.is_none() && self.dimension == *dimension
            }
        }
    }
}
