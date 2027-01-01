use super::Witness;
use super::{
    AggregateCoordinate, AggregateError, Coverage, Descriptor, Dimension, Group, HourlyAggregate,
    Interval, aws_key_alias,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DenialGrain {
    Hour,
    Day,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum InvestigationQuery {
    Activity {
        pivot: Dimension,
        value: String,
    },
    AccessDenied {},
    DenialTrend {
        grain: DenialGrain,
        codes: BTreeSet<String>,
        #[serde(default)]
        filters: BTreeMap<Dimension, String>,
    },
    Absence {
        dimension: Dimension,
        value: String,
    },
    Count {
        dimension: Dimension,
        value: String,
    },
    Top {
        dimension: Dimension,
    },
    Distinct {
        dimension: Dimension,
    },
    DistinctTuple {
        dimensions: BTreeSet<Dimension>,
        #[serde(default)]
        ranked: bool,
        #[serde(default)]
        rank_by_distinct: Option<Dimension>,
        #[serde(default)]
        filters: BTreeMap<Dimension, String>,
        #[serde(default)]
        missing: BTreeSet<Dimension>,
    },
    CountWhere {
        #[serde(default)]
        filters: BTreeMap<Dimension, String>,
        #[serde(default)]
        missing: BTreeSet<Dimension>,
    },
    AbsenceWhere {
        #[serde(default)]
        filters: BTreeMap<Dimension, String>,
        #[serde(default)]
        missing: BTreeSet<Dimension>,
    },
}

impl InvestigationQuery {
    pub fn valid_public_selector(&self) -> bool {
        if matches!(self, Self::DistinctTuple { dimensions, ranked, rank_by_distinct, .. } if dimensions.is_empty() || rank_by_distinct.is_some_and(|dimension| !ranked || dimensions.contains(&dimension)))
        {
            return false;
        }
        let (dimension, value) = match self {
            Self::CountWhere { filters, missing }
            | Self::AbsenceWhere { filters, missing }
            | Self::DistinctTuple {
                filters, missing, ..
            } => {
                return missing
                    .iter()
                    .all(|dimension| !filters.contains_key(dimension))
                    && filters.iter().all(|(dimension, value)| {
                        Self::Count {
                            dimension: *dimension,
                            value: value.clone(),
                        }
                        .valid_public_selector()
                    });
            }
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
            Self::DenialTrend { codes, filters, .. } => {
                return !codes.is_empty()
                    && filters
                        .iter()
                        .all(|(dimension, value)| super::selector::allowed(*dimension, value))
                    && codes
                        .iter()
                        .all(|code| DENIAL_CODES.contains(&code.as_str()));
            }
            Self::AccessDenied {} | Self::Top { .. } | Self::Distinct { .. } => return true,
        };
        super::selector::allowed(*dimension, value)
    }

    pub(super) fn uses_combination_reducer(&self) -> bool {
        matches!(
            self,
            Self::Count { .. }
                | Self::Absence { .. }
                | Self::CountWhere { .. }
                | Self::AbsenceWhere { .. }
                | Self::DistinctTuple { .. }
        ) || matches!(self, Self::Activity { .. }) && self.named_identity().is_some()
            || matches!(self, Self::DenialTrend { filters, .. } if !filters.is_empty())
    }

    pub(crate) fn named_identity(&self) -> Option<&str> {
        let value = match self {
            Self::Count {
                dimension: Dimension::PrincipalArn,
                value,
            }
            | Self::Absence {
                dimension: Dimension::PrincipalArn,
                value,
            }
            | Self::Activity {
                pivot: Dimension::PrincipalArn,
                value,
            } => value,
            Self::CountWhere { filters, .. }
            | Self::AbsenceWhere { filters, .. }
            | Self::DistinctTuple { filters, .. }
            | Self::DenialTrend { filters, .. } => filters.get(&Dimension::PrincipalArn)?,
            _ => return None,
        };
        super::selector::iam_selector(value)?;
        Some(value)
    }

    pub fn dimensions(&self) -> BTreeSet<Dimension> {
        match self {
            Self::Activity { .. } if self.named_identity().is_some() => {
                [Dimension::PrincipalArn, Dimension::SourceIp].into()
            }
            Self::Activity { .. } => super::ALL_DIMENSIONS.into(),
            Self::AccessDenied {} => [Dimension::PrincipalArn, Dimension::ErrorCode].into(),
            Self::DenialTrend { filters, .. } if !filters.is_empty() => filters
                .keys()
                .copied()
                .chain([Dimension::ErrorCode, Dimension::PrincipalArn])
                .collect(),
            Self::DenialTrend { .. } => [Dimension::ErrorCode].into(),
            Self::Absence { dimension, .. }
            | Self::Count { dimension, .. }
            | Self::Top { dimension }
            | Self::Distinct { dimension } => [*dimension].into(),
            Self::DistinctTuple {
                dimensions,
                rank_by_distinct,
                filters,
                missing,
                ..
            } => dimensions
                .iter()
                .chain(filters.keys())
                .chain(missing)
                .chain(rank_by_distinct)
                .chain([&Dimension::PrincipalArn])
                .copied()
                .collect(),
            Self::CountWhere { filters, missing } | Self::AbsenceWhere { filters, missing } => {
                filters.keys().chain(missing).copied().collect()
            }
        }
    }

    pub fn needs_key_alias(&self) -> bool {
        match self {
            Self::Activity { pivot, .. } => *pivot == Dimension::AccessKey,
            Self::Count { dimension, .. } | Self::Absence { dimension, .. } => {
                *dimension == Dimension::AccessKey
            }
            Self::CountWhere { filters, .. }
            | Self::AbsenceWhere { filters, .. }
            | Self::DistinctTuple { filters, .. }
            | Self::DenialTrend { filters, .. } => filters.contains_key(&Dimension::AccessKey),
            _ => false,
        }
    }

    pub const fn keeps_hourly_groups(&self) -> bool {
        matches!(self, Self::AccessDenied {} | Self::DenialTrend { .. })
    }

    /// Exclude combinations that cannot affect the result. A matching alias
    /// stays visible to the reducer even outside the requested interval.
    pub fn may_affect(
        &self,
        fields: &BTreeMap<Dimension, String>,
        absent: &BTreeSet<Dimension>,
    ) -> bool {
        let could_equal = |dimension: Dimension, wanted: &str| {
            fields.get(&dimension).map_or_else(
                || !absent.contains(&dimension),
                |actual| matches_dimension(dimension, actual, wanted),
            )
        };
        match self {
            Self::CountWhere { filters, missing }
            | Self::AbsenceWhere { filters, missing }
            | Self::DistinctTuple {
                filters, missing, ..
            } => {
                if let Some(alias) = filters.get(&Dimension::AccessKey)
                    && fields.get(&Dimension::AccessKey) == Some(alias)
                {
                    return true;
                }
                filters
                    .iter()
                    .all(|(dimension, value)| could_equal(*dimension, value))
                    && missing
                        .iter()
                        .all(|dimension| !fields.contains_key(dimension))
            }
            Self::Count { dimension, value }
            | Self::Absence { dimension, value }
            | Self::Activity {
                pivot: dimension,
                value,
            } => could_equal(*dimension, value),
            Self::Top { dimension } | Self::Distinct { dimension } => !absent.contains(dimension),
            Self::AccessDenied {} => fields.get(&Dimension::ErrorCode).map_or_else(
                || !absent.contains(&Dimension::ErrorCode),
                |value| DENIAL_CODES.contains(&value.as_str()),
            ),
            Self::DenialTrend { codes, filters, .. } => {
                fields.get(&Dimension::ErrorCode).map_or_else(
                    || !absent.contains(&Dimension::ErrorCode),
                    |value| codes.contains(value),
                ) && filters
                    .iter()
                    .all(|(field, value)| could_equal(*field, value))
            }
        }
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
            Self::CountWhere { filters, .. }
            | Self::AbsenceWhere { filters, .. }
            | Self::DistinctTuple { filters, .. } => {
                if let Some(value) = filters.get_mut(&Dimension::SourceIp)
                    && let Ok(ip) = value.parse::<std::net::IpAddr>()
                {
                    *value = ip.to_string();
                }
            }
            _ => {}
        }
        Ok(query)
    }
}

fn matches_dimension(dimension: Dimension, actual: &str, expected: &str) -> bool {
    if dimension == Dimension::PrincipalArn && expected.starts_with("name:") {
        super::selector::iam_matches(actual, expected)
    } else {
        actual == expected
    }
}

#[derive(Clone, Copy)]
pub struct CombinationQuery<'a> {
    pub interval: Interval,
    pub operation: &'a InvestigationQuery,
}

#[derive(Default)]
pub(super) struct CombinedCount {
    matches: u64,
    unknown: BTreeMap<Dimension, u64>,
    unresolved: BTreeSet<i64>,
    witness: Option<Statistics>,
    known_alias: bool,
    possible: u64,
    unresolved_witnesses: Vec<AggregateCoordinate>,
    distinct: BTreeMap<TupleKey, TupleStatistics>,
    accounts: BTreeMap<(String, String), Statistics>,
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct TupleKey {
    hour: Option<i64>,
    values: Vec<Option<String>>,
    account: Option<(String, String)>,
}

struct TupleStatistics {
    identities: BTreeSet<String>,
    identity_unknown: bool,
    events: Statistics,
    unique_values: BTreeSet<String>,
}

impl TupleStatistics {
    fn rank(&self, by_values: bool) -> u64 {
        if by_values {
            self.unique_values.len() as u64
        } else {
            self.events.count
        }
    }
}

impl CombinedCount {
    fn record_account(
        &mut self,
        account: (String, String),
        stats: &Statistics,
        available: &mut usize,
    ) -> Result<(), AggregateError> {
        use std::collections::btree_map::Entry;
        match self.accounts.entry(account) {
            Entry::Occupied(mut entry) => {
                let current = entry.get_mut();
                current.count = current
                    .count
                    .checked_add(stats.count)
                    .ok_or(AggregateError::Limit)?;
                current.first = current.first.clone().min(stats.first.clone());
                current.last = current.last.clone().max(stats.last.clone());
            }
            Entry::Vacant(entry) => {
                *available = available
                    .checked_sub(256 + entry.key().0.len() + entry.key().1.len())
                    .ok_or(AggregateError::Limit)?;
                entry.insert(stats.clone());
            }
        }
        Ok(())
    }

    fn account_ordinals(&self) -> BTreeMap<&(String, String), usize> {
        self.accounts
            .keys()
            .enumerate()
            .map(|(index, key)| (key, index + 1))
            .collect()
    }

    fn bounds(&self, complete: bool, distinct: bool) -> Result<CountBounds, AggregateError> {
        let count = if distinct {
            u64::try_from(self.distinct.len()).map_err(|_| AggregateError::Limit)?
        } else {
            self.matches
        };
        Ok(CountBounds {
            minimum_confirmed: count,
            maximum_possible: if complete {
                Some(
                    count
                        .checked_add(self.possible)
                        .ok_or(AggregateError::Limit)?,
                )
            } else {
                None
            },
            possibly_matching_unresolved_records: self.possible,
            unresolved_witnesses: self.unresolved_witnesses.clone(),
        })
    }

    fn ranked_tuples(
        &self,
        dimensions: &BTreeSet<Dimension>,
        limit: usize,
        complete: bool,
        by_values: bool,
    ) -> Result<(Vec<TupleRow>, bool), AggregateError> {
        let mut sorted: Vec<_> = self.distinct.iter().collect();
        sorted.sort_unstable_by(|(left_key, left), (right_key, right)| {
            right
                .rank(by_values)
                .cmp(&left.rank(by_values))
                .then_with(|| left_key.cmp(right_key))
        });
        let competing = sorted
            .get(1)
            .map_or(0, |(_, stats)| stats.rank(by_values))
            .checked_add(self.possible)
            .ok_or(AggregateError::Limit)?;
        let certain = complete
            && sorted
                .first()
                .is_some_and(|(_, stats)| stats.rank(by_values) > competing);
        let accounts = self.account_ordinals();
        let rows = sorted
            .into_iter()
            .take(limit)
            .map(|(key, stats)| {
                Ok(TupleRow {
                    values: dimensions
                        .iter()
                        .copied()
                        .zip(key.values.iter().cloned())
                        .collect(),
                    count: stats.rank(by_values),
                    maximum_possible: if complete {
                        Some(
                            stats
                                .rank(by_values)
                                .checked_add(self.possible)
                                .ok_or(AggregateError::Limit)?,
                        )
                    } else {
                        None
                    },
                    event_count: stats.events.count,
                    hour: key.hour,
                    account_match: key
                        .account
                        .as_ref()
                        .and_then(|key| accounts.get(key).copied()),
                    distinct_identities: (complete
                        && self.possible == 0
                        && !stats.identity_unknown)
                        .then_some(stats.identities.len()),
                    first_time: (
                        stats.events.first.seconds_utc,
                        stats.events.first.subsecond_nanos,
                    ),
                    last_time: (
                        stats.events.last.seconds_utc,
                        stats.events.last.subsecond_nanos,
                    ),
                    first: stats.events.first.coordinate.clone(),
                    last: stats.events.last.coordinate.clone(),
                })
            })
            .collect::<Result<_, AggregateError>>()?;
        Ok((rows, certain))
    }

    #[cfg(test)]
    fn include(
        &mut self,
        query: &InvestigationQuery,
        interval: Interval,
        group: &super::CombinationRow,
        stats: &Statistics,
    ) -> Result<(), AggregateError> {
        let mut available = usize::MAX;
        self.include_with_budget(query, interval, group, stats, &mut available)
    }

    fn add_possible(
        &mut self,
        stats: &Statistics,
        interval: Interval,
    ) -> Result<(), AggregateError> {
        self.possible = self
            .possible
            .checked_add(stats.count)
            .ok_or(AggregateError::Limit)?;
        if self.unresolved_witnesses.len() < 4 {
            let witness = if stats.first.seconds_utc >= interval.start {
                &stats.first
            } else {
                &stats.last
            };
            if (interval.start..interval.end).contains(&witness.seconds_utc) {
                self.unresolved_witnesses.push(witness.coordinate.clone());
            }
        }
        Ok(())
    }

    fn insert_tuple(
        &mut self,
        tuple: TupleKey,
        stats: &Statistics,
        distinct_value: Option<&String>,
        identity: Option<&str>,
        available: &mut usize,
    ) -> Result<(), AggregateError> {
        use std::collections::btree_map::Entry;
        let entry = match self.distinct.entry(tuple) {
            Entry::Occupied(entry) => {
                let entry = entry.into_mut();
                entry.events.count = entry
                    .events
                    .count
                    .checked_add(stats.count)
                    .ok_or(AggregateError::Limit)?;
                entry.events.first = entry.events.first.clone().min(stats.first.clone());
                entry.events.last = entry.events.last.clone().max(stats.last.clone());
                entry
            }
            Entry::Vacant(entry) => {
                let charge = 256
                    + entry
                        .key()
                        .values
                        .iter()
                        .map(|value| 48 + value.as_ref().map_or(0, String::len))
                        .sum::<usize>()
                    + entry
                        .key()
                        .account
                        .as_ref()
                        .map_or(0, |(p, a)| p.len() + a.len());
                *available = available.checked_sub(charge).ok_or(AggregateError::Limit)?;
                entry.insert(TupleStatistics {
                    events: stats.clone(),
                    identities: BTreeSet::new(),
                    identity_unknown: false,
                    unique_values: BTreeSet::new(),
                })
            }
        };
        match identity.filter(|arn| super::selector::arn_account(arn).is_some()) {
            Some(arn) if !entry.identities.contains(arn) => {
                *available = available
                    .checked_sub(64 + arn.len())
                    .ok_or(AggregateError::Limit)?;
                entry.identities.insert(arn.to_owned());
            }
            None => entry.identity_unknown = true,
            _ => {}
        }
        if let Some(value) = distinct_value
            && !entry.unique_values.contains(value)
        {
            *available = available
                .checked_sub(64 + value.len())
                .ok_or(AggregateError::Limit)?;
            entry.unique_values.insert(value.clone());
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "check every filter before adding a counted or unresolved combination"
    )]
    pub(super) fn include_with_budget(
        &mut self,
        query: &InvestigationQuery,
        interval: Interval,
        group: &super::CombinationRow,
        stats: &Statistics,
        available: &mut usize,
    ) -> Result<(), AggregateError> {
        let (single, filters, missing) = match query {
            InvestigationQuery::Count { dimension, value }
            | InvestigationQuery::Absence { dimension, value }
            | InvestigationQuery::Activity {
                pivot: dimension,
                value,
            } => (Some((*dimension, value)), None, None),
            InvestigationQuery::CountWhere { filters, missing }
            | InvestigationQuery::AbsenceWhere { filters, missing }
            | InvestigationQuery::DistinctTuple {
                filters, missing, ..
            } => (None, Some(filters), Some(missing)),
            InvestigationQuery::DenialTrend { filters, .. } => (None, Some(filters), None),
            _ => return Err(AggregateError::Input),
        };
        let filters = single
            .into_iter()
            .chain(filters.into_iter().flatten().map(|(d, v)| (*d, v)));
        if let Some((_, alias)) = filters.clone().find(|(d, _)| *d == Dimension::AccessKey) {
            self.known_alias |= group.fields.get(&Dimension::AccessKey) == Some(alias);
        }
        let first = (stats.first.seconds_utc, stats.first.subsecond_nanos);
        let last = (stats.last.seconds_utc, stats.last.subsecond_nanos);
        if last < (interval.start, 0) || first >= (interval.end, 0) {
            return Ok(());
        }
        let mut unknown = BTreeSet::new();
        if let InvestigationQuery::DenialTrend { codes, .. } = query {
            match group.fields.get(&Dimension::ErrorCode) {
                Some(code) if codes.contains(code) => {}
                Some(_) => return Ok(()),
                None if group.absent.contains(&Dimension::ErrorCode) => return Ok(()),
                None => {
                    unknown.insert(Dimension::ErrorCode);
                }
            }
        }
        for (dimension, expected) in filters {
            match group.fields.get(&dimension) {
                Some(actual) if matches_dimension(dimension, actual, expected) => {}
                Some(_) => return Ok(()),
                None if group.absent.contains(&dimension) => return Ok(()),
                None => {
                    unknown.insert(dimension);
                }
            }
        }
        for dimension in missing.into_iter().flatten() {
            if group.fields.contains_key(dimension) {
                return Ok(());
            }
            if !group.absent.contains(dimension) {
                unknown.insert(*dimension);
            }
        }
        let identity = group
            .fields
            .get(&Dimension::PrincipalArn)
            .map(String::as_str);
        let account = if query.named_identity().is_some() {
            identity
                .and_then(super::selector::arn_account)
                .map(|(p, a)| (p.to_owned(), a.to_owned()))
        } else {
            None
        };
        let mut distinct_value = None;
        let distinct = match query {
            InvestigationQuery::DistinctTuple {
                dimensions,
                rank_by_distinct,
                ..
            } => {
                if let Some(field) = rank_by_distinct {
                    if group.absent.contains(field) {
                        return Ok(());
                    }
                    distinct_value = group.fields.get(field);
                    if distinct_value.is_none() {
                        unknown.insert(*field);
                    }
                }
                if dimensions
                    .iter()
                    .all(|dimension| group.absent.contains(dimension))
                {
                    return Ok(());
                }
                let tuple: Vec<_> = dimensions
                    .iter()
                    .map(|dimension| {
                        let value = group.fields.get(dimension);
                        if value.is_none() && !group.absent.contains(dimension) {
                            unknown.insert(*dimension);
                        }
                        value.cloned()
                    })
                    .collect();
                Some(tuple)
            }
            InvestigationQuery::DenialTrend { .. } => {
                Some(vec![group.fields.get(&Dimension::ErrorCode).cloned()])
            }
            InvestigationQuery::Activity { .. } => {
                let address = group.fields.get(&Dimension::SourceIp).cloned();
                // An unavailable or absent address still belongs to the account total.
                Some(vec![address])
            }
            _ => None,
        };
        let cut = first < (interval.start, 0) || last >= (interval.end, 0);
        if cut || !unknown.is_empty() {
            self.add_possible(stats, interval)?;
        }
        if cut {
            self.unresolved.insert(group.hour);
        } else if unknown.is_empty() {
            if let Some(account) = account.clone() {
                self.record_account(account, stats, available)?;
            }
            if let Some(values) = distinct {
                self.insert_tuple(
                    TupleKey {
                        hour: ranking_bucket(query, group.hour),
                        values,
                        account,
                    },
                    stats,
                    distinct_value,
                    identity,
                    available,
                )?;
            }
            self.matches = self
                .matches
                .checked_add(stats.count)
                .ok_or(AggregateError::Limit)?;
            if let Some(witness) = &mut self.witness {
                witness.first = witness.first.clone().min(stats.first.clone());
                witness.last = witness.last.clone().max(stats.last.clone());
            } else {
                self.witness = Some(stats.clone());
            }
        } else {
            for dimension in unknown {
                let count = self.unknown.entry(dimension).or_default();
                *count = count
                    .checked_add(stats.count)
                    .ok_or(AggregateError::Limit)?;
            }
        }
        Ok(())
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
    pub maximum_possible: Option<u64>,
    pub first_seconds_utc: i64,
    pub last_seconds_utc: i64,
    pub first_subsecond_nanos: u32,
    pub last_subsecond_nanos: u32,
    pub first: AggregateCoordinate,
    pub last: AggregateCoordinate,
}

#[derive(serde::Serialize)]
pub struct TupleRow {
    pub values: BTreeMap<Dimension, Option<String>>,
    pub count: u64,
    pub maximum_possible: Option<u64>,
    #[serde(skip)]
    pub(crate) event_count: u64,
    #[serde(skip)]
    pub(crate) hour: Option<i64>,
    #[serde(skip)]
    pub(crate) account_match: Option<usize>,
    #[serde(skip)]
    pub(crate) distinct_identities: Option<usize>,
    #[serde(skip)]
    pub(crate) first_time: (i64, u32),
    #[serde(skip)]
    pub(crate) last_time: (i64, u32),
    pub first: AggregateCoordinate,
    pub last: AggregateCoordinate,
}

#[derive(serde::Serialize)]
pub struct CountBounds {
    pub minimum_confirmed: u64,
    pub maximum_possible: Option<u64>,
    pub possibly_matching_unresolved_records: u64,
    pub unresolved_witnesses: Vec<AggregateCoordinate>,
}

pub(crate) struct AccountRow {
    pub(crate) matched_events: u64,
    pub(crate) first: Witness,
    pub(crate) last: Witness,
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
    pub count_bounds: Option<CountBounds>,
    pub distinct_bounds: Option<CountBounds>,
    pub leading_rank_certain: Option<bool>,
    pub distinct_in_acquired_sources: Option<usize>,
    /// Hours where a group straddled a requested boundary.
    pub unresolved_hours: BTreeSet<i64>,
    /// Observed input extends into the requested interval beyond the derivative.
    pub outside_materialized_interval: bool,
    pub(crate) matching_witness: Option<(Witness, Witness)>,
    pub(crate) named_account_count: Option<usize>,
    pub(crate) named_account_rows: usize,
    pub(crate) addresses_omitted: usize,
    pub(crate) named_accounts: Vec<AccountRow>,
    pub(crate) named_accounts_omitted: usize,
    pub(crate) activity_first: Option<(i64, u32)>,
    pub(crate) activity_last: Option<(i64, u32)>,
    pub rows: Vec<AggregateRow>,
    pub tuple_rows: Vec<TupleRow>,
    /// A zero may be attested only relative to the covered acquisition.
    pub absence_in_acquired_sources: bool,
    pub omitted_rows: bool,
    pub omitted_by_dimension: BTreeMap<Dimension, usize>,
}

fn validate_requested_interval(interval: Interval) -> Result<(), AggregateError> {
    interval
        .valid()
        .then_some(())
        .ok_or(AggregateError::Coverage)
}

impl HourlyAggregate {
    /// Evaluate authenticated data and flag boundary groups that cannot be split.
    #[expect(
        clippy::too_many_lines,
        reason = "assemble coverage and exactness from the same authenticated reduction"
    )]
    pub fn investigate<'a>(
        &'a self,
        interval: Interval,
        query: &InvestigationQuery,
        visible_rows: usize,
    ) -> Result<AggregateAnswer<'a>, AggregateError> {
        if !(1..=MAX_RESULT_ROWS).contains(&visible_rows) {
            return Err(AggregateError::Limit);
        }
        validate_requested_interval(interval)?;
        let outside_materialized_interval = self.has_materialized_gap(interval);
        self.validate_selector(query)?;
        let mut coverage = self.descriptor.coverage.clone();
        coverage.requested = interval;
        let gaps = coverage.gaps()?;
        let mut matches = Collected::default();
        if let Some(combined) = self.combined.as_ref() {
            matches.include_combined(query, combined)?;
        } else {
            self.collect_rows(interval, query, &mut matches)?;
        }
        let Collected {
            mut rows,
            uninterpretable,
            unresolved_hours,
            matched_records,
            uncertain_by_bucket,
        } = matches;
        let rejected_records = coverage.sources.values().try_fold(0u64, |sum, source| {
            sum.checked_add(source.rejected_records)
                .ok_or(AggregateError::Limit)
        })?;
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
        let matches_in_acquired_sources =
            (matches!(
                query,
                InvestigationQuery::Absence { .. }
                    | InvestigationQuery::Count { .. }
                    | InvestigationQuery::CountWhere { .. }
                    | InvestigationQuery::AbsenceWhere { .. }
                    | InvestigationQuery::DenialTrend { .. }
            ) || matches!(query, InvestigationQuery::Activity { .. }) && self.combined.is_some())
            .then_some(matched_records)
            .filter(|_| exact);

        let distinct_in_acquired_sources =
            (matches!(query, InvestigationQuery::Distinct { .. }) && exact).then_some(rows.len());
        if matches!(query, InvestigationQuery::Distinct { .. }) {
            rows.clear();
        }
        let is_tuple = matches!(query, InvestigationQuery::DistinctTuple { .. });
        let bounds = self
            .combined
            .as_ref()
            .map(|counts| {
                counts.bounds(
                    status == CoverageStatus::CompleteAcquiredSources
                        && !outside_materialized_interval,
                    is_tuple,
                )
            })
            .transpose()?;
        let (count_bounds, distinct_bounds) = if is_tuple {
            (None, bounds)
        } else {
            (bounds, None)
        };
        let distinct_in_acquired_sources = if is_tuple && exact {
            self.combined.as_ref().map(|counts| counts.distinct.len())
        } else {
            distinct_in_acquired_sources
        };
        let coverage_complete =
            status == CoverageStatus::CompleteAcquiredSources && !outside_materialized_interval;
        let mut leading_rank_certain =
            annotate_rank_bounds(query, &mut rows, &uncertain_by_bucket, coverage_complete)?;
        let mut tuple_rows = Vec::new();
        if let InvestigationQuery::DistinctTuple {
            dimensions,
            ranked: true,
            rank_by_distinct,
            ..
        } = query
            && let Some(combined) = self.combined.as_ref()
        {
            let (ranked, certain) = combined.ranked_tuples(
                dimensions,
                visible_rows,
                coverage_complete,
                rank_by_distinct.is_some(),
            )?;
            leading_rank_certain = Some(certain);
            tuple_rows = ranked;
        }
        if matches!(query, InvestigationQuery::Activity { .. })
            && let Some(combined) = self.combined.as_ref()
        {
            tuple_rows = combined
                .ranked_tuples(
                    &[Dimension::SourceIp].into(),
                    visible_rows,
                    coverage_complete,
                    false,
                )?
                .0;
        }
        if matches!(query, InvestigationQuery::DenialTrend { .. })
            && let Some(combined) = self.combined.as_ref()
        {
            tuple_rows = combined
                .ranked_tuples(
                    &[Dimension::ErrorCode].into(),
                    visible_rows,
                    coverage_complete,
                    false,
                )?
                .0;
        }
        let addresses_omitted = if matches!(
            query,
            InvestigationQuery::Activity { .. } | InvestigationQuery::DenialTrend { .. }
        ) {
            self.combined
                .as_ref()
                .map_or(0, |c| c.distinct.len().saturating_sub(tuple_rows.len()))
        } else {
            0
        };
        let mut named_accounts = Vec::new();
        let mut named_accounts_omitted = 0;
        let mut named_account_count = None;
        if query.named_identity().is_some()
            && let Some(combined) = self.combined.as_ref()
        {
            named_account_count = exact.then_some(combined.accounts.len());
            named_accounts_omitted = combined.accounts.len().saturating_sub(visible_rows);
            for stats in combined.accounts.values().take(visible_rows) {
                named_accounts.push(AccountRow {
                    matched_events: stats.count,
                    first: stats.first.clone(),
                    last: stats.last.clone(),
                });
            }
        }
        let (activity_first, activity_last) =
            if matches!(query, InvestigationQuery::Activity { .. }) {
                (
                    rows.values()
                        .map(|r| (r.first_seconds_utc, r.first_subsecond_nanos))
                        .min(),
                    rows.values()
                        .map(|r| (r.last_seconds_utc, r.last_subsecond_nanos))
                        .max(),
                )
            } else {
                (None, None)
            };
        let (mut rows, omitted_by_dimension) = rank_rows(rows, visible_rows);
        let mut count_bounds = count_bounds;
        let mut distinct_bounds = distinct_bounds;
        let mut matching_witness = matches!(
            query,
            InvestigationQuery::Count { .. }
                | InvestigationQuery::CountWhere { .. }
                | InvestigationQuery::Absence { .. }
                | InvestigationQuery::AbsenceWhere { .. }
        )
        .then(|| self.combined.as_ref()?.witness.as_ref())
        .flatten()
        .map(|witness| (witness.first.clone(), witness.last.clone()));
        self.resolve_witnesses(
            &mut rows,
            &mut tuple_rows,
            count_bounds.iter_mut().chain(distinct_bounds.iter_mut()),
            &mut matching_witness,
            &mut named_accounts,
        )?;
        Ok(AggregateAnswer {
            query: query.clone(),
            descriptor: &self.descriptor,
            coverage,
            gaps,
            status,
            rows,
            tuple_rows,
            matching_witness,
            named_account_count,
            named_account_rows: named_accounts.len() + named_accounts_omitted,
            addresses_omitted,
            named_accounts,
            named_accounts_omitted,
            activity_first,
            activity_last,
            rejected_records,
            uninterpretable,
            matches_in_acquired_sources,
            count_bounds,
            distinct_bounds,
            leading_rank_certain,
            distinct_in_acquired_sources,
            unresolved_hours,
            outside_materialized_interval,
            absence_in_acquired_sources: matches!(
                query,
                InvestigationQuery::Absence { .. } | InvestigationQuery::AbsenceWhere { .. }
            ) && matches_in_acquired_sources == Some(0),
            omitted_rows: !omitted_by_dimension.is_empty(),
            omitted_by_dimension,
        })
    }

    fn resolve_witnesses<'a>(
        &self,
        rows: &mut [AggregateRow],
        tuples: &mut [TupleRow],
        bounds: impl Iterator<Item = &'a mut CountBounds>,
        matching_witness: &mut Option<(Witness, Witness)>,
        accounts: &mut [AccountRow],
    ) -> Result<(), AggregateError> {
        if self.descriptor.combination.is_some() {
            let files: Vec<_> = self
                .descriptor
                .parquet_sha256
                .iter()
                .map(String::as_str)
                .collect();
            let originals: Vec<_> = self
                .descriptor
                .coverage
                .sources
                .keys()
                .map(String::as_str)
                .collect();
            for row in rows {
                row.first.resolve(&files, &originals)?;
                row.last.resolve(&files, &originals)?;
            }
            for row in tuples {
                row.first.resolve(&files, &originals)?;
                row.last.resolve(&files, &originals)?;
            }
            if let Some((first, last)) = matching_witness {
                first.coordinate.resolve(&files, &originals)?;
                last.coordinate.resolve(&files, &originals)?;
            }
            for account in accounts {
                account.first.coordinate.resolve(&files, &originals)?;
                account.last.coordinate.resolve(&files, &originals)?;
            }
            for bounds in bounds {
                for witness in &mut bounds.unresolved_witnesses {
                    witness.resolve(&files, &originals)?;
                }
            }
        }
        Ok(())
    }

    fn has_materialized_gap(&self, interval: Interval) -> bool {
        let captured = self.descriptor.coverage.requested;
        self.descriptor
            .observed
            .first
            .zip(self.descriptor.observed.last)
            .is_some_and(|(first, last)| {
                let start = (interval.start, 0).max(first);
                start < (interval.end, 0)
                    && start <= last
                    && (start < (captured.start, 0)
                        || ((captured.end, 0) <= last && captured.end < interval.end))
            })
    }

    fn collect_rows<'a>(
        &'a self,
        interval: Interval,
        query: &InvestigationQuery,
        results: &mut Collected<'a>,
    ) -> Result<(), AggregateError> {
        let hours = interval.start.div_euclid(3_600)..=(interval.end - 1).div_euclid(3_600);
        for (group, stats) in &self.groups {
            if hours.contains(&group.hour_utc)
                || self.descriptor.combination.is_some() && group.hour_utc == i64::MIN
            {
                results.include_group(interval, query, group, stats)?;
            }
        }
        Ok(())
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
            InvestigationQuery::CountWhere { filters, missing }
            | InvestigationQuery::AbsenceWhere { filters, missing }
            | InvestigationQuery::DistinctTuple {
                filters, missing, ..
            } => {
                let known = self.combined.as_ref().ok_or(AggregateError::Input)?;
                if !query.valid_public_selector()
                    || filters
                        .keys()
                        .chain(missing)
                        .any(|d| !self.descriptor.dimensions.contains(d))
                    || (filters
                        .get(&Dimension::AccessKey)
                        .is_some_and(|alias| !alias.is_empty())
                        && !known.known_alias)
                {
                    return Err(AggregateError::Input);
                }
                None
            }
            InvestigationQuery::DenialTrend { .. } if !query.valid_public_selector() => {
                return Err(AggregateError::Input);
            }
            InvestigationQuery::AccessDenied {} | InvestigationQuery::DenialTrend { .. } => None,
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
                    || !self.combined.as_ref().map_or_else(
                        || {
                            self.groups.keys().any(|group| {
                                group.pivot.is_none()
                                    && group.dimension == dimension
                                    && group.value.as_deref() == Some(value)
                            })
                        },
                        |combined| combined.known_alias,
                    ))
            {
                return Err(AggregateError::Input);
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Collected<'a> {
    rows: BTreeMap<VisibleKey<'a>, AggregateRow>,
    uninterpretable: BTreeMap<Dimension, u64>,
    unresolved_hours: BTreeSet<i64>,
    matched_records: u64,
    uncertain_by_bucket: BTreeMap<Option<i64>, u64>,
}

impl<'a> Collected<'a> {
    fn include_combined(
        &mut self,
        query: &'a InvestigationQuery,
        result: &CombinedCount,
    ) -> Result<(), AggregateError> {
        self.matched_records = result.matches;
        self.unresolved_hours.clone_from(&result.unresolved);
        self.uninterpretable.clone_from(&result.unknown);
        let selection = match query {
            InvestigationQuery::Count { dimension, value }
            | InvestigationQuery::Absence { dimension, value } => Some((dimension, value.as_str())),
            InvestigationQuery::CountWhere { filters, missing }
            | InvestigationQuery::AbsenceWhere { filters, missing } => filters
                .first_key_value()
                .map(|(dimension, value)| (dimension, value.as_str()))
                .or_else(|| missing.first().map(|dimension| (dimension, "field absent"))),
            _ => None,
        };
        if let Some((dimension, value)) = selection
            && let Some(stats) = &result.witness
        {
            retain(
                &mut self.rows,
                VisibleKey {
                    hour: None,
                    pivot: None,
                    dimension: *dimension,
                    value,
                },
                &Statistics {
                    count: result.matches,
                    ..stats.clone()
                },
            )?;
        }
        Ok(())
    }

    fn include_group(
        &mut self,
        interval: Interval,
        query: &InvestigationQuery,
        group: &'a Group,
        stats: &Statistics,
    ) -> Result<(), AggregateError> {
        let applies = group.matches_query(query);
        let missing_pivot = group.is_missing_pivot(query);
        let first = (stats.first.seconds_utc, stats.first.subsecond_nanos);
        let last = (stats.last.seconds_utc, stats.last.subsecond_nanos);
        if (!applies && !missing_pivot) || last < (interval.start, 0) || first >= (interval.end, 0)
        {
            return Ok(());
        }
        if applies
            && group
                .value
                .as_deref()
                .is_some_and(|value| !accepted_value(query, value))
        {
            return Ok(());
        }
        let cut = first < (interval.start, 0) || last >= (interval.end, 0);
        let hour = ranking_bucket(query, group.hour_utc);
        if matches!(
            query,
            InvestigationQuery::Top { .. } | InvestigationQuery::DenialTrend { .. }
        ) && (cut || group.value.is_none())
        {
            let count = self.uncertain_by_bucket.entry(hour).or_default();
            *count = count
                .checked_add(stats.count)
                .ok_or(AggregateError::Limit)?;
        }
        if cut {
            self.unresolved_hours.insert(group.hour_utc);
            return Ok(());
        }
        if missing_pivot || (applies && group.value.is_none()) {
            let count = self.uninterpretable.entry(group.dimension).or_default();
            *count = count
                .checked_add(stats.count)
                .ok_or(AggregateError::Limit)?;
        }
        if let Some(value) = group
            .value
            .as_deref()
            .filter(|value| applies && accepted_value(query, value))
        {
            if matches!(
                query,
                InvestigationQuery::Absence { .. }
                    | InvestigationQuery::Count { .. }
                    | InvestigationQuery::DenialTrend { .. }
            ) {
                self.matched_records = self
                    .matched_records
                    .checked_add(stats.count)
                    .ok_or(AggregateError::Limit)?;
            }
            let key = VisibleKey {
                hour,
                pivot: group.pivot.as_ref(),
                dimension: group.dimension,
                value: if matches!(query, InvestigationQuery::DenialTrend { .. }) {
                    "selected denial codes"
                } else {
                    value
                },
            };
            retain(&mut self.rows, key, stats)?;
        }
        Ok(())
    }
}

fn ranking_bucket(query: &InvestigationQuery, hour: i64) -> Option<i64> {
    match query {
        InvestigationQuery::AccessDenied {}
        | InvestigationQuery::DenialTrend {
            grain: DenialGrain::Hour,
            ..
        } => Some(hour),
        InvestigationQuery::DenialTrend {
            grain: DenialGrain::Day,
            ..
        } => Some(hour.div_euclid(24) * 24),
        _ => None,
    }
}

fn annotate_rank_bounds(
    query: &InvestigationQuery,
    rows: &mut BTreeMap<VisibleKey<'_>, AggregateRow>,
    uncertainty: &BTreeMap<Option<i64>, u64>,
    complete: bool,
) -> Result<Option<bool>, AggregateError> {
    let by_time = match query {
        InvestigationQuery::Top { .. } => false,
        InvestigationQuery::DenialTrend { .. } => true,
        _ => return Ok(None),
    };
    if !complete {
        return Ok(Some(false));
    }
    for (key, row) in rows.iter_mut() {
        let additional = uncertainty.get(&key.hour).copied().unwrap_or(0);
        row.maximum_possible = Some(
            row.count
                .checked_add(additional)
                .ok_or(AggregateError::Limit)?,
        );
    }
    let Some((leader, row)) = rows.iter().max_by_key(|(_, row)| row.count) else {
        return Ok(Some(false));
    };
    let other_max = rows
        .iter()
        .filter(|(candidate, _)| *candidate != leader)
        .filter_map(|(_, candidate)| candidate.maximum_possible)
        .max()
        .unwrap_or(0);
    let unseen_max = uncertainty
        .iter()
        .filter(|(bucket, _)| !by_time || **bucket != leader.hour)
        .map(|(_, maximum)| *maximum)
        .max()
        .unwrap_or(0);
    Ok(Some(row.count > other_max.max(unseen_max)))
}

fn accepted_value(query: &InvestigationQuery, value: &str) -> bool {
    match query {
        InvestigationQuery::AccessDenied {} => DENIAL_CODES.contains(&value),
        InvestigationQuery::DenialTrend { codes, .. } => codes.contains(value),
        InvestigationQuery::Count {
            dimension,
            value: sought,
        }
        | InvestigationQuery::Absence {
            dimension,
            value: sought,
        } => matches_dimension(*dimension, value, sought),
        _ => true,
    }
}

fn rank_rows(
    rows: BTreeMap<VisibleKey<'_>, AggregateRow>,
    visible_rows: usize,
) -> (Vec<AggregateRow>, BTreeMap<Dimension, usize>) {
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
    (rows, omitted_by_dimension)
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
            maximum_possible: None,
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
    pub(super) fn is_missing_pivot(&self, query: &InvestigationQuery) -> bool {
        let dimension = match query {
            InvestigationQuery::Activity { pivot, .. } => *pivot,
            InvestigationQuery::AccessDenied {} => Dimension::PrincipalArn,
            InvestigationQuery::Absence { .. }
            | InvestigationQuery::Count { .. }
            | InvestigationQuery::Top { .. }
            | InvestigationQuery::Distinct { .. }
            | InvestigationQuery::DenialTrend { .. }
            | InvestigationQuery::CountWhere { .. }
            | InvestigationQuery::AbsenceWhere { .. }
            | InvestigationQuery::DistinctTuple { .. } => return false,
        };
        self.pivot.is_none() && self.dimension == dimension && self.value.is_none()
    }

    pub(super) fn matches_query(&self, query: &InvestigationQuery) -> bool {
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
            InvestigationQuery::DenialTrend { .. } => {
                self.pivot.is_none() && self.dimension == Dimension::ErrorCode
            }
            InvestigationQuery::Absence { dimension, .. }
            | InvestigationQuery::Count { dimension, .. }
            | InvestigationQuery::Top { dimension }
            | InvestigationQuery::Distinct { dimension } => {
                self.pivot.is_none() && self.dimension == *dimension
            }
            InvestigationQuery::CountWhere { .. }
            | InvestigationQuery::AbsenceWhere { .. }
            | InvestigationQuery::DistinctTuple { .. } => false,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod missing_filter_tests {
    use super::*;
    use crate::cloudtrail_aggregate::{CombinationRow, CombinationWitness, Coordinate, Witness};

    #[test]
    fn iam_name_query_respects_kind_case_and_the_projection_boundary() {
        let user = "arn:aws:iam::111122223333:user/department/Operator";
        let second = "arn:aws-us-gov:iam::444455556666:user/Operator";
        let other = "arn:aws:iam::111122223333:role/Operator";
        let session = "arn:aws:sts::111122223333:assumed-role/Operator/Session";
        let query = InvestigationQuery::from_arguments(
            r#"{"operation":"count_where","filters":{"aws.cloudtrail.user_identity.arn":"name:user/Operator"}}"#,
        ).unwrap();
        assert!(query.valid_public_selector());
        let exact = InvestigationQuery::Count {
            dimension: Dimension::PrincipalArn,
            value: user.to_owned(),
        };
        for (arn, named, exact_match) in [
            (user, true, true),
            (second, true, false),
            (other, false, false),
            (session, false, false),
            ("arn:aws:iam::111122223333:user/operator", false, false),
            (
                "arn:aws:iam::111122223333:user/AnotherOperator",
                false,
                false,
            ),
        ] {
            let fields = BTreeMap::from([(Dimension::PrincipalArn, arn.to_owned())]);
            assert_eq!(query.may_affect(&fields, &BTreeSet::new()), named);
            assert_eq!(exact.may_affect(&fields, &BTreeSet::new()), exact_match);
        }
        assert!(query.may_affect(&BTreeMap::new(), &BTreeSet::new()));
        assert!(!query.may_affect(&BTreeMap::new(), &[Dimension::PrincipalArn].into()));
        let invalid = InvestigationQuery::Count {
            dimension: Dimension::PrincipalArn,
            value: "name:user/*".into(),
        };
        assert!(!invalid.valid_public_selector());
    }

    #[test]
    fn missing_filter_counts_only_original_absence() {
        let query = InvestigationQuery::from_arguments(
            r#"{"operation":"count_where","filters":{"event.action":"ExampleOperation"},"missing":["error.code"]}"#,
        )
        .unwrap();
        assert!(query.valid_public_selector());
        let overlap = InvestigationQuery::from_arguments(
            r#"{"operation":"count_where","filters":{"error.code":""},"missing":["error.code"]}"#,
        )
        .unwrap();
        assert!(!overlap.valid_public_selector());

        let coordinate = Coordinate {
            parquet_sha256: "1".repeat(64),
            row: 0,
            original_sha256: "2".repeat(64),
            record: 0,
        };
        let row_witness = || CombinationWitness {
            seconds: 1,
            nanos: 0,
            coordinate: AggregateCoordinate::Resolved(coordinate.clone()),
        };
        let witness = Witness {
            seconds_utc: 1,
            subsecond_nanos: 0,
            coordinate: AggregateCoordinate::Resolved(coordinate.clone()),
        };
        let stats = Statistics {
            count: 1,
            first: witness.clone(),
            last: witness,
        };
        let interval = Interval {
            start: 0,
            end: 3_600,
        };
        let row = |event: &str, error: Option<&str>, missing: bool| CombinationRow {
            count: 1,
            hour: 0,
            fields: [(Dimension::EventName, event)]
                .into_iter()
                .chain(error.map(|value| (Dimension::ErrorCode, value)))
                .map(|(field, value)| (field, value.into()))
                .collect(),
            absent: missing
                .then_some(Dimension::ErrorCode)
                .into_iter()
                .collect(),
            first: row_witness(),
            last: row_witness(),
        };
        let mut result = CombinedCount::default();
        for row in [
            row("ExampleOperation", None, true),
            row("ExampleOperation", Some(""), false),
            row("OtherOperation", None, false),
        ] {
            result.include(&query, interval, &row, &stats).unwrap();
        }
        assert_eq!(result.matches, 1);
        assert!(result.unknown.is_empty());

        result
            .include(
                &query,
                interval,
                &row("ExampleOperation", None, false),
                &stats,
            )
            .unwrap();
        assert_eq!(result.matches, 1);
        assert_eq!(result.unknown, BTreeMap::from([(Dimension::ErrorCode, 1)]));
    }
}
