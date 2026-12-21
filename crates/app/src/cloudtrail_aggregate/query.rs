use super::{
    AggregateError, Coordinate, Coverage, Descriptor, Dimension, Group, HourlyAggregate, Interval,
    aws_key_alias,
};
use std::collections::BTreeMap;

pub enum InvestigationQuery {
    Activity { pivot: Dimension, value: String },
    AccessDenied,
    Absence { dimension: Dimension, value: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoverageStatus {
    CompleteAcquiredSources,
    Partial,
}

#[derive(Debug, Eq, PartialEq)]
pub struct AggregateRow {
    pub hour_utc: i64,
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
    /// Include the canonical descriptor with an aggregate citation in a signed
    /// report so an independent verifier can identify all required inputs.
    pub descriptor: &'a Descriptor,
    pub coverage: Coverage,
    pub gaps: BTreeMap<String, Vec<Interval>>,
    pub status: CoverageStatus,
    pub rows: Vec<AggregateRow>,
    /// A zero may be attested only relative to the covered acquisition.
    pub absence_in_acquired_sources: bool,
    pub omitted_rows: bool,
}

impl HourlyAggregate {
    /// Evaluate only already authenticated, recomputed data. Requests for a
    /// narrower partial hour must be recomputed against the original Parquet.
    pub fn investigate(
        &self,
        interval: Interval,
        query: &InvestigationQuery,
        visible_rows: usize,
    ) -> Result<AggregateAnswer<'_>, AggregateError> {
        let captured = self.descriptor.coverage.requested;
        if visible_rows == 0
            || !interval.valid()
            || interval.start < captured.start
            || interval.end > captured.end
            || (interval.start != captured.start && interval.start.rem_euclid(3_600) != 0)
            || (interval.end != captured.end && interval.end.rem_euclid(3_600) != 0)
        {
            return Err(AggregateError::Coverage);
        }
        self.validate_selector(query)?;
        let mut coverage = self.descriptor.coverage.clone();
        coverage.requested = interval;
        let gaps = coverage.gaps()?;
        let mut rows = Vec::new();
        let mut incomplete = !gaps.is_empty();
        let mut omitted_rows = false;
        let mut matches = false;
        let first_hour = interval.start.div_euclid(3_600);
        let last_hour = (interval.end - 1).div_euclid(3_600);
        for (group, statistics) in &self.groups {
            if !(first_hour..=last_hour).contains(&group.hour_utc) {
                continue;
            }
            if group.is_missing_pivot(query) {
                incomplete = true;
            }
            if !group.matches_query(query) {
                continue;
            }
            let Some(value) = &group.value else {
                // A missing value cannot demonstrate a negative result.
                incomplete = true;
                continue;
            };
            if matches!(query, InvestigationQuery::AccessDenied) && value != "AccessDenied"
                || matches!(query, InvestigationQuery::Absence { value: sought, .. } if value != sought)
            {
                continue;
            }
            matches = true;
            if rows.len() == visible_rows {
                omitted_rows = true;
                continue;
            }
            rows.push(AggregateRow {
                hour_utc: group.hour_utc,
                pivot: group.pivot.clone(),
                dimension: group.dimension,
                value: value.clone(),
                count: statistics.count,
                first_seconds_utc: statistics.first.seconds_utc,
                last_seconds_utc: statistics.last.seconds_utc,
                first_subsecond_nanos: statistics.first.subsecond_nanos,
                last_subsecond_nanos: statistics.last.subsecond_nanos,
                first: statistics.first.coordinate.clone(),
                last: statistics.last.coordinate.clone(),
            });
        }
        let status = if incomplete || omitted_rows {
            CoverageStatus::Partial
        } else {
            CoverageStatus::CompleteAcquiredSources
        };
        Ok(AggregateAnswer {
            descriptor: &self.descriptor,
            coverage,
            gaps,
            status,
            rows,
            absence_in_acquired_sources: matches!(query, InvestigationQuery::Absence { .. })
                && !matches
                && status == CoverageStatus::CompleteAcquiredSources,
            omitted_rows,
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
            InvestigationQuery::Absence { dimension, value } => Some((*dimension, value.as_str())),
            InvestigationQuery::AccessDenied => None,
        };
        if let Some((dimension, value)) = selector {
            if !self.descriptor.dimensions.contains(&dimension)
                || value.is_empty()
                || value.len() > 512
                || value.chars().any(char::is_control)
            {
                return Err(AggregateError::Input);
            }
            if dimension == Dimension::AccessKey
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

impl Group {
    fn is_missing_pivot(&self, query: &InvestigationQuery) -> bool {
        let dimension = match query {
            InvestigationQuery::Activity { pivot, .. } => *pivot,
            InvestigationQuery::AccessDenied => Dimension::PrincipalArn,
            InvestigationQuery::Absence { .. } => return false,
        };
        self.pivot.is_none() && self.dimension == dimension && self.value.is_none()
    }

    fn matches_query(&self, query: &InvestigationQuery) -> bool {
        match query {
            InvestigationQuery::Activity { pivot, value } => self
                .pivot
                .as_ref()
                .is_some_and(|(dimension, key)| dimension == pivot && key == value),
            InvestigationQuery::AccessDenied => {
                self.pivot
                    .as_ref()
                    .is_some_and(|(dimension, _)| *dimension == Dimension::PrincipalArn)
                    && self.dimension == Dimension::ErrorCode
            }
            InvestigationQuery::Absence { dimension, .. } => {
                self.pivot.is_none() && self.dimension == *dimension
            }
        }
    }
}
