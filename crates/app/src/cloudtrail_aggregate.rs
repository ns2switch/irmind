//! Deterministic aggregation over records supplied by the authenticated
//! `CloudTrail` reader. The caller must commit and verify the binding to the
//! signed artifact catalog before using a descriptor as evidence.
use irmind_domain::EvidenceHash;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
use serde::ser::{SerializeSeq as _, Serializer as _};
#[cfg(test)]
use sha2::{Digest as _, Sha256};
#[cfg(test)]
use std::io::{self, Write as _};

mod citation;
mod commitment;
pub use commitment::{COMBINATION_SPECIFICATION, CombinationDescriptor};
mod query;
mod receipt;
pub(crate) mod selector;
/// Read an authenticated ARN's partition and account for a local reduction.
pub fn arn_account(value: &str) -> Option<(&str, &str)> {
    selector::arn_account(value)
}
pub use receipt::{
    CloudTrailIngestCleanup, current_descriptors, is_evidence_checkpoint, registered_descriptors,
};
#[cfg(test)]
mod scan;
pub use citation::{AccessKeyClaim, KeyExportCheck};
pub use query::{
    AggregateAnswer, AggregateRow, CombinationQuery, CountBounds, CoverageStatus, DenialGrain,
    InvestigationQuery, TupleRow,
};
#[cfg(test)]
use scan::ExactAggregateScan;

/// Emit progress without including evidence values or paths.
pub fn record_recalculation_progress(authenticated_parquet: usize, total_parquet: usize) {
    tracing::info!(
        target: "irmind::cloudtrail",
        authenticated_parquet,
        total_parquet,
        "Recalculating signed CloudTrail combinations"
    );
}

/// Record a query phase without logging queries, evidence, or filesystem paths.
pub fn record_query_phase(phase: &'static str, elapsed: std::time::Duration) {
    tracing::debug!(target: "irmind::operations", phase, micros = elapsed.as_micros(), "CloudTrail aggregate query phase");
}

/// Sample only process memory for local `CloudTrail` qualification.
pub fn record_memory_phase(phase: &'static str) {
    if cfg!(target_os = "linux")
        && std::env::var_os("IRMIND_PROFILE_CLOUDTRAIL_MEMORY").is_some()
        && let Ok(status) = std::fs::read_to_string("/proc/self/status")
    {
        let metric = |name| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .and_then(|line| line.split_whitespace().next())
                .unwrap_or("unknown")
        };
        eprintln!(
            "cloudtrail_memory phase={phase} rss_kib={} peak_kib={}",
            metric("VmRSS:"),
            metric("VmHWM:")
        );
    }
}

pub const ALL_DIMENSIONS: [Dimension; 10] = [
    Dimension::PrincipalArn,
    Dimension::PrincipalType,
    Dimension::AccessKey,
    Dimension::SourceIp,
    Dimension::EventName,
    Dimension::EventSource,
    Dimension::ErrorCode,
    Dimension::Region,
    Dimension::Account,
    Dimension::PrincipalId,
];

const PIVOTS: [Dimension; 3] = [
    Dimension::PrincipalArn,
    Dimension::AccessKey,
    Dimension::SourceIp,
];

#[cfg(test)]
const SPECIFICATION: &str = "irmind-cloudtrail-hourly-v2";
const SECONDS_PER_HOUR: i64 = 3_600;
#[cfg(test)]
const MAX_DESCRIPTOR_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub enum Dimension {
    #[serde(rename = "aws.cloudtrail.user_identity.arn")]
    PrincipalArn,
    #[serde(rename = "aws.cloudtrail.user_identity.type")]
    PrincipalType,
    #[serde(rename = "aws.cloudtrail.user_identity.access_key_id")]
    AccessKey,
    #[serde(rename = "source.address")]
    SourceIp,
    #[serde(rename = "event.action")]
    EventName,
    #[serde(rename = "cloud.service.name")]
    EventSource,
    #[serde(rename = "error.code")]
    ErrorCode,
    #[serde(rename = "cloud.region")]
    Region,
    #[serde(rename = "cloud.account.id")]
    Account,
    #[serde(rename = "user.id")]
    PrincipalId,
}

impl Dimension {
    pub const fn name(self) -> &'static str {
        match self {
            Self::PrincipalArn => "aws.cloudtrail.user_identity.arn",
            Self::PrincipalType => "aws.cloudtrail.user_identity.type",
            Self::AccessKey => "aws.cloudtrail.user_identity.access_key_id",
            Self::SourceIp => "source.address",
            Self::EventName => "event.action",
            Self::EventSource => "cloud.service.name",
            Self::ErrorCode => "error.code",
            Self::Region => "cloud.region",
            Self::Account => "cloud.account.id",
            Self::PrincipalId => "user.id",
        }
    }

    pub const fn event_query_field(self) -> &'static str {
        match self {
            Self::PrincipalArn => "source.userIdentity.arn",
            Self::PrincipalType => "source.userIdentity.type",
            Self::AccessKey => "source.userIdentity.accessKeyId",
            Self::SourceIp => "source.sourceIPAddress",
            Self::EventName => "source.eventName",
            Self::EventSource => "common.cloud.service.name",
            Self::ErrorCode => "source.errorCode",
            Self::Region => "common.cloud.region",
            Self::Account => "common.cloud.account.id",
            Self::PrincipalId => "common.user.id",
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coordinate {
    pub parquet_sha256: String,
    pub row: u64,
    pub original_sha256: String,
    pub record: u64,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AggregateCoordinate {
    Resolved(Coordinate),
    Indexed {
        parquet: u32,
        row: u64,
        original: u32,
        record: u64,
    },
}

impl AggregateCoordinate {
    fn is_bound(&self, descriptor: &Descriptor) -> bool {
        match self {
            Self::Resolved(coordinate) => {
                descriptor
                    .parquet_sha256
                    .contains(&coordinate.parquet_sha256)
                    && descriptor
                        .coverage
                        .sources
                        .contains_key(&coordinate.original_sha256)
            }
            Self::Indexed {
                parquet, original, ..
            } => {
                descriptor.combination.is_some()
                    && (*parquet as usize) < descriptor.parquet_sha256.len()
                    && (*original as usize) < descriptor.coverage.sources.len()
            }
        }
    }

    pub(super) fn resolve(
        &mut self,
        files: &[&str],
        originals: &[&str],
    ) -> Result<(), AggregateError> {
        if let Self::Indexed {
            parquet,
            row,
            original,
            record,
        } = *self
        {
            *self = Self::Resolved(Coordinate {
                parquet_sha256: (*files
                    .get(parquet as usize)
                    .ok_or(AggregateError::StaleInputs)?)
                .into(),
                row,
                original_sha256: (*originals
                    .get(original as usize)
                    .ok_or(AggregateError::StaleInputs)?)
                .into(),
                record,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub start: i64,
    pub end: i64,
}

impl Interval {
    pub const ALL_ACQUIRED: Self = Self {
        start: i64::MIN,
        end: i64::MAX,
    };

    pub fn from_utc(from: &str, to: &str) -> Result<Self, AggregateError> {
        let seconds = |value: &str| {
            if !value.ends_with('Z') {
                return Err(AggregateError::Input);
            }
            let instant = irmind_domain::IndexedTime::from_rfc3339(value, false)
                .map_err(|_| AggregateError::Input)?
                .instant();
            if instant.unix_micros().rem_euclid(1_000_000) != 0 || instant.submicro_nanos() != 0 {
                return Err(AggregateError::Input);
            }
            Ok(instant.unix_micros().div_euclid(1_000_000))
        };
        let interval = Self {
            start: seconds(from)?,
            end: seconds(to)?,
        };
        interval
            .valid()
            .then_some(interval)
            .ok_or(AggregateError::Coverage)
    }

    fn valid(self) -> bool {
        self.start < self.end
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceLimitation {
    ManagementEventsOnly,
    DataEventSelectorsUnknown,
    RegionsNotCollected,
    AccountsNotCollected,
    TrailStartUnknown,
    TrailStartsAfterRequestedStart,
    RecordsRejected,
    TrailContinuityUnverified,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCoverage {
    /// Certified capture coverage for this source, independently of event times.
    pub windows: Vec<Interval>,
    pub known_limitations: BTreeSet<SourceLimitation>,
    pub rejected_records: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub requested: Interval,
    pub unavailable_files: u64,
    pub sources: BTreeMap<String, SourceCoverage>,
}

impl Coverage {
    fn validate(&self) -> Result<(), AggregateError> {
        if !self.requested.valid() || self.sources.is_empty() {
            return Err(AggregateError::Coverage);
        }
        for (hash, source) in &self.sources {
            check_hash(hash)?;
            if source.windows.iter().any(|window| !window.valid())
                || source
                    .windows
                    .windows(2)
                    .any(|pair| pair[0].end > pair[1].start)
            {
                return Err(AggregateError::Coverage);
            }
        }
        Ok(())
    }

    /// Missing windows are never inferred from the first/last observed row.
    pub fn gaps(&self) -> Result<BTreeMap<String, Vec<Interval>>, AggregateError> {
        self.validate()?;
        let mut result = BTreeMap::new();
        for (source, coverage) in &self.sources {
            let mut gaps = Vec::new();
            let mut position = self.requested.start;
            for window in &coverage.windows {
                if window.end <= position {
                    continue;
                }
                let boundary = window.start.min(self.requested.end);
                if position < boundary {
                    gaps.push(Interval {
                        start: position,
                        end: boundary,
                    });
                }
                position = window.end.min(self.requested.end).max(position);
                if position == self.requested.end {
                    break;
                }
            }
            if position < self.requested.end {
                gaps.push(Interval {
                    start: position,
                    end: self.requested.end,
                });
            }
            if !gaps.is_empty() {
                result.insert(source.clone(), gaps);
            }
        }
        Ok(result)
    }
}

/// Timestamp extrema describe observed events in authenticated inputs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedRecords {
    pub records: u64,
    pub first: Option<(i64, u32)>,
    pub last: Option<(i64, u32)>,
}

impl ObservedRecords {
    pub fn record(&mut self, time: (i64, u32)) -> Result<(), AggregateError> {
        self.records = self.records.checked_add(1).ok_or(AggregateError::Limit)?;
        self.first = Some(self.first.map_or(time, |first| first.min(time)));
        self.last = Some(self.last.map_or(time, |last| last.max(time)));
        Ok(())
    }

    fn valid(self) -> bool {
        match (self.records, self.first, self.last) {
            (0, None, None) => true,
            (1.., Some(first), Some(last)) => {
                first <= last
                    && first.1 < 1_000_000_000
                    && last.1 < 1_000_000_000
                    && (self.records > 1 || first == last)
            }
            _ => false,
        }
    }

    pub fn outside(self, interval: Interval) -> ObservedIntervalLimits {
        ObservedIntervalLimits {
            before_first: self.first.filter(|first| (interval.start, 0) < *first),
            after_last: self.last.filter(|last| (interval.end, 0) > *last),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ObservedIntervalLimits {
    pub before_first: Option<(i64, u32)>,
    pub after_last: Option<(i64, u32)>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub specification: String,
    pub evidence_head: String,
    pub parquet_sha256: BTreeSet<String>,
    pub dimensions: BTreeSet<Dimension>,
    pub coverage: Coverage,
    pub observed: ObservedRecords,
    pub gaps: BTreeMap<String, Vec<Interval>>,
    pub content_sha256: String,
    #[serde(skip)]
    pub combination: Option<CombinationDescriptor>,
}

impl Descriptor {
    /// Canonical descriptor bytes intended for an authenticated audit entry.
    pub fn encode(&self) -> Result<Vec<u8>, AggregateError> {
        if let Some(combination) = &self.combination {
            return combination.encode();
        }
        #[cfg(test)]
        {
            self.validate_shape()?;
            let bytes = serde_json::to_vec(self).map_err(|_| AggregateError::Input)?;
            if bytes.len() > MAX_DESCRIPTOR_BYTES {
                return Err(AggregateError::Limit);
            }
            Ok(bytes)
        }
        #[cfg(not(test))]
        Err(AggregateError::Specification)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AggregateError> {
        if let Ok(combination) = CombinationDescriptor::decode(bytes) {
            return Ok(Self::from_combination(combination));
        }
        #[cfg(test)]
        {
            if bytes.len() > MAX_DESCRIPTOR_BYTES {
                return Err(AggregateError::Limit);
            }
            let descriptor: Self =
                serde_json::from_slice(bytes).map_err(|_| AggregateError::Input)?;
            if descriptor.encode()? != bytes {
                return Err(AggregateError::Input);
            }
            Ok(descriptor)
        }
        #[cfg(not(test))]
        Err(AggregateError::Specification)
    }

    pub fn from_combination(combination: CombinationDescriptor) -> Self {
        Self {
            specification: combination.specification.clone(),
            evidence_head: combination.evidence_head.clone(),
            parquet_sha256: BTreeSet::new(),
            dimensions: ALL_DIMENSIONS.into(),
            coverage: Coverage {
                requested: combination.queried_interval,
                unavailable_files: combination.unavailable_files,
                sources: BTreeMap::new(),
            },
            observed: combination.observed,
            gaps: BTreeMap::new(),
            content_sha256: combination.content_sha256.clone(),
            combination: Some(combination),
        }
    }

    pub fn bind_combination(
        &mut self,
        head: &str,
        files: BTreeSet<String>,
        originals: BTreeSet<String>,
    ) -> Result<(), AggregateError> {
        let combination = self
            .combination
            .as_ref()
            .ok_or(AggregateError::Specification)?;
        self.coverage = combination.coverage(head, &files, originals)?;
        self.gaps = self.coverage.gaps()?;
        self.parquet_sha256 = files;
        Ok(())
    }

    #[cfg(test)]
    fn validate_shape(&self) -> Result<(), AggregateError> {
        if self.specification != SPECIFICATION || self.dimensions.is_empty() {
            return Err(AggregateError::Specification);
        }
        check_hash(&self.evidence_head)?;
        check_hash(&self.content_sha256)?;
        if self.parquet_sha256.is_empty() {
            return Err(AggregateError::StaleInputs);
        }
        for hash in &self.parquet_sha256 {
            check_hash(hash)?;
        }
        if self.coverage.gaps()? != self.gaps || !self.observed.valid() {
            return Err(AggregateError::Coverage);
        }
        Ok(())
    }

    #[cfg(test)]
    pub fn validate(
        &self,
        expected_head: &str,
        expected_inputs: &BTreeSet<String>,
        content: &[u8],
    ) -> Result<(), AggregateError> {
        self.validate_shape()?;
        if self.evidence_head != expected_head || &self.parquet_sha256 != expected_inputs {
            return Err(AggregateError::StaleInputs);
        }
        if self.content_sha256 != crate::hex(&crate::sha256(content)) {
            return Err(AggregateError::Discrepancy);
        }
        Ok(())
    }

    fn valid_statistics(&self, group: &Group, stats: &Statistics) -> bool {
        let captured = self.coverage.requested;
        let witness_is_bound = |witness: &Witness| {
            witness.seconds_utc.div_euclid(SECONDS_PER_HOUR) == group.hour_utc
                && witness.seconds_utc >= captured.start
                && witness.seconds_utc < captured.end
                && witness.subsecond_nanos < 1_000_000_000
                && witness.coordinate.is_bound(self)
        };
        stats.count > 0
            && stats.first <= stats.last
            && (stats.count != 1 || stats.first == stats.last)
            && self.dimensions.contains(&group.dimension)
            && group
                .value
                .as_ref()
                .is_none_or(|value| valid_value(group.dimension, value))
            && group.pivot.as_ref().is_none_or(|(dimension, value)| {
                *dimension != group.dimension
                    && self.dimensions.contains(dimension)
                    && PIVOTS.contains(dimension)
                    && valid_value(*dimension, value)
            })
            && witness_is_bound(&stats.first)
            && witness_is_bound(&stats.last)
    }

    #[cfg(test)]
    pub fn verify_recalculation(
        &self,
        stored: &[u8],
        recalculated: Result<(Self, Vec<u8>), AggregateError>,
    ) -> Result<(), AggregateError> {
        let (descriptor, content) = recalculated?;
        self.verify_recalculated_descriptor(&descriptor)?;
        if stored != content {
            return Err(AggregateError::Discrepancy);
        }
        Ok(())
    }

    /// Compare a cited descriptor to the result of an independent scan. The
    /// export does not have to carry the persisted aggregate content.
    pub fn verify_recalculated_descriptor(&self, computed: &Self) -> Result<(), AggregateError> {
        if self.encode()? != computed.encode()? {
            return Err(AggregateError::Discrepancy);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    hour_utc: i64,
    pivot: Option<(Dimension, String)>,
    dimension: Dimension,
    value: Option<String>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Witness {
    pub(crate) seconds_utc: i64,
    pub(crate) subsecond_nanos: u32,
    pub(crate) coordinate: AggregateCoordinate,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Statistics {
    count: u64,
    first: Witness,
    last: Witness,
}

#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum AggregateError {
    #[error("unsupported aggregate specification")]
    Specification,
    #[error("aggregate input is invalid")]
    Input,
    #[error("aggregate coverage is invalid")]
    Coverage,
    #[error("aggregate evidence head or input set changed")]
    StaleInputs,
    #[error("aggregate does not match authenticated inputs")]
    Discrepancy,
    #[error("aggregate work limit exceeded")]
    Limit,
    #[error("aggregate storage operation failed")]
    Storage,
    #[error("aggregate scan did not cover all authenticated rows")]
    Incomplete,
}

fn check_hash(hash: &str) -> Result<(), AggregateError> {
    EvidenceHash::parse(hash)
        .map(|_| ())
        .map_err(|_| AggregateError::Input)
}

pub struct CombinationRow {
    pub hour: i64,
    pub fields: BTreeMap<Dimension, String>,
    pub absent: BTreeSet<Dimension>,
    pub count: u64,
    pub first: CombinationWitness,
    pub last: CombinationWitness,
}

pub struct CombinationWitness {
    pub seconds: i64,
    pub nanos: u32,
    pub coordinate: AggregateCoordinate,
}

/// Receives coordinates in signed artifact order. Bounded by total groups
/// including missing values; it never silently drops a group or a witness.
pub struct HourlyAggregate {
    descriptor: Descriptor,
    groups: BTreeMap<Group, Statistics>,
    #[cfg(test)]
    previous: Option<(String, u64)>,
    #[cfg(test)]
    max_groups: usize,
    combined: Option<query::CombinedCount>,
    selected: BTreeSet<Dimension>,
}

impl HourlyAggregate {
    #[cfg(test)]
    pub fn new(
        evidence_head: String,
        parquet_sha256: BTreeSet<String>,
        dimensions: BTreeSet<Dimension>,
        coverage: Coverage,
        max_groups: usize,
    ) -> Result<Self, AggregateError> {
        let gaps = coverage.gaps()?;
        let descriptor = Descriptor {
            specification: SPECIFICATION.into(),
            evidence_head,
            parquet_sha256,
            dimensions,
            coverage,
            observed: ObservedRecords::default(),
            gaps,
            content_sha256: crate::hex(&crate::sha256(&[])),
            combination: None,
        };
        descriptor.validate(&descriptor.evidence_head, &descriptor.parquet_sha256, &[])?;
        Ok(Self {
            descriptor,
            groups: BTreeMap::new(),
            previous: None,
            max_groups,
            combined: None,
            selected: BTreeSet::new(),
        })
    }

    pub fn empty_combination_view(
        descriptor: Descriptor,
        query: &InvestigationQuery,
    ) -> Result<Self, AggregateError> {
        if descriptor.combination.is_none() || descriptor.parquet_sha256.is_empty() {
            return Err(AggregateError::StaleInputs);
        }
        Ok(Self {
            descriptor,
            groups: BTreeMap::new(),
            #[cfg(test)]
            previous: None,
            #[cfg(test)]
            max_groups: 0,
            combined: query
                .uses_combination_reducer()
                .then(query::CombinedCount::default),
            selected: query.dimensions(),
        })
    }

    pub fn include_combination(
        &mut self,
        combination: CombinationRow,
        interval: Interval,
        query: &InvestigationQuery,
        available_bytes: &mut usize,
    ) -> Result<(), AggregateError> {
        let witness = |end: &CombinationWitness| Witness {
            seconds_utc: end.seconds,
            subsecond_nanos: end.nanos,
            coordinate: end.coordinate.clone(),
        };
        let stats = Statistics {
            count: combination.count,
            first: witness(&combination.first),
            last: witness(&combination.last),
        };
        if let Some(combined) = self.combined.as_mut() {
            return combined.include_with_budget(
                query,
                interval,
                &combination,
                &stats,
                available_bytes,
            );
        }
        let CombinationRow {
            hour,
            fields,
            absent,
            ..
        } = combination;
        for mut group in self.row_groups_for(hour, &fields, &absent, &self.selected)? {
            let permits_alias = query.needs_key_alias()
                && group.dimension == Dimension::AccessKey
                && group.pivot.is_none();
            if !permits_alias && !group.matches_query(query) && !group.is_missing_pivot(query) {
                continue;
            }
            if !self.descriptor.valid_statistics(&group, &stats) {
                return Err(AggregateError::Discrepancy);
            }
            if !query.keeps_hourly_groups()
                && stats.first.seconds_utc >= interval.start
                && stats.last.seconds_utc < interval.end
            {
                group.hour_utc = i64::MIN;
            }
            if let Some(existing) = self.groups.get_mut(&group) {
                existing.count = existing
                    .count
                    .checked_add(stats.count)
                    .ok_or(AggregateError::Limit)?;
                if stats.first < existing.first {
                    existing.first = stats.first.clone();
                }
                if stats.last > existing.last {
                    existing.last = stats.last.clone();
                }
            } else {
                // Charge owned keys, witness hashes and tree overhead before
                // accepting a new group into the temporary query view.
                let owned = group.value.as_ref().map_or(0, String::len)
                    + group.pivot.as_ref().map_or(0, |(_, value)| value.len());
                *available_bytes = available_bytes
                    .checked_sub(768 + owned)
                    .ok_or(AggregateError::Limit)?;
                self.groups.insert(
                    group,
                    Statistics {
                        count: stats.count,
                        first: stats.first.clone(),
                        last: stats.last.clone(),
                    },
                );
            }
        }
        Ok(())
    }

    /// Reopen a persisted aggregate after the caller has verified the signed
    /// descriptor. Full verification separately recomputes from the Parquet.
    #[cfg(test)]
    pub fn reopen(
        descriptor: Descriptor,
        expected_head: &str,
        expected_inputs: &BTreeSet<String>,
        content: &[u8],
        max_content_bytes: usize,
        max_groups: usize,
    ) -> Result<Self, AggregateError> {
        if content.len() > max_content_bytes {
            return Err(AggregateError::Limit);
        }
        descriptor.validate(expected_head, expected_inputs, content)?;
        let records: Vec<(Group, Statistics)> =
            serde_json::from_slice(content).map_err(|_| AggregateError::Discrepancy)?;
        if records.len() > max_groups {
            return Err(AggregateError::Limit);
        }
        if records.windows(2).any(|pair| pair[0].0 >= pair[1].0)
            || records
                .iter()
                .any(|(group, stats)| !descriptor.valid_statistics(group, stats))
            || serde_json::to_vec(&records).map_err(|_| AggregateError::Discrepancy)? != content
        {
            return Err(AggregateError::Discrepancy);
        }
        Ok(Self {
            descriptor,
            groups: records.into_iter().collect(),
            previous: None,
            max_groups: 0,
            combined: None,
            selected: BTreeSet::new(),
        })
    }

    #[cfg(test)]
    fn add_row(
        &mut self,
        coordinate: Coordinate,
        seconds_utc: i64,
        subsecond_nanos: u32,
        fields: &BTreeMap<Dimension, String>,
    ) -> Result<(), AggregateError> {
        self.add_row_with_absent(
            coordinate,
            seconds_utc,
            subsecond_nanos,
            fields,
            &BTreeSet::new(),
        )
    }

    #[cfg(test)]
    fn add_row_with_absent(
        &mut self,
        coordinate: Coordinate,
        seconds_utc: i64,
        subsecond_nanos: u32,
        fields: &BTreeMap<Dimension, String>,
        absent: &BTreeSet<Dimension>,
    ) -> Result<(), AggregateError> {
        let position = (coordinate.parquet_sha256.clone(), coordinate.row);
        if !self
            .descriptor
            .parquet_sha256
            .contains(&coordinate.parquet_sha256)
            || !self
                .descriptor
                .coverage
                .sources
                .contains_key(&coordinate.original_sha256)
            || self
                .previous
                .as_ref()
                .is_some_and(|previous| previous >= &position)
            || subsecond_nanos >= 1_000_000_000
            || seconds_utc < self.descriptor.coverage.requested.start
            || seconds_utc >= self.descriptor.coverage.requested.end
        {
            return Err(AggregateError::Input);
        }
        let row_groups =
            self.row_groups(seconds_utc.div_euclid(SECONDS_PER_HOUR), fields, absent)?;
        let new_groups = row_groups
            .iter()
            .filter(|group| !self.groups.contains_key(*group))
            .count();
        if self.groups.len().saturating_add(new_groups) > self.max_groups
            || row_groups.iter().any(|group| {
                self.groups
                    .get(group)
                    .is_some_and(|stats| stats.count == u64::MAX)
            })
        {
            return Err(AggregateError::Limit);
        }
        self.descriptor
            .observed
            .record((seconds_utc, subsecond_nanos))?;
        self.previous = Some(position);
        let witness = Witness {
            seconds_utc,
            subsecond_nanos,
            coordinate: AggregateCoordinate::Resolved(coordinate),
        };
        for group in row_groups {
            let stats = self.groups.entry(group).or_insert_with(|| Statistics {
                count: 0,
                first: witness.clone(),
                last: witness.clone(),
            });
            stats.count += 1;
            if witness < stats.first {
                stats.first = witness.clone();
            }
            if witness > stats.last {
                stats.last = witness.clone();
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn row_groups(
        &self,
        hour_utc: i64,
        fields: &BTreeMap<Dimension, String>,
        absent: &BTreeSet<Dimension>,
    ) -> Result<Vec<Group>, AggregateError> {
        self.row_groups_for(hour_utc, fields, absent, &self.descriptor.dimensions)
    }

    fn row_groups_for(
        &self,
        hour_utc: i64,
        fields: &BTreeMap<Dimension, String>,
        absent: &BTreeSet<Dimension>,
        selected: &BTreeSet<Dimension>,
    ) -> Result<Vec<Group>, AggregateError> {
        if absent
            .iter()
            .any(|dimension| fields.contains_key(dimension))
        {
            return Err(AggregateError::Input);
        }
        let mut row_groups = Vec::with_capacity(selected.len());
        for dimension in selected {
            if absent.contains(dimension) {
                continue;
            }
            let value = fields.get(dimension);
            if value.is_some_and(|value| !valid_value(*dimension, value)) {
                return Err(AggregateError::Input);
            }
            row_groups.push(Group {
                hour_utc,
                pivot: None,
                dimension: *dimension,
                value: value.cloned(),
            });
        }
        // A single primary pivot can be selected in one call. Retain its
        // cross-counts with the other dimensions rather than taking an
        // unsupported intersection of two marginal summaries.
        let additional: Vec<_> = PIVOTS
            .into_iter()
            .filter(|pivot| self.descriptor.dimensions.contains(pivot))
            .filter_map(|pivot| Some((pivot, fields.get(&pivot)?)))
            .flat_map(|(pivot, value)| {
                row_groups
                    .iter()
                    .filter(move |group| group.dimension != pivot)
                    .map(move |group| Group {
                        pivot: Some((pivot, value.clone())),
                        ..group.clone()
                    })
            })
            .collect();
        row_groups.extend(additional);
        Ok(row_groups)
    }

    #[cfg(test)]
    pub fn finish(self) -> Result<(Descriptor, Vec<u8>), AggregateError> {
        let mut content = Vec::new();
        let descriptor = self.finish_into(&mut content)?;
        Ok((descriptor, content))
    }

    /// The caller commits the descriptor only after the output has been
    /// published. Failed writes leave the caller's staging file unpublished.
    #[cfg(test)]
    pub fn finish_into(
        mut self,
        output: &mut impl io::Write,
    ) -> Result<Descriptor, AggregateError> {
        let mut writer = HashingOutput {
            output,
            hash: Sha256::new(),
        };
        let mut serializer = serde_json::Serializer::new(&mut writer);
        let mut sequence = serializer
            .serialize_seq(Some(self.groups.len()))
            .map_err(|_| AggregateError::Storage)?;
        for entry in self.groups {
            sequence
                .serialize_element(&entry)
                .map_err(|_| AggregateError::Storage)?;
        }
        sequence.end().map_err(|_| AggregateError::Storage)?;
        writer.flush().map_err(|_| AggregateError::Storage)?;
        self.descriptor.content_sha256 = crate::hex(&writer.hash.finalize());
        Ok(self.descriptor)
    }
}

#[cfg(test)]
struct HashingOutput<'a, W> {
    output: &'a mut W,
    hash: Sha256,
}

#[cfg(test)]
impl<W: io::Write> io::Write for HashingOutput<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.output.write(bytes)?;
        self.hash.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

fn valid_value(dimension: Dimension, value: &str) -> bool {
    value.len() <= 512
        && !value.chars().any(char::is_control)
        && (dimension != Dimension::AccessKey || value.is_empty() || aws_key_alias(value))
}

fn aws_key_alias(value: &str) -> bool {
    value
        .strip_prefix("[AWSKEY_V1_")
        .and_then(|tag| tag.strip_suffix(']'))
        .is_some_and(|tag| {
            tag.len() == 32
                && tag
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

#[cfg(test)]
mod tests;
