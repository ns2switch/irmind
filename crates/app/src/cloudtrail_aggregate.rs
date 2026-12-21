//! Deterministic aggregation over records supplied by the authenticated
//! `CloudTrail` reader. The caller must commit and verify the binding to the
//! signed artifact catalog before using a descriptor as evidence.
use irmind_domain::EvidenceHash;
use serde::{
    Deserialize, Serialize,
    ser::{SerializeSeq as _, Serializer as _},
};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write as _},
};

mod citation;
mod query;
mod receipt;
pub use receipt::{current_descriptors, is_evidence_checkpoint, registered_descriptors};
mod scan;
pub use citation::{AccessKeyClaim, KeyExportCheck};
pub use query::{AggregateAnswer, AggregateRow, CoverageStatus, InvestigationQuery};
pub use scan::ExactAggregateScan;

const PIVOTS: [Dimension; 3] = [
    Dimension::PrincipalArn,
    Dimension::AccessKey,
    Dimension::SourceIp,
];

pub const SPECIFICATION: &str = "irmind-cloudtrail-hourly-v2";
const SECONDS_PER_HOUR: i64 = 3_600;
const MAX_DESCRIPTOR_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dimension {
    PrincipalArn,
    PrincipalType,
    AccessKey,
    SourceIp,
    EventName,
    EventSource,
    ErrorCode,
    Region,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coordinate {
    pub parquet_sha256: String,
    pub row: u64,
    pub original_sha256: String,
    pub record: u64,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interval {
    pub start: i64,
    pub end: i64,
}

impl Interval {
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
    fn record(&mut self, time: (i64, u32)) -> Result<(), AggregateError> {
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
}

impl Descriptor {
    /// Canonical descriptor bytes intended for an authenticated audit entry.
    pub fn encode(&self) -> Result<Vec<u8>, AggregateError> {
        self.validate_shape()?;
        let bytes = serde_json::to_vec(self).map_err(|_| AggregateError::Input)?;
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(AggregateError::Limit);
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AggregateError> {
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(AggregateError::Limit);
        }
        let descriptor: Self = serde_json::from_slice(bytes).map_err(|_| AggregateError::Input)?;
        if descriptor.encode()? != bytes {
            return Err(AggregateError::Input);
        }
        Ok(descriptor)
    }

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
                && self
                    .parquet_sha256
                    .contains(&witness.coordinate.parquet_sha256)
                && self
                    .coverage
                    .sources
                    .contains_key(&witness.coordinate.original_sha256)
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
        self.validate_shape()?;
        if self != computed {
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
struct Witness {
    seconds_utc: i64,
    subsecond_nanos: u32,
    coordinate: Coordinate,
}

#[derive(Serialize, Deserialize)]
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

/// Receives coordinates in signed artifact order. Bounded by total groups
/// including missing values; it never silently drops a group or a witness.
pub struct HourlyAggregate {
    descriptor: Descriptor,
    groups: BTreeMap<Group, Statistics>,
    previous: Option<(String, u64)>,
    max_groups: usize,
}

impl HourlyAggregate {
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
        };
        descriptor.validate(&descriptor.evidence_head, &descriptor.parquet_sha256, &[])?;
        Ok(Self {
            descriptor,
            groups: BTreeMap::new(),
            previous: None,
            max_groups,
        })
    }

    /// Reopen a persisted aggregate after the caller has verified the signed
    /// descriptor. Full verification separately recomputes from the Parquet.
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
            coordinate,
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

    fn row_groups(
        &self,
        hour_utc: i64,
        fields: &BTreeMap<Dimension, String>,
        absent: &BTreeSet<Dimension>,
    ) -> Result<Vec<Group>, AggregateError> {
        if absent
            .iter()
            .any(|dimension| fields.contains_key(dimension))
        {
            return Err(AggregateError::Input);
        }
        let mut row_groups = Vec::with_capacity(self.descriptor.dimensions.len());
        for dimension in &self.descriptor.dimensions {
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

    pub fn finish(self) -> Result<(Descriptor, Vec<u8>), AggregateError> {
        let mut content = Vec::new();
        let descriptor = self.finish_into(&mut content)?;
        Ok((descriptor, content))
    }

    /// The caller commits the descriptor only after the output has been
    /// published. Failed writes leave the caller's staging file unpublished.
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

struct HashingOutput<'a, W> {
    output: &'a mut W,
    hash: Sha256,
}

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
    !value.is_empty()
        && value.len() <= 512
        && !value.chars().any(char::is_control)
        && (dimension != Dimension::AccessKey || aws_key_alias(value))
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
