use super::{AggregateError, Coverage, Interval, ObservedRecords, SourceCoverage, check_hash};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const COMBINATION_SPECIFICATION: &str = "irmind-cloudtrail-combinations-v2";

/// Commits a canonical sequence of SHA-256 digests. The positions in this
/// sequence are the integer coordinates in the derived Parquet.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryCommitment {
    pub entries: u64,
    pub sha256: String,
}

impl InventoryCommitment {
    fn new<'a>(digests: impl ExactSizeIterator<Item = &'a str>) -> Result<Self, AggregateError> {
        let entries = u64::try_from(digests.len()).map_err(|_| AggregateError::Limit)?;
        let mut hasher = Sha256::new();
        hasher.update(b"irmind-cloudtrail-inventory-v1\0");
        hasher.update(entries.to_be_bytes());
        let mut previous = None;
        for digest in digests {
            check_hash(digest)?;
            if previous.is_some_and(|last| last >= digest) {
                return Err(AggregateError::StaleInputs);
            }
            hasher.update(digest.as_bytes());
            previous = Some(digest);
        }
        Ok(Self {
            entries,
            sha256: crate::hex(&hasher.finalize()),
        })
    }
}

/// Signed descriptor of the derived table. Inventories are resolved from the
/// authenticated evidence checkpoint. They are never carried in the receipt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CombinationDescriptor {
    pub specification: String,
    pub evidence_head: String,
    pub parquet: InventoryCommitment,
    pub originals: InventoryCommitment,
    pub content_sha256: String,
    pub observed: ObservedRecords,
    pub queried_interval: Interval,
    pub unavailable_files: u64,
    pub common_source_coverage: SourceCoverage,
    pub coverage_exceptions: BTreeMap<u32, SourceCoverage>,
}

impl CombinationDescriptor {
    pub fn from_inputs(
        evidence_head: String,
        files: &BTreeSet<String>,
        coverage: &Coverage,
        observed: ObservedRecords,
        content_sha256: String,
    ) -> Result<Self, AggregateError> {
        coverage.validate()?;
        // Use the most frequent source record as the default. The encoded
        // coverage orders ties deterministically.
        let mut frequency = BTreeMap::<Vec<u8>, (usize, &SourceCoverage)>::new();
        for source in coverage.sources.values() {
            let encoded = serde_json::to_vec(source).map_err(|_| AggregateError::Input)?;
            frequency.entry(encoded).or_insert((0, source)).0 += 1;
        }
        let common = frequency
            .into_values()
            .max_by_key(|(count, _)| *count)
            .map(|(_, source)| source)
            .ok_or(AggregateError::Coverage)?;
        let mut exceptions = BTreeMap::new();
        for (index, source) in coverage.sources.values().enumerate() {
            if source != common {
                exceptions.insert(
                    u32::try_from(index).map_err(|_| AggregateError::Limit)?,
                    source.clone(),
                );
            }
        }
        let descriptor = Self {
            specification: COMBINATION_SPECIFICATION.into(),
            evidence_head,
            parquet: InventoryCommitment::new(files.iter().map(String::as_str))?,
            originals: InventoryCommitment::new(coverage.sources.keys().map(String::as_str))?,
            content_sha256,
            observed,
            queried_interval: coverage.requested,
            unavailable_files: coverage.unavailable_files,
            common_source_coverage: common.clone(),
            coverage_exceptions: exceptions,
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub fn encode(&self) -> Result<Vec<u8>, AggregateError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| AggregateError::Input)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, AggregateError> {
        let descriptor: Self = serde_json::from_slice(bytes).map_err(|_| AggregateError::Input)?;
        if descriptor.encode()? != bytes {
            return Err(AggregateError::Input);
        }
        Ok(descriptor)
    }

    /// Rebuild the coverage for a verified evidence catalog and reject any
    /// change to a digest or to its canonical position.
    pub fn coverage(
        &self,
        expected_head: &str,
        files: &BTreeSet<String>,
        originals: BTreeSet<String>,
    ) -> Result<Coverage, AggregateError> {
        self.validate()?;
        if self.evidence_head != expected_head
            || self.parquet != InventoryCommitment::new(files.iter().map(String::as_str))?
            || self.originals != InventoryCommitment::new(originals.iter().map(String::as_str))?
        {
            return Err(AggregateError::StaleInputs);
        }
        let mut sources = BTreeMap::new();
        for (index, hash) in originals.into_iter().enumerate() {
            let index = u32::try_from(index).map_err(|_| AggregateError::Limit)?;
            let source = self
                .coverage_exceptions
                .get(&index)
                .unwrap_or(&self.common_source_coverage);
            sources.insert(hash, source.clone());
        }
        let coverage = Coverage {
            requested: self.queried_interval,
            unavailable_files: self.unavailable_files,
            sources,
        };
        coverage.validate()?;
        Ok(coverage)
    }

    fn validate(&self) -> Result<(), AggregateError> {
        if self.specification != COMBINATION_SPECIFICATION {
            return Err(AggregateError::Specification);
        }
        for hash in [
            &self.evidence_head,
            &self.content_sha256,
            &self.parquet.sha256,
            &self.originals.sha256,
        ] {
            check_hash(hash)?;
        }
        if self.parquet.entries == 0 || self.originals.entries == 0 {
            return Err(AggregateError::StaleInputs);
        }
        if !self.queried_interval.valid() || !self.observed.valid() {
            return Err(AggregateError::Coverage);
        }
        let valid_source = |source: &SourceCoverage| {
            source.windows.iter().all(|w| w.valid())
                && source
                    .windows
                    .windows(2)
                    .all(|pair| pair[0].end <= pair[1].start)
        };
        if !valid_source(&self.common_source_coverage)
            || self.coverage_exceptions.iter().any(|(index, source)| {
                u64::from(*index) >= self.originals.entries
                    || source == &self.common_source_coverage
                    || !valid_source(source)
            })
        {
            return Err(AggregateError::Coverage);
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn cloudtrail_descriptor_commits_78000_sources_without_repeating_the_inventory() {
        let files = BTreeSet::from(["f".repeat(64)]);
        let sources = (0..78_000)
            .map(|id| {
                (
                    format!("{id:064x}"),
                    SourceCoverage {
                        windows: Vec::new(),
                        known_limitations: BTreeSet::new(),
                        rejected_records: u64::from(id == 900),
                    },
                )
            })
            .collect();
        let coverage = Coverage {
            requested: Interval {
                start: 0,
                end: 3_600,
            },
            unavailable_files: 0,
            sources,
        };
        let head = "b".repeat(64);
        let receipt = CombinationDescriptor::from_inputs(
            head.clone(),
            &files,
            &coverage,
            ObservedRecords::default(),
            "c".repeat(64),
        )
        .unwrap();
        let bytes = receipt.encode().unwrap();
        println!("descriptor_bytes={}", bytes.len());
        assert!(bytes.len() < 1_024);
        assert_eq!(receipt.originals.entries, 78_000);
        assert_eq!(receipt.coverage_exceptions.len(), 1);
        let originals: BTreeSet<_> = coverage.sources.keys().cloned().collect();
        let decoded = CombinationDescriptor::decode(&bytes).unwrap();
        assert_eq!(
            decoded.coverage(&head, &files, originals.clone()).unwrap(),
            coverage
        );
        let mut changed = originals;
        changed.pop_first();
        changed.insert("d".repeat(64));
        assert_eq!(
            decoded.coverage(&head, &files, changed),
            Err(AggregateError::StaleInputs)
        );
    }
}
