use super::{AggregateError, Coordinate, Descriptor, Dimension, HourlyAggregate};
use std::collections::{BTreeMap, BTreeSet};

/// Checks that a caller read all rows from each already authenticated Parquet
/// input in canonical order. Feed only coordinates and cardinalities checked
/// against the signed artifact inventory.
pub(super) struct ExactAggregateScan {
    aggregate: HourlyAggregate,
    expected: std::collections::btree_map::IntoIter<String, u64>,
    current: Option<(String, u64)>,
    visited: u64,
}

impl ExactAggregateScan {
    pub(super) fn new(
        aggregate: HourlyAggregate,
        expected_rows: BTreeMap<String, u64>,
    ) -> Result<Self, AggregateError> {
        if expected_rows.keys().cloned().collect::<BTreeSet<_>>()
            != aggregate.descriptor.parquet_sha256
            || expected_rows.values().any(|rows| *rows == 0)
        {
            return Err(AggregateError::StaleInputs);
        }
        let mut expected = expected_rows.into_iter();
        let current = expected.next();
        Ok(Self {
            aggregate,
            expected,
            current,
            visited: 0,
        })
    }

    #[cfg(test)]
    pub(super) fn observe(
        &mut self,
        coordinate: Coordinate,
        seconds_utc: i64,
        subsecond_nanos: u32,
        fields: &BTreeMap<Dimension, String>,
    ) -> Result<(), AggregateError> {
        self.observe_with_absent(
            coordinate,
            seconds_utc,
            subsecond_nanos,
            fields,
            &BTreeSet::new(),
        )
    }

    pub(super) fn observe_with_absent(
        &mut self,
        coordinate: Coordinate,
        seconds_utc: i64,
        subsecond_nanos: u32,
        fields: &BTreeMap<Dimension, String>,
        absent: &BTreeSet<Dimension>,
    ) -> Result<(), AggregateError> {
        let Some((hash, rows)) = &self.current else {
            return Err(AggregateError::Input);
        };
        let coverage = &self.aggregate.descriptor.coverage;
        if &coordinate.parquet_sha256 != hash
            || coordinate.row != self.visited
            || !coverage.sources.contains_key(&coordinate.original_sha256)
            || subsecond_nanos >= 1_000_000_000
        {
            return Err(AggregateError::Input);
        }
        if (coverage.requested.start..coverage.requested.end).contains(&seconds_utc) {
            self.aggregate.add_row_with_absent(
                coordinate,
                seconds_utc,
                subsecond_nanos,
                fields,
                absent,
            )?;
        } else {
            self.aggregate
                .descriptor
                .observed
                .record((seconds_utc, subsecond_nanos))?;
        }
        self.visited += 1;
        if self.visited == *rows {
            self.current = self.expected.next();
            self.visited = 0;
        }
        Ok(())
    }

    pub(super) fn finish_into(
        self,
        output: &mut impl std::io::Write,
    ) -> Result<Descriptor, AggregateError> {
        if self.current.is_some() {
            return Err(AggregateError::Incomplete);
        }
        self.aggregate.finish_into(output)
    }
}
