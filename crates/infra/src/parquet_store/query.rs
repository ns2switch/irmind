use super::{AppError, CancellationToken, CaseId, ParquetArtifact, ParquetStore};
use crate::parquet_store::scan::{Predicate, ScanFlow, ScanSpec, ScanStatus};
use arrow_array::RecordBatch;
use arrow_array::{StringArray, UInt64Array};
use irmind_domain::GraphQueryFilter;
use std::{
    sync::atomic::{AtomicU8, Ordering},
    time::{Duration, Instant},
};

pub(super) struct QueryLimits {
    timeline: AtomicU8,
    search: AtomicU8,
    graph: AtomicU8,
    record: AtomicU8,
}

impl Default for QueryLimits {
    fn default() -> Self {
        Self {
            timeline: AtomicU8::new(20),
            search: AtomicU8::new(30),
            graph: AtomicU8::new(20),
            record: AtomicU8::new(20),
        }
    }
}

impl crate::LocalStore {
    /// Sets local scan budgets before the session starts. Custody verification
    /// and sequential replay of an original keep their own controls.
    pub fn set_query_scan_seconds(
        &self,
        timeline: u8,
        search: u8,
        graph: u8,
        record: u8,
    ) -> Result<(), AppError> {
        if [timeline, search, graph, record]
            .into_iter()
            .any(|value| !(1..=30).contains(&value))
        {
            return Err(AppError::Policy(
                "query scan seconds must be between 1 and 30".into(),
            ));
        }
        let limits = &self.parquet.query_limits;
        for (limit, value) in [
            (&limits.timeline, timeline),
            (&limits.search, search),
            (&limits.graph, graph),
            (&limits.record, record),
        ] {
            limit.store(value, Ordering::Relaxed);
        }
        Ok(())
    }
}

fn deadline(limit: &AtomicU8) -> Instant {
    Instant::now() + Duration::from_secs(u64::from(limit.load(Ordering::Relaxed)))
}

pub(crate) struct QueryStore<'a> {
    store: &'a ParquetStore,
    source_names: &'a std::collections::BTreeMap<String, String>,
    source_subset: Option<&'a std::collections::BTreeSet<String>>,
}
impl ParquetStore {
    pub(crate) fn queries_for_sources<'a>(
        &'a self,
        names: &'a std::collections::BTreeMap<String, String>,
        sources: &'a std::collections::BTreeSet<String>,
    ) -> QueryStore<'a> {
        QueryStore {
            store: self,
            source_names: names,
            source_subset: Some(sources),
        }
    }

    pub(crate) fn queries<'a>(
        &'a self,
        names: &'a std::collections::BTreeMap<String, String>,
    ) -> QueryStore<'a> {
        QueryStore {
            store: self,
            source_names: names,
            source_subset: None,
        }
    }
}
impl QueryStore<'_> {
    fn scan_artifacts(
        &self,
        spec: ScanSpec<'_>,
        mut visit: impl FnMut(&RecordBatch) -> Result<ScanFlow, AppError>,
    ) -> Result<ScanStatus, AppError> {
        let Some(sources) = self.source_subset else {
            return self.store.scan_artifacts(spec, self.source_names, visit);
        };
        let artifacts = spec
            .artifacts
            .iter()
            .filter(|artifact| {
                super::format::same_family(artifact.schema_version(), spec.schema)
                    && super::scan::partition_matches(artifact, spec.filter)
                    && artifact
                        .source_hashes()
                        .iter()
                        .any(|hash| sources.contains(hash.as_str()))
            })
            .take(super::scan::MAX_QUERY_FILES + 1)
            .cloned()
            .collect::<Vec<_>>();
        self.store.scan_artifacts(
            ScanSpec {
                artifacts: &artifacts,
                ..spec
            },
            self.source_names,
            |batch| {
                let batch = self.source_rows(batch)?;
                if batch.num_rows() == 0 {
                    return Ok(ScanFlow::Continue);
                }
                visit(&batch)
            },
        )
    }

    fn source_rows(&self, batch: &RecordBatch) -> Result<RecordBatch, AppError> {
        use arrow_array::Array as _;
        let Some(sources) = self.source_subset else {
            return Ok(batch.clone());
        };
        let hashes = batch
            .column_by_name("source_hash")
            .and_then(|v| v.as_any().downcast_ref::<StringArray>())
            .ok_or_else(super::invalid_source)?;
        if hashes.null_count() != 0 {
            return Err(super::invalid_source());
        }
        let selected: arrow_array::BooleanArray = hashes
            .iter()
            .map(|hash| Some(hash.is_some_and(|hash| sources.contains(hash))))
            .collect();
        arrow_select::filter::filter_record_batch(batch, &selected).map_err(super::storage)
    }
}

mod answer;
mod coobservations;
pub(crate) use answer::QueryAnswer;
mod entity;
mod events;
mod extrema;
mod neighbors;
pub(super) mod network;
mod path;
mod retained;
mod scoped;
#[cfg(test)]
mod source_tests;
mod timeline;
use coobservations::coobservation_available;

#[cfg(test)]
pub(super) const QUERY_DEADLINE: Duration = Duration::from_secs(10);
pub(super) const MAX_NEIGHBOR_RECORDS: usize = 4096;

#[derive(Clone, Eq, PartialEq)]
pub(super) struct EventHit {
    at: String,
    event: String,
    hash: String,
    index: u64,
    time: super::time_cell::TimeCell,
    show_precision: bool,
}

impl EventHit {
    fn from_batch(batch: &RecordBatch, row: usize, show_precision: bool) -> Result<Self, AppError> {
        let time = super::time_cell::TimeCell::from_batch(batch, row)?;
        let at = batch
            .column_by_name("event_time")
            .and_then(|a| a.as_any().downcast_ref::<StringArray>())
            .map_or_else(|| time.display(), |a| a.value(row).into());
        Ok(Self {
            show_precision,
            at,
            event: text(batch, "event", row)?.into(),
            hash: text(batch, "source_hash", row)?.into(),
            index: number(batch, "record_index", row)?,
            time,
        })
    }

    fn annotated_event(&self) -> String {
        if self.show_precision {
            format!("{} [{}]", self.event, self.time.note())
        } else {
            self.event.clone()
        }
    }

    fn source(&self) -> String {
        format!("{}#{}", self.hash, self.index)
    }
}

pub(super) fn text<'a>(
    batch: &'a RecordBatch,
    name: &str,
    row: usize,
) -> Result<&'a str, AppError> {
    batch
        .column_by_name(name)
        .and_then(|column| column.as_any().downcast_ref::<StringArray>())
        .map(|column| column.value(row))
        .ok_or_else(|| AppError::Policy("invalid Parquet text column".into()))
}

pub(super) fn number(batch: &RecordBatch, name: &str, row: usize) -> Result<u64, AppError> {
    batch
        .column_by_name(name)
        .and_then(|column| column.as_any().downcast_ref::<UInt64Array>())
        .map(|column| column.value(row))
        .ok_or_else(|| AppError::Policy("invalid Parquet number column".into()))
}

pub(super) fn time_rules(filter: &GraphQueryFilter) -> Vec<Predicate> {
    filter.time_range().map_or_else(Vec::new, |(from, to)| {
        vec![Predicate::Range("event_time", from.into(), to.into())]
    })
}

pub(super) fn complete(status: ScanStatus) -> Result<(), AppError> {
    if status == ScanStatus::Deadline {
        Err(irmind_app::FixedAppError::AdapterPolicy(
            irmind_app::AdapterPolicyError::GraphQueryDeadline,
        )
        .into())
    } else {
        Ok(())
    }
}

pub(super) fn recent(rows: &mut Vec<EventHit>, limit: usize) -> Result<(), AppError> {
    ordered(rows, limit, true)
}

fn ordered(rows: &mut Vec<EventHit>, limit: usize, newest: bool) -> Result<(), AppError> {
    let mut error = None;
    rows.sort_by(|left, right| match left.time.compare(&right.time, newest) {
        Ok(order) => order,
        Err(failure) => {
            error = Some(failure);
            std::cmp::Ordering::Equal
        }
    });
    if let Some(error) = error {
        return Err(error);
    }
    rows.dedup_by(|a, b| a.hash == b.hash && a.index == b.index);
    rows.truncate(limit);
    Ok(())
}
