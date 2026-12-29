use super::{
    AppError, CaseId, ParquetStore, ScanSpec, partition_matches, projection, storage,
    time_bounds::{TimeBound, compare_event_rows},
};
use crate::graph_port::QueryCatalog;
use crate::parquet_store::native_index::Keys;
use crate::parquet_store::{format, invalid_source, query, time_cell};
use irmind_app::{
    CancellationToken, EvtxFieldResult, EvtxFields, EvtxQueryAnswer, EvtxQueryRow, EvtxQueryStatus,
    IndexedInstant, IndexedTime,
};
use irmind_domain::{CaseScope, EvidenceHash, EvtxQuery};
use parquet::arrow::arrow_reader::{
    ArrowReaderMetadata, ArrowReaderOptions, ParquetRecordBatchReaderBuilder,
};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    time::Instant,
};

const MAX_ROWS: usize = 100_000;
const MAX_DECODED_BYTES: usize = 128 * 1024 * 1024;
const MAX_FOOTER_BYTES: usize = 512 * 1024;
// Account for both compressed and inflated pages before constructing a
// reader. One-row batches also bound dictionary expansion and copied values.
const MAX_GROUP_PAGE_BYTES: usize = 3 * 1024 * 1024;
const MAX_RESULT_BYTES: usize = 32 * 1024;
const COLUMNS: &[&str] = &[
    "event_time",
    "submicro_nanos",
    "time_precision",
    "time_inferred",
    "source_hash",
    "record_index",
    "text",
];

mod native_selection;
mod ordered;
mod prefilter;
#[cfg(test)]
mod tests;

type RowKey = (IndexedInstant, EvidenceHash, u64);

struct Scan<'a> {
    query: &'a EvtxQuery,
    native_filter: Keys,
    native_guard: Option<&'a str>,
    scope: &'a CaseScope,
    catalog: &'a QueryCatalog,
    spec: ScanSpec<'a>,
    interval: (IndexedInstant, IndexedInstant),
    decoded_bytes: usize,
    answer: EvtxQueryAnswer,
    hits: Vec<(RowKey, EvtxQueryRow)>,
    incomplete: Option<TimeBound>,
}

impl ParquetStore {
    pub(crate) fn evtx_query(
        &self,
        id: &CaseId,
        catalog: &QueryCatalog,
        query: &EvtxQuery,
        scope: &CaseScope,
        (deadline, native_guard): (Instant, Option<&str>),
        cancel: &CancellationToken,
    ) -> Result<EvtxQueryAnswer, AppError> {
        let (from, to) = query.time.time_range().ok_or_else(invalid_source)?;
        let instant = |value| {
            IndexedTime::from_rfc3339(value, false)
                .map(IndexedTime::instant)
                .map_err(|_| invalid_source())
        };
        let native_filter = if catalog.native_keys_admitted {
            Keys::evtx_filter(query)
        } else {
            Keys::default()
        };
        let mut scan = Scan {
            query,
            native_filter,
            native_guard,
            scope,
            catalog,
            spec: ScanSpec {
                id,
                artifacts: catalog,
                filter: &query.time,
                schema: "irmind-events-v4",
                columns: COLUMNS,
                predicates: &[],
                deadline,
                cancel,
            },
            interval: (instant(from)?, instant(to)?),
            decoded_bytes: 0,
            answer: EvtxQueryAnswer::default(),
            hits: Vec::new(),
            incomplete: None,
        };
        scan.run(self)?;
        Ok(scan.finish())
    }
}

impl Scan<'_> {
    fn stop(&mut self) -> Result<bool, AppError> {
        if self.spec.cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if Instant::now() >= self.spec.deadline {
            self.answer.status = EvtxQueryStatus::Deadline;
            return Ok(true);
        }
        if self.answer.rows_inspected >= MAX_ROWS || self.decoded_bytes >= MAX_DECODED_BYTES {
            self.answer.status = EvtxQueryStatus::ScanLimit;
            return Ok(true);
        }
        Ok(false)
    }

    fn read_group(
        &mut self,
        open: &mut ordered::OpenArtifact,
        index: usize,
        artifact: &irmind_domain::ParquetArtifact,
    ) -> Result<bool, AppError> {
        let group = open.metadata.metadata().row_group(index);
        let bytes = projected_group_bytes(group, &open.mask)?;
        let rows = usize::try_from(group.num_rows()).map_err(|_| invalid_source())?;
        // Reserve room for both the confirmed rejections and the retained records.
        let predicate = prefilter::mask(
            &open.metadata,
            self.native_guard
                .filter(|_| self.native_filter.has_filter()),
        )
        .filter(|predicate| {
            matches!(predicate, prefilter::Prefilter::Native { .. })
                || rows <= MAX_ROWS.saturating_sub(self.answer.rows_inspected)
        });
        if predicate.is_some() || bytes > self.remaining_group_bytes() {
            open.load_page_index(artifact.size())?;
        }
        let usable_pages = open.pages.as_ref().filter(|metadata| {
            metadata.metadata().offset_index().is_some()
                && metadata.metadata().column_index().is_some()
        });
        if bytes <= self.remaining_group_bytes() && (predicate.is_none() || usable_pages.is_none())
        {
            let builder = open.reader(index, &open.metadata)?;
            return self.read_rows(builder, bytes, artifact.source_hashes());
        }
        let Some(metadata) = usable_pages else {
            self.answer.status = EvtxQueryStatus::ScanLimit;
            return Ok(false);
        };
        let planner = super::event_query::pages::Group {
            file: &open.file,
            metadata,
            index,
            page_sizes: std::cell::RefCell::default(),
            time_column: open.time_column,
            interval: self.interval,
            deadline: self.spec.deadline,
            cancel: self.spec.cancel,
        };
        self.read_pages(&planner, open, predicate.as_ref(), artifact.source_hashes())
    }

    fn remaining_group_bytes(&self) -> usize {
        MAX_GROUP_PAGE_BYTES.min(MAX_DECODED_BYTES.saturating_sub(self.decoded_bytes))
    }

    fn read_pages(
        &mut self,
        planner: &super::event_query::pages::Group<'_>,
        open: &ordered::OpenArtifact,
        predicate: Option<&prefilter::Prefilter>,
        sources: &[EvidenceHash],
    ) -> Result<bool, AppError> {
        use super::event_query::pages::Plan;
        let mask = predicate.map_or(&open.mask, prefilter::Prefilter::projection);
        let capacity = self.remaining_group_bytes();
        let Some(plan) = planner.select(mask, capacity, &mut self.decoded_bytes)? else {
            if !self.stop()? {
                self.answer.status = EvtxQueryStatus::ScanLimit;
            }
            return Ok(false);
        };
        let mut parts = match plan {
            Plan::Single(selection) => {
                return self.read_selected(planner, open, predicate, selection, sources);
            }
            Plan::Parts(parts) => parts,
        };
        if self.query.descending {
            parts.reverse();
        }
        let mut complete = true;
        let mut remaining = parts.as_slice();
        while !remaining.is_empty() {
            if self.stop()? {
                return Ok(false);
            }
            let Some(selection) = planner.select_next_part(
                mask,
                &mut remaining,
                self.query.descending,
                self.remaining_group_bytes(),
            )?
            else {
                self.answer.status = EvtxQueryStatus::ScanLimit;
                complete = false;
                continue;
            };
            complete &= self.read_selected(planner, open, predicate, selection, sources)?;
        }
        Ok(complete)
    }

    fn read_page_selection(
        &mut self,
        planner: &super::event_query::pages::Group<'_>,
        open: &ordered::OpenArtifact,
        selection: super::event_query::pages::Selection,
        sources: &[EvidenceHash],
    ) -> Result<bool, AppError> {
        if selection.bytes == 0 {
            return Ok(true);
        }
        let reader = open
            .reader(planner.index, planner.metadata)?
            .with_row_selection(selection.rows);
        self.read_rows(reader, selection.bytes, sources)
    }

    fn read_rows(
        &mut self,
        builder: ParquetRecordBatchReaderBuilder<File>,
        page_bytes: usize,
        sources: &[EvidenceHash],
    ) -> Result<bool, AppError> {
        self.decoded_bytes += page_bytes;
        let mut rows = builder.with_batch_size(1).build().map_err(storage)?;
        while !self.stop()? {
            // Reserve another expanded row before constructing a one-row batch.
            if self.decoded_bytes.saturating_add(page_bytes + 128) > MAX_DECODED_BYTES {
                self.answer.status = EvtxQueryStatus::ScanLimit;
                break;
            }
            let Some(row) = rows.next().transpose().map_err(storage)? else {
                return Ok(true);
            };
            if self.stop()? {
                break;
            }
            self.answer.rows_inspected += 1;
            self.observe(&row, sources)?;
        }
        Ok(false)
    }

    fn note_incomplete(&mut self, bound: TimeBound) {
        if self
            .incomplete
            .is_none_or(|previous| bound.compare(previous, self.query.descending).is_lt())
        {
            self.incomplete = Some(bound);
        }
    }

    fn cutoff(&self) -> Option<IndexedInstant> {
        if self.hits.len() == self.query.limit {
            self.hits.last().map(|(key, _)| key.0)
        } else {
            None
        }
    }

    fn observe(
        &mut self,
        row: &super::RecordBatch,
        sources: &[EvidenceHash],
    ) -> Result<(), AppError> {
        let raw = query::text(row, "text", 0)?;
        self.decoded_bytes = self.decoded_bytes.saturating_add(raw.len() + 128);
        if self.decoded_bytes > MAX_DECODED_BYTES {
            self.answer.status = EvtxQueryStatus::ScanLimit;
            return Ok(());
        }
        let hash = EvidenceHash::parse(query::text(row, "source_hash", 0)?)
            .map_err(|_| invalid_source())?;
        if !sources.contains(&hash) {
            return Err(invalid_source());
        }
        if !self.catalog.evtx_sources.contains(&hash) {
            return Ok(());
        }
        let index = query::number(row, "record_index", 0)?;
        if !self.catalog.contains_record_ordinal(&hash, index) {
            return Err(invalid_source());
        }
        let time = time_cell::read_time(row, 0)?;
        if time.is_some_and(|time| {
            time.instant() < self.interval.0 || time.instant() >= self.interval.1
        }) {
            return Ok(());
        }
        let Ok(fields) = EvtxFields::parse(raw) else {
            self.unavailable();
            return Ok(());
        };
        if let CaseScope::Remote { hosts, .. } = self.scope
            && !hosts.is_empty()
            && fields.computer().is_none_or(|value| !hosts.contains(value))
        {
            return Ok(());
        }
        let result = fields.matches(self.query);
        if result == EvtxFieldResult::Different {
            return Ok(());
        }
        let Some(time) = time.filter(|_| result == EvtxFieldResult::Match) else {
            self.unavailable();
            return Ok(());
        };
        let key = (time.instant(), hash.clone(), index);
        if let Err(at) = self
            .hits
            .binary_search_by(|(old, _)| compare_event_rows(old, &key, self.query.descending))
        {
            if self.hits.len() == self.query.limit {
                if self.answer.status == EvtxQueryStatus::Complete {
                    self.answer.status = EvtxQueryStatus::RowLimit;
                }
                if at >= self.query.limit {
                    return Ok(());
                }
                self.hits.pop();
            }
            self.hits.insert(
                at,
                (
                    key,
                    EvtxQueryRow::new(
                        hash.as_str().into(),
                        index,
                        time.to_rfc3339(),
                        raw.to_owned(),
                    ),
                ),
            );
        }
        Ok(())
    }

    fn unavailable(&mut self) {
        self.answer.unavailable_rows += 1;
        if matches!(
            self.answer.status,
            EvtxQueryStatus::Complete | EvtxQueryStatus::RowLimit
        ) {
            self.answer.status = EvtxQueryStatus::Unavailable;
        }
    }

    fn finish(mut self) -> EvtxQueryAnswer {
        // Reserve the encoded rows before returning, without a second output buffer.
        let mut reserved = 0usize;
        let mut last_visible = None;
        let mut response_limited = false;
        let row_limited = self.cutoff();
        for (key, row) in self.hits {
            reserved += row.encoded_upper_bound();
            if reserved > MAX_RESULT_BYTES {
                response_limited = true;
                if matches!(
                    self.answer.status,
                    EvtxQueryStatus::Complete | EvtxQueryStatus::RowLimit
                ) {
                    self.answer.status = EvtxQueryStatus::ResponseLimit;
                }
                break;
            }
            last_visible = Some(key.0);
            self.answer.rows.push(row);
        }
        if self.answer.status != EvtxQueryStatus::Complete
            && self.answer.unavailable_rows == 0
            && !response_limited
            && let Some(bound) = coverage_boundary(
                self.incomplete,
                row_limited,
                last_visible,
                self.interval,
                self.query.descending,
            )
        {
            self.answer.coverage_boundary =
                IndexedTime::new(bound, irmind_domain::TimePrecision::Nanosecond, false)
                    .ok()
                    .map(IndexedTime::to_rfc3339);
        }
        self.answer
    }
}

pub(super) fn bounded_footer(file: &mut File) -> Result<bool, AppError> {
    let tail = file.seek(SeekFrom::End(-8)).map_err(storage)?;
    let mut bytes = [0; 8];
    file.read_exact(&mut bytes).map_err(storage)?;
    let length = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if &bytes[4..] != b"PAR1" || length as u64 > tail {
        return Err(invalid_source());
    }
    file.rewind().map_err(storage)?;
    Ok(length <= MAX_FOOTER_BYTES)
}

// Metadata is authenticated before this bound is used to size a reader.
pub(super) fn projected_group_bytes(
    group: &parquet::file::metadata::RowGroupMetaData,
    mask: &parquet::arrow::ProjectionMask,
) -> Result<usize, AppError> {
    group
        .columns()
        .iter()
        .enumerate()
        .filter(|(index, _)| mask.leaf_included(*index))
        .try_fold(0usize, |total, (_, column)| {
            let compressed = usize::try_from(column.compressed_size()).ok()?;
            let decoded = usize::try_from(column.uncompressed_size()).ok()?;
            total.checked_add(compressed)?.checked_add(decoded)
        })
        .ok_or_else(invalid_source)
}

fn coverage_boundary(
    incomplete: Option<TimeBound>,
    row_limit: Option<IndexedInstant>,
    last_visible: Option<IndexedInstant>,
    interval: (IndexedInstant, IndexedInstant),
    newest: bool,
) -> Option<IndexedInstant> {
    let edge = match incomplete {
        Some(TimeBound::Known(Some(value))) => value,
        Some(_) => return None,
        None => row_limit?,
    };
    // Report only the side of this instant already scanned. Ties at the
    // frontier are not covered, even if some of them are in the result.
    let boundary = match (last_visible, newest) {
        (Some(cutoff), true) if row_limit.is_some() => edge.max(cutoff),
        (Some(cutoff), false) if row_limit.is_some() => edge.min(cutoff),
        _ => edge,
    };
    (interval.0 < boundary && boundary < interval.1).then_some(boundary)
}
