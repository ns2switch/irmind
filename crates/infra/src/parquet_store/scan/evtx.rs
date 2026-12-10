use super::{
    AppError, CaseId, ParquetStore, ScanSpec, partition_matches, projection, row_group_matches,
    rules_for_artifact, storage,
};
use crate::graph_port::QueryCatalog;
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

type RowKey = (IndexedInstant, EvidenceHash, u64);

struct Scan<'a> {
    query: &'a EvtxQuery,
    scope: &'a CaseScope,
    catalog: &'a QueryCatalog,
    spec: ScanSpec<'a>,
    interval: (IndexedInstant, IndexedInstant),
    decoded_bytes: usize,
    answer: EvtxQueryAnswer,
    hits: Vec<(RowKey, EvtxQueryRow)>,
}

impl ParquetStore {
    pub(crate) fn evtx_query(
        &self,
        id: &CaseId,
        catalog: &QueryCatalog,
        query: &EvtxQuery,
        scope: &CaseScope,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<EvtxQueryAnswer, AppError> {
        let (from, to) = query.time.time_range().ok_or_else(invalid_source)?;
        let instant = |value| {
            IndexedTime::from_rfc3339(value, false)
                .map(IndexedTime::instant)
                .map_err(|_| invalid_source())
        };
        let predicates = [super::Predicate::TimeRange(instant(from)?, instant(to)?)];
        let case_dir = self.case_dir(id)?;
        let mut scan = Scan {
            query,
            scope,
            catalog,
            spec: ScanSpec {
                id,
                artifacts: catalog,
                filter: &query.time,
                schema: "irmind-events-v4",
                columns: COLUMNS,
                predicates: &predicates,
                deadline,
                cancel,
            },
            interval: (instant(from)?, instant(to)?),
            decoded_bytes: 0,
            answer: EvtxQueryAnswer::default(),
            hits: Vec::new(),
        };
        for artifact in catalog.iter() {
            if scan.stop()? {
                break;
            }
            if !format::same_family(artifact.schema_version(), scan.spec.schema)
                || !partition_matches(artifact, &query.time)
                || !artifact
                    .source_hashes()
                    .iter()
                    .any(|hash| catalog.evtx_sources.contains(hash))
            {
                continue;
            }
            let Some(mut file) = self.verify_for_scan(&case_dir, artifact, &scan.spec)? else {
                scan.answer.status = EvtxQueryStatus::Deadline;
                break;
            };
            scan.answer.files_inspected += 1;
            if artifact.precise_metadata().is_none() {
                scan.answer.status = EvtxQueryStatus::Unavailable;
                continue;
            }
            if !bounded_footer(&mut file)? {
                scan.answer.status = EvtxQueryStatus::ScanLimit;
                continue;
            }
            let builder =
                ParquetRecordBatchReaderBuilder::try_new(file.try_clone().map_err(storage)?)
                    .map_err(storage)?;
            format::validate_schema(artifact, builder.schema().as_ref())?;
            format::validate_row_count(artifact, builder.metadata().file_metadata().num_rows())?;
            let rules = rules_for_artifact(&scan.spec, true, artifact)?;
            scan.read_groups(&file, &builder, &rules, artifact.source_hashes())?;
        }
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

    fn read_groups(
        &mut self,
        file: &File,
        builder: &ParquetRecordBatchReaderBuilder<File>,
        rules: &[super::Predicate],
        sources: &[EvidenceHash],
    ) -> Result<(), AppError> {
        let mask = projection(builder, COLUMNS)?;
        let metadata =
            ArrowReaderMetadata::try_new(builder.metadata().clone(), ArrowReaderOptions::default())
                .map_err(storage)?;
        for (index, group) in builder.metadata().row_groups().iter().enumerate() {
            if self.stop()? {
                break;
            }
            if !row_group_matches(builder, group, rules) {
                continue;
            }
            let page_bytes = projected_group_bytes(group, &mask)?;
            let next = self.decoded_bytes.saturating_add(page_bytes);
            if page_bytes > MAX_GROUP_PAGE_BYTES || next > MAX_DECODED_BYTES {
                self.answer.status = EvtxQueryStatus::ScanLimit;
                continue;
            }
            self.decoded_bytes = next;
            let mut rows = ParquetRecordBatchReaderBuilder::new_with_metadata(
                file.try_clone().map_err(storage)?,
                metadata.clone(),
            )
            .with_projection(mask.clone())
            .with_row_groups(vec![index])
            .with_batch_size(1)
            .build()
            .map_err(storage)?;
            while !self.stop()? {
                // Dictionary expansion can repeat a value in each of the
                // one-row batches. Reserve a full page bound before reading
                // another row, then account for the actual emitted values.
                if self.decoded_bytes.saturating_add(page_bytes + 128) > MAX_DECODED_BYTES {
                    self.answer.status = EvtxQueryStatus::ScanLimit;
                    break;
                }
                let Some(row) = rows.next().transpose().map_err(storage)? else {
                    break;
                };
                if self.stop()? {
                    break;
                }
                self.answer.rows_inspected += 1;
                self.observe(&row, sources)?;
            }
        }
        Ok(())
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
        if let Err(at) = self.hits.binary_search_by(|(old, _)| {
            let order = old.cmp(&key);
            if self.query.descending {
                order.reverse()
            } else {
                order
            }
        }) {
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
        for (_, row) in self.hits {
            reserved += row.encoded_upper_bound();
            if reserved > MAX_RESULT_BYTES {
                if matches!(
                    self.answer.status,
                    EvtxQueryStatus::Complete | EvtxQueryStatus::RowLimit
                ) {
                    self.answer.status = EvtxQueryStatus::ResponseLimit;
                }
                break;
            }
            self.answer.rows.push(row);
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
