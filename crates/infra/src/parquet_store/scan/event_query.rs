pub(crate) mod cloudtrail_hourly;
pub(super) mod pages;

use super::native_keys;
use super::{AppError, CaseId, ParquetStore, ScanSpec, partition_matches, projection, storage};
use crate::graph_port::QueryCatalog;
use crate::parquet_store::native_index::Keys;
use crate::parquet_store::{format, invalid_source, query, time_cell};
use irmind_app::event_query::{
    EventMatch, EventQuery, EventQueryAnswer, EventQueryLimit, EventQueryRow, EventReadContext,
    common_values, default_projection,
};
use irmind_app::{
    CancellationToken, GuardRecordSchema, IndexedInstant, IndexedTime, StructuredRecord,
};
use irmind_domain::{
    ArtifactSchemaV2, CaseScope, CommonEventV1, CommonField, CommonValue, EventCategory,
    EvidenceHash, MappingBindingV1,
};
use parquet::arrow::arrow_reader::{
    ArrowReaderMetadata, ArrowReaderOptions, ParquetRecordBatchReaderBuilder, RowSelection,
};
use parquet::file::{
    metadata::{PageIndexPolicy, RowGroupMetaData},
    statistics::Statistics,
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    time::{Duration, Instant},
};

const MAX_TIME: Duration = Duration::from_secs(2);
const MAX_ROWS: usize = 100_000;
const MAX_DISTINCT_SOURCES: usize = 32_768;
const MAX_DECODED_BYTES: usize = 128 * 1024 * 1024;
const MAX_GROUP_PAGE_BYTES: usize = 3 * 1024 * 1024;
const MAX_RETURNED_BYTES: usize = 32 * 1024;
use crate::parquet_store::native_index::MAX_SOURCE_BYTES;
const BATCH_ROWS: usize = 128;
const COLUMNS: &[&str] = &[
    "event_time",
    "submicro_nanos",
    "time_precision",
    "time_inferred",
    "source_hash",
    "record_index",
    "common_payload",
    "text",
];

type Key = (IndexedInstant, EvidenceHash, u64);
type Fields = serde_json::Map<String, Value>;
type ScreenedProjection = (Fields, String, Vec<String>, Fields, Option<usize>);

struct Candidate<'a> {
    event: CommonEventV1,
    time: Option<IndexedTime>,
    hash: EvidenceHash,
    index: u64,
    parser: &'a str,
    binding: &'a MappingBindingV1,
}

struct Scan<'a> {
    query: &'a EventQuery,
    scope: &'a CaseScope,
    catalog: &'a QueryCatalog,
    context: EventReadContext<'a>,
    spec: ScanSpec<'a>,
    interval: (IndexedInstant, IndexedInstant),
    decoded_bytes: usize,
    scanned_rows: usize,
    sources: BTreeSet<EvidenceHash>,
    hits: Vec<(Key, EventQueryRow, Fields)>,
    categories: BTreeMap<EventCategory, usize>,
    native: Keys,
    guard_identity: Option<String>,
    answer: EventQueryAnswer,
    transfer: Option<irmind_app::event_query::TransferAccumulator>,
    named_accounts: BTreeMap<(String, String), usize>,
}

impl ParquetStore {
    pub(crate) fn event_query(
        &self,
        id: &CaseId,
        catalog: &QueryCatalog,
        query: &EventQuery,
        scope: &CaseScope,
        context: EventReadContext<'_>,
        cancel: &CancellationToken,
    ) -> Result<EventQueryAnswer, AppError> {
        self.event_query_with_time_limit(id, catalog, query, scope, (context, MAX_TIME), cancel)
    }

    pub(crate) fn event_query_with_time_limit(
        &self,
        id: &CaseId,
        catalog: &QueryCatalog,
        query: &EventQuery,
        scope: &CaseScope,
        (context, time_limit): (EventReadContext<'_>, Duration),
        cancel: &CancellationToken,
    ) -> Result<EventQueryAnswer, AppError> {
        let (from, to) = query.time.time_range().ok_or_else(invalid_source)?;
        let instant = |time| {
            IndexedTime::from_rfc3339(time, false)
                .map(IndexedTime::instant)
                .map_err(|_| invalid_source())
        };
        let interval = (instant(from)?, instant(to)?);
        let deadline = Instant::now() + time_limit;
        let linux_context = catalog.source_decoders.iter().any(|(hash, decoder)| {
            decoder.as_ref().is_some_and(|(parser, _)| {
                parser == "parser-linux" && query.admits_source(hash, parser)
            })
        });
        let mut scan = Scan {
            query,
            scope,
            catalog,
            interval,
            decoded_bytes: 0,
            scanned_rows: 0,
            spec: ScanSpec {
                id,
                artifacts: catalog,
                filter: &query.time,
                schema: ArtifactSchemaV2::CommonEvents.as_str(),
                columns: if query.requests_screening() || linux_context {
                    COLUMNS
                } else {
                    &COLUMNS[..COLUMNS.len() - 1]
                },
                predicates: &[],
                deadline,
                cancel,
            },
            sources: BTreeSet::new(),
            hits: Vec::new(),
            categories: BTreeMap::new(),
            native: event_index_keys(catalog.native_keys_admitted, query, scope, &context),
            guard_identity: catalog
                .native_keys_admitted
                .then(|| context.guard.native_index_identity())
                .flatten(),
            answer: EventQueryAnswer::default(),
            transfer: query.cloudtrail_transfer.is_some().then(|| {
                irmind_app::event_query::TransferAccumulator::with_named_identity(
                    query.named_arn_selector().is_some(),
                )
            }),
            named_accounts: BTreeMap::new(),
            context,
        };
        scan.check_catalog_coverage();
        let root = self.case_dir(id)?;
        let mut candidates = catalog
            .iter()
            .filter(|artifact| scan.admits_artifact(artifact))
            .collect::<Vec<_>>();
        candidates.sort_unstable_by(|a, b| {
            let date = a.partition_date().cmp(b.partition_date());
            (if query.descending {
                date.reverse()
            } else {
                date
            })
            .then_with(|| a.path().cmp(b.path()))
        });
        for artifact in candidates {
            if scan.stop()? {
                break;
            }
            if scan.partition_outside_retained_order(artifact.partition_date()) {
                continue;
            }
            if !scan.read_artifact(self, &root, artifact)? {
                break;
            }
        }
        scan.finish()
    }
}

fn event_index_keys(
    admitted: bool,
    query: &EventQuery,
    scope: &CaseScope,
    context: &EventReadContext<'_>,
) -> Keys {
    if admitted
        && matches!(scope, CaseScope::LocalOnly)
        && context
            .organization_scope
            .is_none_or(|scope| matches!(scope, CaseScope::LocalOnly))
    {
        Keys::event_filter(query)
    } else {
        Keys::default()
    }
}

#[derive(Clone, Copy)]
struct ScanPredicates<'a> {
    native: Option<&'a parquet::arrow::ProjectionMask>,
    classification: Option<&'a parquet::arrow::ProjectionMask>,
}

impl<'a> ScanPredicates<'a> {
    fn projection(self) -> Option<&'a parquet::arrow::ProjectionMask> {
        self.native.or(self.classification)
    }
}

impl<'case> Scan<'case> {
    fn check_catalog_coverage(&mut self) {
        let query = self.query;
        if query
            .source
            .as_ref()
            .is_some_and(|source| !self.catalog.source_decoders.contains_key(source))
        {
            self.limit(EventQueryLimit::IndexIncomplete);
        }
        if query.cloudtrail_transfer.as_ref().is_some_and(|plan| {
            plan.sources.iter().any(|source| {
                !matches!(
                    self.catalog.source_decoders.get(source),
                    Some(Some((parser, _))) if query.admits_source(source, parser)
                )
            })
        }) {
            self.limit(EventQueryLimit::IndexIncomplete);
        }
        if query.observe_bounds
            && self.catalog.source_decoders.iter().any(|(hash, decoder)| {
                decoder.is_none() && query.source.as_ref().is_none_or(|source| source == hash)
            })
        {
            self.limit(EventQueryLimit::IndexIncomplete);
        }
        if self.catalog.source_decoders.iter().any(|(hash, decoder)| {
            decoder.as_ref().is_some_and(|(parser, _)| {
                query.admits_source(hash, parser) && !query.supports_fields(parser)
            })
        }) {
            self.limit(EventQueryLimit::FieldUnavailable);
        }
    }

    fn limit(&mut self, reason: EventQueryLimit) {
        self.answer.reasons.insert(reason);
    }

    fn admits_artifact(&self, artifact: &irmind_domain::ParquetArtifact) -> bool {
        format::same_family(artifact.schema_version(), self.spec.schema)
            && partition_matches(artifact, &self.query.time)
            && artifact.source_hashes().iter().any(|hash| {
                self.query
                    .source
                    .as_ref()
                    .is_none_or(|source| source == hash)
                    && self
                        .catalog
                        .source_decoders
                        .get(hash)
                        .and_then(Option::as_ref)
                        .is_none_or(|(parser, _)| self.query.admits_source(hash, parser))
            })
    }

    fn read_artifact(
        &mut self,
        store: &ParquetStore,
        root: &std::path::Path,
        artifact: &irmind_domain::ParquetArtifact,
    ) -> Result<bool, AppError> {
        if artifact.schema_version() != self.spec.schema {
            self.limit(EventQueryLimit::IndexIncomplete);
            return Ok(true);
        }
        let Some(mut file) = store.verify_for_scan(root, artifact, &self.spec)? else {
            self.limit(EventQueryLimit::TimeLimit);
            return Ok(false);
        };
        if !super::evtx::bounded_footer(&mut file)? {
            self.limit(EventQueryLimit::ScanLimit);
            return Ok(true);
        }
        let builder = ParquetRecordBatchReaderBuilder::try_new(file.try_clone().map_err(storage)?)
            .map_err(storage)?;
        format::validate_schema(artifact, builder.schema())?;
        format::validate_row_count(artifact, builder.metadata().file_metadata().num_rows())?;
        let irmind_domain::ParquetArtifact::V3(signed) = artifact;
        let previous = self.answer.rows_inspected;
        self.groups(&file, &builder, signed)?;
        if self.answer.rows_inspected > previous {
            self.answer.files_inspected += 1;
        }
        Ok(true)
    }

    fn stop(&mut self) -> Result<bool, AppError> {
        if self.spec.cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if Instant::now() >= self.spec.deadline {
            self.limit(EventQueryLimit::TimeLimit);
            return Ok(true);
        }
        if self.scanned_rows >= MAX_ROWS
            || self.decoded_bytes >= MAX_DECODED_BYTES
            || self.sources.len() >= MAX_DISTINCT_SOURCES
        {
            self.limit(EventQueryLimit::ScanLimit);
            return Ok(true);
        }
        Ok(false)
    }

    fn groups(
        &mut self,
        file: &File,
        builder: &ParquetRecordBatchReaderBuilder<File>,
        signed: &irmind_domain::ParquetArtifactV3,
    ) -> Result<(), AppError> {
        let time_column = builder.schema().index_of("event_time").map_err(storage)?;
        let source_column = builder.schema().index_of("source_hash").map_err(storage)?;
        let groups = builder.metadata().row_groups();
        if groups
            .iter()
            .all(|group| !self.admits_group(group, time_column, source_column))
        {
            return Ok(());
        }
        let mask = projection(builder, self.spec.columns)?;
        let predicate_mask = self.classification_projection(builder)?;

        let load_pages = pages::bounded_index(builder.metadata(), signed.core().size);
        let mut page_builder = None;
        let metadata =
            ArrowReaderMetadata::try_new(builder.metadata().clone(), ArrowReaderOptions::default())
                .map_err(storage)?;
        let native_mask =
            native_keys::active_projection(self.native, &metadata, self.guard_identity.as_deref());
        let predicate = ScanPredicates {
            native: native_mask.as_ref(),
            classification: predicate_mask.as_ref(),
        };
        let planning_mask = predicate.projection().unwrap_or(&mask);
        let candidates = self.ordered_groups(groups, time_column, source_column);
        for (index, group, edge) in candidates {
            if self.stop()? {
                break;
            }
            if self.outside_retained_order(edge) {
                continue;
            }
            let group_bytes = super::evtx::projected_group_bytes(group, &mask)?;
            let crosses_time_bound = time_bounds(group.column(time_column).statistics())
                .is_some_and(|(first, last)| first < self.interval.0 || last >= self.interval.1);
            if load_pages
                && (crosses_time_bound
                    || group_bytes > self.remaining_group_bytes()
                    || predicate.projection().is_some())
            {
                if page_builder.is_none() {
                    page_builder = Some(read_page_metadata(file)?);
                }
                if let Some(metadata) = &page_builder {
                    let planner = pages::Group {
                        file,
                        metadata,
                        index,
                        page_sizes: std::cell::RefCell::default(),
                        time_column,
                        interval: self.interval,
                        deadline: self.spec.deadline,
                        cancel: self.spec.cancel,
                    };
                    if let Some(plan) = planner.select(
                        planning_mask,
                        self.remaining_group_bytes(),
                        &mut self.decoded_bytes,
                    )? {
                        self.read_pages(&planner, &mask, predicate, signed, plan)?;
                        continue;
                    }
                }
            }
            if self.stop()? {
                break;
            }
            if group_bytes > self.remaining_group_bytes() {
                self.limit(EventQueryLimit::ScanLimit);
                continue;
            }
            self.decoded_bytes += group_bytes;
            let reader = ParquetRecordBatchReaderBuilder::new_with_metadata(
                file.try_clone().map_err(storage)?,
                metadata.clone(),
            )
            .with_projection(mask.clone())
            .with_row_groups(vec![index]);
            self.read_rows(reader, signed)?;
        }
        Ok(())
    }

    fn classification_projection(
        &self,
        builder: &ParquetRecordBatchReaderBuilder<File>,
    ) -> Result<Option<parquet::arrow::ProjectionMask>, AppError> {
        (self.spec.columns.len() == COLUMNS.len() && self.query.has_classification_selector())
            .then(|| projection(builder, &COLUMNS[..COLUMNS.len() - 1]))
            .transpose()
    }

    fn ordered_groups<'a>(
        &self,
        groups: &'a [RowGroupMetaData],
        time_column: usize,
        source_column: usize,
    ) -> Vec<(usize, &'a RowGroupMetaData, Option<IndexedInstant>)> {
        let mut candidates = groups
            .iter()
            .enumerate()
            .filter(|(_, group)| self.admits_group(group, time_column, source_column))
            .map(|(index, group)| {
                let bounds = time_bounds(group.column(time_column).statistics());
                let edge =
                    bounds.map(|(first, last)| if self.query.descending { last } else { first });
                (index, group, edge)
            })
            .collect::<Vec<_>>();
        candidates.sort_unstable_by(|(ai, _, a), (bi, _, b)| {
            match (a, b) {
                (Some(a), Some(b)) if self.query.descending => b.cmp(a),
                _ => a.cmp(b),
            }
            .then_with(|| ai.cmp(bi))
        });
        candidates
    }

    fn remaining_group_bytes(&self) -> usize {
        MAX_GROUP_PAGE_BYTES.min(MAX_DECODED_BYTES.saturating_sub(self.decoded_bytes))
    }

    fn read_pages(
        &mut self,
        planner: &pages::Group<'_>,
        mask: &parquet::arrow::ProjectionMask,
        predicate: ScanPredicates<'_>,
        signed: &irmind_domain::ParquetArtifactV3,
        plan: pages::Plan,
    ) -> Result<(), AppError> {
        let parts = match plan {
            pages::Plan::Single(selection) => {
                return self.read_selection(planner, mask, predicate, signed, selection);
            }
            pages::Plan::Parts(parts) => parts,
        };
        let mut remaining = parts.as_slice();
        while !remaining.is_empty() {
            if self.stop()? {
                break;
            }
            if let Some(selection) = planner.select_next_part(
                predicate.projection().unwrap_or(mask),
                &mut remaining,
                false,
                self.remaining_group_bytes(),
            )? {
                self.read_selection(planner, mask, predicate, signed, selection)?;
            } else if !self.stop()? {
                self.limit(EventQueryLimit::ScanLimit);
            }
        }
        Ok(())
    }

    fn read_selection(
        &mut self,
        planner: &pages::Group<'_>,
        mask: &parquet::arrow::ProjectionMask,
        predicate: ScanPredicates<'_>,
        signed: &irmind_domain::ParquetArtifactV3,
        mut selection: pages::Selection,
    ) -> Result<(), AppError> {
        if selection.bytes == 0 || self.stop()? {
            return Ok(());
        }
        if let Some(first) = predicate.projection() {
            self.decoded_bytes += selection.bytes;
            if predicate.native.is_some() {
                let (eligible, skipped) =
                    native_keys::read_candidates(planner, first, &selection.rows, self.native)?;
                self.answer.rows_pruned_by_index += skipped;
                selection.rows = eligible;
                if let Some(classification) = predicate.classification
                    && selection.rows.selects_any()
                    && let Some(bytes) = planner.projected_bytes(
                        classification,
                        &selection.rows,
                        self.remaining_group_bytes(),
                    )?
                {
                    self.decoded_bytes += bytes;
                    selection.rows =
                        self.classification_rows(planner, classification, signed, &selection.rows)?;
                }
            } else {
                selection.rows =
                    self.classification_rows(planner, first, signed, &selection.rows)?;
            }
            if !selection.rows.selects_any() || self.stop()? {
                return Ok(());
            }
            if let Some(bytes) =
                planner.projected_bytes(mask, &selection.rows, self.remaining_group_bytes())?
            {
                selection.bytes = bytes;
            } else if let Some(parts) = planner.partition_selection(mask, &selection.rows)? {
                let mut remaining = parts.as_slice();
                while !remaining.is_empty() {
                    if self.stop()? {
                        break;
                    }
                    if let Some(selection) = planner.select_next_part(
                        mask,
                        &mut remaining,
                        false,
                        self.remaining_group_bytes(),
                    )? {
                        self.read_presentation(planner, mask, signed, selection)?;
                    } else if !self.stop()? {
                        self.limit(EventQueryLimit::ScanLimit);
                    }
                }
                return Ok(());
            } else {
                if !self.stop()? {
                    self.limit(EventQueryLimit::ScanLimit);
                }
                return Ok(());
            }
        }
        self.read_presentation(planner, mask, signed, selection)
    }

    fn read_presentation(
        &mut self,
        planner: &pages::Group<'_>,
        mask: &parquet::arrow::ProjectionMask,
        signed: &irmind_domain::ParquetArtifactV3,
        selection: pages::Selection,
    ) -> Result<(), AppError> {
        self.decoded_bytes += selection.bytes;
        let reader = ParquetRecordBatchReaderBuilder::new_with_metadata(
            planner.file.try_clone().map_err(storage)?,
            planner.metadata.clone(),
        )
        .with_projection(mask.clone())
        .with_row_groups(vec![planner.index])
        .with_row_selection(selection.rows);
        self.read_rows(reader, signed)
    }

    /// The caller already authenticated the artifact. Read only the
    /// classification columns before deciding which payload pages to load.
    fn classification_rows(
        &mut self,
        planner: &pages::Group<'_>,
        mask: &parquet::arrow::ProjectionMask,
        signed: &irmind_domain::ParquetArtifactV3,
        selection: &RowSelection,
    ) -> Result<RowSelection, AppError> {
        let group = planner.metadata.metadata().row_group(planner.index);
        let group_rows = usize::try_from(group.num_rows()).map_err(|_| invalid_source())?;
        let mut physical = pages::selected_ranges(selection).flatten();
        let mut reader = ParquetRecordBatchReaderBuilder::new_with_metadata(
            planner.file.try_clone().map_err(storage)?,
            planner.metadata.clone(),
        )
        .with_projection(mask.clone())
        .with_row_groups(vec![planner.index])
        .with_row_selection(selection.clone())
        .with_batch_size(BATCH_ROWS)
        .build()
        .map_err(storage)?;
        let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
        let mut retained = 0;
        while !self.stop()? {
            let Some(batch) = reader.next().transpose().map_err(storage)? else {
                if physical.next().is_some() {
                    return Err(invalid_source());
                }
                break;
            };
            for row in 0..batch.num_rows() {
                if self.scanned_rows.saturating_add(retained) >= MAX_ROWS {
                    self.limit(EventQueryLimit::ScanLimit);
                    return Ok(RowSelection::from_consecutive_ranges(
                        ranges.into_iter(),
                        group_rows,
                    ));
                }
                if self.stop()? {
                    break;
                }
                let physical_row = physical.next().ok_or_else(invalid_source)?;
                let Some(candidate) = self.bound_candidate(&batch, row, signed)? else {
                    self.scanned_rows += 1;
                    continue;
                };
                if self.query.matches_common(&candidate.event) == EventMatch::Match {
                    if let Some(last) = ranges.last_mut().filter(|last| last.end == physical_row) {
                        last.end += 1;
                    } else {
                        ranges.push(physical_row..physical_row + 1);
                    }
                    retained += 1;
                } else {
                    self.count_categories(&candidate.event);
                    self.answer.rows_inspected += 1;
                    self.sources.insert(candidate.hash);
                    self.scanned_rows += 1;
                }
            }
        }
        Ok(RowSelection::from_consecutive_ranges(
            ranges.into_iter(),
            group_rows,
        ))
    }

    fn read_rows(
        &mut self,
        reader: ParquetRecordBatchReaderBuilder<File>,
        signed: &irmind_domain::ParquetArtifactV3,
    ) -> Result<(), AppError> {
        let mut rows = reader
            .with_batch_size(BATCH_ROWS)
            .build()
            .map_err(storage)?;
        while !self.stop()? {
            let Some(batch) = rows.next().transpose().map_err(storage)? else {
                break;
            };
            for row in 0..batch.num_rows() {
                if self.stop()? {
                    break;
                }
                self.observe(&batch, row, signed)?;
            }
        }
        Ok(())
    }

    fn admits_group(
        &self,
        group: &RowGroupMetaData,
        time_column: usize,
        source_column: usize,
    ) -> bool {
        time_bounds(group.column(time_column).statistics())
            .is_none_or(|(first, last)| first < self.interval.1 && last >= self.interval.0)
            && self.query.source.as_ref().is_none_or(|source| {
                source_matches(group.column(source_column).statistics(), source)
            })
    }

    fn outside_retained_order(&self, edge: Option<IndexedInstant>) -> bool {
        if !self.answer.reasons.contains(&EventQueryLimit::RowLimit) {
            return false;
        }
        edge.zip(self.hits.last())
            .is_some_and(|(edge, (last, _, _))| {
                if self.query.descending {
                    edge < last.0
                } else {
                    edge > last.0
                }
            })
    }

    fn partition_outside_retained_order(&self, day: &str) -> bool {
        if day == "unknown" || !self.answer.reasons.contains(&EventQueryLimit::RowLimit) {
            return false;
        }
        self.hits
            .last()
            .and_then(|(_, row, _)| row.time.get(..10))
            .is_some_and(|last_day| {
                if self.query.descending {
                    day < last_day
                } else {
                    day > last_day
                }
            })
    }

    fn bound_candidate<'a>(
        &mut self,
        batch: &super::RecordBatch,
        row: usize,
        signed: &'a irmind_domain::ParquetArtifactV3,
    ) -> Result<Option<Candidate<'a>>, AppError>
    where
        'case: 'a,
    {
        let time = time_cell::read_time(batch, row)?;
        if time.is_some_and(|time| {
            time.instant() < self.interval.0
                || time.instant() >= self.interval.1
                || self.outside_retained_order(Some(time.instant()))
        }) {
            return Ok(None);
        }
        let hash = EvidenceHash::parse(query::text(batch, "source_hash", row)?)
            .map_err(|_| invalid_source())?;
        let index = query::number(batch, "record_index", row)?;
        let bindings = signed.bindings();
        let binding = &bindings[bindings
            .binary_search_by(|binding| binding.input().source().cmp(&hash))
            .map_err(|_| invalid_source())?];
        if !self.catalog.contains_record_ordinal(&hash, index) {
            return Err(invalid_source());
        }
        let Some((parser, version)) = self
            .catalog
            .source_decoders
            .get(&hash)
            .and_then(Option::as_ref)
        else {
            self.limit(EventQueryLimit::IndexIncomplete);
            return Ok(None);
        };
        if !self.query.admits_source(&hash, parser) {
            return Ok(None);
        }
        let common = query::text(batch, "common_payload", row)?;
        self.decoded_bytes = self.decoded_bytes.saturating_add(common.len() + 128);
        let target = binding
            .mapping()
            .map_or(irmind_domain::COMMON_EVENT_V1, |identity| identity.target());
        let event = read_bound_event(common, &hash, index, parser, version, time, target)?;
        if !within_row_scope(self.scope, &event, parser)
            || self
                .context
                .organization_scope
                .is_some_and(|scope| !within_row_scope(scope, &event, parser))
        {
            return Ok(None);
        }
        Ok(Some(Candidate {
            event,
            time,
            hash,
            index,
            parser,
            binding,
        }))
    }

    fn observe(
        &mut self,
        batch: &super::RecordBatch,
        row: usize,
        signed: &irmind_domain::ParquetArtifactV3,
    ) -> Result<(), AppError> {
        self.scanned_rows += 1;
        let Some(Candidate {
            event,
            time,
            hash,
            index,
            parser,
            binding,
        }) = self.bound_candidate(batch, row, signed)?
        else {
            return Ok(());
        };
        let raw = if self.spec.columns.len() == COLUMNS.len() {
            query::text(batch, "text", row)?
        } else {
            ""
        };
        self.decoded_bytes = self.decoded_bytes.saturating_add(raw.len());
        self.answer.rows_inspected += 1;
        self.sources.insert(hash.clone());
        self.count_categories(&event);
        if self.query.matches_common(&event) != EventMatch::Match {
            return Ok(());
        }
        let Some(time) = time else {
            self.limit(EventQueryLimit::IndexIncomplete);
            return Ok(());
        };
        let schema = guard_schema(parser, binding);
        if self.transfer.is_some() && schema != GuardRecordSchema::CloudTrail {
            self.limit(EventQueryLimit::IndexIncomplete);
            return Ok(());
        }
        let Some((fields, notice, detections, hints, account_match)) =
            self.project(&event, raw, parser, schema)?
        else {
            return Ok(());
        };
        self.add(
            (time.instant(), hash.clone(), index),
            EventQueryRow {
                cloudtrail_account_match: account_match,
                source_sha256: hash.as_str().into(),
                record_index: index,
                time: time.to_rfc3339(),
                fields,
                notice,
                detections,
            },
            hints,
        );
        Ok(())
    }

    fn project(
        &mut self,
        event: &CommonEventV1,
        raw: &str,
        parser: &str,
        schema: GuardRecordSchema,
    ) -> Result<Option<ScreenedProjection>, AppError> {
        let presentation_required = self.query.requests_screening();
        let categories = event.event().categories();
        let ssh_context =
            parser == "parser-linux" && categories.contains(EventCategory::Authentication);
        let default = || {
            Some((
                default_projection(event),
                String::new(),
                Vec::new(),
                Fields::new(),
                None,
            ))
        };
        if !presentation_required && !ssh_context {
            return Ok(default());
        }
        if raw.len() > MAX_SOURCE_BYTES {
            if !presentation_required {
                return Ok(default());
            }
            self.limit(EventQueryLimit::FieldUnavailable);
            return Ok(None);
        }
        let origin = event.origin();
        let source = source_fields(raw, parser, origin.parser_version(), self.context.decoders);
        let has_source = source.is_some();
        let raw = evidence_projection(
            event,
            raw,
            source.as_ref(),
            self.query.requests_event_code(),
        );
        let screened = self
            .context
            .guard
            .screen_evidence_record(&raw.to_string(), schema)?;
        let (body, notice) = screened
            .text
            .split_once("\nContentGuard: ")
            .unwrap_or((&screened.text, ""));
        let Ok(visible) = serde_json::from_str::<Value>(body) else {
            if !presentation_required {
                return Ok(default());
            }
            self.limit(EventQueryLimit::FieldUnavailable);
            return Ok(None);
        };
        if !self.matches_projection(event, parser, schema, (&raw, &visible), has_source) {
            return Ok(None);
        }
        if self.observe_transfer(event, &raw, &visible, has_source)? {
            return Ok(None);
        }
        let account_match = if self.query.named_arn_selector().is_some() {
            self.observe_named_account(event, &raw)
        } else {
            None
        };
        let fields = self.project_fields(event, parser, &visible, has_source, schema);
        let hints = if ssh_context {
            ssh_hints(&visible, event)
        } else {
            Fields::new()
        };
        Ok(Some((
            fields,
            notice.to_owned(),
            screened.detections,
            hints,
            account_match,
        )))
    }

    fn matches_projection(
        &mut self,
        event: &CommonEventV1,
        parser: &str,
        schema: GuardRecordSchema,
        (raw, visible): (&Value, &Value),
        has_source: bool,
    ) -> bool {
        match self.query.matches_entity(event, visible) {
            EventMatch::Match => {}
            EventMatch::Different => return false,
            EventMatch::Unavailable => {
                self.limit(EventQueryLimit::FieldUnavailable);
                return false;
            }
        }
        match self.query.matches_fields(parser, raw, visible, schema) {
            EventMatch::Match => {}
            EventMatch::Different if has_source || !self.query.requests_source_fields() => {
                return false;
            }
            EventMatch::Unavailable | EventMatch::Different => {
                self.limit(EventQueryLimit::FieldUnavailable);
                return false;
            }
        }
        true
    }

    fn observe_named_account(&mut self, event: &CommonEventV1, raw: &Value) -> Option<usize> {
        let arn = raw.pointer("/source/userIdentity/arn")?.as_str()?;
        let (partition, account) = irmind_app::cloudtrail_aggregate::arn_account(arn)?;
        let key = (partition.to_owned(), account.to_owned());
        if let Some(number) = self.named_accounts.get(&key) {
            return Some(*number);
        }
        // Account witnesses share the response's bounded distinct tracking.
        if self.named_accounts.len() >= 128 {
            self.limit(EventQueryLimit::FieldUnavailable);
            return None;
        }
        let number = self.named_accounts.len() + 1;
        self.named_accounts.insert(key, number);
        let origin = event.origin();
        self.answer.cloudtrail_account_witnesses.push(format!(
            "[{}#{}]",
            origin.source().as_str(),
            origin.record()
        ));
        Some(number)
    }

    fn observe_transfer(
        &mut self,
        event: &CommonEventV1,
        raw: &Value,
        visible: &Value,
        has_source: bool,
    ) -> Result<bool, AppError> {
        if let Some((accumulator, plan)) = self
            .transfer
            .as_mut()
            .zip(self.query.cloudtrail_transfer.as_ref())
        {
            if !has_source
                || !accumulator.observe(
                    plan,
                    event,
                    event.timestamp().ok_or_else(invalid_source)?,
                    raw,
                    visible,
                )?
            {
                self.limit(EventQueryLimit::FieldUnavailable);
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn project_fields(
        &mut self,
        event: &CommonEventV1,
        parser: &str,
        visible: &Value,
        has_source: bool,
        schema: GuardRecordSchema,
    ) -> Fields {
        if self.query.has_projection() {
            let (projection, unavailable) = self.query.projection(parser, visible, schema);
            if unavailable || (self.query.requests_source_fields() && !has_source) {
                self.limit(EventQueryLimit::FieldUnavailable);
            }
            projection
        } else {
            default_projection(event)
        }
    }

    fn count_categories(&mut self, event: &CommonEventV1) {
        if self.query.category().is_some() && event.timestamp().is_some() {
            for category in event.event().categories().iter() {
                *self.categories.entry(category).or_default() += 1;
            }
        }
    }

    fn add(&mut self, key: Key, row: EventQueryRow, hints: Fields) {
        if self.query.observe_bounds {
            match self.hits.as_mut_slice() {
                [] => self.hits.push((key, row, hints)),
                [first] if key < first.0 => self.hits.insert(0, (key, row, hints)),
                [first] if key > first.0 => self.hits.push((key, row, hints)),
                [first, _] if key < first.0 => *first = (key, row, hints),
                [_, last] if key > last.0 => *last = (key, row, hints),
                _ => {}
            }
            return;
        }
        let pos = self.hits.binary_search_by(|(existing, _, _)| {
            super::time_bounds::compare_event_rows(existing, &key, self.query.descending)
        });
        let Err(pos) = pos else {
            return;
        };
        if self.hits.len() == self.query.limit {
            self.limit(EventQueryLimit::RowLimit);
            if pos == self.query.limit {
                return;
            }
            self.hits.pop();
        }
        self.hits.insert(pos, (key, row, hints));
    }

    fn finish(mut self) -> Result<EventQueryAnswer, AppError> {
        self.answer.sources_inspected = self.sources.len();
        if let Some(transfer) = self.transfer.take() {
            self.answer.cloudtrail_transfer = Some(transfer.finish(self.query.limit));
        }
        if self.hits.is_empty()
            && self.answer.reasons.is_empty()
            && let Some(category) = self.query.category()
            && self.answer.rows_pruned_by_index == 0
            && !self.categories.contains_key(&category)
        {
            let mut categories = self.categories.into_iter().collect::<Vec<_>>();
            categories.sort_unstable_by_key(|(name, count)| (std::cmp::Reverse(*count), *name));
            self.answer.alternative_categories = categories
                .into_iter()
                .take(5)
                .map(|(name, count)| (name.as_str().to_owned(), count))
                .collect();
        }
        let row_limited = self.answer.reasons.contains(&EventQueryLimit::RowLimit);
        for (_, mut row, hints) in self.hits {
            if row_limited {
                for (field, value) in hints {
                    row.fields.entry(field).or_insert(value);
                }
            }
            self.answer.rows.push(row);
            let bytes = serde_json::to_vec(&self.answer).map_err(|_| invalid_source())?;
            if bytes.len() > MAX_RETURNED_BYTES {
                self.answer.rows.pop();
                self.answer.reasons.insert(EventQueryLimit::ResponseLimit);
                break;
            }
        }
        Ok(self.answer)
    }
}

fn ssh_hints(visible: &Value, event: &CommonEventV1) -> Fields {
    let fields = [
        ("user", "source.sshd.user"),
        ("from", "source.sshd.from"),
        ("method", "source.sshd.method"),
    ];
    let mut hints = Fields::new();
    for (name, field) in fields {
        if let Some(value) = visible["source"]["sshd"][name].as_str().filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && !value.starts_with('[')
                && !value.chars().any(char::is_control)
        }) {
            hints.insert(field.to_owned(), Value::String(value.to_owned()));
        }
    }
    hints.insert(
        "common.event.outcome".into(),
        Value::String(event.event().outcome().as_str().into()),
    );
    hints
}

pub(super) fn read_page_metadata(file: &File) -> Result<ArrowReaderMetadata, AppError> {
    let options = ArrowReaderOptions::new().with_page_index_policy(PageIndexPolicy::Optional);
    let builder = ParquetRecordBatchReaderBuilder::try_new_with_options(
        file.try_clone().map_err(storage)?,
        options,
    )
    .map_err(storage)?;
    ArrowReaderMetadata::try_new(builder.metadata().clone(), ArrowReaderOptions::default())
        .map_err(storage)
}

pub(super) fn read_bound_event(
    encoded: &str,
    source: &EvidenceHash,
    record: u64,
    parser: &str,
    version: &str,
    time: Option<IndexedTime>,
    target: &str,
) -> Result<CommonEventV1, AppError> {
    let event = irmind_app::decode_common_event(encoded)?;
    let origin = event.origin();
    if origin.source() != source
        || origin.record() != record
        || origin.parser() != parser
        || origin.parser_version() != version
        || event.timestamp() != time
        || event.schema().as_str() != target
    {
        return Err(invalid_source());
    }
    Ok(event)
}

fn time_bounds(stats: Option<&Statistics>) -> Option<(IndexedInstant, IndexedInstant)> {
    let Statistics::Int64(stats) = stats? else {
        return None;
    };
    if stats.null_count_opt() != Some(0) || !stats.min_is_exact() || !stats.max_is_exact() {
        return None;
    }
    let lower = IndexedInstant::new(*stats.min_opt()?, 0).ok()?;
    let upper = IndexedInstant::new(*stats.max_opt()?, 999).ok()?;
    (lower <= upper).then_some((lower, upper))
}

fn source_matches(stats: Option<&Statistics>, source: &EvidenceHash) -> bool {
    let Some(Statistics::ByteArray(stats)) = stats else {
        return true;
    };
    if stats.null_count_opt() != Some(0) || !stats.min_is_exact() || !stats.max_is_exact() {
        return true;
    }
    let value = source.as_str().as_bytes();
    stats
        .min_opt()
        .zip(stats.max_opt())
        .is_none_or(|(min, max)| {
            min.data() > max.data() || (min.data() <= value && value <= max.data())
        })
}

fn guard_schema(parser: &str, binding: &MappingBindingV1) -> GuardRecordSchema {
    match parser {
        "parser-evtx" => GuardRecordSchema::EvtxSourceProjection,
        "parser-json"
            if binding
                .mapping()
                .is_some_and(|identity| identity.id() == "mapping-cloudtrail") =>
        {
            GuardRecordSchema::CloudTrail
        }
        _ => GuardRecordSchema::Generic,
    }
}

fn within_row_scope(scope: &CaseScope, event: &CommonEventV1, parser: &str) -> bool {
    let CaseScope::Remote {
        hosts,
        accounts,
        projects,
        sources,
        ..
    } = scope
    else {
        return true;
    };
    let matches = |allowed: &BTreeSet<String>, field| {
        allowed.is_empty()
            || match event.context().get(field) {
                Some(CommonValue::Text(value)) => allowed.contains(value.as_str()),
                _ => false,
            }
    };
    (sources.is_empty() || sources.contains(parser))
        && matches(hosts, CommonField::HostHostname)
        && matches(accounts, CommonField::CloudAccountId)
        && matches(projects, CommonField::CloudProjectId)
}

pub(in crate::parquet_store) fn evidence_projection(
    event: &CommonEventV1,
    raw: &str,
    source: Option<&Value>,
    include_code: bool,
) -> Value {
    let unstructured = source.is_none().then_some(raw);
    json!({
        "source": source,
        "unstructured": unstructured,
        "common": common_values(event, include_code),
        "entities": event.observations().values().iter().map(|observation| observation.entity().value()).collect::<Vec<_>>(),
    })
}

pub(in crate::parquet_store) fn source_fields(
    raw: &str,
    parser: &str,
    version: &str,
    decoders: Option<&irmind_app::modules::ParserCatalog>,
) -> Option<Value> {
    if matches!(parser, "parser-linux" | "parser-syslog") && !raw.starts_with('{') {
        let decoder = decoders?.get_version(parser, version).ok()?;
        return source_value(decoder.indexed_event_fields(raw)?);
    }
    let mut source = structured_source(raw)?;
    if parser == "parser-linux" {
        journald_native_fields(&mut source);
    } else if parser == "parser-syslog"
        && let Some(fields) = source.as_object_mut()
    {
        let fields_by_query_name = [
            ("timestamp", "timestamp"),
            ("hostname", "hostname"),
            ("appname", "app-name"),
            ("procid", "procid"),
            ("msg", "message"),
        ]
        .into_iter()
        .filter_map(|(query, original)| {
            fields
                .get(original)
                .cloned()
                .map(|value| (query.to_owned(), value))
        })
        .collect();
        fields.insert("syslog".to_owned(), Value::Object(fields_by_query_name));
    }
    Some(source)
}

fn structured_source(raw: &str) -> Option<Value> {
    structured_value(StructuredRecord::parse_guard_v2(raw).ok()?)
}

fn journald_native_fields(source: &mut Value) {
    // The historical journald projection keeps the authenticated native JSON
    // in its raw member. Keep the existing fields and screen the native keys
    // together with them, exactly as with native JSON rows.
    let Some(fields) = source.as_object_mut() else {
        return;
    };
    if fields.get("action").and_then(Value::as_str) != Some("journal_entry") {
        return;
    }
    let Some(native) = fields
        .get("raw")
        .and_then(Value::as_str)
        .and_then(structured_source)
    else {
        return;
    };
    if native
        .get("__REALTIME_TIMESTAMP")
        .and_then(Value::as_str)
        .is_none()
    {
        return;
    }
    for key in ["MESSAGE_ID", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER"] {
        if let Some(value) = native.get(key) {
            fields.entry(key).or_insert_with(|| value.clone());
        }
    }
}

fn structured_value(row: StructuredRecord) -> Option<Value> {
    Some(match row {
        StructuredRecord::Scalar(value) => value,
        StructuredRecord::Array(values) => Value::Array(
            values
                .into_iter()
                .map(structured_value)
                .collect::<Option<_>>()?,
        ),
        StructuredRecord::Object(entries) => Value::Object(
            entries
                .into_iter()
                .map(|(key, value)| Some((key, structured_value(value)?)))
                .collect::<Option<_>>()?,
        ),
    })
}

pub(in crate::parquet_store) fn source_value(
    value: irmind_app::source_mapping::SourceValue,
) -> Option<Value> {
    use irmind_app::source_mapping::SourceValue;
    Some(match value {
        SourceValue::Null => Value::Null,
        SourceValue::Boolean(value) => Value::Bool(value),
        SourceValue::Text(value) => Value::String(value),
        SourceValue::Number(value) => serde_json::from_str(value.as_str()).ok()?,
        SourceValue::Array(values) => Value::Array(
            values
                .into_iter()
                .map(source_value)
                .collect::<Option<_>>()?,
        ),
        SourceValue::Object(entries) => Value::Object(
            entries
                .into_iter()
                .map(|(key, value)| Some((key, source_value(value)?)))
                .collect::<Option<_>>()?,
        ),
        SourceValue::Bytes(_) => return None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use parquet::data_type::ByteArray;

    #[test]
    fn authenticated_time_bounds_keep_precision_and_unknown_coverage() {
        let precise = Statistics::int64(Some(3), Some(5), None, Some(0), false);
        assert_eq!(
            time_bounds(Some(&precise)),
            Some((
                IndexedInstant::new(3, 0).unwrap(),
                IndexedInstant::new(5, 999).unwrap(),
            ))
        );
        for stats in [
            Statistics::int64(Some(3), Some(5), None, Some(1), false),
            Statistics::int64(Some(3), Some(5), None, None, false),
            Statistics::int64(Some(5), Some(3), None, Some(0), false),
            Statistics::int64(None, Some(5), None, Some(0), false),
        ] {
            assert_eq!(time_bounds(Some(&stats)), None);
        }
    }

    #[test]
    fn an_exact_source_range_prunes_only_when_it_excludes_the_source() {
        let source = EvidenceHash::from_bytes([2; 32]);
        let range = |min, max, nulls| {
            Statistics::byte_array(
                Some(ByteArray::from(irmind_app::hex(&[min; 32]).as_bytes())),
                Some(ByteArray::from(irmind_app::hex(&[max; 32]).as_bytes())),
                None,
                nulls,
                false,
            )
        };
        assert!(!source_matches(Some(&range(0, 1, Some(0))), &source));
        assert!(source_matches(Some(&range(0, 2, Some(0))), &source));
        assert!(source_matches(Some(&range(0, 1, None)), &source));
        assert!(source_matches(Some(&range(1, 0, Some(0))), &source));
    }
}
