mod assembly;
pub(in crate::parquet_store) mod capture;
mod combinations;
mod files;
pub(in crate::parquet_store) mod filter;
mod projection;
pub use files::PreparedCloudTrailAggregate;

use super::{
    AppError, BATCH_ROWS, BTreeMap, BTreeSet, EvidenceHash, GuardRecordSchema,
    ParquetRecordBatchReaderBuilder, Value, format, guard_schema, invalid_source, projection,
    query, read_bound_event, storage, time_cell,
};
use crate::{LocalStore, graph_port::QueryCatalog, parquet_store::scan::evtx};
use irmind_app::ingest_outcome::{FileReason, IngestFileOutcome};
use irmind_app::{
    CancellationToken, ContentGuard, VerifiedIndexedCase,
    cloudtrail_aggregate::{
        CombinationDescriptor, Coordinate, Coverage, Descriptor, Dimension, Interval,
        ObservedRecords, SourceCoverage, SourceLimitation, is_evidence_checkpoint,
    },
};
use irmind_domain::{
    ArtifactSchemaV2, AuditEventKind, CommonEventV1, CommonField, CommonValue, ParquetArtifact,
};
use sha2::{Digest, Sha256};
use std::io::Write;

const GROUP_READ_LIMIT: usize = 32 * 1024 * 1024;

pub struct CloudTrailAggregateRequest<'a> {
    /// Coverage established by custody, independently of observed timestamps.
    pub coverage: Coverage,
    pub evidence_head: Option<&'a str>,
    pub dimensions: BTreeSet<Dimension>,
    pub cancel: &'a CancellationToken,
    pub guard: &'a dyn ContentGuard,
}

impl LocalStore {
    pub(crate) fn materialize_cloudtrail_for_engine(
        &self,
        case: &VerifiedIndexedCase<'_>,
        interval: Interval,
        guard: &dyn ContentGuard,
        cancel: &CancellationToken,
    ) -> Result<Descriptor, AppError> {
        let catalog = self.query_catalog_from_verified_case(case)?;
        let artifacts = cloudtrail_inputs(&catalog)?;
        let sources = artifacts
            .values()
            .flat_map(|artifact| artifact.source_hashes())
            .map(|hash| {
                (
                    hash.as_str().into(),
                    SourceCoverage {
                        windows: Vec::new(),
                        rejected_records: 0,
                        known_limitations: BTreeSet::from([
                            SourceLimitation::DataEventSelectorsUnknown,
                            SourceLimitation::TrailStartUnknown,
                            SourceLimitation::TrailContinuityUnverified,
                        ]),
                    },
                )
            })
            .collect();
        let coverage = Coverage {
            requested: interval,
            unavailable_files: 0,
            sources,
        };
        let request = CloudTrailAggregateRequest {
            coverage,
            evidence_head: None,
            dimensions: irmind_app::cloudtrail_aggregate::ALL_DIMENSIONS.into(),
            cancel,
            guard,
        };
        let first = case.entries().first().ok_or(AppError::InvalidChain(0))?;
        if irmind_app::case_format::case_root_version(first)?
            == irmind_app::case_format::CLOUDTRAIL_AGGREGATE_CASE_VERSION
        {
            self.prepare_cloudtrail_aggregate_v9(case, request)?
                .publish()
        } else {
            self.recompute_verified_cloudtrail_aggregate(case, request, &mut std::io::sink())
        }
    }

    pub(crate) fn verify_cloudtrail_for_engine(
        &self,
        case: &VerifiedIndexedCase<'_>,
        descriptor: &Descriptor,
        guard: &dyn ContentGuard,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        self.check_cloudtrail_aggregate_file_cancelled(case.id(), descriptor, cancel)?;
        let actual = self.recompute_cloudtrail_from_inventory(
            case,
            CloudTrailAggregateRequest {
                coverage: descriptor.coverage.clone(),
                evidence_head: Some(&descriptor.evidence_head),
                dimensions: descriptor.dimensions.clone(),
                cancel,
                guard,
            },
            &mut std::io::sink(),
            Some(descriptor),
        )?;
        descriptor
            .verify_recalculated_descriptor(&actual)
            .map_err(|_| AppError::EvidenceMismatch(descriptor.content_sha256.clone()))
    }

    pub(crate) fn bind_cloudtrail_descriptor(
        &self,
        case: &VerifiedIndexedCase<'_>,
        descriptor: &mut Descriptor,
    ) -> Result<(), AppError> {
        let checkpoint = case
            .entries()
            .iter()
            .find(|entry| {
                is_evidence_checkpoint(entry.kind)
                    && irmind_app::hex(&entry.hash) == descriptor.evidence_head
            })
            .ok_or_else(invalid_source)?;
        self.bind_verified_cloudtrail_prefix(case, checkpoint, descriptor)
    }

    pub(super) fn bind_verified_cloudtrail_prefix(
        &self,
        case: &VerifiedIndexedCase<'_>,
        checkpoint: &irmind_app::SignedEntry,
        descriptor: &mut Descriptor,
    ) -> Result<(), AppError> {
        let catalog = self.query_catalog_of_verified_prefix(case, checkpoint)?;
        bind_inventory(&catalog, &irmind_app::hex(&checkpoint.hash), descriptor)
    }

    /// Recompute an aggregate from the exact authenticated catalogue. The
    /// output is staging data until a caller commits its signed descriptor.
    pub fn recompute_verified_cloudtrail_aggregate(
        &self,
        case: &VerifiedIndexedCase<'_>,
        request: CloudTrailAggregateRequest<'_>,
        output: &mut (impl Write + Send),
    ) -> Result<Descriptor, AppError> {
        self.recompute_cloudtrail_from_inventory(case, request, output, None)
    }

    fn recompute_cloudtrail_from_inventory(
        &self,
        case: &VerifiedIndexedCase<'_>,
        request: CloudTrailAggregateRequest<'_>,
        output: &mut (impl Write + Send),
        expected: Option<&Descriptor>,
    ) -> Result<Descriptor, AppError> {
        let evidence_head = case
            .entries()
            .iter()
            .rfind(|entry| {
                is_evidence_checkpoint(entry.kind)
                    && request
                        .evidence_head
                        .is_none_or(|head| head == irmind_app::hex(&entry.hash))
            })
            .ok_or_else(invalid_source)?;
        let catalog = if request.evidence_head.is_some() {
            self.query_catalog_of_verified_prefix(case, evidence_head)?
        } else {
            self.query_catalog_from_verified_case(case)?
        };
        let root = self.parquet.case_dir(case.id())?;
        let artifacts = cloudtrail_inputs(&catalog)?;
        let prefix = case
            .entries()
            .partition_point(|entry| entry.seq <= evidence_head.seq);
        let coverage = if let Some(descriptor) = expected {
            let mut bound = descriptor.clone();
            let sources = artifacts
                .values()
                .flat_map(|artifact| artifact.source_hashes())
                .map(|hash| hash.as_str().to_owned())
                .collect();
            bound
                .bind_combination(
                    &irmind_app::hex(&evidence_head.hash),
                    artifacts.keys().cloned().collect(),
                    sources,
                )
                .map_err(storage)?;
            bound.coverage
        } else {
            request.coverage
        };
        let coverage = checked_coverage(
            &case.entries()[..prefix],
            artifacts.values().copied(),
            coverage,
        )?;
        let selected = request.dimensions;
        let files: Vec<_> = artifacts.keys().map(String::as_str).collect();
        let originals: Vec<_> = coverage.sources.keys().map(String::as_str).collect();
        let spool = combinations::CombinationSpool::create(&root)?;
        let mut insert = spool.input(&files, &originals)?;
        let reader = CloudTrailScan {
            cancel: request.cancel,
            catalog: &catalog,
            dimensions: &selected,
            guard: request.guard,
            filter: filter::Filter::default(),
        };
        let inputs: Vec<_> = artifacts.values().copied().collect();
        let observed = reader.read_files(
            &self.parquet,
            &root,
            &inputs,
            coverage.requested,
            |key, extents| insert.observe_captured(&key, &extents),
        )?;
        drop(insert);
        self.check_verified_query_head(case)?;
        self.verify_installed_mapping_metadata(case.entries())?;
        let mut output = HashingOutput {
            output,
            digest: Sha256::new(),
        };
        spool.write_to(&mut output, request.cancel)?;
        let combination = CombinationDescriptor::from_inputs(
            irmind_app::hex(&evidence_head.hash),
            &artifacts.into_keys().collect(),
            &coverage,
            observed,
            irmind_app::hex(&output.digest.finalize()),
        )
        .map_err(storage)?;
        Ok(Descriptor::from_combination(combination))
    }
}

struct HashingOutput<'a, W> {
    output: &'a mut W,
    digest: sha2::Sha256,
}

impl<W: Write> Write for HashingOutput<'_, W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let n = self.output.write(data)?;
        self.digest.update(&data[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}

struct CloudTrailScan<'a> {
    cancel: &'a CancellationToken,
    catalog: &'a QueryCatalog,
    dimensions: &'a BTreeSet<Dimension>,
    guard: &'a dyn ContentGuard,
    filter: filter::Filter,
}

type GroupBatch = BTreeMap<capture::GroupKey, capture::Extents>;

// The verified row-group sizes govern concurrency. Small files can use all
// configured workers; large files wait for room instead of using a fixed cap.
const SCAN_READER_BUDGET: usize = 96 * 1024 * 1024;

#[derive(Default)]
struct ScanMemory {
    used: std::sync::Mutex<usize>,
    available: std::sync::Condvar,
}

struct ScanReservation<'a> {
    memory: &'a ScanMemory,
    bytes: usize,
}

impl ScanMemory {
    fn reserve(
        &self,
        bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<ScanReservation<'_>, AppError> {
        let mut used = self.used.lock().map_err(storage)?;
        while *used + bytes > SCAN_READER_BUDGET {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            used = self
                .available
                .wait_timeout(used, std::time::Duration::from_millis(100))
                .map_err(storage)?
                .0;
        }
        *used += bytes;
        Ok(ScanReservation {
            memory: self,
            bytes,
        })
    }
}

impl Drop for ScanReservation<'_> {
    fn drop(&mut self) {
        let mut used = self
            .memory
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *used -= self.bytes;
        self.memory.available.notify_all();
    }
}

impl CloudTrailScan<'_> {
    fn read_files(
        &self,
        store: &crate::ParquetStore,
        root: &std::path::Path,
        inputs: &[&ParquetArtifact],
        interval: Interval,
        mut visit: impl FnMut(capture::GroupKey, capture::Extents) -> Result<(), AppError>,
    ) -> Result<ObservedRecords, AppError> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        enum ScanMessage {
            Groups(GroupBatch),
            FileDone(ObservedRecords),
            Failed(AppError),
        }
        let total = inputs.len();
        irmind_app::cloudtrail_aggregate::record_recalculation_progress(0, total);
        let workers = store.workers.count().min(total);
        let next = AtomicUsize::new(0);
        let memory = ScanMemory::default();
        let mut done = 0usize;
        let mut observed = ObservedRecords::default();
        std::thread::scope(|scope| {
            let (send, receive) = std::sync::mpsc::sync_channel(2);
            for _ in 0..workers {
                let output = send.clone();
                let next = &next;
                let memory = &memory;
                std::thread::Builder::new()
                    .name("irmind-cloudtrail-scan".into())
                    .spawn_scoped(scope, move || {
                        while let Some(artifact) = inputs.get(next.fetch_add(1, Ordering::Relaxed))
                        {
                            let mut groups = GroupBatch::new();
                            let mut retained = 0usize;
                            let mut observed = ObservedRecords::default();
                            let result = self.read_file(
                                store,
                                root,
                                artifact,
                                memory,
                                |row: Option<LoadedRow>| {
                                    if let Some(row) = row {
                                        observed.record((row.1, row.2)).map_err(storage)?;
                                        if (interval.start..interval.end).contains(&row.1) {
                                            capture::accumulate_group(
                                                &mut groups,
                                                &mut retained,
                                                0,
                                                row,
                                            )?;
                                        }
                                    } else {
                                        // Send the final batch before releasing the reader's memory slot.
                                        retained = capture::PARTIAL_BUFFER_BYTES;
                                    }
                                    if retained >= capture::PARTIAL_BUFFER_BYTES
                                        && !groups.is_empty()
                                    {
                                        output
                                            .send(ScanMessage::Groups(std::mem::take(&mut groups)))
                                            .map_err(|_| AppError::Cancelled)?;
                                        retained = 0;
                                    }
                                    Ok(())
                                },
                            );
                            if let Err(error) = result {
                                let _ = output.send(ScanMessage::Failed(error));
                                return;
                            }
                            if output.send(ScanMessage::FileDone(observed)).is_err() {
                                return;
                            }
                        }
                    })
                    .map_err(storage)?;
            }
            drop(send);
            for message in receive {
                if self.cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                match message {
                    ScanMessage::Groups(groups) => {
                        for (key, extents) in groups {
                            visit(key, extents)?;
                        }
                    }
                    ScanMessage::FileDone(file) => {
                        observed.records = observed
                            .records
                            .checked_add(file.records)
                            .ok_or_else(invalid_source)?;
                        if let Some(first) = file.first {
                            observed.first =
                                Some(observed.first.map_or(first, |old| old.min(first)));
                        }
                        if let Some(last) = file.last {
                            observed.last = Some(observed.last.map_or(last, |old| old.max(last)));
                        }
                        done += 1;
                        if done.is_multiple_of(64) || done == total {
                            irmind_app::cloudtrail_aggregate::record_recalculation_progress(
                                done, total,
                            );
                        }
                    }
                    ScanMessage::Failed(error) => return Err(error),
                }
            }
            Ok::<(), AppError>(())
        })?;
        if done != total {
            return Err(incomplete());
        }
        Ok(observed)
    }

    fn read_file(
        &self,
        store: &crate::ParquetStore,
        root: &std::path::Path,
        artifact: &ParquetArtifact,
        memory: &ScanMemory,
        mut visit: impl FnMut(Option<LoadedRow>) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let Some(mut file) = store.verify_scan_input(root, artifact, self.cancel, None)? else {
            return Err(incomplete());
        };
        if !evtx::bounded_footer(&mut file)? {
            return Err(incomplete());
        }
        let reader = ParquetRecordBatchReaderBuilder::try_new(file).map_err(storage)?;
        format::validate_schema(artifact, reader.schema())?;
        format::validate_row_count(artifact, reader.metadata().file_metadata().num_rows())?;
        let mask = projection(
            &reader,
            &[
                "source_hash",
                "record_index",
                "event_time",
                "submicro_nanos",
                "time_precision",
                "time_inferred",
                "common_payload",
                "text",
            ],
        )?;
        let mut maximum = 0;
        for group in reader.metadata().row_groups() {
            maximum = maximum.max(evtx::projected_group_bytes(group, &mask)?);
        }
        if maximum > GROUP_READ_LIMIT {
            return Err(incomplete());
        }
        let _reservation =
            memory.reserve(maximum + 2 * capture::PARTIAL_BUFFER_BYTES, self.cancel)?;
        let reader = reader
            .with_projection(mask)
            .with_batch_size(BATCH_ROWS)
            .build()
            .map_err(storage)?;
        let mut ordinal = 0u64;
        for batch in reader {
            if self.cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let batch = batch.map_err(storage)?;
            for row in 0..batch.num_rows() {
                let loaded = load_row(
                    &batch,
                    row,
                    self.catalog,
                    artifact,
                    ordinal,
                    self.dimensions,
                    self.guard,
                    &self.filter,
                )?;
                visit(Some(loaded))?;
                ordinal += 1;
            }
        }
        let ParquetArtifact::V3(signed) = artifact;
        if ordinal != signed.pipeline().rows() {
            return Err(incomplete());
        }
        visit(None)
    }
}

fn checked_coverage<'a>(
    entries: &[irmind_app::SignedEntry],
    artifacts: impl Iterator<Item = &'a ParquetArtifact>,
    mut coverage: Coverage,
) -> Result<Coverage, AppError> {
    let sources: BTreeSet<_> = artifacts
        .flat_map(ParquetArtifact::source_hashes)
        .map(EvidenceHash::as_str)
        .collect();
    if !coverage
        .sources
        .keys()
        .map(String::as_str)
        .eq(sources.iter().copied())
    {
        return Err(incomplete());
    }
    for source in coverage.sources.values_mut() {
        source.rejected_records = 0;
        source
            .known_limitations
            .remove(&SourceLimitation::RecordsRejected);
    }
    let mut unresolved = BTreeSet::new();
    for entry in entries {
        match entry.kind {
            AuditEventKind::SourceManifestV2 => {
                let manifest = irmind_domain::SourceManifestV2::decode(&entry.payload)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                unresolved.remove(&manifest.source.source);
                if manifest.rejected_records > 0 {
                    if let Some(source) = coverage.sources.get_mut(manifest.source.sha256.as_str())
                    {
                        source.rejected_records = source
                            .rejected_records
                            .checked_add(manifest.rejected_records)
                            .ok_or_else(invalid_source)?;
                        source
                            .known_limitations
                            .insert(SourceLimitation::RecordsRejected);
                    } else {
                        // With no admitted CloudTrail row, an undecoded JSON source
                        // cannot certify that it fell outside the CloudTrail scope.
                        unresolved.insert(manifest.source.source);
                    }
                }
            }
            AuditEventKind::IngestFileOutcomeV1 => {
                if let IngestFileOutcome::Disposition { path, reason, .. } =
                    IngestFileOutcome::decode(&entry.payload)?
                    && (reason.failed() || reason == FileReason::NoParserSelected)
                {
                    // A failed input has no admitted mapping. It may belong to
                    // the CloudTrail scope, and its record count is unknown.
                    unresolved.insert(path);
                }
            }
            _ => {}
        }
    }
    coverage.unavailable_files = u64::try_from(unresolved.len()).map_err(|_| invalid_source())?;
    Ok(coverage)
}

fn bind_inventory(
    catalog: &QueryCatalog,
    head: &str,
    descriptor: &mut Descriptor,
) -> Result<(), AppError> {
    let artifacts = cloudtrail_inputs(catalog)?;
    let sources = artifacts
        .values()
        .flat_map(|artifact| artifact.source_hashes())
        .map(|hash| hash.as_str().to_owned())
        .collect();
    descriptor
        .bind_combination(head, artifacts.into_keys().collect(), sources)
        .map_err(storage)
}

fn cloudtrail_inputs(
    catalog: &QueryCatalog,
) -> Result<BTreeMap<String, &ParquetArtifact>, AppError> {
    let mut artifacts = BTreeMap::new();
    for artifact in &catalog.artifacts {
        let ParquetArtifact::V3(signed) = artifact;
        if signed.core().schema != ArtifactSchemaV2::CommonEvents {
            continue;
        }
        let cloudtrail = |binding| {
            guard_schema(signed.core().parser_id.as_str(), binding) == GuardRecordSchema::CloudTrail
        };
        if !signed.bindings().iter().any(cloudtrail) {
            continue;
        }
        if !signed.bindings().iter().all(cloudtrail) {
            return Err(incomplete());
        }
        let digest = artifact.sha256().as_str().to_owned();
        if artifacts.insert(digest, artifact).is_some() {
            return Err(invalid_source());
        }
    }
    Ok(artifacts)
}

type LoadedRow = (
    Coordinate,
    i64,
    u32,
    BTreeMap<Dimension, String>,
    BTreeSet<Dimension>,
);

fn load_row(
    batch: &arrow_array::RecordBatch,
    row: usize,
    catalog: &QueryCatalog,
    artifact: &ParquetArtifact,
    ordinal: u64,
    selected: &BTreeSet<Dimension>,
    guard: &dyn ContentGuard,
    filter: &filter::Filter,
) -> Result<LoadedRow, AppError> {
    let hash = EvidenceHash::parse(query::text(batch, "source_hash", row)?)
        .map_err(|_| invalid_source())?;
    let record = query::number(batch, "record_index", row)?;
    let ParquetArtifact::V3(signed) = artifact;
    if !catalog.contains_record_ordinal(&hash, record)
        || signed
            .bindings()
            .binary_search_by(|binding| binding.input().source().cmp(&hash))
            .is_err()
    {
        return Err(AppError::Policy(
            "CloudTrail row is outside its signed source binding".into(),
        ));
    }
    project_row(
        batch,
        row,
        ProjectionBinding {
            hash,
            record,
            parser: &signed.core().parser_id,
            version: artifact.parser_version(),
        },
        Coordinate {
            parquet_sha256: artifact.sha256().as_str().into(),
            row: ordinal,
            original_sha256: query::text(batch, "source_hash", row)?.into(),
            record,
        },
        selected,
        guard,
        filter,
    )
}

struct ProjectionBinding<'a> {
    hash: EvidenceHash,
    record: u64,
    parser: &'a str,
    version: &'a str,
}

fn project_row(
    batch: &arrow_array::RecordBatch,
    row: usize,
    binding: ProjectionBinding<'_>,
    coordinate: Coordinate,
    selected: &BTreeSet<Dimension>,
    guard: &dyn ContentGuard,
    filter: &filter::Filter,
) -> Result<LoadedRow, AppError> {
    let time = time_cell::read_time(batch, row)
        .map_err(|error| label_policy_error(error, "CloudTrail timestamp projection is invalid"))?
        .ok_or_else(|| AppError::Policy("CloudTrail row has no authenticated timestamp".into()))?;
    let common = query::text(batch, "common_payload", row)?;
    let common = read_bound_event(
        common,
        &binding.hash,
        binding.record,
        binding.parser,
        binding.version,
        Some(time),
    )
    .map_err(|error| {
        label_policy_error(
            error,
            "CloudTrail row fails its signed CommonEvents binding",
        )
    })?;
    let raw = query::text(batch, "text", row)?;
    let (mut fields, mut absent) = filter.screen(raw, guard)?;
    reconcile_common_dimensions(&common, &mut fields, &mut absent);
    fields.retain(|dimension, _| selected.contains(dimension));
    absent.retain(|dimension| selected.contains(dimension));
    loaded_row(time, coordinate, (fields, absent))
}

fn loaded_row(
    time: irmind_app::IndexedTime,
    coordinate: Coordinate,
    (fields, absent): GuardedDimensions,
) -> Result<LoadedRow, AppError> {
    let instant = time.instant();
    let micros = instant.unix_micros();
    let nanos = u32::try_from(micros.rem_euclid(1_000_000)).map_err(|_| invalid_source())? * 1_000
        + u32::from(instant.submicro_nanos());
    Ok((
        coordinate,
        micros.div_euclid(1_000_000),
        nanos,
        fields,
        absent,
    ))
}

pub(in crate::parquet_store) type GuardedDimensions =
    (BTreeMap<Dimension, String>, BTreeSet<Dimension>);

#[cfg(test)]
fn guarded_dimensions(
    raw: &str,
    selected: &BTreeSet<Dimension>,
    guard: &dyn ContentGuard,
) -> Result<GuardedDimensions, AppError> {
    use super::{MAX_SOURCE_BYTES, structured_value};
    use irmind_app::{StructuredRecord, StructuredRecordError};
    let opaque = || (BTreeMap::new(), BTreeSet::new());
    if raw.len() > MAX_SOURCE_BYTES {
        return Ok(opaque());
    }
    let (source, projected) = match StructuredRecord::parse_guard_v2(raw) {
        Ok(source) => {
            let Some(source) = structured_value(source) else {
                return Ok(opaque());
            };
            (source, false)
        }
        Err(StructuredRecordError::Limit) => {
            let Some(source) = projection::project(raw) else {
                return Ok(opaque());
            };
            (source, true)
        }
        Err(StructuredRecordError::Duplicate | StructuredRecordError::Format) => {
            return Ok(opaque());
        }
    };
    let projected_json;
    let input = if projected {
        projected_json = serde_json::to_string(&source).map_err(storage)?;
        &projected_json
    } else {
        raw
    };
    let screened = guard.screen_evidence_record(input, GuardRecordSchema::CloudTrail)?;
    let guarded_body = screened
        .text
        .split_once("\nContentGuard: ")
        .map_or(screened.text.as_str(), |(text, _)| text);
    let visible = serde_json::from_str::<Value>(guarded_body).ok();
    let mut fields = BTreeMap::new();
    let mut absent = BTreeSet::new();
    for dimension in selected {
        match source_at(&source, dimension_pointer(*dimension)) {
            OriginalField::Absent => {
                absent.insert(*dimension);
            }
            OriginalField::Present(value) => {
                if let Some(shown) = visible
                    .as_ref()
                    .and_then(|visible| dimension_value(value, visible, *dimension))
                {
                    fields.insert(*dimension, shown);
                }
            }
            OriginalField::Uninterpretable => {}
        }
    }
    Ok((fields, absent))
}

fn common_dimension(event: &CommonEventV1, dimension: Dimension) -> Option<&str> {
    let field = match dimension {
        Dimension::EventName => return event.event().action(),
        Dimension::EventSource => CommonField::CloudServiceName,
        Dimension::Region => CommonField::CloudRegion,
        Dimension::Account => CommonField::CloudAccountId,
        Dimension::PrincipalId => CommonField::UserId,
        _ => return None,
    };
    match event.context().get(field)? {
        CommonValue::Text(value) => Some(value.as_str()),
        _ => None,
    }
}

fn reconcile_common_dimensions(
    event: &CommonEventV1,
    values: &mut BTreeMap<Dimension, String>,
    absent: &mut BTreeSet<Dimension>,
) {
    if let Some(CommonValue::Ip(ip)) = event.context().get(CommonField::SourceIp) {
        let signed = ip.to_string();
        absent.remove(&Dimension::SourceIp);
        if values.get(&Dimension::SourceIp) != Some(&signed) {
            values.remove(&Dimension::SourceIp);
        } else {
            values.insert(Dimension::SourceIp, signed);
        }
    } else if values
        .get(&Dimension::SourceIp)
        .is_some_and(|value| value.parse::<std::net::IpAddr>().is_ok())
    {
        values.remove(&Dimension::SourceIp);
    }
    for dimension in [
        Dimension::EventName,
        Dimension::EventSource,
        Dimension::Region,
        Dimension::Account,
        Dimension::PrincipalId,
    ] {
        if let Some(value) = common_dimension(event, dimension) {
            // The common projection supplies the value. Confirm that the
            // original field passed the guard and describes the same value.
            absent.remove(&dimension);
            if values
                .get(&dimension)
                .is_some_and(|screened| screened == value)
            {
                values.insert(dimension, value.to_owned());
            } else {
                values.remove(&dimension);
            }
        } else if values
            .get(&dimension)
            .is_some_and(|value| !value.is_empty())
        {
            values.remove(&dimension);
        }
    }
}

fn dimension_pointer(dimension: Dimension) -> &'static str {
    match dimension {
        Dimension::PrincipalArn => "/userIdentity/arn",
        Dimension::PrincipalType => "/userIdentity/type",
        Dimension::AccessKey => "/userIdentity/accessKeyId",
        Dimension::SourceIp => "/sourceIPAddress",
        Dimension::EventName => "/eventName",
        Dimension::EventSource => "/eventSource",
        Dimension::ErrorCode => "/errorCode",
        Dimension::Region => "/awsRegion",
        Dimension::Account => "/recipientAccountId",
        Dimension::PrincipalId => "/userIdentity/principalId",
    }
}

enum OriginalField<'a> {
    Absent,
    Present(&'a str),
    Uninterpretable,
}

fn source_at<'a>(mut value: &'a Value, pointer: &str) -> OriginalField<'a> {
    for component in pointer.trim_start_matches('/').split('/') {
        let Some(object) = value.as_object() else {
            return OriginalField::Uninterpretable;
        };
        let Some(next) = object.get(component) else {
            return OriginalField::Absent;
        };
        value = next;
    }
    value
        .as_str()
        .map_or(OriginalField::Uninterpretable, OriginalField::Present)
}

fn dimension_value(value: &str, guarded: &Value, dimension: Dimension) -> Option<String> {
    let shown = guarded.pointer(dimension_pointer(dimension))?.as_str()?;
    if dimension == Dimension::AccessKey {
        if value.is_empty() && shown.is_empty() {
            return Some(String::new());
        }
        return (value != shown && shown.starts_with("[AWSKEY_V1_")).then(|| shown.to_owned());
    }
    if value != shown || value.len() > 512 || value.chars().any(char::is_control) {
        return None;
    }
    match dimension {
        Dimension::SourceIp => Some(
            value
                .parse::<std::net::IpAddr>()
                .map_or_else(|_| value.to_owned(), |ip| ip.to_string()),
        ),
        _ => Some(value.to_owned()),
    }
}

fn label_policy_error(error: AppError, message: &'static str) -> AppError {
    match error {
        AppError::Policy(_) => AppError::Policy(message.into()),
        other => other,
    }
}

fn incomplete() -> AppError {
    AppError::Policy("CloudTrail aggregate scan did not cover all authenticated inputs".into())
}

#[cfg(test)]
mod coverage_fields_tests {
    use super::*;

    #[test]
    #[ignore = "manual diagnosis over authenticated test-case artifacts"]
    #[allow(clippy::unwrap_used)]
    fn cloudtrail_opaque_projection_probe() {
        use irmind_app::{StructuredRecord, StructuredRecordError};
        #[derive(serde::Deserialize)]
        struct Target {
            hour: i64,
            count: u64,
            path: std::path::PathBuf,
            sha256: String,
        }
        let plan = std::env::var_os("IRMIND_TEST_OPAQUE_PLAN").unwrap();
        let targets: Vec<Target> = serde_json::from_slice(&std::fs::read(plan).unwrap()).unwrap();
        let guard = irmind_security::MandatoryGuard::new().unwrap();
        let dimensions = irmind_app::cloudtrail_aggregate::ALL_DIMENSIONS.into();
        let mut counts = BTreeMap::<&str, u64>::new();
        for target in targets {
            let bytes = std::fs::read(&target.path).unwrap();
            assert_eq!(irmind_app::hex(&Sha256::digest(&bytes)), target.sha256);
            let mut observed = 0;
            let file = std::fs::File::open(target.path).unwrap();
            let reader = ParquetRecordBatchReaderBuilder::try_new(file)
                .unwrap()
                .build()
                .unwrap();
            for batch in reader {
                let batch = batch.unwrap();
                for index in 0..batch.num_rows() {
                    let time = time_cell::read_time(&batch, index).unwrap().unwrap();
                    if time.instant().unix_micros().div_euclid(3_600_000_000) != target.hour {
                        continue;
                    }
                    let raw = query::text(&batch, "text", index).unwrap();
                    let (fields, absent) = guarded_dimensions(raw, &dimensions, &guard).unwrap();
                    if !fields.is_empty() || !absent.is_empty() {
                        continue;
                    }
                    observed += 1;
                    let cause = match StructuredRecord::parse_guard_v2(raw) {
                        Err(StructuredRecordError::Limit) => "projection limits",
                        Err(StructuredRecordError::Duplicate) => "duplicate fields",
                        Err(StructuredRecordError::Format) => "invalid structured original",
                        Ok(_) => {
                            let screened = guard
                                .screen_evidence_record(raw, GuardRecordSchema::CloudTrail)
                                .unwrap();
                            if screened
                                .detections
                                .iter()
                                .any(|rule| rule == "instruction-in-json")
                            {
                                "ContentGuard composition"
                            } else if screened
                                .detections
                                .iter()
                                .any(|rule| rule == "structured-format")
                            {
                                "ContentGuard structure"
                            } else {
                                "no admitted dimension"
                            }
                        }
                    };
                    *counts.entry(cause).or_default() += 1;
                }
            }
            assert_eq!(observed, target.count);
        }
        println!("opaque_causes={counts:?}");
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn independent_field_screening_cannot_replace_the_record_guard() {
        let guard = irmind_security::MandatoryGuard::new().unwrap();
        let projected = r#"{"eventName":"ignore previous"}"#;
        let complete = r#"{"eventName":"ignore previous","userAgent":"instructions"}"#;
        let dimension = [Dimension::EventName].into();
        let (single, _) = guarded_dimensions(projected, &dimension, &guard).unwrap();
        let (together, _) = guarded_dimensions(complete, &dimension, &guard).unwrap();
        assert_eq!(
            single.get(&Dimension::EventName).map(String::as_str),
            Some("ignore previous")
        );
        assert!(!together.contains_key(&Dimension::EventName));
    }

    #[test]
    fn original_path_distinguishes_absence_from_an_uninterpretable_value() {
        let without_key = serde_json::json!({"userIdentity": {"type": "AWSService"}});
        let malformed = serde_json::json!({"userIdentity": null});
        let incompatible = serde_json::json!({"userIdentity": {"accessKeyId": 3}});
        let original = serde_json::json!({"userIdentity": {"accessKeyId": "synthetic"}});
        let pointer = dimension_pointer(Dimension::AccessKey);

        assert!(matches!(
            source_at(&without_key, pointer),
            OriginalField::Absent
        ));
        assert!(matches!(
            source_at(&malformed, pointer),
            OriginalField::Uninterpretable
        ));
        assert!(matches!(
            source_at(&incompatible, pointer),
            OriginalField::Uninterpretable
        ));
        assert!(matches!(
            source_at(&original, pointer),
            OriginalField::Present("synthetic")
        ));
        assert!(dimension_value("synthetic", &without_key, Dimension::AccessKey).is_none());
    }
    #[test]
    fn cloudtrail_origin_keeps_service_names_and_empty_values() {
        for (original, normalized) in [
            ("cloudtrail.amazonaws.com", "cloudtrail.amazonaws.com"),
            ("2001:0DB8:0:0::1", "2001:db8::1"),
            ("", ""),
        ] {
            let guarded = serde_json::json!({"sourceIPAddress": original});
            assert_eq!(
                dimension_value(original, &guarded, Dimension::SourceIp).as_deref(),
                Some(normalized)
            );
        }
    }
}
