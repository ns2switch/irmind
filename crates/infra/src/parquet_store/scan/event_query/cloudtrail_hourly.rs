mod files;
pub use files::PreparedCloudTrailAggregate;

use super::{
    AppError, BATCH_ROWS, BTreeMap, BTreeSet, COLUMNS, EvidenceHash, GuardRecordSchema, Instant,
    MAX_SOURCE_BYTES, ParquetRecordBatchReaderBuilder, ScanSpec, Value, format, guard_schema,
    invalid_source, projection, query, read_bound_event, source_fields, storage, time_cell,
};
use crate::{LocalStore, graph_port::QueryCatalog, parquet_store::scan::evtx};
use irmind_app::{
    CancellationToken, ContentGuard, VerifiedIndexedCase,
    cloudtrail_aggregate::{
        Coordinate, Coverage, Descriptor, Dimension, ExactAggregateScan, HourlyAggregate, Interval,
        SourceCoverage, SourceLimitation, is_evidence_checkpoint,
    },
};
use irmind_domain::{ArtifactSchemaV2, AuditEventKind, GraphQueryFilter, ParquetArtifact};
use std::io::Write;

const GROUP_READ_LIMIT: usize = 32 * 1024 * 1024;
const MAX_GROUPS: usize = 32_768;
const DERIVATION_TIMEOUT: std::time::Duration = std::time::Duration::from_mins(5);

pub struct CloudTrailAggregateRequest<'a> {
    /// Coverage established by custody, independently of observed timestamps.
    pub coverage: Coverage,
    pub evidence_head: Option<&'a str>,
    pub dimensions: BTreeSet<Dimension>,
    pub max_groups: usize,
    pub deadline: Instant,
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
            dimensions: BTreeSet::from([
                Dimension::PrincipalArn,
                Dimension::PrincipalType,
                Dimension::AccessKey,
                Dimension::SourceIp,
                Dimension::EventName,
                Dimension::EventSource,
                Dimension::ErrorCode,
                Dimension::Region,
            ]),
            max_groups: MAX_GROUPS,
            deadline: Instant::now() + DERIVATION_TIMEOUT,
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
        self.check_cloudtrail_aggregate_file(case.id(), descriptor)?;
        let actual = self.recompute_verified_cloudtrail_aggregate(
            case,
            CloudTrailAggregateRequest {
                coverage: descriptor.coverage.clone(),
                evidence_head: Some(&descriptor.evidence_head),
                dimensions: descriptor.dimensions.clone(),
                max_groups: MAX_GROUPS,
                deadline: Instant::now() + DERIVATION_TIMEOUT,
                cancel,
                guard,
            },
            &mut std::io::sink(),
        )?;
        descriptor
            .verify_recalculated_descriptor(&actual)
            .map_err(|_| AppError::EvidenceMismatch(descriptor.content_sha256.clone()))
    }

    /// Recompute an aggregate from the exact authenticated catalogue. The
    /// output is staging data until a caller commits its signed descriptor.
    pub fn recompute_verified_cloudtrail_aggregate(
        &self,
        case: &VerifiedIndexedCase<'_>,
        request: CloudTrailAggregateRequest<'_>,
        output: &mut impl Write,
    ) -> Result<Descriptor, AppError> {
        let current_catalog = self.query_catalog_from_verified_case(case)?;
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
            self.query_catalog_at(case.id(), evidence_head.seq, &evidence_head.hash)?
        } else {
            current_catalog
        };
        let root = self.parquet.case_dir(case.id())?;
        let artifacts = cloudtrail_inputs(&catalog)?;
        let expected = artifacts
            .iter()
            .map(|(hash, artifact)| {
                let ParquetArtifact::V3(signed) = artifact;
                (hash.clone(), signed.pipeline().rows())
            })
            .collect::<BTreeMap<_, _>>();
        let prefix = case
            .entries()
            .partition_point(|entry| entry.seq <= evidence_head.seq);
        let coverage = checked_coverage(
            &case.entries()[..prefix],
            artifacts.values().copied(),
            request.coverage,
        )?;
        let filter = GraphQueryFilter::default();
        let spec = ScanSpec {
            id: case.id(),
            artifacts: &catalog,
            filter: &filter,
            schema: ArtifactSchemaV2::CommonEvents.as_str(),
            columns: COLUMNS,
            predicates: &[],
            deadline: request.deadline,
            cancel: request.cancel,
        };
        let selected = request.dimensions;
        let aggregate = HourlyAggregate::new(
            irmind_app::hex(&evidence_head.hash),
            expected.keys().cloned().collect(),
            selected.clone(),
            coverage,
            request.max_groups,
        )
        .map_err(storage)?;
        let mut scan = ExactAggregateScan::new(aggregate, expected).map_err(storage)?;
        let reader = CloudTrailScan {
            spec,
            catalog: &catalog,
            dimensions: &selected,
            guard: request.guard,
        };
        for artifact in artifacts.values() {
            reader.read_file(&self.parquet, &root, artifact, &mut scan)?;
        }
        // Confirm that collection and mapping custody stayed unchanged.
        self.query_catalog_from_verified_case(case)?;
        scan.finish_into(output).map_err(storage)
    }
}

struct CloudTrailScan<'a> {
    spec: ScanSpec<'a>,
    catalog: &'a QueryCatalog,
    dimensions: &'a BTreeSet<Dimension>,
    guard: &'a dyn ContentGuard,
}

impl CloudTrailScan<'_> {
    fn read_file(
        &self,
        store: &crate::ParquetStore,
        root: &std::path::Path,
        artifact: &ParquetArtifact,
        scan: &mut ExactAggregateScan,
    ) -> Result<(), AppError> {
        let Some(mut file) = store.verify_for_scan(root, artifact, &self.spec)? else {
            return Err(incomplete());
        };
        if !evtx::bounded_footer(&mut file)? {
            return Err(incomplete());
        }
        let reader = ParquetRecordBatchReaderBuilder::try_new(file).map_err(storage)?;
        format::validate_schema(artifact, reader.schema())?;
        format::validate_row_count(artifact, reader.metadata().file_metadata().num_rows())?;
        let mask = projection(&reader, self.spec.columns)?;
        for group in reader.metadata().row_groups() {
            if evtx::projected_group_bytes(group, &mask)? > GROUP_READ_LIMIT {
                return Err(incomplete());
            }
        }
        let reader = reader
            .with_projection(mask)
            .with_batch_size(BATCH_ROWS)
            .build()
            .map_err(storage)?;
        let mut ordinal = 0u64;
        for batch in reader {
            if self.spec.cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if Instant::now() >= self.spec.deadline {
                return Err(incomplete());
            }
            let batch = batch.map_err(storage)?;
            for row in 0..batch.num_rows() {
                let (coordinate, seconds, nanos, fields, absent) = load_row(
                    &batch,
                    row,
                    self.catalog,
                    artifact,
                    ordinal,
                    self.dimensions,
                    self.guard,
                )?;
                scan.observe_with_absent(coordinate, seconds, nanos, &fields, &absent)
                    .map_err(storage)?;
                ordinal += 1;
            }
        }
        Ok(())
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
    use irmind_app::ingest_outcome::{FileReason, IngestFileOutcome};
    let mut unresolved = BTreeSet::new();
    for entry in entries {
        match entry.kind {
            AuditEventKind::SourceManifestV2 => {
                let manifest = irmind_domain::SourceManifestV2::decode(&entry.payload)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                unresolved.remove(&manifest.source.source);
                if manifest.rejected_records > 0
                    && let Some(source) = coverage.sources.get_mut(manifest.source.sha256.as_str())
                {
                    source.rejected_records = source
                        .rejected_records
                        .checked_add(manifest.rejected_records)
                        .ok_or_else(invalid_source)?;
                    source
                        .known_limitations
                        .insert(SourceLimitation::RecordsRejected);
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
        return Err(invalid_source());
    }
    let time = time_cell::read_time(batch, row)?.ok_or_else(incomplete)?;
    let common = query::text(batch, "common_payload", row)?;
    read_bound_event(
        common,
        &hash,
        record,
        &signed.core().parser_id,
        artifact.parser_version(),
        Some(time),
    )?;
    let raw = query::text(batch, "text", row)?;
    if raw.len() > MAX_SOURCE_BYTES {
        return Err(incomplete());
    }
    let source = source_fields(
        raw,
        &signed.core().parser_id,
        artifact.parser_version(),
        None,
    )
    .ok_or_else(invalid_source)?;
    let screened = guard.screen_evidence_record(raw, GuardRecordSchema::CloudTrail)?;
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
    let instant = time.instant();
    let micros = instant.unix_micros();
    let nanos = u32::try_from(micros.rem_euclid(1_000_000)).map_err(|_| invalid_source())? * 1_000
        + u32::from(instant.submicro_nanos());
    Ok((
        Coordinate {
            parquet_sha256: artifact.sha256().as_str().into(),
            row: ordinal,
            original_sha256: hash.as_str().into(),
            record,
        },
        micros.div_euclid(1_000_000),
        nanos,
        fields,
        absent,
    ))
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

fn incomplete() -> AppError {
    AppError::Policy("CloudTrail aggregate scan did not cover all authenticated inputs".into())
}

#[cfg(test)]
mod coverage_fields_tests {
    use super::*;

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
