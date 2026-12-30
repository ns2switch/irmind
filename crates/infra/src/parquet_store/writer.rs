use super::{
    AppError, ArrayRef, ArrowWriter, BTreeMap, CancellationToken, Compression, EvidenceHash,
    OpenOptions, Path, PathBuf, RecordBatch, StringArray, UInt64Array, WriterProperties, fs,
    invalid_source, storage,
};
#[cfg(test)]
use irmind_app::GraphRecord;
use std::sync::Arc;

pub(super) mod common;
pub(in crate::parquet_store) mod direct;
pub(super) mod precise;
mod staged_time;
use parquet::schema::types::ColumnPath;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(super) struct Partition {
    date: String,
    account: String,
    region: String,
    #[serde(skip)]
    scope: Option<irmind_domain::ArtifactPartitionV2>,
    segment: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mapping_route: Option<String>,
}

impl Partition {
    pub(in crate::parquet_store) fn mapping_route(&self) -> Option<&str> {
        self.mapping_route.as_deref()
    }
    pub(in crate::parquet_store) fn utc_date(&self) -> &str {
        &self.date
    }
    pub(in crate::parquet_store) fn with_scope(
        mut self,
        scope: irmind_domain::ArtifactPartitionV2,
        segment: u32,
    ) -> Self {
        self.scope = Some(scope);
        self.segment = segment;
        self
    }
}

mod profiled_file;
mod row;
use profiled_file::ProfiledFile;
pub(super) use row::RecordRow;
pub(super) struct StagedArtifact {
    pub rows: Option<u64>,
    pub cloudtrail_capture_slot: Option<u32>,
    pub temporary: PathBuf,
    pub manifest: irmind_domain::V3PhysicalManifest,
    pub(super) reservation: Option<super::mapped::ExtentLease>,
}

pub(super) struct ArtifactSink {
    temporary: Option<PathBuf>,
    relative_path: String,
    partition: Partition,
    writer: Option<ArrowWriter<ProfiledFile>>,
    kind: ArtifactKind,
    profile: Option<Arc<super::ParquetProfile>>,
    packet_totals: Option<super::query::network::PacketTotals>,
    packet_recipe: bool,
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum ArtifactKind {
    Events,
    Entities,
    Coobservations,
}

impl ArtifactKind {
    fn suffix(self) -> &'static str {
        match self {
            Self::Events => "events",
            Self::Entities => "entities",
            Self::Coobservations => "coobservations",
        }
    }

    fn schema(self) -> irmind_domain::ArtifactSchemaV2 {
        use irmind_domain::ArtifactSchemaV2::{CommonCoobservations, CommonEntities, CommonEvents};
        match self {
            Self::Events => CommonEvents,
            Self::Entities => CommonEntities,
            Self::Coobservations => CommonCoobservations,
        }
    }
}

impl Drop for ArtifactSink {
    fn drop(&mut self) {
        self.writer.take();
        if let Some(path) = self.temporary.take() {
            let _ = fs::remove_file(path);
        }
    }
}

impl ArtifactSink {
    fn new(
        case_dir: &Path,
        hash: &EvidenceHash,
        partition: Partition,
        batch: &RecordBatch,
        kind: ArtifactKind,
        profile: Option<Arc<super::ParquetProfile>>,
        reservation: Option<super::mapped::ExtentLease>,
    ) -> Result<Self, AppError> {
        let (part, name) = Self::location(&partition, hash, kind)?;
        let dir = case_dir.join(&part);
        fs::create_dir_all(&dir).map_err(storage)?;
        irmind_fs::private_dir(&dir).map_err(storage)?;
        let temporary = dir.join(format!(".{name}.{}.tmp", rand::random::<u64>()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let result = (|| {
            let file = options.open(&temporary).map_err(storage)?;
            irmind_fs::private_file(&temporary).map_err(storage)?;
            let mut properties = WriterProperties::builder()
                .set_compression(Compression::SNAPPY)
                .set_max_row_group_row_count(Some(8192));
            if matches!(kind, ArtifactKind::Entities | ArtifactKind::Coobservations) {
                properties = properties
                    .set_column_bloom_filter_enabled(ColumnPath::from("entity_value"), true)
                    .set_column_bloom_filter_fpp(ColumnPath::from("entity_value"), 0.01);
            }
            if batch
                .schema()
                .metadata()
                .contains_key(super::native_index::METADATA)
            {
                properties = small_text_pages(properties);
            }
            let properties = properties.build();
            let writer = ArrowWriter::try_new(
                ProfiledFile::new(file, profile.clone(), reservation),
                batch.schema(),
                Some(properties),
            )
            .map_err(parquet_write_error)?;
            Ok(Self {
                temporary: Some(temporary.clone()),
                relative_path: format!("{part}/{name}"),
                partition,
                writer: Some(writer),
                kind,
                profile,
                packet_totals: None,
                packet_recipe: false,
            })
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    fn location(
        partition: &Partition,
        hash: &EvidenceHash,
        kind: ArtifactKind,
    ) -> Result<(String, String), AppError> {
        let prefix = partition
            .scope
            .as_ref()
            .ok_or_else(invalid_source)?
            .path_prefix()
            .map_err(|_| invalid_source())?;
        let route = partition
            .mapping_route
            .as_deref()
            .ok_or_else(invalid_source)?;
        if route.len() != 64
            || !route
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid_source());
        }
        let name = format!(
            "{}.part-{}.{}.direct.common.map-{route}.parquet",
            hash.as_str(),
            partition.segment,
            kind.suffix()
        );
        Ok((prefix.trim_end_matches('/').into(), name))
    }

    fn append(&mut self, batch: &RecordBatch) -> Result<(), AppError> {
        let started = self.profile.as_ref().map(|_| std::time::Instant::now());
        let writer = self.writer.as_mut().ok_or_else(invalid_source)?;
        writer.write(batch).map_err(parquet_write_error)?;
        if writer.memory_size() >= super::BATCH_BYTES {
            writer.flush().map_err(parquet_write_error)?;
        }
        if let (Some(profile), Some(started)) = (&self.profile, started) {
            profile.record_concurrency(super::profile::ConcurrencyPhase::Encode, started.elapsed());
        }
        Ok(())
    }

    fn finish_cancelable(
        mut self,
        hash: &EvidenceHash,
        parser: irmind_app::ParserIdentity<'_>,
        cancel: &CancellationToken,
    ) -> Result<StagedArtifact, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let mut writer = self.writer.take().ok_or_else(invalid_source)?;
        let started = self.profile.as_ref().map(|_| std::time::Instant::now());
        if let Some(totals) = self.packet_totals.take() {
            writer.append_key_value_metadata(totals.metadata()?);
        }
        let metadata = writer.finish().map_err(parquet_write_error)?;
        if let (Some(profile), Some(started)) = (&self.profile, started) {
            profile.record_concurrency(super::profile::ConcurrencyPhase::Encode, started.elapsed());
        }
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let started = self.profile.as_ref().map(|_| std::time::Instant::now());
        let file = writer.inner_mut();
        let (digest, size) = file.sync_and_identify().map_err(storage)?;
        let reservation = file.take_reservation();
        drop(writer);
        if let (Some(profile), Some(started)) = (&self.profile, started) {
            profile.record_concurrency(super::profile::ConcurrencyPhase::Sync, started.elapsed());
        }
        let manifest = precise::manifest(&self, hash, parser, size, &digest)?;
        Ok(StagedArtifact {
            cloudtrail_capture_slot: None,
            rows: Some(u64::try_from(metadata.file_metadata().num_rows()).map_err(storage)?),
            temporary: self.temporary.take().ok_or_else(invalid_source)?,
            manifest,
            reservation,
        })
    }
}

impl Drop for StagedArtifact {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temporary);
        self.reservation.take();
    }
}

fn parquet_write_error(error: parquet::errors::ParquetError) -> AppError {
    let mut cause = Some(&error as &(dyn std::error::Error + 'static));
    while let Some(current) = cause {
        let io_cause = current
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref);
        let capacity = current
            .downcast_ref::<AppError>()
            .or_else(|| io_cause.and_then(|source| source.downcast_ref::<AppError>()));
        if let Some(AppError::Fixed(
            fixed @ irmind_app::FixedAppError::StorageCaseStagingCapacity { .. },
        )) = capacity
        {
            return AppError::Fixed(*fixed);
        }
        cause = current.source();
    }
    storage(error)
}

fn table_batches(rows: &[RecordRow]) -> Result<(RecordBatch, RecordBatch, RecordBatch), AppError> {
    if rows.is_empty() || rows.iter().any(|row| row.common.is_none()) {
        return Err(invalid_source());
    }
    let events = common::events(rows)?;
    let (entities, coobservations) = common::entity_tables(rows)?;
    Ok((events, entities, coobservations))
}

pub(super) fn small_text_pages(
    properties: parquet::file::properties::WriterPropertiesBuilder,
) -> parquet::file::properties::WriterPropertiesBuilder {
    properties
        .set_column_data_page_size_limit(ColumnPath::from("text"), 32 * 1024)
        .set_column_dictionary_enabled(ColumnPath::from("text"), false)
        .set_write_batch_size(32)
}
