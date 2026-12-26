use super::{
    AppError, CancellationToken, CaseId, EvidenceHash, File, OpenOptions, ParquetArtifact,
    ParquetStore, Path, StagedArtifact, fs, invalid_source, storage,
};
use arrow_array::RecordBatch;
use arrow_ord::sort::{SortColumn, lexsort_to_indices};
use arrow_select::take::take;
use parquet::arrow::{ArrowWriter, arrow_reader::ParquetRecordBatchReaderBuilder};
use parquet::basic::Compression;
use parquet::file::properties::WriterProperties;
use parquet::schema::types::ColumnPath;
use std::io::{Seek as _, SeekFrom};
mod manifest;
mod mapped;
use manifest::validate_sources;

impl ParquetStore {
    pub(super) fn compact_signed_sources(
        &self,
        id: &CaseId,
        sources: &[ParquetArtifact],
        cancel: &CancellationToken,
    ) -> Result<ParquetArtifact, AppError> {
        let mut ordered = validate_sources(sources)?;
        ordered.sort_by(|left, right| left.path().cmp(right.path()));
        let case_dir = self.case_dir(id)?;
        let (mut staged, pipeline) = mapped::stage(&case_dir, &ordered)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let output = options.open(&staged.temporary).map_err(storage)?;
        irmind_fs::private_file(&staged.temporary).map_err(storage)?;
        let (size, digest) = write_compact(&case_dir, &staged.temporary, &ordered, output, cancel)?;
        staged.manifest.size = size;
        staged.manifest.sha256 = EvidenceHash::from_bytes(digest);
        let artifact = irmind_domain::ParquetArtifactV3::try_new(staged.manifest.clone(), pipeline)
            .map_err(|_| invalid_source())?;
        self.finish_artifacts(id, vec![staged])?;
        Ok(artifact.into())
    }
}

fn write_compact(
    case_dir: &Path,
    output_path: &Path,
    sources: &[ParquetArtifact],
    output: File,
    cancel: &CancellationToken,
) -> Result<(u64, [u8; 32]), AppError> {
    write_inputs(
        case_dir,
        output_path,
        sources,
        output,
        cancel,
        &std::collections::BTreeMap::new(),
    )
}

pub(super) fn write_inputs(
    case_dir: &Path,
    output_path: &Path,
    sources: &[ParquetArtifact],
    output: File,
    cancel: &CancellationToken,
    temporary_paths: &std::collections::BTreeMap<String, std::path::PathBuf>,
) -> Result<(u64, [u8; 32]), AppError> {
    let schema = sources.first().ok_or_else(invalid_source)?.schema_version();
    let optimized = matches!(schema, "irmind-entities-v4" | "irmind-coobservations-v3");
    let properties = compact_properties(optimized);
    let mut output = Some(output);
    let mut writer: Option<ArrowWriter<File>> = None;
    let mut guard_identity = None;
    for source in sources {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let relative = temporary_paths.get(source.path()).map_or_else(
            || Ok(Path::new(source.path())),
            |path| path.strip_prefix(case_dir).map_err(|_| invalid_source()),
        )?;
        let mut check = irmind_fs::open_regular_no_follow(case_dir, relative).map_err(storage)?;
        let (digest, size) = ParquetStore::hash_reader(&mut check, cancel)?;
        if digest != super::parse_hash(source.sha256())? || size != source.size() {
            return Err(AppError::EvidenceMismatch(source.sha256().as_str().into()));
        }
        check.seek(SeekFrom::Start(0)).map_err(storage)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new(check).map_err(storage)?;
        super::format::validate_schema(source, builder.schema().as_ref())?;
        super::format::validate_row_count(source, builder.metadata().file_metadata().num_rows())?;
        // Record-batch readers expose only column metadata. Keep the validated
        // common schema metadata when constructing a replacement file.
        let common_schema = source
            .precise_metadata()
            .is_some_and(|v| v.schema.is_common())
            .then(|| builder.schema().clone());
        let source_guard = builder
            .schema()
            .metadata()
            .get(super::native_index::GUARD_METADATA)
            .cloned();
        if writer.is_none() {
            guard_identity.clone_from(&source_guard);
        }
        let different_guard = guard_identity.is_some() && guard_identity != source_guard;
        let reader = builder.with_batch_size(8192).build().map_err(storage)?;
        for batch in reader {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let batch = batch.map_err(storage)?;
            let batch = if optimized {
                sort_entity_batch(&batch)?
            } else if different_guard {
                without_native_keys(batch)?
            } else {
                batch
            };
            if writer.is_none() {
                writer = Some(
                    ArrowWriter::try_new(
                        output.take().ok_or_else(invalid_source)?,
                        common_schema.clone().unwrap_or_else(|| batch.schema()),
                        Some(
                            if batch
                                .schema()
                                .metadata()
                                .contains_key(super::native_index::METADATA)
                                || common_schema.as_ref().is_some_and(|schema| {
                                    schema
                                        .metadata()
                                        .contains_key(super::native_index::METADATA)
                                })
                            {
                                super::writer::small_text_pages(properties.clone().into_builder())
                                    .build()
                            } else {
                                properties.clone()
                            },
                        ),
                    )
                    .map_err(storage)?,
                );
            }
            writer
                .as_mut()
                .ok_or_else(invalid_source)?
                .write(&batch)
                .map_err(storage)?;
            if optimized {
                writer
                    .as_mut()
                    .ok_or_else(invalid_source)?
                    .flush()
                    .map_err(storage)?;
            }
        }
    }
    writer
        .ok_or_else(invalid_source)?
        .close()
        .map_err(storage)?;
    finish_output(output_path, cancel)
}

fn without_native_keys(batch: RecordBatch) -> Result<RecordBatch, AppError> {
    use arrow_array::UInt64Array;
    use std::sync::Arc;
    let schema = batch.schema();
    let mut columns = batch.columns().to_vec();
    for key in super::native_index::COLUMNS {
        let index = schema.index_of(key).map_err(storage)?;
        columns[index] = Arc::new(UInt64Array::from_value(u64::MAX, batch.num_rows()));
    }
    RecordBatch::try_new(schema, columns).map_err(storage)
}

fn finish_output(
    output_path: &Path,
    cancel: &CancellationToken,
) -> Result<(u64, [u8; 32]), AppError> {
    // Windows FlushFileBuffers requires a writable handle.
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(output_path)
        .map_err(storage)?;
    file.sync_all().map_err(storage)?;
    let (digest, size) = ParquetStore::hash_reader(&mut file, cancel)?;
    Ok((size, digest))
}

fn sort_entity_batch(batch: &RecordBatch) -> Result<RecordBatch, AppError> {
    let keys = ["entity_kind", "entity_value", "source_hash", "record_index"]
        .iter()
        .map(|name| {
            batch
                .column_by_name(name)
                .cloned()
                .map(|values| SortColumn {
                    values,
                    options: None,
                })
                .ok_or_else(invalid_source)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let indices = lexsort_to_indices(&keys, None).map_err(storage)?;
    let columns = batch
        .columns()
        .iter()
        .map(|column| take(column, &indices, None).map_err(storage))
        .collect::<Result<Vec<_>, _>>()?;
    RecordBatch::try_new(batch.schema(), columns).map_err(storage)
}

fn compact_properties(optimized: bool) -> WriterProperties {
    let mut properties = WriterProperties::builder()
        .set_compression(Compression::SNAPPY)
        .set_max_row_group_row_count(Some(if optimized { 1024 } else { 8192 }));
    if optimized {
        properties = properties
            .set_column_bloom_filter_enabled(ColumnPath::from("entity_value"), true)
            .set_column_bloom_filter_fpp(ColumnPath::from("entity_value"), 0.01);
    }
    properties.build()
}
