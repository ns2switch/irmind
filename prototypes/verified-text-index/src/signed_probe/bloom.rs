//! Scratch comparison. The input seal is verified, and its Parquet files are read-only.
use super::{Result, SignedArtifacts, custody};
use arrow_array::{Array, ArrayRef, RecordBatch, StringArray};
use bytes::Bytes;
use parquet::arrow::{
    ArrowWriter, ProjectionMask,
    arrow_reader::{ArrowReaderOptions, ParquetRecordBatchReaderBuilder, RowSelection},
};
use parquet::basic::Compression;
use parquet::file::{
    metadata::PageIndexPolicy,
    page_index::column_index::ColumnIndexMetaData,
    properties::{EnabledStatistics, WriterProperties},
};
use parquet::schema::types::ColumnPath;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

const BLOOM_COLUMNS: &[&str] = &[
    "probe_source_ip",
    "probe_destination_ip",
    "probe_account",
    "probe_file_hash",
    "probe_event_id",
    "source_hash",
];
const PREDICATES: &[(&str, &str, bool)] = &[
    ("probe_source_ip", "203.0.113.254", false),
    ("probe_source_ip", "203.0.113.1", true),
    ("probe_destination_ip", "198.51.100.143", false),
    ("probe_account", "123456789555", false),
    ("probe_event_id", "4698", false),
    (
        "probe_file_hash",
        "7777777777777777777777777777777777777777777777777777777777777777",
        false,
    ),
];

struct ScratchArtifact {
    path: PathBuf,
    sha256: [u8; 32],
}

fn benchmark_batch(batch: &RecordBatch, start: usize) -> Result<RecordBatch> {
    let text = batch
        .column_by_name("text")
        .and_then(|col| col.as_any().downcast_ref::<StringArray>())
        .ok_or_else(custody::invalid)?;
    let rendered_ips = (0..batch.num_rows())
        .map(|i| super::address(text.value(i)))
        .collect::<Vec<_>>();
    let ordinal = start..start + batch.num_rows();
    let extra: [ArrayRef; 5] = [
        Arc::new(StringArray::from_iter(
            rendered_ips.iter().map(Option::as_deref),
        )),
        Arc::new(StringArray::from_iter_values(ordinal.clone().map(|n| {
            if n % 2 == 0 {
                "198.51.100.1"
            } else {
                "198.51.100.200"
            }
        }))),
        Arc::new(StringArray::from_iter_values(ordinal.clone().map(|n| {
            if n % 2 == 0 {
                "123456789012"
            } else {
                "123456789999"
            }
        }))),
        Arc::new(StringArray::from_iter_values(ordinal.clone().map(|n| {
            format!("{:x}{:063x}", if n % 2 == 0 { 0 } else { 15 }, n)
        }))),
        Arc::new(StringArray::from_iter_values(
            ordinal.map(|n| if n % 2 == 0 { "4624" } else { "4719" }),
        )),
    ];
    let mut cols = batch
        .schema()
        .fields()
        .iter()
        .zip(batch.columns())
        .map(|(f, arr)| (f.name().to_owned(), Arc::clone(arr)))
        .collect::<Vec<_>>();
    cols.extend(
        BLOOM_COLUMNS
            .iter()
            .zip(extra)
            .map(|(name, arr)| ((*name).into(), arr)),
    );
    Ok(RecordBatch::try_from_iter(cols)?)
}

fn build(
    batches: &[RecordBatch],
    bloom: bool,
    path: PathBuf,
) -> Result<(ScratchArtifact, u64, f64)> {
    let mut options = WriterProperties::builder()
        .set_compression(Compression::SNAPPY)
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_max_row_group_row_count(Some(8192));
    if bloom {
        for field in BLOOM_COLUMNS {
            let column = ColumnPath::from(*field);
            options = options
                .set_column_bloom_filter_enabled(column.clone(), true)
                .set_column_bloom_filter_fpp(column.clone(), 0.01)
                .set_column_bloom_filter_max_ndv(column, 8192);
        }
    }
    let started = Instant::now();
    let mut writer = ArrowWriter::try_new(Vec::new(), batches[0].schema(), Some(options.build()))?;
    for batch in batches {
        writer.write(batch)?;
    }
    let data = writer.into_inner()?;
    let encoded = started.elapsed().as_secs_f64();
    fs::write(&path, &data)?;
    let sha256 = Sha256::digest(&data).into();
    Ok((ScratchArtifact { path, sha256 }, data.len() as u64, encoded))
}

#[derive(Default)]
struct QueryResult {
    matches: u64,
    groups: u64,
    bloom_pruned: u64,
    rows: u64,
    milliseconds: f64,
}

fn scan(files: &[ScratchArtifact], column: &str, needle: &str, bloom: bool) -> Result<QueryResult> {
    scan_with(files, column, needle, bloom, |file| {
        let data = fs::read(&file.path)?;
        let digest: [u8; 32] = Sha256::digest(&data).into();
        if digest != file.sha256 {
            return Err(custody::invalid().into());
        }
        Ok(Bytes::from(data))
    })
}

fn scan_with<T>(
    files: &[T],
    column: &str,
    needle: &str,
    bloom: bool,
    load: impl Fn(&T) -> Result<Bytes>,
) -> Result<QueryResult> {
    let started = Instant::now();
    let mut result = QueryResult::default();
    for file in files {
        let data = load(file)?;
        let builder = ParquetRecordBatchReaderBuilder::try_new_with_options(
            Bytes::from(data),
            ArrowReaderOptions::new().with_page_index_policy(PageIndexPolicy::Optional),
        )?;
        let index = builder.schema().index_of(column)?;
        let mut ranges = Vec::new();
        let mut offset = 0;
        for (g, group) in builder.metadata().row_groups().iter().enumerate() {
            let start = offset;
            offset += usize::try_from(group.num_rows())?;
            let bounds = group.column(index).statistics();
            if bounds
                .and_then(|stats| stats.min_bytes_opt())
                .is_some_and(|min| needle.as_bytes() < min)
                || bounds
                    .and_then(|stats| stats.max_bytes_opt())
                    .is_some_and(|max| needle.as_bytes() > max)
            {
                continue;
            }
            result.groups += 1;
            if bloom
                && builder
                    .get_row_group_column_bloom_filter(g, index)?
                    .is_some_and(|filter| !filter.check(needle))
            {
                result.bloom_pruned += 1;
                continue;
            }
            let pages = builder
                .metadata()
                .column_index()
                .zip(builder.metadata().offset_index());
            if let Some((columns, locations)) = pages
                && let ColumnIndexMetaData::BYTE_ARRAY(ref stats) = columns[g][index]
            {
                let locations = locations[g][index].page_locations();
                for (p, location) in locations.iter().enumerate() {
                    if stats
                        .min_value(p)
                        .zip(stats.max_value(p))
                        .is_some_and(|(lo, hi)| lo <= needle.as_bytes() && needle.as_bytes() <= hi)
                    {
                        let from = start + usize::try_from(location.first_row_index)?;
                        let to = locations
                            .get(p + 1)
                            .map(|next| usize::try_from(next.first_row_index))
                            .transpose()?
                            .map_or(offset, |delta| start + delta);
                        ranges.push(from..to);
                    }
                }
            } else {
                ranges.push(start..offset);
            }
        }
        if ranges.is_empty() {
            continue;
        }
        let selected = RowSelection::from_consecutive_ranges(ranges.into_iter(), offset);
        let projection = ProjectionMask::roots(builder.parquet_schema(), [index]);
        for batch in builder
            .with_projection(projection)
            .with_row_selection(selected)
            .build()?
        {
            let batch = batch?;
            let col = batch
                .column(0)
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or_else(custody::invalid)?;
            result.rows += col.len() as u64;
            result.matches += col.iter().filter(|v| *v == Some(needle)).count() as u64;
        }
    }
    result.milliseconds = started.elapsed().as_secs_f64() * 1_000.0;
    Ok(result)
}

pub(super) fn measure(artifacts: &SignedArtifacts, parent: &Path) -> Result<()> {
    let all_days = artifacts
        .artifacts
        .iter()
        .map(|item| item.physical.partition.date.as_str())
        .collect::<BTreeSet<_>>();
    let days = all_days
        .into_iter()
        .skip(5)
        .take(7)
        .collect::<BTreeSet<_>>();
    if days.len() != 7 {
        return Err(custody::invalid().into());
    }
    let root = tempfile::tempdir_in(parent)?;
    let mut before = Vec::new();
    let mut after = Vec::new();
    let (mut bytes, mut after_bytes, mut write, mut after_write, mut rows) = (0, 0, 0.0, 0.0, 0);
    for (number, item) in artifacts
        .artifacts
        .iter()
        .enumerate()
        .filter(|(_, artifact)| days.contains(artifact.physical.partition.date.as_str()))
    {
        let data = custody::verified_file(&artifacts.root, &item.physical)?;
        let mut batches = Vec::new();
        for batch in ParquetRecordBatchReaderBuilder::try_new(data)?.build()? {
            let batch = batch?;
            let expanded = benchmark_batch(&batch, rows)?;
            rows += batch.num_rows();
            batches.push(expanded);
        }
        let base_path = root.path().join(format!("base-{number}"));
        let bloom_path = root.path().join(format!("bloom-{number}"));
        let ((base, n, s), (added, m, t)) = if before.len() % 2 == 0 {
            (
                build(&batches, false, base_path)?,
                build(&batches, true, bloom_path)?,
            )
        } else {
            let added = build(&batches, true, bloom_path)?;
            (build(&batches, false, base_path)?, added)
        };
        bytes += n;
        after_bytes += m;
        write += s;
        after_write += t;
        before.push(base);
        after.push(added);
    }
    println!(
        "BLOOM_BUILD days=7 artifacts={} rows={rows} before_bytes={bytes} after_bytes={after_bytes} before_encode_s={write:.6} after_encode_s={after_write:.6}",
        before.len()
    );
    for &(column, value, positive) in PREDICATES {
        for trial in 0..3 {
            let first = trial % 2 == 0;
            let (base, added) = if first {
                (
                    scan(&before, column, value, false)?,
                    scan(&after, column, value, true)?,
                )
            } else {
                let added = scan(&after, column, value, true)?;
                (scan(&before, column, value, false)?, added)
            };
            if base.matches != added.matches || positive != (base.matches != 0) {
                return Err(custody::invalid().into());
            }
            println!(
                "BLOOM_QUERY field={column} positive={positive} trial={} base_ms={:.3} bloom_ms={:.3} groups={} bloom_pruned={} before_rows={} after_rows={} matches={}",
                trial + 1,
                base.milliseconds,
                added.milliseconds,
                base.groups,
                added.bloom_pruned,
                base.rows,
                added.rows,
                base.matches
            );
        }
    }
    Ok(())
}

/// Check a reader-only optimization on the already signed entity artifacts.
pub(super) fn measure_published_entities(
    home: &Path,
    id: &irmind_domain::CaseId,
    fingerprint: &str,
) -> Result<()> {
    use irmind_domain::ArtifactSchemaV2;
    let catalog = custody::verified_builder(
        home,
        id,
        fingerprint,
        None,
        &irmind_app::CancellationToken::new(),
    )?
    .finish()?;
    let root = home.join("parquet").join(id.as_str());
    let mut entities = Vec::new();
    for artifact in catalog.active {
        let irmind_domain::ParquetArtifact::V3(artifact) = artifact;
        if artifact.core().schema == ArtifactSchemaV2::CommonEntities {
            entities.push(artifact.core().clone());
        }
    }
    let distinct = entities
        .iter()
        .map(|item| item.partition.date.as_str())
        .collect::<BTreeSet<_>>();
    let days = distinct
        .into_iter()
        .skip(5)
        .take(7)
        .collect::<BTreeSet<_>>();
    let files = entities
        .iter()
        .filter(|item| days.contains(item.partition.date.as_str()))
        .collect::<Vec<_>>();
    for (needle, positive) in [("203.0.113.254", false), ("203.0.113.1", true)] {
        for trial in 0..3 {
            let read = |bloom| {
                scan_with(&files, "entity_value", needle, bloom, |file| {
                    custody::verified_file(&root, file)
                })
            };
            let (base, added) = if trial % 2 == 0 {
                (read(false)?, read(true)?)
            } else {
                let added = read(true)?;
                (read(false)?, added)
            };
            if base.matches != added.matches || positive != (base.matches != 0) {
                return Err(custody::invalid().into());
            }
            println!(
                "EXISTING_BLOOM artifacts={} positive={positive} trial={} base_ms={:.3} bloom_ms={:.3} groups={} bloom_pruned={} before_rows={} after_rows={} matches={}",
                files.len(),
                trial + 1,
                base.milliseconds,
                added.milliseconds,
                base.groups,
                added.bloom_pruned,
                base.rows,
                added.rows,
                base.matches
            );
        }
    }
    Ok(())
}
