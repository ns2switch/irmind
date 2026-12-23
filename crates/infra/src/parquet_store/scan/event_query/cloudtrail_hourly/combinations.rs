//! Case-private reduction of guarded `CloudTrail` values. The SQL database is
//! scratch space only. The derivative is the single ordered Parquet stream.
use super::{AppError, CancellationToken, Dimension, storage};
use arrow_array::{ArrayRef, Int64Array, RecordBatch, StringArray, UInt32Array, UInt64Array};
use arrow_schema::{DataType, Field, Schema};
use parquet::{arrow::ArrowWriter, basic::Compression, file::properties::WriterProperties};
use rusqlite::{Connection, Statement, params};
use std::{io::Write, path::Path, sync::Arc};

const DIMENSIONS: [Dimension; 10] = irmind_app::cloudtrail_aggregate::ALL_DIMENSIONS;
const BATCH_SIZE: usize = 1_024;

pub(super) struct CombinationSpool {
    database: Connection,
    _directory: tempfile::TempDir,
}

pub(super) struct CombinationInput<'a> {
    insert: Statement<'a>,
    files: &'a [&'a str],
    originals: &'a [&'a str],
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Point {
    seconds: i64,
    nanos: u32,
    file: u32,
    row: u64,
    source: u32,
    record: u64,
}

impl Point {
    // The biased signed timestamp and the remaining unsigned coordinates
    // sort in the same order as the canonical (time, coordinate) tuple.
    fn ordered_bytes(&self) -> [u8; 36] {
        let mut bytes = [0; 36];
        let seconds = u64::from_be_bytes(self.seconds.to_be_bytes()) ^ (1 << 63);
        bytes[..8].copy_from_slice(&seconds.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.nanos.to_be_bytes());
        bytes[12..16].copy_from_slice(&self.file.to_be_bytes());
        bytes[16..24].copy_from_slice(&self.row.to_be_bytes());
        bytes[24..28].copy_from_slice(&self.source.to_be_bytes());
        bytes[28..].copy_from_slice(&self.record.to_be_bytes());
        bytes
    }

    fn from_ordered_bytes(bytes: &[u8]) -> Result<Self, AppError> {
        let bytes: &[u8; 36] = bytes.try_into().map_err(storage)?;
        let slice = |start, end| bytes.get(start..end).ok_or_else(super::invalid_source);
        let u64_at = |start| -> Result<u64, AppError> {
            Ok(u64::from_be_bytes(
                slice(start, start + 8)?.try_into().map_err(storage)?,
            ))
        };
        let u32_at = |start| -> Result<u32, AppError> {
            Ok(u32::from_be_bytes(
                slice(start, start + 4)?.try_into().map_err(storage)?,
            ))
        };
        Ok(Self {
            seconds: i64::from_be_bytes((u64_at(0)? ^ (1 << 63)).to_be_bytes()),
            nanos: u32_at(8)?,
            file: u32_at(12)?,
            row: u64_at(16)?,
            source: u32_at(24)?,
            record: u64_at(28)?,
        })
    }
}

struct Combination {
    hour: i64,
    absent: u32,
    values: [Option<String>; DIMENSIONS.len()],
    count: u64,
    first: Point,
    last: Point,
}

impl CombinationSpool {
    pub(super) fn create(root: &Path) -> Result<Self, AppError> {
        let directory = tempfile::Builder::new()
            .prefix(".cloudtrail-reduction-")
            .tempdir_in(root)
            .map_err(storage)?;
        irmind_fs::private_dir(directory.path()).map_err(storage)?;
        let database =
            Connection::open(directory.path().join("combinations.sqlite")).map_err(storage)?;
        database
            .execute_batch(
                "PRAGMA journal_mode = OFF;
             PRAGMA temp_store = FILE;
             PRAGMA cache_size = -8192;
             CREATE TABLE totals (
               hour INTEGER NOT NULL,
               absent INTEGER NOT NULL,
               dimensions BLOB NOT NULL,
               count INTEGER NOT NULL,
               first BLOB NOT NULL,
               last BLOB NOT NULL,
               PRIMARY KEY (hour, absent, dimensions)
             ) WITHOUT ROWID;
             BEGIN IMMEDIATE;",
            )
            .map_err(storage)?;
        Ok(Self {
            database,
            _directory: directory,
        })
    }

    pub(super) fn input<'a>(
        &'a self,
        files: &'a [&'a str],
        originals: &'a [&'a str],
    ) -> Result<CombinationInput<'a>, AppError> {
        let insert = self
            .database
            .prepare(
                "INSERT INTO totals VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (hour, absent, dimensions) DO UPDATE SET
               count = count + excluded.count,
               first = min(first, excluded.first),
               last = max(last, excluded.last)",
            )
            .map_err(storage)?;
        Ok(CombinationInput {
            insert,
            files,
            originals,
        })
    }

    pub(super) fn write_to<W: Write + Send>(
        &self,
        output: W,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let mut statement = self
            .database
            .prepare(
                "SELECT hour, absent, dimensions, count, first, last
             FROM totals ORDER BY hour, absent, dimensions",
            )
            .map_err(storage)?;
        let mut cursor = statement.query([]).map_err(storage)?;
        let schema = schema();
        let properties = WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .set_dictionary_enabled(true)
            .set_max_row_group_row_count(Some(32_768))
            .set_created_by("IRMind CloudTrail combinations v1".into())
            .build();
        let mut writer =
            ArrowWriter::try_new(output, schema.clone(), Some(properties)).map_err(storage)?;
        let mut buffer = Vec::with_capacity(BATCH_SIZE);
        while let Some(row) = cursor.next().map_err(storage)? {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            buffer.push(Combination {
                hour: row.get(0).map_err(storage)?,
                absent: row.get(1).map_err(storage)?,
                values: serde_json::from_slice(
                    row.get_ref(2)
                        .map_err(storage)?
                        .as_blob()
                        .map_err(storage)?,
                )
                .map_err(storage)?,
                count: row.get(3).map_err(storage)?,
                first: Point::from_ordered_bytes(
                    row.get_ref(4)
                        .map_err(storage)?
                        .as_blob()
                        .map_err(storage)?,
                )?,
                last: Point::from_ordered_bytes(
                    row.get_ref(5)
                        .map_err(storage)?
                        .as_blob()
                        .map_err(storage)?,
                )?,
            });
            if buffer.len() == BATCH_SIZE {
                writer.write(&batch(&buffer, &schema)?).map_err(storage)?;
                buffer.clear();
            }
        }
        if !buffer.is_empty() {
            writer.write(&batch(&buffer, &schema)?).map_err(storage)?;
        }
        writer.close().map_err(storage)?;
        Ok(())
    }
}

impl CombinationInput<'_> {
    #[cfg(test)]
    pub(super) fn observe(&mut self, loaded: &super::LoadedRow) -> Result<(), AppError> {
        let (coordinate, seconds, nanos, fields, absent) = loaded;
        let point = self.point(coordinate, *seconds, *nanos)?;
        self.merge(seconds.div_euclid(3600), fields, absent, 1, &point, &point)
    }

    pub(super) fn observe_captured(
        &mut self,
        key: &super::capture::GroupKey,
        extents: &super::capture::Extents,
    ) -> Result<(), AppError> {
        let first = self.point(&extents.first.2, extents.first.0, extents.first.1)?;
        let last = self.point(&extents.last.2, extents.last.0, extents.last.1)?;
        self.merge(
            key.hour,
            &key.fields,
            &key.absent,
            extents.count,
            &first,
            &last,
        )
    }

    pub(super) fn observe_previous(
        &mut self,
        row: &irmind_app::cloudtrail_aggregate::CombinationRow,
        old_files: &[&str],
        old_originals: &[&str],
    ) -> Result<(), AppError> {
        use irmind_app::cloudtrail_aggregate::{
            AggregateCoordinate, CombinationWitness, Coordinate,
        };
        let resolve = |witness: &CombinationWitness| {
            let AggregateCoordinate::Indexed {
                parquet,
                row,
                original,
                record,
            } = witness.coordinate
            else {
                return Err(super::invalid_source());
            };
            let coordinate = Coordinate {
                parquet_sha256: old_files
                    .get(parquet as usize)
                    .ok_or_else(super::invalid_source)?
                    .to_string(),
                row,
                original_sha256: old_originals
                    .get(original as usize)
                    .ok_or_else(super::invalid_source)?
                    .to_string(),
                record,
            };
            self.point(&coordinate, witness.seconds, witness.nanos)
        };
        let first = resolve(&row.first)?;
        let last = resolve(&row.last)?;
        self.merge(row.hour, &row.fields, &row.absent, row.count, &first, &last)
    }

    fn point(
        &self,
        coordinate: &irmind_app::cloudtrail_aggregate::Coordinate,
        seconds: i64,
        nanos: u32,
    ) -> Result<Point, AppError> {
        let index = |list: &[&str], hash: &str| {
            let at = list
                .binary_search(&hash)
                .map_err(|_| super::invalid_source())?;
            u32::try_from(at).map_err(storage)
        };
        Ok(Point {
            seconds,
            nanos,
            file: index(self.files, &coordinate.parquet_sha256)?,
            row: coordinate.row,
            source: index(self.originals, &coordinate.original_sha256)?,
            record: coordinate.record,
        })
    }

    fn merge(
        &mut self,
        hour: i64,
        fields: &super::BTreeMap<Dimension, String>,
        absent: &super::BTreeSet<Dimension>,
        count: u64,
        first: &Point,
        last: &Point,
    ) -> Result<(), AppError> {
        if count == 0
            || first.seconds.div_euclid(3600) != hour
            || last.seconds.div_euclid(3600) != hour
            || first.ordered_bytes() > last.ordered_bytes()
        {
            return Err(super::invalid_source());
        }
        let mut absence = 0u32;
        let values = DIMENSIONS
            .each_ref()
            .map(|dimension| fields.get(dimension).map(String::as_str));
        for (index, dimension) in DIMENSIONS.iter().enumerate() {
            if absent.contains(dimension) {
                if values[index].is_some() {
                    return Err(super::invalid_source());
                }
                absence |= 1 << index;
            }
        }
        let values = serde_json::to_vec(&values).map_err(storage)?;
        self.insert
            .execute(params![
                hour,
                absence,
                values,
                count,
                first.ordered_bytes().as_slice(),
                last.ordered_bytes().as_slice(),
            ])
            .map_err(storage)?;
        Ok(())
    }
}

fn schema() -> Arc<Schema> {
    let mut fields = vec![
        Field::new("hour_utc", DataType::Int64, false),
        Field::new("absent_fields", DataType::UInt32, false),
    ];
    fields.extend(DIMENSIONS.map(|dimension| Field::new(dimension.name(), DataType::Utf8, true)));
    fields.push(Field::new("count", DataType::UInt64, false));
    for prefix in ["first", "last"] {
        for (suffix, ty) in [
            ("seconds_utc", DataType::Int64),
            ("nanos", DataType::UInt32),
            ("file", DataType::UInt32),
            ("row", DataType::UInt64),
            ("source", DataType::UInt32),
            ("record", DataType::UInt64),
        ] {
            fields.push(Field::new(format!("{prefix}_{suffix}"), ty, false));
        }
    }
    Arc::new(Schema::new(fields))
}

fn batch(rows: &[Combination], schema: &Arc<Schema>) -> Result<RecordBatch, AppError> {
    let mut columns: Vec<ArrayRef> = vec![
        Arc::new(Int64Array::from_iter_values(rows.iter().map(|r| r.hour))),
        Arc::new(UInt32Array::from_iter_values(rows.iter().map(|r| r.absent))),
    ];
    for index in 0..DIMENSIONS.len() {
        columns.push(Arc::new(
            rows.iter()
                .map(|r| r.values[index].as_deref())
                .collect::<StringArray>(),
        ));
    }
    columns.push(Arc::new(UInt64Array::from_iter_values(
        rows.iter().map(|r| r.count),
    )));
    for first in [true, false] {
        let points: Vec<_> = rows
            .iter()
            .map(|row| if first { &row.first } else { &row.last })
            .collect();
        columns.push(Arc::new(Int64Array::from_iter_values(
            points.iter().map(|p| p.seconds),
        )));
        columns.push(Arc::new(UInt32Array::from_iter_values(
            points.iter().map(|p| p.nanos),
        )));
        columns.push(Arc::new(UInt32Array::from_iter_values(
            points.iter().map(|p| p.file),
        )));
        columns.push(Arc::new(UInt64Array::from_iter_values(
            points.iter().map(|p| p.row),
        )));
        columns.push(Arc::new(UInt32Array::from_iter_values(
            points.iter().map(|p| p.source),
        )));
        columns.push(Arc::new(UInt64Array::from_iter_values(
            points.iter().map(|p| p.record),
        )));
    }
    RecordBatch::try_new(schema.clone(), columns).map_err(storage)
}

pub(super) fn visit_file(
    file: std::fs::File,
    query: irmind_app::cloudtrail_aggregate::CombinationQuery<'_>,
    mut visit: impl FnMut(irmind_app::cloudtrail_aggregate::CombinationRow) -> Result<(), AppError>,
    check: impl Fn() -> Result<(), AppError>,
) -> Result<(), AppError> {
    use parquet::{arrow::ProjectionMask, file::statistics::Statistics};
    let reader = super::ParquetRecordBatchReaderBuilder::try_new(file).map_err(storage)?;
    if reader.schema().as_ref() != schema().as_ref() {
        return Err(super::invalid_source());
    }
    let dimensions = query.operation.dimensions();
    let selected: Vec<_> = DIMENSIONS
        .iter()
        .enumerate()
        .filter(|(_, field)| dimensions.contains(field))
        .collect();
    let positions = [0, 1]
        .into_iter()
        .chain(selected.iter().map(|(index, _)| index + 2))
        .chain(2 + DIMENSIONS.len()..reader.schema().fields().len());
    let projection = ProjectionMask::leaves(reader.parquet_schema(), positions);
    let hours = query.interval.start.div_euclid(3600)..=(query.interval.end - 1).div_euclid(3600);
    let row_groups = reader
        .metadata()
        .row_groups()
        .iter()
        .enumerate()
        .filter_map(|(index, group)| {
            if query.operation.needs_key_alias() {
                return Some(index);
            }
            let statistics = group
                .columns()
                .first()
                .and_then(|column| column.statistics());
            if let Some(Statistics::Int64(stats)) = statistics
                && stats.null_count_opt() == Some(0)
                && stats.min_is_exact()
                && stats.max_is_exact()
                && let Some((minimum, maximum)) = stats.min_opt().zip(stats.max_opt())
                && (*minimum > *hours.end() || *maximum < *hours.start())
            {
                return None;
            }
            Some(index)
        })
        .collect();
    let reader = reader
        .with_row_groups(row_groups)
        .with_projection(projection)
        .with_batch_size(BATCH_SIZE)
        .build()
        .map_err(storage)?;
    for batch in reader {
        check()?;
        let batch = batch.map_err(storage)?;
        visit_projected_batch(&batch, &selected, query.operation, &mut visit)?;
    }
    Ok(())
}

fn visit_projected_batch(
    batch: &RecordBatch,
    selected: &[(usize, &Dimension)],
    operation: &irmind_app::cloudtrail_aggregate::InvestigationQuery,
    mut visit: impl FnMut(irmind_app::cloudtrail_aggregate::CombinationRow) -> Result<(), AppError>,
) -> Result<(), AppError> {
    use arrow_array::Array as _;
    use irmind_app::cloudtrail_aggregate::{
        AggregateCoordinate, CombinationRow, CombinationWitness,
    };
    for row in 0..batch.num_rows() {
        let at = |column| batch.column(column).as_any();
        let u32_at = |column| {
            at(column)
                .downcast_ref::<UInt32Array>()
                .map(|a| a.value(row))
                .ok_or_else(super::invalid_source)
        };
        let u64_at = |column| {
            at(column)
                .downcast_ref::<UInt64Array>()
                .map(|a| a.value(row))
                .ok_or_else(super::invalid_source)
        };
        let i64_at = |column| {
            at(column)
                .downcast_ref::<Int64Array>()
                .map(|a| a.value(row))
                .ok_or_else(super::invalid_source)
        };
        let absence = u32_at(1)?;
        if absence >> DIMENSIONS.len() != 0 {
            return Err(super::invalid_source());
        }
        let mut fields = super::BTreeMap::new();
        let mut absent = super::BTreeSet::new();
        for (column, (index, dimension)) in selected.iter().enumerate() {
            let col = at(column + 2)
                .downcast_ref::<StringArray>()
                .ok_or_else(super::invalid_source)?;
            if absence & (1 << index) != 0 {
                if !col.is_null(row) {
                    return Err(super::invalid_source());
                }
                absent.insert(**dimension);
            } else if !col.is_null(row) {
                fields.insert(**dimension, col.value(row).to_owned());
            }
        }
        if !operation.may_affect(&fields, &absent) {
            continue;
        }
        let witness = |base| -> Result<CombinationWitness, AppError> {
            Ok(CombinationWitness {
                seconds: i64_at(base)?,
                nanos: u32_at(base + 1)?,
                coordinate: AggregateCoordinate::Indexed {
                    parquet: u32_at(base + 2)?,
                    row: u64_at(base + 3)?,
                    original: u32_at(base + 4)?,
                    record: u64_at(base + 5)?,
                },
            })
        };
        visit(CombinationRow {
            hour: i64_at(0)?,
            fields,
            absent,
            count: u64_at(2 + selected.len())?,
            first: witness(3 + selected.len())?,
            last: witness(9 + selected.len())?,
        })?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::parquet_store::scan::event_query::ParquetRecordBatchReaderBuilder;
    use arrow_array::Array;
    use irmind_app::cloudtrail_aggregate::Coordinate;

    #[test]
    fn cloudtrail_combination_write_can_retry_after_storage_full() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::StorageFull.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let spool = CombinationSpool::create(directory.path()).unwrap();
        let cancel = CancellationToken::new();
        assert!(spool.write_to(Full, &cancel).is_err());
        let target = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        spool.write_to(target.reopen().unwrap(), &cancel).unwrap();
        let reader = ParquetRecordBatchReaderBuilder::try_new(target.reopen().unwrap()).unwrap();
        assert_eq!(reader.metadata().file_metadata().num_rows(), 0);
    }

    #[test]
    fn cloudtrail_combinations_spill_past_250k_and_write_canonical_parquet() {
        let directory = tempfile::tempdir().unwrap();
        let parquet_hash = "1".repeat(64);
        let source_hash = "2".repeat(64);
        let files = [parquet_hash.as_str()];
        let originals = [source_hash.as_str()];
        let count = 250_123u64;
        let cancel = CancellationToken::new();
        let mut bytes = Vec::new();
        let make = |reverse, output| {
            let spool = CombinationSpool::create(directory.path()).unwrap();
            let mut input = spool.input(&files, &originals).unwrap();
            for index in 0..=count {
                let index = if reverse { count - index } else { index };
                let origin = index % 10_007;
                let origin = format!("2001:db8::{origin:x}");
                let identity = format!("synthetic-principal-{}", index / 10_007);
                let coordinate = Coordinate {
                    parquet_sha256: parquet_hash.clone(),
                    row: index,
                    original_sha256: source_hash.clone(),
                    record: index,
                };
                input
                    .observe(&(
                        coordinate,
                        -1,
                        999,
                        [
                            (Dimension::SourceIp, origin),
                            (Dimension::PrincipalArn, identity),
                        ]
                        .into(),
                        [Dimension::ErrorCode].into(),
                    ))
                    .unwrap();
            }
            drop(input);
            spool.write_to(output, &cancel).unwrap();
        };
        let first = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        make(false, first.reopen().unwrap());
        std::io::Read::read_to_end(&mut first.reopen().unwrap(), &mut bytes).unwrap();
        let second = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        make(true, second.reopen().unwrap());
        let mut reversed = Vec::new();
        std::io::Read::read_to_end(&mut second.reopen().unwrap(), &mut reversed).unwrap();
        assert_eq!(bytes, reversed);
        let reader = ParquetRecordBatchReaderBuilder::try_new(first.reopen().unwrap())
            .unwrap()
            .build()
            .unwrap();
        let mut rows = 0u64;
        for batch in reader {
            let batch = batch.unwrap();
            let counts = batch
                .column_by_name("count")
                .unwrap()
                .as_any()
                .downcast_ref::<UInt64Array>()
                .unwrap();
            assert!(counts.values().iter().all(|count| *count == 1));
            rows += counts.len() as u64;
        }
        assert_eq!(rows, count + 1);
    }
}
