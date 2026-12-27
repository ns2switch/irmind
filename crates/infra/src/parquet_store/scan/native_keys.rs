use crate::parquet_store::native_index::{COLUMNS, GUARD_METADATA, Keys, METADATA, VERSION};

pub(super) fn projection(
    metadata: &parquet::arrow::arrow_reader::ArrowReaderMetadata,
    identity: Option<&str>,
) -> Option<parquet::arrow::ProjectionMask> {
    let schema = metadata.schema();
    if schema.metadata().get(METADATA)?.as_str() != VERSION
        || schema.metadata().get(GUARD_METADATA)?.as_str() != identity?
    {
        return None;
    }
    let indices = COLUMNS
        .into_iter()
        .map(|column| {
            let index = schema.index_of(column).ok()?;
            (schema.field(index).data_type() == &arrow_schema::DataType::UInt64).then_some(index)
        })
        .collect::<Option<Vec<_>>>()?;
    Some(parquet::arrow::ProjectionMask::leaves(
        metadata.metadata().file_metadata().schema_descr(),
        indices,
    ))
}

pub(super) fn active_projection(
    keys: Keys,
    metadata: &parquet::arrow::arrow_reader::ArrowReaderMetadata,
    identity: Option<&str>,
) -> Option<parquet::arrow::ProjectionMask> {
    keys.has_filter()
        .then(|| projection(metadata, identity))
        .flatten()
}

/// This function is called only with the metadata of an authenticated artifact.
/// Any unreadable or incomplete key selection leaves the original selection intact.
pub(super) fn read_candidates(
    planner: &super::event_query::pages::Group<'_>,
    mask: &parquet::arrow::ProjectionMask,
    selection: &parquet::arrow::arrow_reader::RowSelection,
    wanted: Keys,
) -> Result<(parquet::arrow::arrow_reader::RowSelection, usize), super::AppError> {
    if planner.cancel.is_cancelled() {
        return Err(super::AppError::Cancelled);
    }
    if !selection.selects_any() {
        return Ok((selection.clone(), 0));
    }
    Ok(read_keys(planner, mask, selection, wanted).unwrap_or_else(|| (selection.clone(), 0)))
}

fn read_keys(
    planner: &super::event_query::pages::Group<'_>,
    mask: &parquet::arrow::ProjectionMask,
    selection: &parquet::arrow::arrow_reader::RowSelection,
    wanted: Keys,
) -> Option<(parquet::arrow::arrow_reader::RowSelection, usize)> {
    use arrow_array::{Array, UInt64Array};
    use parquet::arrow::arrow_reader::{ParquetRecordBatchReaderBuilder, RowSelection};

    let group = planner.metadata.metadata().row_group(planner.index);
    let len = usize::try_from(group.num_rows()).ok()?;
    let mut positions = super::event_query::pages::selected_ranges(selection).flatten();
    let reader = ParquetRecordBatchReaderBuilder::new_with_metadata(
        planner.file.try_clone().ok()?,
        planner.metadata.clone(),
    )
    .with_projection(mask.clone())
    .with_row_groups(vec![planner.index])
    .with_row_selection(selection.clone())
    .with_batch_size(128)
    .build()
    .ok()?;
    let mut ranges: Vec<std::ops::Range<usize>> = Vec::new();
    let mut skipped = 0;
    for batch in reader {
        if planner.cancel.is_cancelled() || std::time::Instant::now() >= planner.deadline {
            return None;
        }
        let batch = batch.ok()?;
        let mut columns = COLUMNS.map(|name| {
            batch
                .column_by_name(name)?
                .as_any()
                .downcast_ref::<UInt64Array>()
        });
        let columns = [columns[0].take()?, columns[1].take()?, columns[2].take()?];
        for row in 0..batch.num_rows() {
            let position = positions.next()?;
            let indexed = Keys::from_columns(columns.map(|column| {
                if column.is_null(row) {
                    0
                } else {
                    column.value(row)
                }
            }));
            if wanted.proves_mismatch(indexed) {
                skipped += 1;
            } else if let Some(previous) = ranges
                .last_mut()
                .filter(|previous| previous.end == position)
            {
                previous.end += 1;
            } else {
                ranges.push(position..position + 1);
            }
        }
    }
    if positions.next().is_some() {
        return None;
    }
    Some((
        RowSelection::from_consecutive_ranges(ranges.into_iter(), len),
        skipped,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use arrow_array::{RecordBatch, UInt64Array};
    use parquet::arrow::{ArrowWriter, ProjectionMask, arrow_reader::RowSelection};
    use std::{collections::HashMap, sync::Arc, time::Instant};

    #[test]
    fn native_pruning_retains_exact_coordinates_and_missing_values() {
        let keys = [[9, 20, 0], [8, 20, 0], [9, 0, 0], [10, 20, 0]];
        let (file, metadata) = fixture(&keys);
        let cancel = irmind_app::CancellationToken::new();
        let planner = planner(file.as_file(), &metadata, &cancel);
        let selection =
            RowSelection::from_consecutive_ranges(std::iter::once(0..keys.len()), keys.len());
        let wanted = Keys::from_columns([9, 20, 0]);
        let mask = projection(&metadata, Some("fixture")).unwrap();
        let (actual, skipped) = read_candidates(&planner, &mask, &selection, wanted).unwrap();
        assert_eq!(skipped, 2);
        assert!(projection(&metadata, Some("different")).is_none());
        assert!(projection(&metadata, None).is_none());
        assert_eq!(
            super::super::event_query::pages::selected_ranges(&actual)
                .flatten()
                .collect::<Vec<_>>(),
            [0, 2]
        );

        let unavailable =
            ProjectionMask::leaves(metadata.metadata().file_metadata().schema_descr(), [0]);
        let (fallback, skipped) =
            read_candidates(&planner, &unavailable, &selection, wanted).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(
            super::super::event_query::pages::selected_ranges(&fallback)
                .flatten()
                .collect::<Vec<_>>(),
            [0, 1, 2, 3]
        );
        cancel.cancel();
        assert!(matches!(
            read_candidates(&planner, &mask, &selection, wanted),
            Err(super::super::AppError::Cancelled)
        ));
    }

    fn fixture(
        keys: &[[u64; 3]],
    ) -> (
        tempfile::NamedTempFile,
        parquet::arrow::arrow_reader::ArrowReaderMetadata,
    ) {
        let file = tempfile::NamedTempFile::new().unwrap();
        let batch =
            RecordBatch::try_from_iter(COLUMNS.into_iter().enumerate().map(|(index, column)| {
                (
                    column,
                    Arc::new(UInt64Array::from_iter_values(
                        keys.iter().map(|key| key[index]),
                    )) as arrow_array::ArrayRef,
                )
            }))
            .unwrap();
        let schema = Arc::new(
            batch
                .schema()
                .as_ref()
                .clone()
                .with_metadata(HashMap::from([
                    (METADATA.into(), VERSION.into()),
                    (GUARD_METADATA.into(), "fixture".into()),
                ])),
        );
        let batch = RecordBatch::try_new(schema.clone(), batch.columns().to_vec()).unwrap();
        let mut writer = ArrowWriter::try_new(file.reopen().unwrap(), schema, None).unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
        let metadata = parquet::arrow::arrow_reader::ArrowReaderMetadata::load(
            &file.reopen().unwrap(),
            parquet::arrow::arrow_reader::ArrowReaderOptions::default(),
        )
        .unwrap();
        (file, metadata)
    }

    fn planner<'a>(
        file: &'a std::fs::File,
        metadata: &'a parquet::arrow::arrow_reader::ArrowReaderMetadata,
        cancel: &'a irmind_app::CancellationToken,
    ) -> super::super::event_query::pages::Group<'a> {
        let time = irmind_domain::IndexedInstant::new(0, 0).unwrap();
        super::super::event_query::pages::Group {
            file,
            metadata,
            index: 0,
            page_sizes: std::cell::RefCell::default(),
            time_column: 0,
            interval: (time, time),
            deadline: Instant::now() + std::time::Duration::from_secs(30),
            cancel,
        }
    }
}
