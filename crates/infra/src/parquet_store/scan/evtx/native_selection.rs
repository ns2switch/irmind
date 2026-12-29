use crate::parquet_store::native_index::{COLUMNS, Keys};
use crate::parquet_store::scan::event_query::pages::{self, Group};
use arrow_array::{Array, UInt64Array};
use parquet::arrow::{
    ProjectionMask,
    arrow_reader::{ParquetRecordBatchReaderBuilder, RowSelection},
};
use std::ops::Range;

pub(super) struct Candidates {
    pub known: RowSelection,
    pub undecided: RowSelection,
    pub excluded: usize,
}

pub(super) fn select(
    planner: &Group<'_>,
    mask: &ProjectionMask,
    rows: &RowSelection,
    wanted: Keys,
) -> Candidates {
    read(planner, mask, rows, wanted).unwrap_or_else(|| Candidates {
        known: RowSelection::from(Vec::new()),
        undecided: rows.clone(),
        excluded: 0,
    })
}

fn read(
    planner: &Group<'_>,
    mask: &ProjectionMask,
    rows: &RowSelection,
    wanted: Keys,
) -> Option<Candidates> {
    let len = usize::try_from(
        planner
            .metadata
            .metadata()
            .row_group(planner.index)
            .num_rows(),
    )
    .ok()?;
    let mut positions = pages::selected_ranges(rows).flatten();
    let reader = ParquetRecordBatchReaderBuilder::new_with_metadata(
        planner.file.try_clone().ok()?,
        planner.metadata.clone(),
    )
    .with_projection(mask.clone())
    .with_row_groups(vec![planner.index])
    .with_row_selection(rows.clone())
    .with_batch_size(128)
    .build()
    .ok()?;
    let (mut known, mut undecided) = (Vec::new(), Vec::new());
    let mut excluded = 0;
    for batch in reader {
        if planner.cancel.is_cancelled() || std::time::Instant::now() >= planner.deadline {
            return None;
        }
        let batch = batch.ok()?;
        let [first, second, third] = COLUMNS.map(|name| {
            batch
                .column_by_name(name)?
                .as_any()
                .downcast_ref::<UInt64Array>()
        });
        let columns = [first?, second?, third?];
        for row in 0..batch.num_rows() {
            let position = positions.next()?;
            let actual = Keys::from_columns(columns.map(|column| {
                if column.is_null(row) {
                    0
                } else {
                    column.value(row)
                }
            }));
            if wanted.proves_mismatch(actual) {
                excluded += 1;
            } else if (0..COLUMNS.len())
                .all(|i| wanted.column(i) == 0 || wanted.column(i) == actual.column(i))
            {
                append(&mut known, position);
            } else {
                append(&mut undecided, position);
            }
        }
    }
    if positions.next().is_some() {
        return None;
    }
    Some(Candidates {
        known: RowSelection::from_consecutive_ranges(known.into_iter(), len),
        undecided: RowSelection::from_consecutive_ranges(undecided.into_iter(), len),
        excluded,
    })
}

fn append(ranges: &mut Vec<Range<usize>>, position: usize) {
    if let Some(last) = ranges.last_mut().filter(|last| last.end == position) {
        last.end += 1;
    } else {
        ranges.push(position..position + 1);
    }
}
