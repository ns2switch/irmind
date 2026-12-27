use super::{AppError, IndexedInstant, invalid_source, storage};
use arrow_array::{Array, TimestampMicrosecondArray};
use parquet::{
    arrow::{
        ProjectionMask,
        arrow_reader::{ArrowReaderMetadata, ParquetRecordBatchReaderBuilder, RowSelection},
    },
    file::{
        metadata::{ParquetMetaData, RowGroupMetaData},
        page_index::{
            column_index::ColumnIndexMetaData,
            offset_index::{OffsetIndexMetaData, PageLocation},
        },
        serialized_reader::indexed_page_read_bytes,
    },
};
use std::{cell::RefCell, collections::BTreeMap, fs::File, ops::Range, time::Instant};

const MAX_PAGE_INDEX_BYTES: u64 = 512 * 1024;

pub(in crate::parquet_store::scan) fn bounded_index(
    metadata: &ParquetMetaData,
    file_bytes: u64,
) -> bool {
    let mut bounds = file_bytes..0;
    for column in metadata
        .row_groups()
        .iter()
        .flat_map(RowGroupMetaData::columns)
    {
        for (start, length) in [
            (column.column_index_offset(), column.column_index_length()),
            (column.offset_index_offset(), column.offset_index_length()),
        ] {
            let (Some(start), Some(length)) = (start, length) else {
                continue;
            };
            let (Ok(start), Ok(length)) = (u64::try_from(start), u64::try_from(length)) else {
                return false;
            };
            let Some(end) = start.checked_add(length).filter(|&end| end <= file_bytes) else {
                return false;
            };
            bounds.start = bounds.start.min(start);
            bounds.end = bounds.end.max(end);
        }
    }
    bounds.end.saturating_sub(bounds.start) <= MAX_PAGE_INDEX_BYTES
}

pub(in crate::parquet_store::scan) struct Selection {
    pub rows: RowSelection,
    pub bytes: usize,
}

pub(in crate::parquet_store::scan) enum Plan {
    Single(Selection),
    Parts(Vec<Range<usize>>),
}

pub(in crate::parquet_store::scan) fn selected_ranges(
    selection: &RowSelection,
) -> impl Iterator<Item = Range<usize>> + '_ {
    selection
        .iter()
        .scan(0usize, |offset, selector| {
            let start = *offset;
            *offset += selector.row_count;
            Some((!selector.skip).then_some(start..*offset))
        })
        .flatten()
}

pub(in crate::parquet_store::scan) struct Group<'a> {
    pub file: &'a File,
    pub metadata: &'a ArrowReaderMetadata,
    pub index: usize,
    pub page_sizes: RefCell<BTreeMap<(u64, u64), usize>>,
    pub time_column: usize,
    pub interval: (IndexedInstant, IndexedInstant),
    pub deadline: Instant,
    pub cancel: &'a irmind_app::CancellationToken,
}

impl Group<'_> {
    pub(in crate::parquet_store::scan) fn select(
        &self,
        mask: &ProjectionMask,
        budget: usize,
        inspected_bytes: &mut usize,
    ) -> Result<Option<Plan>, AppError> {
        let metadata = self.metadata.metadata();
        let group = metadata.row_group(self.index);
        let group_rows = usize::try_from(group.num_rows()).map_err(|_| invalid_source())?;
        if group_rows > super::MAX_ROWS {
            return Ok(None);
        }
        let offsets = metadata
            .offset_index()
            .and_then(|index| index.get(self.index));
        let stats = metadata
            .column_index()
            .and_then(|index| index.get(self.index))
            .and_then(|index| index.get(self.time_column));
        let (Some(offsets), Some(ColumnIndexMetaData::INT64(stats))) = (offsets, stats) else {
            return Ok(None);
        };
        let Some(time) = offsets.get(self.time_column) else {
            return Ok(None);
        };
        let time = time.page_locations();
        let Some(ranges) =
            page_ranges(time, group_rows).filter(|ranges| ranges.len() as u64 == stats.num_pages())
        else {
            return Ok(None);
        };
        let minimum = self.interval.0.unix_micros();
        let maximum = self.interval.1.unix_micros();
        let candidates = ranges
            .into_iter()
            .enumerate()
            .filter_map(|(i, rows)| {
                let bounds = stats.min_value(i).zip(stats.max_value(i));
                let outside = stats.null_count(i) == Some(0)
                    && bounds.is_some_and(|(&low, &high)| {
                        low <= high && (low > maximum || high < minimum)
                    });
                (!outside).then_some(rows)
            })
            .collect::<Vec<_>>();
        let mut rows =
            RowSelection::from_consecutive_ranges(candidates.iter().cloned(), group_rows);
        if !rows.selects_any() {
            return Ok(Some(Plan::Single(Selection { rows, bytes: 0 })));
        }

        // A small time column can have one page spanning many payload pages.
        // Resolve physical row ranges from that column before loading payload.
        let time_mask =
            ProjectionMask::leaves(metadata.file_metadata().schema_descr(), [self.time_column]);
        let Some(time_bytes) = self.projected_bytes(&time_mask, &rows, budget)? else {
            return Ok(None);
        };
        *inspected_bytes += time_bytes;
        let Some(selected) = self.time_rows(rows, candidates.into_iter().flatten())? else {
            return Ok(None);
        };
        rows = RowSelection::from_consecutive_ranges(selected.iter().cloned(), group_rows);
        if !rows.selects_any() {
            return Ok(Some(Plan::Single(Selection { rows, bytes: 0 })));
        }
        if let Some(bytes) = self.projected_bytes(mask, &rows, budget - time_bytes)? {
            return Ok(Some(Plan::Single(Selection { rows, bytes })));
        }

        Ok(split_at_projected_pages(mask, offsets, group_rows, selected).map(Plan::Parts))
    }

    pub(in crate::parquet_store::scan) fn select_next_part(
        &self,
        mask: &ProjectionMask,
        parts: &mut &[Range<usize>],
        descending: bool,
        budget: usize,
    ) -> Result<Option<Selection>, AppError> {
        let group = self.metadata.metadata().row_group(self.index);
        let total_rows = usize::try_from(group.num_rows()).map_err(|_| invalid_source())?;
        let select = |count: usize| {
            let mut ranges = parts[..count].to_vec();
            if descending {
                ranges.reverse();
            }
            let rows = RowSelection::from_consecutive_ranges(ranges.into_iter(), total_rows);
            Ok::<_, AppError>(
                self.projected_bytes(mask, &rows, budget)?
                    .map(|bytes| Selection { rows, bytes }),
            )
        };

        // Pack logical ranges into a single sparse selection. Arrow then
        // reads shared pages and dictionaries only once for this selection.
        // Costs are monotonic as ranges are added, so look for the largest
        // fitting prefix without estimating or dropping any page charges.
        let Some(mut selection) = select(1)? else {
            *parts = &parts[1..];
            return Ok(None);
        };
        let mut low = 1;
        let mut high = parts.len();
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            if let Some(candidate) = select(mid)? {
                selection = candidate;
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        *parts = &parts[low..];
        Ok(Some(selection))
    }

    pub(in crate::parquet_store::scan) fn partition_selection(
        &self,
        mask: &ProjectionMask,
        selection: &RowSelection,
    ) -> Result<Option<Vec<Range<usize>>>, AppError> {
        let metadata = self.metadata.metadata();
        let group = metadata.row_group(self.index);
        let rows = usize::try_from(group.num_rows()).map_err(|_| invalid_source())?;
        let Some(offsets) = metadata
            .offset_index()
            .and_then(|index| index.get(self.index))
        else {
            return Ok(None);
        };
        let ranges = selected_ranges(selection).collect();
        Ok(split_at_projected_pages(mask, offsets, rows, ranges))
    }

    fn time_rows(
        &self,
        rows: RowSelection,
        mut physical: impl Iterator<Item = usize>,
    ) -> Result<Option<Vec<Range<usize>>>, AppError> {
        let schema = self.metadata.metadata().file_metadata().schema_descr();
        let mut filtered: Vec<Range<usize>> = Vec::new();
        let mut reader = ParquetRecordBatchReaderBuilder::new_with_metadata(
            self.file.try_clone().map_err(storage)?,
            self.metadata.clone(),
        )
        .with_projection(ProjectionMask::leaves(schema, [self.time_column]))
        .with_row_groups(vec![self.index])
        .with_row_selection(rows)
        .with_batch_size(super::BATCH_ROWS)
        .build()
        .map_err(storage)?;
        while let Some(batch) = reader.next().transpose().map_err(storage)? {
            if self.cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if Instant::now() >= self.deadline {
                return Ok(None);
            }
            let times = batch
                .column(0)
                .as_any()
                .downcast_ref::<TimestampMicrosecondArray>()
                .ok_or_else(invalid_source)?;
            for time in times {
                let row = physical.next().ok_or_else(invalid_source)?;
                // Keep both boundary microseconds and nulls. The regular
                // reader validates complete time and enforces exact precision.
                if time.is_none_or(|value| {
                    (self.interval.0.unix_micros()..=self.interval.1.unix_micros()).contains(&value)
                }) {
                    if let Some(last) = filtered.last_mut().filter(|last| last.end == row) {
                        last.end += 1;
                    } else {
                        filtered.push(row..row + 1);
                    }
                }
            }
        }
        if physical.next().is_some() {
            return Err(invalid_source());
        }
        Ok(Some(filtered))
    }

    pub(in crate::parquet_store::scan) fn projected_bytes(
        &self,
        mask: &ProjectionMask,
        rows: &RowSelection,
        limit: usize,
    ) -> Result<Option<usize>, AppError> {
        let metadata = self.metadata.metadata();
        let group = metadata.row_group(self.index);
        let group_rows = usize::try_from(group.num_rows()).map_err(|_| invalid_source())?;
        let Some(offsets) = metadata
            .offset_index()
            .and_then(|index| index.get(self.index))
        else {
            return Ok(None);
        };
        let mut bytes = 0usize;
        for (i, column) in group.columns().iter().enumerate() {
            if !mask.leaf_included(i) {
                continue;
            }
            let Some(pages) = offsets.get(i).map(OffsetIndexMetaData::page_locations) else {
                return Ok(None);
            };
            if page_ranges(pages, group_rows).is_none() {
                return Ok(None);
            }
            let data = u64::try_from(column.data_page_offset()).map_err(|_| invalid_source())?;
            let start = column
                .dictionary_page_offset()
                .unwrap_or(column.data_page_offset());
            let start = u64::try_from(start).map_err(|_| invalid_source())?;
            let length = u64::try_from(column.compressed_size()).map_err(|_| invalid_source())?;
            let end = start.checked_add(length).ok_or_else(invalid_source)?;
            let dictionary =
                (column.dictionary_page_offset().is_some() && start < data).then_some(start..data);
            for range in dictionary.into_iter().chain(rows.scan_ranges(pages)) {
                if self.cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                if Instant::now() >= self.deadline {
                    return Ok(None);
                }
                if range.start < start || range.end > end {
                    return Err(invalid_source());
                }
                let mut sizes = self.page_sizes.borrow_mut();
                let page = match sizes.entry((range.start, range.end)) {
                    std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        *entry.insert(indexed_page_read_bytes(self.file, range).map_err(storage)?)
                    }
                };
                bytes = bytes.checked_add(page).ok_or_else(invalid_source)?;
                if bytes > limit {
                    return Ok(None);
                }
            }
        }
        Ok(Some(bytes))
    }
}

fn page_ranges(pages: &[PageLocation], group_rows: usize) -> Option<Vec<Range<usize>>> {
    if pages.first()?.first_row_index != 0 {
        return None;
    }
    let starts = pages
        .iter()
        .map(|page| {
            usize::try_from(page.first_row_index)
                .ok()
                .filter(|&row| row < group_rows)
        })
        .collect::<Option<Vec<_>>>()?;
    let ranges = starts
        .iter()
        .copied()
        .zip(
            starts
                .iter()
                .copied()
                .skip(1)
                .chain(std::iter::once(group_rows)),
        )
        .map(|(start, end)| start..end)
        .collect::<Vec<_>>();
    let valid_offsets = pages
        .iter()
        .zip(
            pages
                .iter()
                .skip(1)
                .map(|p| p.offset)
                .chain(std::iter::once(i64::MAX)),
        )
        .all(|(page, next)| {
            page.offset >= 4
                && page.compressed_page_size > 0
                && page
                    .offset
                    .checked_add(i64::from(page.compressed_page_size))
                    .is_some_and(|end| end <= next)
        });
    (valid_offsets && ranges.iter().all(|range| !range.is_empty())).then_some(ranges)
}

fn split_at_projected_pages(
    mask: &ProjectionMask,
    offsets: &[OffsetIndexMetaData],
    group_rows: usize,
    selected: Vec<Range<usize>>,
) -> Option<Vec<Range<usize>>> {
    // Each part touches at most one data page per projected column, plus its dictionary.
    let mut boundaries = std::collections::BTreeSet::new();
    for (index, column) in offsets.iter().enumerate() {
        if mask.leaf_included(index) {
            boundaries.extend(
                page_ranges(column.page_locations(), group_rows)?
                    .into_iter()
                    .map(|range| range.start),
            );
        }
    }
    let mut parts = Vec::new();
    for range in selected {
        let cuts = boundaries.range((
            std::ops::Bound::Excluded(range.start),
            std::ops::Bound::Excluded(range.end),
        ));
        let mut start = range.start;
        for end in cuts.copied().chain(std::iter::once(range.end)) {
            parts.push(start..end);
            start = end;
        }
    }
    Some(parts)
}
