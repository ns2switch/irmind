use super::{
    AppError, ArrowReaderMetadata, ArrowReaderOptions, COLUMNS, EvtxQueryStatus, File,
    IndexedInstant, MAX_DECODED_BYTES, ParquetRecordBatchReaderBuilder, ParquetStore, Scan,
    TimeBound, bounded_footer, format, invalid_source, partition_matches, projection, storage,
};
use irmind_domain::ParquetArtifact;
use parquet::arrow::ProjectionMask;
use std::path::Path;

pub(super) struct OpenArtifact {
    pub(super) file: File,
    pub(super) metadata: ArrowReaderMetadata,
    pub(super) mask: ProjectionMask,
    pub(super) time_column: usize,
    pub(super) pages: Option<ArrowReaderMetadata>,
}

impl OpenArtifact {
    fn new(mut file: File, artifact: &ParquetArtifact) -> Result<Option<Self>, AppError> {
        if !bounded_footer(&mut file)? {
            return Ok(None);
        }
        let builder = ParquetRecordBatchReaderBuilder::try_new(file.try_clone().map_err(storage)?)
            .map_err(storage)?;
        format::validate_schema(artifact, builder.schema())?;
        format::validate_row_count(artifact, builder.metadata().file_metadata().num_rows())?;
        let time_column = builder.schema().index_of("event_time").map_err(storage)?;
        let mask = projection(&builder, COLUMNS)?;
        let metadata =
            ArrowReaderMetadata::try_new(builder.metadata().clone(), ArrowReaderOptions::default())
                .map_err(storage)?;
        Ok(Some(Self {
            file,
            metadata,
            mask,
            time_column,
            pages: None,
        }))
    }

    pub(super) fn load_page_index(&mut self, file_bytes: u64) -> Result<(), AppError> {
        use super::super::event_query::{pages::bounded_index, read_page_metadata};
        if self.pages.is_none() && bounded_index(self.metadata.metadata(), file_bytes) {
            self.pages = Some(read_page_metadata(&self.file)?);
        }
        Ok(())
    }

    pub(super) fn reader(
        &self,
        group: usize,
        metadata: &ArrowReaderMetadata,
    ) -> Result<ParquetRecordBatchReaderBuilder<File>, AppError> {
        Ok(ParquetRecordBatchReaderBuilder::new_with_metadata(
            self.file.try_clone().map_err(storage)?,
            metadata.clone(),
        )
        .with_projection(self.mask.clone())
        .with_row_groups(vec![group]))
    }
}

#[derive(Clone, Copy)]
struct Group<'a> {
    artifact: &'a ParquetArtifact,
    index: usize,
    bound: TimeBound,
}

fn ordered_group(
    group: &parquet::file::metadata::RowGroupMetaData,
    column: usize,
    interval: (IndexedInstant, IndexedInstant),
    newest: bool,
) -> Option<TimeBound> {
    if group.num_rows() == 0 {
        return None;
    }
    let stats = group.column(column).statistics();
    if stats.is_none_or(|stats| stats.null_count_opt() != Some(0)) {
        return Some(TimeBound::Unbounded);
    }
    let minimum = TimeBound::group(group, column, false);
    let maximum = TimeBound::group(group, column, true);
    match (minimum, maximum) {
        (TimeBound::Known(Some(first)), TimeBound::Known(Some(last))) if first <= last => (first
            < interval.1
            && last >= interval.0)
            .then_some(if newest { maximum } else { minimum }),
        _ => Some(TimeBound::Unbounded),
    }
}

impl<'a> Scan<'a> {
    pub(super) fn run(&mut self, store: &ParquetStore) -> Result<(), AppError> {
        let dir = store.case_dir(self.spec.id)?;
        let plan = self.plan(store, &dir)?;
        let mut open: Option<(&ParquetArtifact, OpenArtifact)> = None;
        for group in plan {
            if group
                .bound
                .cannot_beat(self.cutoff(), self.query.descending)
            {
                if self.answer.status == EvtxQueryStatus::Complete {
                    self.answer.status = EvtxQueryStatus::RowLimit;
                }
                self.note_incomplete(group.bound);
                break;
            }
            if self.stop()? {
                self.note_incomplete(group.bound);
                break;
            }
            if open
                .as_ref()
                .is_none_or(|(artifact, _)| artifact.path() != group.artifact.path())
            {
                let Some(file) = store.verify_for_scan(&dir, group.artifact, &self.spec)? else {
                    self.answer.status = EvtxQueryStatus::Deadline;
                    self.note_incomplete(group.bound);
                    break;
                };
                let reader = OpenArtifact::new(file, group.artifact)?.ok_or_else(invalid_source)?;
                open = Some((group.artifact, reader));
            }
            let (_, reader) = open.as_mut().ok_or_else(invalid_source)?;
            if !self.read_group(reader, group.index, group.artifact)? {
                self.note_incomplete(group.bound);
            }
        }
        Ok(())
    }

    fn plan(&mut self, store: &ParquetStore, dir: &Path) -> Result<Vec<Group<'a>>, AppError> {
        let newest = self.query.descending;
        let mut files = self
            .catalog
            .iter()
            .filter(|artifact| {
                format::same_family(artifact.schema_version(), self.spec.schema)
                    && partition_matches(artifact, &self.query.time)
                    && artifact
                        .source_hashes()
                        .iter()
                        .any(|hash| self.catalog.evtx_sources.contains(hash))
            })
            .collect::<Vec<_>>();
        files.sort_unstable_by(|a, b| {
            let time = a.partition_date().cmp(b.partition_date());
            (if newest { time.reverse() } else { time })
                .then_with(|| a.source_hashes().cmp(b.source_hashes()))
                .then_with(|| a.path().cmp(b.path()))
        });
        let mut plan = Vec::new();
        // Vec doubles its capacity, so use the largest power of two that fits.
        let max_groups = 1usize << (MAX_DECODED_BYTES / std::mem::size_of::<Group<'_>>()).ilog2();
        'artifacts: for artifact in files {
            let Some(file) = store.verify_for_scan(dir, artifact, &self.spec)? else {
                self.answer.status = EvtxQueryStatus::Deadline;
                self.note_incomplete(TimeBound::Unbounded);
                break;
            };
            self.answer.files_inspected += 1;
            let Some(open) = OpenArtifact::new(file, artifact)? else {
                self.answer.status = EvtxQueryStatus::ScanLimit;
                self.note_incomplete(TimeBound::Unbounded);
                continue;
            };
            for (index, group) in open.metadata.metadata().row_groups().iter().enumerate() {
                let Some(bound) = ordered_group(group, open.time_column, self.interval, newest)
                else {
                    continue;
                };
                // Bound the compact plan under the existing scan memory ceiling.
                if plan.len() == max_groups {
                    self.answer.status = EvtxQueryStatus::ScanLimit;
                    self.note_incomplete(TimeBound::Unbounded);
                    break 'artifacts;
                }
                plan.push(Group {
                    artifact,
                    index,
                    bound,
                });
            }
        }
        plan.sort_unstable_by(|a, b| {
            a.bound
                .compare(b.bound, newest)
                .then_with(|| a.artifact.source_hashes().cmp(b.artifact.source_hashes()))
                .then_with(|| a.artifact.path().cmp(b.artifact.path()))
                .then_with(|| {
                    if newest {
                        b.index.cmp(&a.index)
                    } else {
                        a.index.cmp(&b.index)
                    }
                })
        });
        Ok(plan)
    }
}
