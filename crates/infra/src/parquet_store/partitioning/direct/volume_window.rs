//! Exercise ordered signed publication with independent preparation of the synthetic volume corpus.
use super::{AppError, CancellationToken, MappedIngestRequest, ParquetStore, PreparedMappedIngest};
use irmind_app::mapped_ingest::MAPPED_GROUP_SOURCES;
use std::collections::VecDeque;

struct StagedGroup {
    paths: Vec<String>,
    result: super::prepared::Prepared,
}

pub(crate) struct VolumeWindow {
    remaining: VecDeque<String>,
    staged: VecDeque<StagedGroup>,
    lanes: usize,
}

impl ParquetStore {
    pub(crate) fn attach_volume_window(
        &self,
        paths: &[String],
        lanes: usize,
    ) -> Result<(), AppError> {
        assert!(matches!(lanes, 2 | 4 | 8));
        *self.volume_window.lock().map_err(crate::storage)? = Some(VolumeWindow {
            remaining: paths.iter().cloned().collect(),
            staged: VecDeque::new(),
            lanes,
        });
        Ok(())
    }
}

impl VolumeWindow {
    pub(super) fn prepare(
        &mut self,
        store: &ParquetStore,
        request: &MappedIngestRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<Box<dyn PreparedMappedIngest>, AppError> {
        if self.staged.is_empty() {
            self.fill(store, request, cancel)?;
        }
        let staged = self.staged.pop_front().ok_or_else(super::invalid_source)?;
        if staged.paths != request.relative_paths {
            return Err(super::invalid_source());
        }
        Ok(Box::new(staged.result))
    }

    fn fill(
        &mut self,
        store: &ParquetStore,
        request: &MappedIngestRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if request.copy_original || self.lanes > store.workers.count() || self.remaining.is_empty()
        {
            return Err(super::invalid_source());
        }
        // Compare each lane's route choices to the canonical sequence
        // of authenticated preceding outputs before the first publication.
        let mut groups = Vec::new();
        for _ in 0..self.lanes {
            let count = self.remaining.len().min(MAPPED_GROUP_SOURCES);
            if count == 0 {
                break;
            }
            groups.push(self.remaining.drain(..count).collect::<Vec<_>>());
        }
        let quota = store.direct_capture_quota(request.case_id)?;
        self.staged = std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for paths in groups {
                let quota = &quota;
                workers.push(scope.spawn(move || {
                    let result = store
                        .prepare_direct_with_workers(
                            &MappedIngestRequest {
                                relative_paths: &paths,
                                ..*request
                            },
                            cancel,
                            1,
                            Some(quota),
                        )?
                        .ok_or_else(super::invalid_source)?;
                    if result.metadata().sources.len() != paths.len() {
                        return Err(super::invalid_source());
                    }
                    Ok(StagedGroup { paths, result })
                }));
            }
            workers
                .into_iter()
                .map(|job| job.join().map_err(|_| super::invalid_source())?)
                .collect::<Result<VecDeque<_>, AppError>>()
        })?;
        let mut inventory = super::super::Allocator::from_signed_iter(
            request.committed_artifacts.iter(),
            request.limits,
        )?;
        for staged in &self.staged {
            staged.result.confirm_allocation(&mut inventory)?;
        }
        Ok(())
    }
}
