//! Stage independent gzip groups against a common signed prefix.
//! Recheck speculative routes in source order before allowing publication.
use super::{AppError, CancellationToken, MappedIngestRequest, ParquetStore, PreparedMappedIngest};
use irmind_app::{
    SourceParallelism,
    mapped_ingest::{MAPPED_GROUP_SOURCES, MAPPED_WINDOW_GROUPS, PreparedMappedWindow},
};
use std::collections::{BTreeSet, VecDeque};

impl ParquetStore {
    #[expect(
        clippy::too_many_lines,
        reason = "The bounded window shares capture leases and validates the ordered prefix before returning"
    )]
    pub(in crate::parquet_store) fn prepare_direct_window(
        &self,
        request: &MappedIngestRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<PreparedMappedWindow, AppError> {
        let lanes = self.workers.window_count().min(MAPPED_WINDOW_GROUPS);
        if lanes < 2 || request.copy_original {
            return Ok(VecDeque::new());
        }
        let groups = request
            .relative_paths
            .chunks(MAPPED_GROUP_SOURCES)
            .take(lanes)
            .take_while(|paths| paths.iter().all(|path| eligible(request, path)))
            .collect::<Vec<_>>();
        if groups.len() < 2 {
            return Ok(VecDeque::new());
        }

        self.check_capture_preflight(
            request,
            groups.iter().flat_map(|paths| paths.iter()),
            cancel,
        )?;
        let quota = self.direct_capture_quota(request.case_id)?;
        let staged = std::thread::scope(|scope| {
            let jobs = groups
                .iter()
                .map(|&paths| {
                    let quota = &quota;
                    scope.spawn(move || {
                        self.prepare_direct_with_workers(
                            &MappedIngestRequest {
                                relative_paths: paths,
                                ..*request
                            },
                            cancel,
                            1,
                            Some(quota),
                        )
                    })
                })
                .collect::<Vec<_>>();
            jobs.into_iter()
                .map(|job| job.join().unwrap_or_else(|_| Err(super::invalid_source())))
                .collect::<Vec<_>>()
        });
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }

        let mut inventory = super::super::Allocator::from_signed_iter(
            request.committed_artifacts.iter(),
            request.limits,
        )?;
        let mut indexed = BTreeSet::new();
        let mut prefix = VecDeque::new();
        for (paths, attempt) in groups.into_iter().zip(staged) {
            let mut prepared = match attempt {
                Ok(Some(prepared)) => prepared,
                // A shared staging or descriptor limit may still allow the
                // ordinary single-group path to succeed.
                Ok(None)
                | Err(
                    AppError::Storage(_)
                    | AppError::Fixed(
                        irmind_app::FixedAppError::StorageCaseStagingCapacity { .. }
                        | irmind_app::FixedAppError::AdapterStorage(_),
                    ),
                ) => break,
                Err(error) => {
                    prefix.push_back(Err(error));
                    break;
                }
            };
            let sources = &prepared.metadata().sources;
            if sources.iter().any(|source| {
                source.report.accepted != 0 && !indexed.insert(source.manifest.sha256.clone())
            }) {
                prefix.push_back(Err(
                    irmind_app::FixedAppError::PolicyMappedSourceAlreadyIndexed.into(),
                ));
                break;
            }
            let count = sources.len();
            if !prepared.allocation_matches(&inventory)? {
                // Earlier committed groups may take the last slot of a scope.
                // Keep the authenticated captures and discard speculative
                // artifacts before writing to the canonical partitions.
                let budgets = prepared.take_snapshots();
                drop(prepared);
                let canonical = MappedIngestRequest {
                    relative_paths: &paths[..count],
                    ..*request
                };
                prepared =
                    match self.prepare_captured_group(&canonical, cancel, budgets, &inventory) {
                        Ok(prepared) => prepared,
                        Err(error) => {
                            prefix.push_back(Err(error));
                            break;
                        }
                    };
            }
            prepared.observe_partitions(&mut inventory)?;
            prefix.push_back(Ok(Box::new(prepared) as Box<dyn PreparedMappedIngest>));
            // A byte-limited group changes the boundary of the next group.
            if count != paths.len() {
                break;
            }
        }
        Ok(prefix)
    }
}

fn eligible(request: &MappedIngestRequest<'_>, path: &str) -> bool {
    path.ends_with(".json.gz")
        && request
            .parser
            .identity_for_source(path)
            .is_ok_and(|id| id.name == "parser-json")
        && request
            .parser
            .source_parallelism(path)
            .is_ok_and(|mode| mode == SourceParallelism::Concurrent)
}
