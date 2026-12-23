//! Replay verified staged sources, including the fallback for mixed-order groups.
use super::super::{
    Allocator,
    ordered::DirectChunk,
    staging::{CaptureRows, Input, SourceReservation},
};
use super::{
    AppError, CancellationToken, DirectWriting, MappedIngestRequest, ParquetStore, invalid_source,
    read::{self, OrderHints, Plan},
};
use irmind_app::MappedSourceAcquisition;
use irmind_domain::EvidenceHash;
use std::collections::BTreeMap;

pub(super) struct Replay<'a, 'source> {
    pub(super) store: &'a ParquetStore,
    pub(super) request: &'a MappedIngestRequest<'source>,
    pub(super) cancel: &'a CancellationToken,
    pub(super) budgets: &'a BTreeMap<String, SourceReservation>,
}

impl Replay<'_, '_> {
    pub(super) fn group(
        &self,
        prefix: Vec<MappedSourceAcquisition>,
        first_disordered: (&str, &EvidenceHash),
        workers: usize,
        writing: &mut DirectWriting<'_>,
        allocator: &mut Allocator,
    ) -> Result<Vec<MappedSourceAcquisition>, AppError> {
        let ordered = prefix
            .into_iter()
            .map(|source| (source.manifest.source, source.manifest.sha256))
            .collect::<BTreeMap<_, _>>();
        let hints = OrderHints {
            ordered: &ordered,
            first_disordered,
        };
        let mut sources = Vec::new();
        for paths in self.request.relative_paths.chunks(workers) {
            let inputs = self.store.direct_inputs(
                self.request,
                paths,
                workers,
                self.budgets,
                self.cancel,
            )?;
            let plan = read::plan(self.store, self.request, inputs, hints, self.cancel)?;
            self.replay_plan(plan, writing, allocator, &mut sources)?;
        }
        Ok(sources)
    }

    pub(super) fn staged_group(
        &self,
        workers: usize,
        writing: &mut DirectWriting<'_>,
        allocator: &mut Allocator,
    ) -> Result<Vec<MappedSourceAcquisition>, AppError> {
        let paths = self.request.relative_paths;
        let serial = paths.iter().try_fold(false, |serial, path| {
            self.request
                .parser
                .source_parallelism(path)
                .map(|mode| serial || mode == irmind_app::SourceParallelism::Serial)
        })?;
        let mut sources = Vec::with_capacity(paths.len());
        if workers == 1 || paths.len() == 1 || serial {
            for path in paths {
                let batch = self.stage_capture(path, self.cancel)?;
                sources.push(self.write_capture(batch, writing, allocator, self.cancel)?);
            }
            return Ok(sources);
        }
        // The coordinator owns all decisions about source and artifact order.
        // A lane prepares its next source while the coordinator writes the
        // previous one. Rendezvous channels retain no extra completed source.
        let lanes = workers.min(paths.len());
        let operation = self.cancel.child_token();
        std::thread::scope(|scope| {
            let mut receivers = Vec::with_capacity(lanes);
            let mut workers = Vec::with_capacity(lanes);
            for lane in 0..lanes {
                let operation = &operation;
                let (send, receive) = std::sync::mpsc::sync_channel(0);
                receivers.push(receive);
                workers.push(scope.spawn(move || {
                    for path in paths.iter().skip(lane).step_by(lanes) {
                        if operation.is_cancelled() {
                            break;
                        }
                        let batch = self.stage_capture(path, operation);
                        let failed = batch.is_err();
                        let start = std::time::Instant::now();
                        let delivered = send.send(batch);
                        if let Some(p) = &self.store.profile {
                            p.record_concurrency(
                                crate::parquet_store::profile::ConcurrencyPhase::ProducerQueue,
                                start.elapsed(),
                            );
                        }
                        if delivered.is_err() || failed {
                            break;
                        }
                    }
                }));
            }
            let result = (|| {
                for (i, _) in paths.iter().enumerate() {
                    let start = std::time::Instant::now();
                    let batch = receivers[i % lanes].recv().map_err(|_| invalid_source());
                    if let Some(p) = &self.store.profile {
                        p.record_concurrency(
                            crate::parquet_store::profile::ConcurrencyPhase::ConsumerQueue,
                            start.elapsed(),
                        );
                    }
                    if operation.is_cancelled() {
                        return Err(AppError::Cancelled);
                    }
                    sources.push(self.write_capture(batch??, writing, allocator, &operation)?);
                }
                Ok(sources)
            })();
            operation.cancel();
            drop(receivers);
            let mut panicked = false;
            for worker in workers {
                panicked |= worker.join().is_err();
            }
            if panicked && result.is_ok() {
                Err(invalid_source())
            } else {
                result
            }
        })
    }

    fn stage_capture(
        &self,
        path: &String,
        cancel: &CancellationToken,
    ) -> Result<CaptureRows, AppError> {
        let profile = self.store.profile.as_deref();
        let started = std::time::Instant::now();
        let inputs = self.store.direct_inputs(
            self.request,
            std::slice::from_ref(path),
            1,
            self.budgets,
            cancel,
        )?;
        if let Some(profile) = profile {
            profile.record_capture_input(started.elapsed());
        }
        #[cfg(test)]
        let _active = profile.map(super::super::super::ParquetProfile::begin_capture_worker);
        let input = inputs.into_iter().next().ok_or_else(invalid_source)?;
        read::hash_failure(
            self.store.stage_capture_rows(self.request, input, cancel),
            path,
        )
    }

    fn write_capture(
        &self,
        batch: CaptureRows,
        writing: &mut DirectWriting<'_>,
        allocator: &mut Allocator,
        cancel: &CancellationToken,
    ) -> Result<MappedSourceAcquisition, AppError> {
        match batch {
            CaptureRows::Spool(mut source) => {
                self.store.sort_staged_sources(
                    self.request.case_id,
                    std::slice::from_mut(&mut *source),
                    cancel,
                )?;
                read::replay(
                    self.store,
                    self.request,
                    &source,
                    writing,
                    allocator,
                    cancel,
                )?;
                Ok(read::acquisition(*source))
            }
            CaptureRows::Memory(parsed, rows) => {
                let _replay = self
                    .store
                    .profile
                    .as_ref()
                    .map(|p| p.measure(crate::parquet_store::PartitionPhase::Replay));
                let dir = self.store.case_dir(self.request.case_id)?;
                writing.register_source(
                    &parsed.manifest.sha256,
                    self.request.parser.logical_source(&parsed.manifest.source),
                )?;
                for row in rows {
                    writing.push(row, allocator, &dir, cancel)?;
                }
                Ok(MappedSourceAcquisition {
                    manifest: parsed.manifest,
                    report: parsed.report,
                    format_sample_sha256: parsed.sample_hash,
                    decoded: parsed.mapping,
                })
            }
        }
    }

    fn replay_plan(
        &self,
        plan: Vec<Plan>,
        writing: &mut DirectWriting<'_>,
        allocator: &mut Allocator,
        sources: &mut Vec<MappedSourceAcquisition>,
    ) -> Result<(), AppError> {
        let mut pending = plan.into_iter().peekable();
        while let Some(source) = pending.next() {
            match source {
                Plan::Stream(input, hash) => {
                    let mut group = vec![(input, hash)];
                    while matches!(pending.peek(), Some(Plan::Stream(..))) {
                        let Some(Plan::Stream(input, hash)) = pending.next() else {
                            return Err(invalid_source());
                        };
                        group.push((input, hash));
                    }
                    sources.extend(self.stream(group, writing, allocator)?);
                }
                Plan::Compact(source) => {
                    let result = super::compact::replay(
                        self.store,
                        self.request,
                        *source,
                        writing,
                        allocator,
                        self.cancel,
                    )?;
                    sources.push(result);
                }
                Plan::Sorted(source) => {
                    let mut group = vec![*source];
                    while matches!(pending.peek(), Some(Plan::Sorted(_))) {
                        let Some(Plan::Sorted(source)) = pending.next() else {
                            return Err(invalid_source());
                        };
                        group.push(*source);
                    }
                    self.store.sort_staged_sources(
                        self.request.case_id,
                        &mut group,
                        self.cancel,
                    )?;
                    for source in group {
                        read::replay(
                            self.store,
                            self.request,
                            &source,
                            writing,
                            allocator,
                            self.cancel,
                        )?;
                        sources.push(read::acquisition(source));
                    }
                }
            }
        }
        Ok(())
    }

    fn stream(
        &self,
        group: Vec<(Input, EvidenceHash)>,
        writing: &mut DirectWriting<'_>,
        allocator: &mut Allocator,
    ) -> Result<Vec<MappedSourceAcquisition>, AppError> {
        let (inputs, expected): (Vec<_>, Vec<_>) = group.into_iter().unzip();
        let sources = match self.store.stream_direct_chunk(
            self.request,
            inputs,
            writing,
            allocator,
            self.cancel,
        )? {
            DirectChunk::Ordered(sources) => sources,
            DirectChunk::NeedsSort { path, .. } => return Err(read::source_changed(path)?),
        };
        if sources.len() != expected.len() {
            return Err(invalid_source());
        }
        for (source, hash) in sources.iter().zip(expected) {
            if source.manifest.sha256 != hash {
                return Err(read::source_changed(source.manifest.source.clone())?);
            }
        }
        Ok(sources)
    }
}
