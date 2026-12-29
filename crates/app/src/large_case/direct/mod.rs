//! Atomic direct groups. Rejected candidates never determine physical boundaries.
mod commit;
mod object;
mod query;
use super::{
    AppError, AuditEventKind, AuditOrigin, BTreeMap, CancellationToken, CaseId, EvidenceHash,
    LargeCaseUseCases, ParquetArtifact, ParserSelection, Path, SourceManifestV1, invalid_manifest,
};
use crate::mapped_ingest::{MAPPED_GROUP_EXCLUSIONS, MAPPED_GROUP_SOURCES, MAPPED_WINDOW_GROUPS};
use crate::{MappedIngestRequest, RejectedSource};
use std::collections::VecDeque;
pub(super) struct Request<'a> {
    pub id: &'a CaseId,
    pub source_root: &'a Path,
    pub ordered: &'a [String],
    pub copy_original: bool,
    pub selections: &'a BTreeMap<String, ParserSelection>,
    pub known_artifacts: &'a mut BTreeMap<String, ParquetArtifact>,
    pub known_indexed_hashes: std::collections::BTreeSet<EvidenceHash>,
    pub empty_evtx_sources: &'a mut std::collections::BTreeSet<EvidenceHash>,
    pub known_sources: &'a BTreeMap<String, SourceManifestV1>,
    pub cancel: &'a CancellationToken,
    pub progress: &'a mut dyn FnMut(&str, &EvidenceHash, u64),
}
impl LargeCaseUseCases<'_, '_> {
    #[expect(
        clippy::too_many_lines,
        reason = "The loop preserves the canonical signed prefix across staged and serial attempts"
    )]
    pub(super) fn try_direct(
        &self,
        request: &mut Request<'_>,
    ) -> Result<Option<Vec<(String, EvidenceHash)>>, AppError> {
        let mut pending = pending_paths(request);
        let mut ingested = Vec::new();
        if pending.is_empty() {
            self.verify_direct_existing(request, &mut ingested)?;
            return Ok(Some(ingested));
        }
        let cloudtrail_enabled = self.engine.cloudtrail_ingest_enabled(request.id)?;
        let native_enabled =
            crate::case_format::native_index_root(&self.engine.audit_log.entries(request.id)?);
        let scoped = (cloudtrail_enabled || native_enabled)
            .then(|| self.engine.guard.case_evidence_guard(request.id))
            .flatten();
        let guard = scoped.as_deref().unwrap_or(self.engine.guard.as_ref());
        let native_guard =
            native_enabled.then(|| crate::mapped_ingest::native_guard::NativeGuard::new(guard));
        let guards = (
            cloudtrail_enabled.then_some(guard),
            native_guard
                .as_ref()
                .map(|guard| guard as &dyn crate::ContentGuard),
        );
        let mut verified_existing = false;
        let mut used_direct = false;
        let mut prepared_window = VecDeque::new();
        while !pending.is_empty() {
            if prepared_window.is_empty() {
                prepared_window = self.prepare_window(request, &pending, guards)?;
            }
            let ready = prepared_window
                .iter()
                .take_while(|group| group.is_ok())
                .count();
            if ready > 1 {
                self.verify_existing_once(request, &mut verified_existing, &mut ingested, &[])?;
                let accepted =
                    self.commit_prepared_prefix(request, &pending, prepared_window.drain(..ready))?;
                record_accepted(request, &mut pending, &mut ingested, accepted);
                used_direct = true;
                continue;
            }
            let mut rejected = Vec::new();
            loop {
                if request.cancel.is_cancelled() {
                    self.audit_rejections(request.id, &rejected)?;
                    return Err(AppError::Cancelled);
                }
                let paths = pending
                    .iter()
                    .take(MAPPED_GROUP_SOURCES)
                    .cloned()
                    .collect::<Vec<_>>();
                if paths.is_empty() {
                    self.audit_rejections(request.id, &rejected)?;
                    break;
                }
                let attempt = prepared_window.pop_front().map_or_else(
                    || {
                        self.store.prepare_mapped_ingest(
                            self.mapped_request(request, &paths, guards),
                            request.cancel,
                        )
                    },
                    |prepared| prepared.map(Some),
                );
                match attempt {
                    Ok(None) => {
                        if used_direct {
                            return Err(invalid_manifest());
                        }
                        return Ok(None);
                    }
                    Ok(Some(mut prepared)) => {
                        used_direct = true;
                        let accepted = match self.finish_direct_attempt(
                            request,
                            &paths,
                            prepared.as_mut(),
                            &rejected,
                            (!verified_existing).then_some(&mut ingested),
                        ) {
                            Ok(accepted) => accepted,
                            Err(AppError::CaseHeadCommitPending) => {
                                return Err(AppError::CaseHeadCommitPending);
                            }
                            Err(error) => {
                                drop(prepared);
                                self.audit_rejections(request.id, &rejected)?;
                                return Err(error);
                            }
                        };
                        verified_existing = true;
                        record_accepted(request, &mut pending, &mut ingested, accepted);
                        break;
                    }
                    Err(AppError::SourceFailure(source)) if !request.cancel.is_cancelled() => {
                        prepared_window.clear();
                        self.verify_existing_once(
                            request,
                            &mut verified_existing,
                            &mut ingested,
                            &rejected,
                        )?;
                        self.exclude_direct_source(
                            request,
                            &paths,
                            source,
                            &mut pending,
                            &mut rejected,
                        )?;
                    }
                    Err(error) => {
                        trace_staging_capacity(&error, pending.len());
                        self.audit_rejections(request.id, &rejected)?;
                        return Err(cancelled_source_error(error, request.cancel));
                    }
                }
            }
        }
        ingested.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Some(ingested))
    }
    fn verify_existing_once(
        &self,
        request: &Request<'_>,
        verified: &mut bool,
        ingested: &mut Vec<(String, EvidenceHash)>,
        rejected: &[RejectedSource],
    ) -> Result<(), AppError> {
        if !*verified {
            if let Err(error) = self.verify_direct_existing(request, ingested) {
                self.audit_rejections(request.id, rejected)?;
                return Err(error);
            }
            *verified = true;
        }
        Ok(())
    }
    fn exclude_direct_source(
        &self,
        request: &Request<'_>,
        paths: &[String],
        source: RejectedSource,
        pending: &mut VecDeque<String>,
        rejected: &mut Vec<RejectedSource>,
    ) -> Result<(), AppError> {
        let Some(position) = paths.iter().position(|p| p == source.source()) else {
            self.audit_rejections(request.id, rejected)?;
            return Err(invalid_manifest());
        };
        pending.remove(position);
        rejected.push(source);
        if rejected.len() > MAPPED_GROUP_EXCLUSIONS {
            self.audit_rejections(request.id, rejected)?;
            return Err(AppError::SourceGroupExclusionLimit(rejected.len()));
        }
        Ok(())
    }
    fn finish_direct_attempt(
        &self,
        request: &mut Request<'_>,
        paths: &[String],
        prepared: &mut dyn crate::PreparedMappedIngest,
        rejected: &[RejectedSource],
        existing: Option<&mut Vec<(String, EvidenceHash)>>,
    ) -> Result<Vec<commit::Accepted>, AppError> {
        if let Some(ingested) = existing {
            self.verify_direct_existing(request, ingested)?;
        }
        let actual = paths
            .get(..prepared.metadata().sources.len())
            .filter(|paths| !paths.is_empty())
            .ok_or_else(invalid_manifest)?;
        let accepted = self.commit_direct(
            &commit::CommitContext {
                id: request.id,
                selections: request.selections,
                known_artifacts: request.known_artifacts,
                staged_artifacts: &[],
                empty_evtx_sources: request.empty_evtx_sources,
                cancel: request.cancel,
            },
            actual,
            prepared,
            rejected,
        )?;
        request.empty_evtx_sources.extend(
            prepared
                .metadata()
                .sources
                .iter()
                .filter(|source| source.report.accepted == 0)
                .map(|source| source.manifest.sha256.clone()),
        );
        Ok(accepted)
    }
    fn commit_prepared_prefix(
        &self,
        request: &Request<'_>,
        pending: &VecDeque<String>,
        groups: impl Iterator<Item = Result<Box<dyn crate::PreparedMappedIngest>, AppError>>,
    ) -> Result<Vec<commit::Accepted>, AppError> {
        let mut offset = 0;
        let mut events = Vec::new();
        let mut staged = Vec::new();
        let mut prepared = Vec::new();
        let mut accepted = Vec::new();
        for group in groups {
            let mut group = group?;
            let count = group.metadata().sources.len();
            if count == 0 || count > MAPPED_GROUP_SOURCES {
                return Err(invalid_manifest());
            }
            let paths = pending
                .iter()
                .skip(offset)
                .take(count)
                .cloned()
                .collect::<Vec<_>>();
            let (sources, group_events, outputs) = self.direct_events(
                &commit::CommitContext {
                    id: request.id,
                    selections: request.selections,
                    known_artifacts: request.known_artifacts,
                    staged_artifacts: &staged,
                    empty_evtx_sources: request.empty_evtx_sources,
                    cancel: request.cancel,
                },
                &paths,
                group.metadata(),
                &[],
            )?;
            commit::publish_mapped_files(
                self.store,
                request.id,
                group.as_mut(),
                &outputs,
                request.cancel,
            )?;
            offset += count;
            events.extend(group_events);
            staged.extend(outputs.iter().cloned());
            accepted.extend(commit::accepted_sources(sources, outputs));
            prepared.push(group);
        }
        // Reconfirm the earliest originals after publishing the whole prefix.
        for group in &prepared {
            group.recheck_source_snapshots(request.cancel)?;
        }
        if request.cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let commit = self.engine.audit_batch(request.id, &events);
        if matches!(commit, Ok(()) | Err(AppError::CaseHeadCommitPending)) {
            for group in &mut prepared {
                group.retain_committed();
            }
        }
        commit?;
        Ok(accepted)
    }

    fn prepare_window(
        &self,
        request: &Request<'_>,
        pending: &VecDeque<String>,
        guards: crate::mapped_ingest::EvidenceGuards<'_>,
    ) -> Result<crate::mapped_ingest::PreparedMappedWindow, AppError> {
        if pending.len() <= MAPPED_GROUP_SOURCES || request.copy_original {
            return Ok(VecDeque::new());
        }
        let paths = pending
            .iter()
            .take(MAPPED_GROUP_SOURCES * MAPPED_WINDOW_GROUPS)
            .cloned()
            .collect::<Vec<_>>();
        self.store
            .prepare_mapped_window(self.mapped_request(request, &paths, guards), request.cancel)
    }

    fn mapped_request<'a>(
        &'a self,
        request: &'a Request<'_>,
        paths: &'a [String],
        (cloudtrail_guard, native_guard): crate::mapped_ingest::EvidenceGuards<'a>,
    ) -> MappedIngestRequest<'a> {
        MappedIngestRequest {
            case_id: request.id,
            source_root: request.source_root,
            relative_paths: paths,
            copy_original: request.copy_original,
            parser: self.parser,
            cloudtrail_guard,
            native_guard,
            committed_artifacts: crate::mapped_ingest::CommittedArtifacts::IndexedWithSources {
                artifacts: request.known_artifacts,
                sources: &request.known_indexed_hashes,
            },
            limits: crate::PartitionLimits::default(),
        }
    }
    fn verify_direct_existing(
        &self,
        request: &Request<'_>,
        ingested: &mut Vec<(String, EvidenceHash)>,
    ) -> Result<(), AppError> {
        for path in request.ordered {
            if let Some(old) = request.known_sources.get(path) {
                if request.copy_original && !old.copied {
                    return Err(AppError::Policy(
                        "this source was signed without a copy; select a new source path".into(),
                    ));
                }
                self.store
                    .verify_local_source(request.source_root, old, request.cancel)?;
                ingested.push((path.clone(), old.sha256.clone()));
            }
        }
        Ok(())
    }
    fn audit_rejections(&self, id: &CaseId, rejected: &[RejectedSource]) -> Result<(), AppError> {
        let events = rejection_events(rejected)?;
        if !events.is_empty() {
            self.engine.audit_batch(id, &events)?;
        }
        Ok(())
    }
}
fn rejection_events(
    rejected: &[RejectedSource],
) -> Result<Vec<(AuditOrigin, AuditEventKind, String)>, AppError> {
    rejected
        .iter()
        .map(|source| {
            Ok((
                AuditOrigin::System,
                AuditEventKind::ToolError,
                source.audit_payload()?,
            ))
        })
        .collect()
}

fn record_accepted(
    request: &mut Request<'_>,
    pending: &mut VecDeque<String>,
    ingested: &mut Vec<(String, EvidenceHash)>,
    accepted: Vec<commit::Accepted>,
) {
    // The commit validates that its source manifests match the prefix of this queue.
    pending.drain(..accepted.len());
    for (path, hash, bytes, artifacts) in accepted {
        (request.progress)(&path, &hash, bytes);
        ingested.push((path, hash));
        request.known_indexed_hashes.extend(
            artifacts
                .iter()
                .flat_map(|(_, artifact)| artifact.source_hashes().iter().cloned()),
        );
        request.known_artifacts.extend(artifacts);
    }
}

fn pending_paths(request: &Request<'_>) -> VecDeque<String> {
    request
        .ordered
        .iter()
        .filter(|path| !request.known_sources.contains_key(*path))
        .cloned()
        .collect()
}

fn cancelled_source_error(error: AppError, cancel: &CancellationToken) -> AppError {
    if cancel.is_cancelled() && matches!(error, AppError::SourceFailure(_)) {
        AppError::Cancelled
    } else {
        error
    }
}

fn trace_staging_capacity(error: &AppError, pending_sources: usize) {
    if let AppError::Fixed(crate::FixedAppError::StorageCaseStagingCapacity {
        required,
        available,
    }) = error
    {
        tracing::warn!(
            target: "irmind::operations",
            required_bytes = required,
            available_bytes = available,
            pending_sources,
            "Ingest stopped at the case staging capacity check"
        );
    }
}
