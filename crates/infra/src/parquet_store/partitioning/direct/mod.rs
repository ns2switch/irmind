//! Preparation holds unsigned final files until the application commits a group.
mod compact;
mod fallback;
mod prepared;
mod read;
#[cfg(test)]
mod tests;
mod volume_window;
use super::super::{AppError, CancellationToken, ParquetStore, invalid_source};
use super::staging::SourceReservation;
use crate::parquet_store::{mapped::CaptureQuota, writer::direct::DirectWriting};
use irmind_app::{MappedIngestRequest, PreparedMappedGroup, PreparedMappedIngest};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
const RAW_GROUP_TARGET: u64 = 512 * 1024 * 1024;

struct Speculation {
    sources: Vec<irmind_app::MappedSourceAcquisition>,
    disorder: Option<(String, irmind_domain::EvidenceHash)>,
}

impl ParquetStore {
    pub(in crate::parquet_store) fn prepare_direct(
        &self,
        request: &MappedIngestRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<Option<Box<dyn PreparedMappedIngest>>, AppError> {
        self.prepare_direct_with_workers(request, cancel, self.workers.count(), None)
            .map(|prepared| prepared.map(|value| Box::new(value) as Box<dyn PreparedMappedIngest>))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "Keep preparation and replay under the same signed inventory"
    )]
    fn prepare_direct_with_workers(
        &self,
        request: &MappedIngestRequest<'_>,
        cancel: &CancellationToken,
        workers: usize,
        shared_quota: Option<&Arc<CaptureQuota>>,
    ) -> Result<Option<prepared::Prepared>, AppError> {
        let Some(catalog) = self.mapping_catalog.as_ref() else {
            return Ok(None);
        };
        request.validate()?;
        let identity = request
            .parser
            .identity_for_source(&request.relative_paths[0])?;
        if !catalog.supports_decoder(identity.name, identity.version) {
            return Ok(None);
        }
        let catalog = catalog.for_decoder(identity);
        let paths = Self::direct_group_paths(request, cancel)?;
        if shared_quota.is_none()
            && matches!(
                (identity.name, identity.version),
                ("parser-json", "json-source-v1")
            )
        {
            self.check_capture_preflight(request, paths.iter(), cancel)?;
        }
        let request = &MappedIngestRequest {
            relative_paths: &paths,
            ..*request
        };
        let budgets = self.preflight_direct_group(request, workers, cancel, shared_quota)?;
        let mut allocator =
            super::Allocator::from_signed_iter(request.committed_artifacts.iter(), request.limits)?;
        let hash = group_identity(request, identity);
        let routes = crate::parquet_store::mapped::projection_routes_for_direct(&catalog)?
            .into_iter()
            .map(|(mapping, route)| (route, mapping))
            .collect::<std::collections::BTreeMap<_, _>>();
        let quota = budgets
            .values()
            .find_map(SourceReservation::captured)
            .map(|capture| capture.pool().clone());
        let mut writing =
            DirectWriting::new(hash.clone(), identity, routes.clone(), self.profile.clone())
                .with_packet_totals(request.native_guard.filter(|_| self.packet_totals))
                .with_capture_quota(quota.clone())
                .with_cloudtrail_guard(
                    request.cloudtrail_guard,
                    self.cloudtrail_operation_filter(request.case_id),
                );
        if shared_quota.is_some() {
            if !budgets.values().all(|budget| budget.captured().is_some()) {
                return Ok(None);
            }
            writing.record_allocations();
        }
        let replay = fallback::Replay {
            store: self,
            request,
            cancel,
            budgets: &budgets,
        };
        let sources = if quota.is_some() {
            replay.staged_group(workers, &mut writing, &mut allocator)?
        } else {
            let Speculation {
                mut sources,
                disorder,
            } = self.speculate_group(
                request,
                workers,
                &mut writing,
                &mut allocator,
                &budgets,
                cancel,
            )?;
            if let Some((path, source_hash)) = disorder {
                drop(writing);
                writing = DirectWriting::new(hash, identity, routes, self.profile.clone())
                    .with_packet_totals(request.native_guard.filter(|_| self.packet_totals))
                    .with_capture_quota(quota)
                    .with_cloudtrail_guard(
                        request.cloudtrail_guard,
                        self.cloudtrail_operation_filter(request.case_id),
                    );
                allocator = super::Allocator::from_signed_iter(
                    request.committed_artifacts.iter(),
                    request.limits,
                )?;
                sources = replay.group(
                    sources,
                    (&path, &source_hash),
                    workers,
                    &mut writing,
                    &mut allocator,
                )?;
            }
            sources
        };
        self.validate_direct_sources(request, &sources, &budgets, cancel)?;
        let proof = writing.take_allocation_proof();
        let (staged, scratch) =
            writing.finish_with_cloudtrail(&self.case_dir(request.case_id)?, workers, cancel)?;
        let prepared = self.prepare_direct_output(request, &catalog, budgets, sources, staged)?;
        let prepared = prepared
            .with_allocation_proof(proof)
            .with_cloudtrail_scratch(
                request.case_id.clone(),
                self.cloudtrail_partials.clone(),
                scratch,
            );
        Ok(Some(prepared))
    }

    fn prepare_captured_group(
        &self,
        request: &MappedIngestRequest<'_>,
        cancel: &CancellationToken,
        budgets: BTreeMap<String, SourceReservation>,
        inventory: &super::Allocator,
    ) -> Result<prepared::Prepared, AppError> {
        let identity = request
            .parser
            .identity_for_source(&request.relative_paths[0])?;
        let catalog = self
            .mapping_catalog
            .as_ref()
            .ok_or_else(invalid_source)?
            .for_decoder(identity);
        let routes = crate::parquet_store::mapped::projection_routes_for_direct(&catalog)?
            .into_iter()
            .map(|(mapping, route)| (route, mapping))
            .collect();
        let quota = budgets
            .values()
            .find_map(SourceReservation::captured)
            .map(|capture| capture.pool().clone())
            .ok_or_else(invalid_source)?;
        let mut writing = DirectWriting::new(
            group_identity(request, identity),
            identity,
            routes,
            self.profile.clone(),
        )
        .with_packet_totals(request.native_guard.filter(|_| self.packet_totals))
        .with_capture_quota(Some(quota))
        .with_cloudtrail_guard(
            request.cloudtrail_guard,
            self.cloudtrail_operation_filter(request.case_id),
        );
        let replay = fallback::Replay {
            store: self,
            request,
            cancel,
            budgets: &budgets,
        };
        let sources = replay.staged_group(1, &mut writing, &mut inventory.clone())?;
        self.validate_direct_sources(request, &sources, &budgets, cancel)?;
        let (staged, scratch) =
            writing.finish_with_cloudtrail(&self.case_dir(request.case_id)?, 1, cancel)?;
        Ok(self
            .prepare_direct_output(request, &catalog, budgets, sources, staged)?
            .with_cloudtrail_scratch(
                request.case_id.clone(),
                self.cloudtrail_partials.clone(),
                scratch,
            ))
    }

    fn prepare_direct_output(
        &self,
        request: &MappedIngestRequest<'_>,
        catalog: &irmind_app::source_mapping::MappingCatalog,
        budgets: BTreeMap<String, SourceReservation>,
        sources: Vec<irmind_app::MappedSourceAcquisition>,
        staged: Vec<super::super::StagedArtifact>,
    ) -> Result<prepared::Prepared, AppError> {
        let projections = prepared::projections(catalog, &staged)?;
        let metadata = PreparedMappedGroup {
            sources,
            snapshots: catalog.snapshots().map_err(AppError::from)?,
            projections,
        };
        let gzip_snapshots = budgets
            .into_iter()
            .filter(|(_, reservation)| reservation.snapshot().is_some())
            .collect();
        Ok(prepared::Prepared::new(
            self.case_dir(request.case_id)?,
            (request.source_root.to_owned(), gzip_snapshots),
            metadata,
            staged,
            request.copy_original,
            self.profile.clone(),
        ))
    }
    fn speculate_group(
        &self,
        request: &MappedIngestRequest<'_>,
        workers: usize,
        writing: &mut DirectWriting<'_>,
        allocator: &mut super::Allocator,
        budgets: &BTreeMap<String, SourceReservation>,
        cancel: &CancellationToken,
    ) -> Result<Speculation, AppError> {
        let mut sources = Vec::new();
        let mut disorder = None;
        for paths in request.relative_paths.chunks(workers) {
            let inputs = self.direct_inputs(request, paths, workers, budgets, cancel)?;
            match self.stream_direct_chunk(request, inputs, writing, allocator, cancel)? {
                super::ordered::DirectChunk::Ordered(chunk) => sources.extend(chunk),
                super::ordered::DirectChunk::NeedsSort {
                    path,
                    hash,
                    ordered,
                } => {
                    sources.extend(ordered);
                    disorder = Some((path, hash));
                    break;
                }
            }
        }
        Ok(Speculation { sources, disorder })
    }

    fn direct_inputs(
        &self,
        request: &MappedIngestRequest<'_>,
        paths: &[String],
        workers: usize,
        budgets: &BTreeMap<String, SourceReservation>,
        cancel: &CancellationToken,
    ) -> Result<Vec<super::staging::Input>, AppError> {
        let mut inputs = self.staging_inputs_reserved(
            request.case_id,
            request.source_root,
            paths,
            Some(budgets),
            cancel,
        )?;
        let count = inputs.len().max(1);
        for (index, input) in inputs.iter_mut().enumerate() {
            // Account for the existing source worker and distribute spare slots
            // in canonical order. Nested decoders cannot oversubscribe the pool.
            let slots = workers / count + usize::from(index < workers % count);
            let slots = std::num::NonZeroUsize::new(slots).ok_or_else(invalid_source)?;
            input.decode_budget = irmind_app::source_mapping::DecodeBudget::new(
                slots,
                slots.get() * (64 * 1024 * 1024),
            )
            .with_decoded_byte_ceiling(input.decode_budget.decoded_byte_ceiling())
            .with_packet_ceiling(input.decode_budget.packet_ceiling());
        }
        Ok(inputs)
    }

    fn validate_direct_sources(
        &self,
        request: &MappedIngestRequest<'_>,
        sources: &[irmind_app::MappedSourceAcquisition],
        budgets: &BTreeMap<String, SourceReservation>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let mut unique = BTreeSet::new();
        for source in sources {
            // Empty EVTX files have a receipt per path and no indexed rows.
            if source.report.accepted != 0
                && (!unique.insert(source.manifest.sha256.clone())
                    || request
                        .committed_artifacts
                        .contains_source(&source.manifest.sha256))
            {
                return Err(AppError::Fixed(
                    irmind_app::FixedAppError::PolicyMappedSourceAlreadyIndexed,
                ));
            }
            let cloudtrail_gzip = budgets
                .get(&source.manifest.source)
                .and_then(SourceReservation::captured)
                .is_some()
                && !source.decoded.routes().is_empty()
                && source.decoded.routes().iter().all(|route| {
                    route
                        .mapping()
                        .is_some_and(|mapping| mapping.id() == "mapping-cloudtrail")
                });
            // The decoder compared the SHA-256 of exactly the compressed
            // bytes it consumed with admission. Gzip checked its trailers.
            // Prepared::publish still securely resolves and compares the
            // acquisition snapshot after the durability barriers.
            if !cloudtrail_gzip {
                self.verify_direct_source(request, &source.manifest, cancel)?;
            }
        }
        Ok(())
    }
    fn verify_direct_source(
        &self,
        request: &MappedIngestRequest<'_>,
        manifest: &irmind_domain::SourceManifestV1,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        use irmind_app::LargeCaseStore as _;
        let _verify = self
            .profile
            .as_ref()
            .map(|p| p.measure(crate::parquet_store::PartitionPhase::SourceVerify));
        match self.verify_local_source(request.source_root, manifest, cancel) {
            Err(AppError::EvidenceMismatch(_)) => Err(AppError::SourceFailure(
                irmind_app::RejectedSource::try_new(
                    manifest.source.clone(),
                    irmind_app::SourceFailureReason::Hash,
                    vec![],
                )?,
            )),
            other => other,
        }
    }

    /// Estimate capacity before creating private captures. The shared writer
    /// quota still enforces the real allocation, including unexpected expansion.
    fn check_capture_preflight<'a>(
        &self,
        request: &MappedIngestRequest<'_>,
        paths: impl IntoIterator<Item = &'a String>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        Self::check_capture_preflight_with_space(request, paths, cancel, || {
            fs4::available_space(self.spool_dir(request.case_id)?)
                .map_err(crate::parquet_store::storage)
        })
    }

    fn check_capture_preflight_with_space<'a>(
        request: &MappedIngestRequest<'_>,
        paths: impl IntoIterator<Item = &'a String>,
        cancel: &CancellationToken,
        available: impl FnOnce() -> Result<u64, AppError>,
    ) -> Result<(), AppError> {
        let mut estimated = 0_u64;
        for path in paths {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if !std::path::Path::new(path)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("gz"))
            {
                continue;
            }
            let physical = open_group_source(request.source_root, path)?
                .metadata()
                .map_err(crate::parquet_store::storage)?
                .len();
            estimated = estimated
                .checked_add(estimate_capture_bytes(physical)?)
                .ok_or_else(invalid_source)?;
        }
        if estimated == 0 {
            return Ok(());
        }
        let required = estimated
            .checked_add(64 * 1024 * 1024)
            .ok_or_else(invalid_source)?;
        super::staging::check_space(available()?, required)
    }

    fn preflight_direct_group(
        &self,
        request: &MappedIngestRequest<'_>,
        workers: usize,
        cancel: &CancellationToken,
        shared_quota: Option<&Arc<CaptureQuota>>,
    ) -> Result<BTreeMap<String, SourceReservation>, AppError> {
        let quota = match shared_quota {
            Some(quota) => quota.clone(),
            None => self.direct_capture_quota(request.case_id)?,
        };
        self.preflight_direct_group_with_quota(request, workers, cancel, &quota, || {
            fs4::available_space(self.spool_dir(request.case_id)?)
                .map_err(crate::parquet_store::storage)
        })
    }

    #[cfg(test)]
    fn preflight_direct_group_with_space(
        &self,
        request: &MappedIngestRequest<'_>,
        workers: usize,
        cancel: &CancellationToken,
        available: impl FnOnce() -> Result<u64, AppError>,
    ) -> Result<BTreeMap<String, SourceReservation>, AppError> {
        let quota = self.direct_capture_quota(request.case_id)?;
        self.preflight_direct_group_with_quota(request, workers, cancel, &quota, available)
    }

    fn preflight_direct_group_with_quota(
        &self,
        request: &MappedIngestRequest<'_>,
        workers: usize,
        cancel: &CancellationToken,
        quota: &Arc<CaptureQuota>,
        available: impl FnOnce() -> Result<u64, AppError>,
    ) -> Result<BTreeMap<String, SourceReservation>, AppError> {
        let mut budgets = BTreeMap::new();
        let mut spool_sizes = Vec::new();
        let mut sort_sizes = Vec::new();
        let mut total = 0u64;
        let allowances = self.direct_source_allowances(request, workers, cancel, quota)?;
        for (source, (physical, reservation)) in request.relative_paths.iter().zip(allowances) {
            if reservation.captured().is_some() {
                budgets.insert(source.clone(), reservation);
                continue;
            }
            // Preserve the historical group formula for default decoders, while
            // including the full expanded reservation for compact-source profiles.
            let expanded = reservation
                .normalized_bytes
                .checked_sub(super::staging::MAX_STAGED_ROW)
                .ok_or_else(invalid_source)?;
            let copy_bytes = if request.copy_original && reservation.captured().is_none() {
                physical
            } else {
                0
            };
            total = total
                .checked_add(expanded)
                .and_then(|n| n.checked_add(copy_bytes))
                .ok_or_else(invalid_source)?;
            if request.parser.identity_for_source(source)?.name == "parser-azure-flow" {
                spool_sizes.push(reservation.normalized_bytes);
                sort_sizes.push(reservation.normalized_bytes);
            } else {
                spool_sizes.push(expanded);
            }
            budgets.insert(source.clone(), reservation);
        }
        // All active workers may stage a source. Only sort workers can also
        // have pending input runs and a replacement open at the same time.
        let spools = sum_largest(&mut spool_sizes, workers)?;
        let scratch = sum_largest(&mut sort_sizes, super::sorting::sort_workers(workers))?
            .checked_mul(super::sorting::SORT_SCRATCH_COPIES)
            .ok_or_else(invalid_source)?;
        let required = total
            .checked_add(spools)
            .and_then(|n| n.checked_add(scratch))
            .and_then(|n| n.checked_add(5 * 64 * 1024 * 1024))
            .ok_or_else(invalid_source)?;
        super::staging::check_space(available()?, required)?;
        Ok(budgets)
    }

    fn direct_capture_quota(
        &self,
        case: &irmind_domain::CaseId,
    ) -> Result<Arc<CaptureQuota>, AppError> {
        Ok(CaptureQuota::profiled(
            self.spool_dir(case)?,
            50 * 1024 * 1024 * 1024,
            64 * 1024 * 1024,
            self.profile.clone(),
        ))
    }

    fn direct_source_allowances(
        &self,
        request: &MappedIngestRequest<'_>,
        workers: usize,
        cancel: &CancellationToken,
        capture_quota: &Arc<CaptureQuota>,
    ) -> Result<Vec<(u64, SourceReservation)>, AppError> {
        let allowance = |source: &str| {
            let mut file = open_group_source(request.source_root, source)?;
            self.normalized_allowance_with_capture(
                &mut file,
                request.parser,
                source,
                Some(capture_quota),
                request.copy_original,
                cancel,
            )
        };
        let concurrent = |source: &str| {
            request
                .parser
                .source_parallelism(source)
                .map(|mode| mode == irmind_app::SourceParallelism::Concurrent)
        };
        if workers == 1
            || request.relative_paths.len() == 1
            || !request
                .relative_paths
                .iter()
                .try_fold(true, |all, source| {
                    concurrent(source).map(|mode| all && mode)
                })?
        {
            return request
                .relative_paths
                .iter()
                .map(|source| allowance(source))
                .collect();
        }
        let size = request.relative_paths.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let allowance = &allowance;
            let jobs = request
                .relative_paths
                .chunks(size)
                .map(|paths| {
                    scope.spawn(move || {
                        paths
                            .iter()
                            .map(|source| allowance(source))
                            .collect::<Result<Vec<_>, _>>()
                    })
                })
                .collect::<Vec<_>>();
            let mut results = Vec::with_capacity(request.relative_paths.len());
            for job in jobs {
                results.extend(job.join().map_err(|_| invalid_source())??);
            }
            Ok(results)
        })
    }
    fn direct_group_paths(
        request: &MappedIngestRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<Vec<String>, AppError> {
        let mut paths = Vec::new();
        let mut bytes = 0u64;
        for path in request.relative_paths {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let size = open_group_source(request.source_root, path)?
                .metadata()
                .map_err(crate::parquet_store::storage)?
                .len();
            let next = bytes.checked_add(size).ok_or_else(invalid_source)?;
            if !paths.is_empty() && next > RAW_GROUP_TARGET {
                break;
            }
            bytes = next;
            paths.push(path.clone());
        }
        Ok(paths)
    }
}

fn estimate_capture_bytes(compressed: u64) -> Result<u64, AppError> {
    let expanded = super::staging::standard_allowance(compressed)?
        .checked_sub(super::staging::MAX_STAGED_ROW)
        .ok_or_else(invalid_source)?;
    // The compressed capture, normalized rows and pending Parquet may coexist.
    // Use the existing staging expansion factor for each of the latter two.
    expanded
        .checked_mul(2)
        .and_then(|bytes| bytes.checked_add(compressed))
        .ok_or_else(invalid_source)
}

fn open_group_source(root: &std::path::Path, source: &str) -> Result<std::fs::File, AppError> {
    ParquetStore::open_source(root, source).or_else(|error| match error {
        AppError::Storage(_) | AppError::Fixed(irmind_app::FixedAppError::AdapterStorage(_)) => {
            Err(AppError::SourceFailure(
                irmind_app::RejectedSource::try_new(
                    source.to_owned(),
                    irmind_app::SourceFailureReason::Hash,
                    Vec::new(),
                )?,
            ))
        }
        _ => Err(error),
    })
}

fn sum_largest(sizes: &mut [u64], workers: usize) -> Result<u64, AppError> {
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    sizes.iter().take(workers).try_fold(0u64, |sum, size| {
        sum.checked_add(*size).ok_or_else(invalid_source)
    })
}

fn group_identity(
    request: &MappedIngestRequest<'_>,
    identity: irmind_app::ParserIdentity<'_>,
) -> irmind_domain::EvidenceHash {
    let mut bytes = b"irmind-direct-source-group-v1\0".to_vec();
    for relative in request.relative_paths {
        let path = request.parser.logical_source(relative);
        bytes.extend_from_slice(&(path.len() as u64).to_be_bytes());
        bytes.extend_from_slice(path.as_bytes());
    }
    bytes.extend_from_slice(identity.name.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(identity.version.as_bytes());
    irmind_domain::EvidenceHash::from_bytes(irmind_app::sha256(&bytes))
}
