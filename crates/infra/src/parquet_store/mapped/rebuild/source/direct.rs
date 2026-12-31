//! Reproduce the exact bounded source group recorded by the direct recipe.
use super::{
    AppError, CancellationToken, CaseId, Inputs, LargeCaseStore, ParquetArtifact,
    ParquetArtifactV3, ParquetStore, Path, SourceManifestV2, invalid_source, original_location,
};
use irmind_app::{LogParser, MappedIngestRequest};
use irmind_domain::{EvidenceHash, MappingProfileV1, SourceDecoderIdentityV1, SourceRecordSetV1};
use std::sync::Arc;

impl ParquetStore {
    pub(super) fn rebuild_direct_group(
        &self,
        location: (&CaseId, &Path, &Path),
        artifact: &ParquetArtifactV3,
        inputs: &Inputs,
        seed: &[ParquetArtifact],
        cancel: &CancellationToken,
    ) -> Result<Vec<ParquetArtifactV3>, AppError> {
        let binding = artifact.bindings().first().ok_or_else(invalid_source)?;
        let profile = inputs
            .profiles
            .get(binding.profile())
            .ok_or_else(invalid_source)?;
        let sources = group_sources(profile, inputs)?;
        let first = sources.first().ok_or_else(invalid_source)?;
        let all_sources = source_group_for_artifact(artifact, inputs, first.0.decoder())?;
        let active = self.mapping_catalog.as_ref().ok_or_else(invalid_source)?;
        let decoder = first.0.decoder();
        if first.0.reference().kind() == irmind_domain::SourceKind::ToolResult
            && !active.supports_decoder(decoder.id(), decoder.version())
        {
            return Err(AppError::ReconstructionUnavailable);
        }
        let catalog = active
            .frozen_for_profile(profile)
            .map_err(irmind_app::source_mapping::reconstruction_error)?;
        let catalog = if decoder.id() == "parser-evtx" {
            catalog.for_signed_evtx_replay(&inputs.partial_evtx)
        } else {
            catalog
        };
        let selection = catalog
            .decoder_selection(first.0.decoder().id(), first.0.decoder().version())
            .map_err(irmind_app::source_mapping::reconstruction_error)?;
        let mut selection: Arc<dyn LogParser> = Arc::new(selection);
        if let Some(context) = first.0.time_context() {
            selection = selection
                .with_time_context(&irmind_app::source_mapping::parser_time_context(context)?)?;
        }
        if let Some(context) = first.0.cluster_context() {
            selection = selection.with_cluster_context(context)?;
        }
        let receipt = inputs
            .runs
            .get(binding.profile())
            .ok_or_else(invalid_source)?;
        let packet_totals = self.packet_totals && first.0.decoder().id() == "parser-pcap";
        if packet_totals != (artifact.core().builder_version == irmind_domain::PCAP_TOTALS_BUILDER)
        {
            return Err(invalid_source());
        }
        let cloudtrail_guard = inputs.cloudtrail_guard.filter(|_| {
            receipt.routes().iter().any(|route| {
                route
                    .mapping()
                    .is_some_and(|mapping| mapping.id() == "mapping-cloudtrail")
            })
        });
        let manifests = sources
            .iter()
            .map(|(_, source)| (*source).clone())
            .collect::<Vec<_>>();
        // Historical receipts do not record whether the writer captured
        // CloudTrail partials. Those rows affect the writer's buffer size and
        // thus the physical layout. Try only the two existing writer modes.
        // Either must match the complete signed source and output commitments.
        for guard in std::iter::once(cloudtrail_guard).chain(cloudtrail_guard.map(|_| None)) {
            let mut prepared = self.prepare_direct_history(
                location,
                (&sources, &all_sources),
                catalog.clone(),
                (selection.as_ref(), (guard, inputs.native_guard)),
                seed,
                cancel,
            )?;
            let bound = bind_direct_replay(prepared.as_ref(), &manifests, inputs)?;
            if &bound.profile != profile || bound.receipt.routes() != receipt.routes() {
                return Err(invalid_source());
            }
            if &bound.receipt == receipt {
                prepared.publish(cancel)?;
                prepared.retain_committed();
                return Ok(bound.artifacts);
            }
        }
        Err(invalid_source())
    }

    fn prepare_direct_history(
        &self,
        location: (&CaseId, &Path, &Path),
        source_groups: (
            &[(&SourceRecordSetV1, &SourceManifestV2)],
            &[&SourceManifestV2],
        ),
        catalog: irmind_app::source_mapping::MappingCatalog,
        (selection, (cloudtrail_guard, native_guard)): (
            &dyn LogParser,
            irmind_app::mapped_ingest::EvidenceGuards<'_>,
        ),
        seed: &[ParquetArtifact],
        cancel: &CancellationToken,
    ) -> Result<Box<dyn irmind_app::PreparedMappedIngest>, AppError> {
        let (case, root, workspace) = location;
        let (sources, all_sources) = source_groups;
        let alias = crate::parquet_store::TempWorkspace::new(&self.spool_dir(case)?)?;
        let remote = all_sources.iter().any(|s| s.source.source.contains("://"));
        let mut fresh = Self::open_mapped(workspace, Arc::new(catalog))?;
        fresh.native_index = self.native_index;
        fresh.packet_totals = self.packet_totals;
        if cloudtrail_guard.is_some() && !fresh.begin_cloudtrail_partials(case)? {
            return Err(invalid_source());
        }
        let (source_root, paths, capture_origin) = if let [(set, source)] = sources
            && set.reference().kind() == irmind_domain::SourceKind::ToolResult
        {
            let hash = &source.source.sha256;
            self.open_query_capture(case, hash, source.source.size, cancel)?;
            let source_root = self.owned_case_path(case).join("queries");
            let paths = vec![format!("{}.sqc", hash.as_str())];
            let origin = crate::parquet_store::query_capture::CaptureOrigin {
                case: case.clone(),
                hash: hash.clone(),
                reference: set.reference().clone(),
            };
            (source_root, paths, Some(origin))
        } else if remote {
            let [(_, source)] = sources else {
                return Err(invalid_source());
            };
            let (source_root, paths) = original_location(self, case, root, source)?;
            (source_root, paths, None)
        } else {
            let original = if all_sources.iter().all(|s| !s.source.copied) {
                root.to_owned()
            } else {
                self.prepare_direct_originals(case, root, &alias.path, all_sources, cancel)?;
                alias.path.clone()
            };
            let paths = all_sources
                .iter()
                .map(|s| s.source.source.clone())
                .collect();
            (original, paths, None)
        };
        let routed = (remote || capture_origin.is_some())
            .then(|| irmind_app::SourceParser::new(selection, &sources[0].1.source.source));
        let parser: &dyn irmind_app::StreamingEventParser = routed
            .as_ref()
            .map_or(selection, |p| p as &dyn irmind_app::StreamingEventParser);
        let fresh = match capture_origin {
            Some(origin) => fresh.with_capture_origin(origin),
            None => fresh,
        };
        fresh
            .prepare_mapped_ingest(
                MappedIngestRequest {
                    case_id: case,
                    source_root: &source_root,
                    relative_paths: &paths,
                    copy_original: false,
                    parser,
                    cloudtrail_guard,
                    native_guard,
                    committed_artifacts: irmind_app::mapped_ingest::CommittedArtifacts::Slice(seed),
                    limits: crate::parquet_store::partitioning::replay_limits(seed)?,
                },
                cancel,
            )?
            .ok_or_else(invalid_source)
    }

    fn prepare_direct_originals(
        &self,
        case: &CaseId,
        root: &Path,
        destination: &Path,
        sources: &[&SourceManifestV2],
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        use std::io::{Read as _, Write as _};
        let required = sources
            .iter()
            .try_fold(64 * 1024 * 1024u64, |total, source| {
                total
                    .checked_add(source.source.size)
                    .and_then(|bytes| bytes.checked_add(source.source.size / 20))
                    .ok_or_else(invalid_source)
            })?;
        if fs4::available_space(destination).map_err(crate::parquet_store::storage)? < required {
            return Err(AppError::Storage(
                "not enough free case storage to reconstruct the direct source group".into(),
            ));
        }
        for source in sources {
            irmind_domain::SourceReferenceV1::file(&source.source.source)
                .map_err(|_| invalid_source())?;
            let (originals, paths) = original_location(self, case, root, source)?;
            let mut input = Self::open_source(&originals, &paths[0])?;
            let target = destination.join(&source.source.source);
            let parent = target.parent().ok_or_else(invalid_source)?;
            std::fs::create_dir_all(parent).map_err(crate::parquet_store::storage)?;
            irmind_fs::private_dir(parent).map_err(crate::parquet_store::storage)?;
            let mut output = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .map_err(crate::parquet_store::storage)?;
            irmind_fs::private_file(&target).map_err(crate::parquet_store::storage)?;
            let mut buffer = [0; 16 * 1024];
            loop {
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                let size = input
                    .read(&mut buffer)
                    .map_err(crate::parquet_store::storage)?;
                if size == 0 {
                    break;
                }
                output
                    .write_all(&buffer[..size])
                    .map_err(crate::parquet_store::storage)?;
            }
        }
        Ok(())
    }
}

fn bind_direct_replay(
    prepared: &dyn irmind_app::PreparedMappedIngest,
    manifests: &[SourceManifestV2],
    inputs: &Inputs,
) -> Result<irmind_app::mapped_ingest::BoundMappedGroup, AppError> {
    let mapped = irmind_app::PreparedMappedGroup {
        sources: prepared
            .metadata()
            .sources
            .iter()
            .filter(|source| source.report.accepted != 0)
            .cloned()
            .collect(),
        snapshots: prepared.metadata().snapshots.clone(),
        projections: prepared.metadata().projections.clone(),
    };
    let bound = mapped.bind(manifests)?;
    for set in &bound.inputs {
        if inputs
            .sets
            .get(&set.identity().map_err(|_| invalid_source())?)
            != Some(set)
        {
            return Err(invalid_source());
        }
    }
    Ok(bound)
}

fn group_sources<'a>(
    profile: &MappingProfileV1,
    inputs: &'a Inputs,
) -> Result<Vec<(&'a SourceRecordSetV1, &'a SourceManifestV2)>, AppError> {
    let mut sources = profile
        .inputs()
        .iter()
        .map(|reference| {
            let set = inputs
                .sets
                .get(reference.set())
                .ok_or_else(invalid_source)?;
            let source = inputs
                .sources
                .get(set.source())
                .ok_or_else(invalid_source)?;
            Ok((set, source))
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    sources.sort_by(|a, b| a.1.source.source.cmp(&b.1.source.source));
    let first = sources.first().ok_or_else(invalid_source)?;
    if sources.iter().any(|(set, _)| {
        set.decoder() != first.0.decoder()
            || set.time_context() != first.0.time_context()
            || set.cluster_context() != first.0.cluster_context()
    }) {
        return Err(invalid_source());
    }
    Ok(sources)
}

fn source_group_for_artifact<'a>(
    artifact: &ParquetArtifactV3,
    inputs: &'a Inputs,
    decoder: &SourceDecoderIdentityV1,
) -> Result<Vec<&'a SourceManifestV2>, AppError> {
    let sequence = *inputs
        .artifact_sequences
        .get(&artifact.core().path)
        .ok_or_else(invalid_source)?;
    let name = artifact
        .core()
        .path
        .rsplit('/')
        .next()
        .ok_or_else(invalid_source)?;
    let expected = name.split('.').next().ok_or_else(invalid_source)?;
    let before = inputs
        .ordered_sources
        .iter()
        .take_while(|(seq, _)| *seq < sequence)
        .map(|(_, manifest)| manifest)
        .collect::<Vec<_>>();
    let last = before.len();
    for first in (last.saturating_sub(128)..last).rev() {
        let candidate = &before[first..last];
        if candidate.iter().any(|source| {
            source.parser_id != decoder.id() || source.parser_version != decoder.version()
        }) {
            continue;
        }
        let mut bytes = b"irmind-direct-source-group-v1\0".to_vec();
        for source in candidate {
            let path = source.source.source.as_bytes();
            bytes.extend_from_slice(&(path.len() as u64).to_be_bytes());
            bytes.extend_from_slice(path);
        }
        bytes.extend_from_slice(decoder.id().as_bytes());
        bytes.push(0);
        bytes.extend_from_slice(decoder.version().as_bytes());
        let id = EvidenceHash::from_bytes(irmind_app::sha256(&bytes));
        if id.as_str() == expected {
            let mut includes_empty = false;
            for source in candidate {
                if inputs
                    .empty_evtx
                    .contains(&source.identity().map_err(|_| invalid_source())?)
                {
                    includes_empty = true;
                }
            }
            if includes_empty {
                return Ok(candidate.to_vec());
            }
            break;
        }
    }
    // All ordinary groups already have their exact source list in the profile.
    let profile = artifact
        .bindings()
        .first()
        .ok_or_else(invalid_source)?
        .profile();
    let sets = inputs.profiles.get(profile).ok_or_else(invalid_source)?;
    group_sources(sets, inputs)
        .map(|sources| sources.into_iter().map(|(_, manifest)| manifest).collect())
}
