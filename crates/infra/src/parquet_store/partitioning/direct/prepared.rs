use super::{
    AppError, CancellationToken, ParquetStore, PreparedMappedGroup, PreparedMappedIngest,
    invalid_source,
};
use crate::parquet_store::scan::event_query::cloudtrail_hourly::capture::{
    CommittedPartials, Scratch,
};
use crate::parquet_store::{Path, PathBuf, StagedArtifact, storage};
use irmind_app::source_mapping::{MappedArtifactProjection, MappingCatalog};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(super) fn projections(
    catalog: &MappingCatalog,
    staged: &[StagedArtifact],
) -> Result<Vec<MappedArtifactProjection>, AppError> {
    let routes = crate::parquet_store::mapped::projection_routes_for_direct(catalog)?;
    staged
        .iter()
        .map(|output| {
            let core = &output.manifest;
            let route = crate::parquet_store::mapped::route_from_path(&core.path)?
                .ok_or_else(invalid_source)?;
            let mapping = routes
                .iter()
                .find(|(_, token)| token.as_str() == route)
                .map(|(id, _)| id.clone())
                .ok_or_else(invalid_source)?;
            MappedArtifactProjection::try_new(
                core.clone(),
                mapping,
                output.rows.ok_or_else(invalid_source)?,
            )
        })
        .collect()
}
use crate::parquet_store::writer::direct::AllocationProof;
type SourceSnapshots = BTreeMap<String, super::SourceReservation>;

pub(super) struct Prepared {
    root: PathBuf,
    source_root: PathBuf,
    gzip_snapshots: SourceSnapshots,
    metadata: PreparedMappedGroup,
    staged: Vec<StagedArtifact>,
    published: Vec<PathBuf>,
    copies: bool,
    publication_started: bool,
    retained: bool,
    allocation_proof: Option<AllocationProof>,
    cloudtrail_scratch: Option<(irmind_app::CaseId, Arc<CommittedPartials>, Scratch)>,
    profile: Option<std::sync::Arc<crate::parquet_store::ParquetProfile>>,
}
impl Prepared {
    pub(super) fn new(
        root: PathBuf,
        (source_root, gzip_snapshots): (PathBuf, SourceSnapshots),
        metadata: PreparedMappedGroup,
        staged: Vec<StagedArtifact>,
        copies: bool,
        profile: Option<std::sync::Arc<crate::parquet_store::ParquetProfile>>,
    ) -> Self {
        Self {
            root,
            source_root,
            gzip_snapshots,
            metadata,
            staged,
            published: Vec::new(),
            copies,
            publication_started: false,
            retained: false,
            allocation_proof: None,
            cloudtrail_scratch: None,
            profile,
        }
    }
}
impl Prepared {
    pub(super) fn with_cloudtrail_scratch(
        mut self,
        case: irmind_app::CaseId,
        registry: Arc<CommittedPartials>,
        scratch: Option<Scratch>,
    ) -> Self {
        self.cloudtrail_scratch = scratch.map(|scratch| (case, registry, scratch));
        self
    }

    pub(super) fn with_allocation_proof(mut self, proof: Option<AllocationProof>) -> Self {
        self.allocation_proof = proof;
        self
    }

    pub(super) fn allocation_matches(
        &self,
        inventory: &super::super::Allocator,
    ) -> Result<bool, AppError> {
        self.allocation_proof
            .as_ref()
            .map_or(Ok(false), |proof| proof.matches(inventory))
    }

    pub(super) fn take_snapshots(&mut self) -> SourceSnapshots {
        std::mem::take(&mut self.gzip_snapshots)
    }

    pub(super) fn observe_partitions(
        &self,
        inventory: &mut super::super::Allocator,
    ) -> Result<(), AppError> {
        for projection in &self.metadata.projections {
            inventory.observe(&projection.physical().partition)?;
        }
        Ok(())
    }
}

impl PreparedMappedIngest for Prepared {
    fn metadata(&self) -> &PreparedMappedGroup {
        &self.metadata
    }
    fn publish(&mut self, cancel: &CancellationToken) -> Result<(), AppError> {
        let profile = self.profile.clone();
        let _publish = profile
            .as_ref()
            .map(|p| p.measure(crate::parquet_store::PartitionPhase::Publish));
        if self.retained || self.publication_started {
            return Err(invalid_source());
        }
        self.publication_started = true;
        let mut directories = BTreeSet::new();
        for output in &self.staged {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let target = self.root.join(&output.manifest.path);
            if !ParquetStore::existing_staged_artifact_matches(
                &self.root,
                &output.manifest,
                cancel,
            )? {
                irmind_fs::durable_rename(&output.temporary, &target).map_err(storage)?;
                self.published.push(target.clone());
                irmind_fs::private_file(&target).map_err(storage)?;
            }
            let parent = target.parent().ok_or_else(invalid_source)?;
            directories.extend(
                parent
                    .ancestors()
                    .take_while(|dir| dir.starts_with(&self.root))
                    .map(Path::to_path_buf),
            );
        }
        if self.copies && !self.metadata.sources.is_empty() {
            self.publish_copies(cancel)?;
            directories.insert(self.root.clone());
            directories.insert(self.root.join("originals"));
        }
        if !directories.is_empty() {
            let parquet_root = self.root.parent().ok_or_else(invalid_source)?;
            directories.insert(parquet_root.to_path_buf());
            directories.insert(
                parquet_root
                    .parent()
                    .ok_or_else(invalid_source)?
                    .to_path_buf(),
            );
        }
        // Persist child entries and any new parent directories before the
        // caller authenticates the files and commits the signed SQLite batch.
        // Windows already requests write-through on each atomic rename.
        for directory in directories.iter().rev() {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let started = profile.as_ref().map(|_| std::time::Instant::now());
            irmind_fs::sync_directory(directory).map_err(storage)?;
            if let (Some(profile), Some(started)) = (&profile, started) {
                profile.record_concurrency(
                    crate::parquet_store::profile::ConcurrencyPhase::Sync,
                    started.elapsed(),
                );
            }
        }
        self.recheck_source_snapshots(cancel)
    }
    fn recheck_source_snapshots(&self, cancel: &CancellationToken) -> Result<(), AppError> {
        // A byte-identical replacement after preparation must still leave a
        // gzip source pending. Open beneath the same root after the durability
        // barriers and before allowing the signed transaction to proceed.
        for (path, reservation) in &self.gzip_snapshots {
            let expected = reservation.snapshot().ok_or_else(invalid_source)?;
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let file = super::open_group_source(&self.source_root, path)?;
            let current = irmind_fs::SourceFileSnapshot::capture(&file).map_err(storage)?;
            if &current != expected {
                return Err(super::super::staging::changed_source(path)?);
            }
        }
        Ok(())
    }
    fn retain_committed(&mut self) {
        self.retained = true;
        if let Some((case, registry, scratch)) = self.cloudtrail_scratch.take()
            && let Ok(mut registry) = registry.lock()
        {
            if let Some(operation) = registry.get_mut(&case) {
                operation.scratch.push(scratch);
            }
        }
    }
}
impl Prepared {
    fn publish_copies(&mut self, cancel: &CancellationToken) -> Result<(), AppError> {
        let case = irmind_domain::CaseId::parse(
            self.root
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or_else(invalid_source)?,
        )
        .map_err(|_| invalid_source())?;
        let store = ParquetStore::open(
            self.root
                .parent()
                .and_then(|p| p.parent())
                .ok_or_else(invalid_source)?,
        )?;
        for input in &self.metadata.sources {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let copy = self
                .root
                .join("originals")
                .join(input.manifest.sha256.as_str());
            let existed = copy.try_exists().map_err(storage)?;
            if let Some(capture) = self
                .gzip_snapshots
                .get(&input.manifest.source)
                .and_then(super::SourceReservation::captured)
            {
                if !existed {
                    let dir = copy.parent().ok_or_else(invalid_source)?;
                    std::fs::create_dir_all(dir).map_err(storage)?;
                    irmind_fs::private_dir(dir).map_err(storage)?;
                    capture.sync()?;
                    irmind_fs::durable_rename(capture.path(), &copy).map_err(storage)?;
                    self.published.push(copy.clone());
                }
                // Validate the final path against the same acquisition
                // digest. This reads the retained snapshot, not the original.
                let relative = copy.strip_prefix(&self.root).map_err(storage)?;
                let verified = (|| {
                    let mut file =
                        irmind_fs::open_regular_no_follow(&self.root, relative).map_err(storage)?;
                    let (hash, size) = ParquetStore::hash_reader(&mut file, cancel)?;
                    Ok::<_, AppError>(
                        irmind_domain::EvidenceHash::from_bytes(hash) == input.manifest.sha256
                            && size == input.manifest.size,
                    )
                })()?;
                if !verified {
                    return Err(super::super::staging::changed_source(
                        &input.manifest.source,
                    )?);
                }
                continue;
            }
            if !existed {
                self.published.push(copy);
            }
            let mut source = ParquetStore::open_source(&self.source_root, &input.manifest.source)?;
            store.copy_source(&case, &mut source, &input.manifest.sha256, cancel)?;
        }
        Ok(())
    }
}
impl Drop for Prepared {
    fn drop(&mut self) {
        if !self.retained {
            for path in &self.published {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}
