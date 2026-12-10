use super::{
    AppError, CancellationToken, ParquetStore, PreparedMappedGroup, PreparedMappedIngest,
    invalid_source,
};
use crate::parquet_store::{Path, PathBuf, StagedArtifact, storage};
use irmind_app::source_mapping::{MappedArtifactProjection, MappingCatalog};
use std::collections::BTreeSet;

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
type SourceSnapshots = Vec<(String, irmind_fs::SourceFileSnapshot)>;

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
            profile,
        }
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
        // A byte-identical replacement after preparation must still leave a
        // gzip source pending. Open beneath the same root after the durability
        // barriers and before allowing the signed transaction to proceed.
        for (path, expected) in &self.gzip_snapshots {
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
            let mut source = ParquetStore::open_source(&self.source_root, &input.manifest.source)?;
            let copy = self
                .root
                .join("originals")
                .join(input.manifest.sha256.as_str());
            let existed = copy.try_exists().map_err(storage)?;
            if !existed {
                self.published.push(copy);
            }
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
