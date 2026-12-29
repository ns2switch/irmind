use crate::{
    AppError, AuditEventKind, AuditOrigin, CancellationToken, CaseId, Engine, LargeCaseStore,
    StreamingEventParser, sha256,
};

mod direct;
mod manifest;
mod mapped_compaction;
mod source_event;
mod verification;
use irmind_domain::{
    EvidenceHash, ParquetArtifact, ParserSelectionMode, SourceManifestV1, SourceManifestV2,
};
use manifest::select_sources;
pub(crate) use manifest::{ManifestIndexBuilder, read_manifest_index};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub struct LargeCaseUseCases<'a, 'ports> {
    pub engine: &'a Engine<'ports>,
    pub store: &'a dyn LargeCaseStore,
    pub parser: &'a dyn StreamingEventParser,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceCheckMode {
    Full,
    Sample(usize),
}

#[derive(Debug)]
pub struct SourceCheckReport {
    pub total: usize,
    pub checked: usize,
    pub missing_or_changed: Vec<String>,
    pub unchecked: usize,
    pub original_authorization_limited: bool,
    pub native_index: Option<NativeIndexCheck>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeIndexCheck {
    Recalculated,
    SignedHashOnly,
}

pub(crate) struct ManifestIndex {
    pub sources: Vec<SourceManifestV1>,
    pub artifacts: Vec<ParquetArtifact>,
    pub empty_evtx_sources: BTreeSet<EvidenceHash>,
}

#[derive(Clone, Debug)]
pub struct ParserSelection {
    pub parser_id: String,
    pub parser_version: String,
    pub confidence: u8,
    pub mode: ParserSelectionMode,
    pub timestamp_context: Option<String>,
    pub cluster_context: Option<crate::SourceClusterContext>,
    pub format_sample_sha256: [u8; 32],
}

impl LargeCaseUseCases<'_, '_> {
    /// Sign bounded, reproducible Parquet bundles after ingest. Historical
    /// single-source artifacts remain available for full reconstruction.
    pub fn compact_case(&self, id: &CaseId, cancel: &CancellationToken) -> Result<usize, AppError> {
        self.compact_case_with_threshold(id, 16, cancel)
    }

    /// Explicit maintenance only: direct files are compacted above this count
    /// per compatible partition/schema; initial ingestion never calls it.
    pub fn compact_case_with_threshold(
        &self,
        id: &CaseId,
        small_file_threshold: usize,
        cancel: &CancellationToken,
    ) -> Result<usize, AppError> {
        self.compact_case_impl(id, small_file_threshold, None, cancel)
    }

    /// Compact only after authenticating the case and every recorded original.
    pub fn reindex_local_case(
        &self,
        id: &CaseId,
        source_root: &Path,
        cancel: &CancellationToken,
    ) -> Result<usize, AppError> {
        self.compact_case_impl(id, 2, Some(source_root), cancel)
    }

    fn compact_case_impl(
        &self,
        id: &CaseId,
        small_file_threshold: usize,
        source_root: Option<&Path>,
        cancel: &CancellationToken,
    ) -> Result<usize, AppError> {
        if !(2..=4096).contains(&small_file_threshold) {
            return Err(AppError::Policy(
                "invalid small-file maintenance threshold".into(),
            ));
        }
        self.engine.require_attended_analyst("compact Parquet")?;
        let _case_lock = self.engine.repo.lock_case(id)?;
        if self.engine.repo.get_case(id)?.sealed {
            return Err(AppError::Sealed);
        }
        if source_root.is_some() {
            self.engine.verify_unlocked_cancelable(id, cancel)?;
        } else {
            self.engine.verify_ingest_checkpoint(id, cancel)?;
        }
        let entries = self.engine.audit_log.entries(id)?;
        if let Some(root) = source_root {
            let manifest = read_manifest_index(&entries)?;
            for source in &manifest.sources {
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                if source.copied {
                    self.store.verify_copied_source(id, source, cancel)?;
                } else {
                    self.store.verify_local_source(root, source, cancel)?;
                }
            }
            // The compact writer verifies parents as it reads them. Verify
            // inactive and otherwise ineligible signed files as well.
            for artifact in &manifest.artifacts {
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                self.store.verify_artifact(id, artifact, cancel)?;
            }
        }
        let index = crate::artifact_catalog(&entries)?.active;
        let known = index
            .into_iter()
            .map(|a| (a.path().to_owned(), a))
            .collect();
        let compacted = self.compact_mapped(id, &known, small_file_threshold, cancel)?;
        self.engine.verify_ingest_checkpoint(id, cancel)?;
        Ok(compacted)
    }

    pub fn ingest_local(
        &self,
        id: &CaseId,
        source_root: &Path,
        relative_path: &str,
        copy_original: bool,
        cancel: &CancellationToken,
    ) -> Result<EvidenceHash, AppError> {
        let mut ingested = self.ingest_local_batch(
            id,
            source_root,
            &[relative_path.to_owned()],
            copy_original,
            cancel,
        )?;
        ingested
            .pop()
            .map(|(_, hash)| hash)
            .ok_or_else(invalid_manifest)
    }

    /// Prepare at most four independent files at a time, then sign their
    /// manifests in sorted order. This bounds memory and makes the audit chain
    /// deterministic even when hashing and parsing finish out of order.
    pub fn ingest_local_batch(
        &self,
        id: &CaseId,
        source_root: &Path,
        relative_paths: &[String],
        copy_original: bool,
        cancel: &CancellationToken,
    ) -> Result<Vec<(String, EvidenceHash)>, AppError> {
        self.ingest_local_batch_selected(
            id,
            source_root,
            relative_paths,
            copy_original,
            &BTreeMap::new(),
            cancel,
        )
    }

    pub fn ingest_local_batch_selected(
        &self,
        id: &CaseId,
        source_root: &Path,
        relative_paths: &[String],
        copy_original: bool,
        selections: &BTreeMap<String, ParserSelection>,
        cancel: &CancellationToken,
    ) -> Result<Vec<(String, EvidenceHash)>, AppError> {
        self.ingest_local_batch_selected_with_progress(
            id,
            source_root,
            relative_paths,
            copy_original,
            selections,
            cancel,
            &mut |_, _, _| {},
        )
    }

    /// Reports each new file after the entire group and its custody are durable.
    #[allow(
        clippy::too_many_arguments,
        reason = "Preserve the selected-source entry point and add a commit callback."
    )]
    pub fn ingest_local_batch_selected_with_progress(
        &self,
        id: &CaseId,
        source_root: &Path,
        relative_paths: &[String],
        copy_original: bool,
        selections: &BTreeMap<String, ParserSelection>,
        cancel: &CancellationToken,
        progress: &mut dyn FnMut(&str, &EvidenceHash, u64),
    ) -> Result<Vec<(String, EvidenceHash)>, AppError> {
        self.engine.require_attended_analyst("ingest source")?;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let _case_lock = self.engine.repo.lock_case(id)?;
        if self.engine.repo.get_case(id)?.sealed {
            return Err(AppError::Sealed);
        }
        self.engine.verify_ingest_checkpoint(id, cancel)?;
        let mut ordered = relative_paths.to_vec();
        ordered.sort();
        if ordered.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(AppError::Policy("duplicate source path in batch".into()));
        }
        let index = read_manifest_index(&self.engine.audit_log.entries(id)?)?;
        let mut empty_evtx_sources = index.empty_evtx_sources;
        let mut known_artifacts: BTreeMap<String, ParquetArtifact> = index
            .artifacts
            .into_iter()
            .map(|artifact| (artifact.path().to_owned(), artifact))
            .collect::<BTreeMap<_, _>>();
        let known_indexed_hashes = known_artifacts
            .values()
            .flat_map(|artifact| artifact.source_hashes().iter().cloned())
            .collect();
        let known_sources = index
            .sources
            .into_iter()
            .map(|source| (source.source.clone(), source))
            .collect::<BTreeMap<_, _>>();
        let ingested = self
            .try_direct(&mut direct::Request {
                id,
                source_root,
                ordered: &ordered,
                copy_original,
                selections,
                known_artifacts: &mut known_artifacts,
                known_indexed_hashes,
                empty_evtx_sources: &mut empty_evtx_sources,
                known_sources: &known_sources,
                cancel,
                progress,
            })?
            .ok_or(AppError::Fixed(
                crate::FixedAppError::PolicyMappedSourceDecoderUnavailable,
            ))?;
        if let Some(reader) = &self.engine.source_evidence_reader {
            let hashes = ingested
                .iter()
                .map(|(_, hash)| hash.clone())
                .collect::<Vec<_>>();
            match reader.authorize_local_root(id, source_root, &hashes) {
                Ok(()) => {}
                Err(error) if original_authorization_limited(&error) => {
                    tracing::warn!(target: "irmind::operations", sources = hashes.len(), "Evidence committed; original-record authorization reached its session capacity. Indexed records remain available.");
                }
                Err(error) => {
                    return Err(AppError::Storage(format!(
                        "Evidence ingestion committed, but original-record access is unavailable: {error}. Use indexed queries or explicitly select originals with /verify <source-root>"
                    )));
                }
            }
        }
        Ok(ingested)
    }
}

fn invalid_manifest() -> AppError {
    AppError::Policy("invalid signed source or Parquet manifest".into())
}

fn original_authorization_limited(error: &AppError) -> bool {
    matches!(
        error,
        AppError::Fixed(crate::FixedAppError::AdapterPolicy(
            crate::AdapterPolicyError::OriginalSourceAuthorizationCapacity
        ))
    )
}
