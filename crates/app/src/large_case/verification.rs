use super::{
    AppError, CancellationToken, CaseId, LargeCaseUseCases, NativeIndexCheck, Path,
    SourceCheckMode, SourceCheckReport, read_manifest_index, select_sources,
};

impl LargeCaseUseCases<'_, '_> {
    pub fn verify_sources(
        &self,
        id: &CaseId,
        source_root: &Path,
        mode: SourceCheckMode,
        cancel: &CancellationToken,
    ) -> Result<SourceCheckReport, AppError> {
        let _case_lock = self.engine.repo.lock_case(id)?;
        self.engine.verify_unlocked_cancelable(id, cancel)?;
        self.verify_sources_unlocked(id, source_root, mode, cancel)
    }

    /// Keep original checks, custody verification and notices in one critical section.
    pub fn verify_sources_with_notices(
        &self,
        id: &CaseId,
        source_root: &Path,
        mode: SourceCheckMode,
        cancel: &CancellationToken,
    ) -> Result<(SourceCheckReport, crate::VerifiedCaseNotices), AppError> {
        let _case_lock = self.engine.repo.lock_case(id)?;
        let notices = self
            .engine
            .verify_with_mapping_and_query_notices_unlocked(id, cancel)?;
        let report = self.verify_sources_unlocked(id, source_root, mode, cancel)?;
        Ok((report, notices))
    }

    fn verify_sources_unlocked(
        &self,
        id: &CaseId,
        source_root: &Path,
        mode: SourceCheckMode,
        cancel: &CancellationToken,
    ) -> Result<SourceCheckReport, AppError> {
        let entries = self.engine.audit_log.entries(id)?;
        let needs_key_verification = match entries.first() {
            Some(root) => crate::case_format::permits_native_keys(
                crate::case_format::case_root_version(root)?,
            ),
            None => false,
        };
        let index = read_manifest_index(&entries)?;
        let total = index.sources.len();
        let sources_for_rebuild = if needs_key_verification && mode == SourceCheckMode::Full {
            index.sources.clone()
        } else {
            Vec::new()
        };
        let selected = select_sources(index.sources, mode)?;
        let checked = selected.len();
        let mut missing_or_changed = Vec::new();
        let mut authorized = Vec::new();
        for source in selected {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let verified = if source.copied {
                self.store.verify_copied_source(id, &source, cancel)
            } else {
                self.store.verify_local_source(source_root, &source, cancel)
            };
            if matches!(verified, Err(AppError::Cancelled)) {
                return Err(AppError::Cancelled);
            }
            if verified.is_ok() && !source.copied && !source.source.contains("://") {
                authorized.push(source.sha256.clone());
            }
            if verified.is_err() {
                missing_or_changed.push(source.sha256.as_str().to_owned());
            }
        }
        let native_index = if needs_key_verification
            && mode == SourceCheckMode::Full
            && missing_or_changed.is_empty()
            && !index.artifacts.is_empty()
        {
            Some(self.verify_native_index(
                id,
                source_root,
                &sources_for_rebuild,
                &index.artifacts,
                cancel,
            )?)
        } else {
            None
        };
        let mut original_authorization_limited = false;
        if !authorized.is_empty()
            && let Some(reader) = &self.engine.source_evidence_reader
        {
            match reader.authorize_local_root(id, source_root, &authorized) {
                Ok(()) => {}
                Err(error) if super::original_authorization_limited(&error) => {
                    original_authorization_limited = true;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(SourceCheckReport {
            total,
            checked,
            missing_or_changed,
            unchecked: total - checked,
            original_authorization_limited,
            native_index,
        })
    }

    fn verify_native_index(
        &self,
        id: &CaseId,
        source_root: &Path,
        sources: &[irmind_domain::SourceManifestV1],
        artifacts: &[irmind_domain::ParquetArtifact],
        cancel: &CancellationToken,
    ) -> Result<NativeIndexCheck, AppError> {
        let scoped = self.engine.guard.case_evidence_guard(id);
        let guard = scoped.as_deref().unwrap_or(self.engine.guard.as_ref());
        match self.store.rebuild_compare(
            id,
            source_root,
            sources,
            artifacts,
            (self.parser, guard),
            cancel,
        ) {
            Ok(_) => Ok(NativeIndexCheck::Recalculated),
            Err(AppError::ReconstructionUnavailable) => {
                for artifact in artifacts {
                    self.store.verify_artifact(id, artifact, cancel)?;
                }
                Ok(NativeIndexCheck::SignedHashOnly)
            }
            Err(error) => Err(error),
        }
    }

    pub fn verify_parquet(
        &self,
        id: &CaseId,
        cancel: &CancellationToken,
    ) -> Result<usize, AppError> {
        let _case_lock = self.engine.repo.lock_case(id)?;
        self.engine.verify_unlocked_cancelable(id, cancel)?;
        let entries = self.engine.audit_log.entries(id)?;
        let index = read_manifest_index(&entries)?;

        for artifact in &index.artifacts {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            self.store.verify_artifact(id, artifact, cancel)?;
        }
        Ok(index.artifacts.len())
    }

    pub fn verify_parquet_rebuild(
        &self,
        id: &CaseId,
        source_root: &Path,
        cancel: &CancellationToken,
    ) -> Result<usize, AppError> {
        let _case_lock = self.engine.repo.lock_case(id)?;
        self.engine.verify_unlocked_cancelable(id, cancel)?;
        let entries = self.engine.audit_log.entries(id)?;
        let index = read_manifest_index(&entries)?;

        if index.sources.is_empty() {
            return Ok(0);
        }
        let scoped = self.engine.guard.case_evidence_guard(id);
        let guard = scoped.as_deref().unwrap_or(self.engine.guard.as_ref());
        let rebuilt = self.store.rebuild_compare(
            id,
            source_root,
            &index.sources,
            &index.artifacts,
            (self.parser, guard),
            cancel,
        );
        if matches!(rebuilt, Err(AppError::ReconstructionUnavailable)) {
            // Complete the integrity checks that remain possible. A missing
            // implementation must not mask changed originals or signed artifacts.
            for artifact in &index.artifacts {
                self.store.verify_artifact(id, artifact, cancel)?;
            }
            for source in &index.sources {
                if source.copied {
                    self.store.verify_copied_source(id, source, cancel)?;
                } else {
                    self.store
                        .verify_local_source(source_root, source, cancel)?;
                }
            }
        }
        rebuilt
    }
}
