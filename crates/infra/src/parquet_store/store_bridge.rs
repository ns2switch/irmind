use super::{
    AppError, CancellationToken, CaseId, LargeCaseStore, ParquetArtifact, Path, SourceManifestV1,
    StreamingEventParser,
};

impl crate::LocalStore {
    fn mapped_ingestion_store(
        &self,
        request: &irmind_app::MappedIngestRequest<'_>,
    ) -> Result<std::borrow::Cow<'_, super::ParquetStore>, AppError> {
        use irmind_app::case_format::{
            case_root_version, permits_common_event_v2, permits_native_keys, permits_packet_totals,
        };
        use std::{borrow::Cow, sync::Arc};

        let Some(catalog) = self.parquet.mapping_catalog.as_ref() else {
            return Ok(Cow::Borrowed(&self.parquet));
        };
        let Some(first) = request.relative_paths.first() else {
            return Ok(Cow::Borrowed(&self.parquet));
        };
        let version = case_root_version(&self.checked_case_root(request.case_id)?)?;
        let native_index = permits_native_keys(version);
        let windows_v2 = request.parser.identity_for_source(first)?.name == "parser-evtx"
            && permits_common_event_v2(version);
        if !native_index && !windows_v2 {
            return Ok(Cow::Borrowed(&self.parquet));
        }
        let mut store = self.parquet.clone();
        store.native_index = native_index;
        store.packet_totals = permits_packet_totals(version);
        if windows_v2 {
            store.mapping_catalog = Some(Arc::new(catalog.for_common_event_v2_case()));
        }
        Ok(Cow::Owned(store))
    }
}

impl LargeCaseStore for crate::LocalStore {
    fn commit_report_proofs(
        &self,
        case: &CaseId,
        proofs: &[(irmind_app::v10_proofs::V10ProofDescriptor, &[u8])],
        entry: &irmind_app::SignedEntry,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        use irmind_app::AuditLog as _;
        if entry.case_id != case.as_str() {
            return Err(AppError::InvalidChain(entry.seq));
        }
        irmind_app::report_publication(entry)?;
        self.prepare_v10_case_objects(
            case,
            irmind_app::v10_proofs::V10ProofFamily::Report,
            proofs,
            cancel,
        )?
        .append_with(cancel, || self.append(entry))
    }

    fn read_report_proof(
        &self,
        case: &CaseId,
        kind: u8,
        digest: [u8; 32],
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        self.read_addressed_report_proof(case, kind, digest, cancel)
    }

    fn read_sigma_proof(
        &self,
        case: &CaseId,
        kind: u8,
        digest: [u8; 32],
        cancel: &CancellationToken,
    ) -> Result<irmind_app::v10_proofs::SigmaProofRead, AppError> {
        self.read_addressed_v10_proof(
            case,
            irmind_app::v10_proofs::V10ProofFamily::Sigma,
            kind,
            digest,
            cancel,
        )
        .and_then(|body| crate::sigma_pack::sigma_proof_read(kind, body))
    }

    fn verify_sigma_executions(
        &self,
        case: &CaseId,
        entries: &[irmind_app::SignedEntry],
        analyst_key: &[u8],
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        self.verify_local_sigma(case, entries, analyst_key, cancel)
    }

    fn verify_report_row(
        &self,
        case: &CaseId,
        artifact: &ParquetArtifact,
        row: irmind_app::v10_proofs::V10RowReference,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let root = self.parquet.owned_case_path(case);
        let mut file = irmind_fs::open_regular_no_follow(&root, Path::new(artifact.path()))
            .map_err(super::storage)?;
        if file.metadata().map_err(super::storage)?.len() != artifact.size() {
            return Err(AppError::InvalidChain(row.artifact.entry.sequence));
        }
        crate::verify_v10_artifact_rows(&mut file, 0, artifact, &[row], cancel)
    }

    fn prepare_source_query_capture(
        &self,
        request: &irmind_app::MappedIngestRequest<'_>,
        capture: &irmind_app::source_queries::SourceQueryResultV1,
        cancel: &CancellationToken,
    ) -> Result<Box<dyn irmind_app::PreparedMappedIngest>, AppError> {
        self.mapped_ingestion_store(request)?
            .prepare_source_query_capture(request, capture, cancel)
    }

    fn open_source_query_capture(
        &self,
        case: &CaseId,
        hash: &irmind_domain::EvidenceHash,
        bytes: u64,
        cancel: &CancellationToken,
    ) -> Result<Box<dyn std::io::Read + Send>, AppError> {
        self.parquet
            .open_source_query_capture(case, hash, bytes, cancel)
    }

    fn prepare_mapped_ingest(
        &self,
        request: irmind_app::MappedIngestRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<Option<Box<dyn irmind_app::PreparedMappedIngest>>, AppError> {
        self.mapped_ingestion_store(&request)?
            .prepare_mapped_ingest(request, cancel)
    }

    fn prepare_mapped_window(
        &self,
        request: irmind_app::MappedIngestRequest<'_>,
        cancel: &CancellationToken,
    ) -> Result<irmind_app::mapped_ingest::PreparedMappedWindow, AppError> {
        self.mapped_ingestion_store(&request)?
            .prepare_mapped_window(request, cancel)
    }

    fn create_object_spool(
        &self,
        case_id: &CaseId,
        expected_bytes: u64,
    ) -> Result<tempfile::NamedTempFile, AppError> {
        self.parquet.create_object_spool(case_id, expected_bytes)
    }

    fn clean_orphan_spools(&self, case_id: &CaseId) -> Result<usize, AppError> {
        use irmind_app::{AuditLog as _, Repository as _};
        use irmind_domain::{AuditEventKind, EvidenceHash};

        if !self.parquet.may_need_case_cleanup(case_id)? {
            return Ok(0);
        }

        // The engine has verified the complete chain with trusted keys while
        // holding the case lock. Check the storage inventory before deleting.
        self.signed_parquet_artifacts(case_id)?;
        let entries = self.entries(case_id)?;
        if self.get_case(case_id)?.sealed
            || entries
                .iter()
                .any(|entry| entry.kind == AuditEventKind::CaseSealed)
        {
            return Ok(0);
        }
        let mut retained = std::collections::BTreeSet::new();
        for entry in &entries {
            if entry.kind == AuditEventKind::SourceQueryResultV1 {
                let result = irmind_app::source_queries::SourceQueryResultV1::decode(
                    entry.payload.as_bytes(),
                )
                .map_err(|_| AppError::InvalidChain(entry.seq))?;
                let hash = EvidenceHash::parse(result.capture_identity().0)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                if result.case_id() != case_id.as_str() || !retained.insert(hash) {
                    return Err(AppError::InvalidChain(entry.seq));
                }
            }
        }
        let spools = self.parquet.clean_orphan_spools(case_id)?;
        let captures = self
            .parquet
            .clean_orphan_query_captures(case_id, &retained)?;
        Ok(spools + captures)
    }

    fn compact_artifacts(
        &self,
        case_id: &CaseId,
        sources: &[ParquetArtifact],
        cancel: &CancellationToken,
    ) -> Result<ParquetArtifact, AppError> {
        self.parquet.compact_artifacts(case_id, sources, cancel)
    }

    fn verify_local_source(
        &self,
        source_root: &Path,
        manifest: &SourceManifestV1,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        self.parquet
            .verify_local_source(source_root, manifest, cancel)
    }

    fn verify_copied_source(
        &self,
        case_id: &CaseId,
        manifest: &SourceManifestV1,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        use irmind_app::AuditLog as _;
        use irmind_app::source_queries::{SourceQueryResultV1, verify_query_capture};
        use irmind_domain::AuditEventKind;
        if manifest.copied && manifest.source == format!("queries/{}.sqc", manifest.sha256.as_str())
        {
            let entries = self.entries(case_id)?;
            self.signed_parquet_artifacts(case_id)?;
            for entry in entries
                .iter()
                .filter(|entry| entry.kind == AuditEventKind::SourceQueryResultV1)
            {
                let result = SourceQueryResultV1::decode(entry.payload.as_bytes())?;
                if result.capture_identity().0 == manifest.sha256.as_str() {
                    let capture = self.open_source_query_capture(
                        case_id,
                        &manifest.sha256,
                        manifest.size,
                        cancel,
                    )?;
                    return Ok(result.verify_capture(&verify_query_capture(capture, cancel)?)?);
                }
            }
        }
        self.parquet.verify_copied_source(case_id, manifest, cancel)
    }

    fn verify_artifact(
        &self,
        case_id: &CaseId,
        artifact: &ParquetArtifact,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        self.parquet.verify_artifact(case_id, artifact, cancel)
    }

    fn rebuild_compare(
        &self,
        case_id: &CaseId,
        source_root: &Path,
        _sources: &[SourceManifestV1],
        _artifacts: &[ParquetArtifact],
        (_, guard): (&dyn StreamingEventParser, &dyn irmind_app::ContentGuard),
        cancel: &CancellationToken,
    ) -> Result<usize, AppError> {
        use irmind_app::AuditLog as _;
        self.parquet.rebuild_mapped_history(
            case_id,
            source_root,
            &self.entries(case_id)?,
            guard,
            cancel,
        )
    }
}
