use super::{
    AppError, AuditEventKind, AuditOrigin, EvidenceHash, LargeCaseUseCases, ParquetArtifact,
    RejectedSource, invalid_manifest, rejection_events,
};
use crate::PreparedMappedGroup;
use crate::PreparedMappedIngest;
use irmind_domain::{EvtxIngestSummaryV1, MappingProfileRecordV1, SourceManifestV2};
pub(super) struct CommitContext<'a> {
    pub(super) id: &'a crate::CaseId,
    pub(super) selections: &'a std::collections::BTreeMap<String, crate::ParserSelection>,
    pub(super) known_artifacts: &'a std::collections::BTreeMap<String, ParquetArtifact>,
    pub(super) staged_artifacts: &'a [ParquetArtifact],
    pub(super) empty_evtx_sources: &'a std::collections::BTreeSet<EvidenceHash>,
    pub(super) cancel: &'a crate::CancellationToken,
}

type DirectEvents = (
    Vec<SourceManifestV2>,
    Vec<(AuditOrigin, AuditEventKind, String)>,
    Vec<ParquetArtifact>,
);
pub(super) type Accepted = (String, EvidenceHash, u64, Vec<(String, ParquetArtifact)>);
impl LargeCaseUseCases<'_, '_> {
    pub(super) fn commit_direct(
        &self,
        request: &CommitContext<'_>,
        paths: &[String],
        prepared: &mut dyn PreparedMappedIngest,
        rejected: &[RejectedSource],
    ) -> Result<Vec<Accepted>, AppError> {
        let (sources, events, outputs) =
            self.direct_events(request, paths, prepared.metadata(), rejected)?;
        publish_mapped_files(self.store, request.id, prepared, &outputs, request.cancel)?;
        if request.cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let commit = self.engine.audit_batch(request.id, &events);
        if matches!(commit, Ok(()) | Err(AppError::CaseHeadCommitPending)) {
            prepared.retain_committed();
        }
        commit?;
        Ok(accepted_sources(sources, outputs))
    }
    pub(super) fn direct_events(
        &self,
        request: &CommitContext<'_>,
        paths: &[String],
        metadata: &PreparedMappedGroup,
        rejected: &[RejectedSource],
    ) -> Result<DirectEvents, AppError> {
        if !metadata
            .sources
            .iter()
            .map(|s| &s.manifest.source)
            .eq(paths.iter())
        {
            return Err(invalid_manifest());
        }

        reject_conflicting_source_hashes(request, metadata)?;
        let mut sources = Vec::new();
        let mut events = rejection_events(rejected)?;
        let mut receipts = Vec::new();
        for source in &metadata.sources {
            if request
                .selections
                .get(&source.manifest.source)
                .is_some_and(|selection| {
                    selection.timestamp_context.as_deref() != self.parser.timestamp_context()
                        || selection.cluster_context.as_ref() != self.parser.cluster_context()
                })
            {
                return Err(invalid_manifest());
            }
            let (kind, payload) =
                self.source_event(source, request.selections.get(&source.manifest.source))?;
            let manifest = SourceManifestV2::decode(&payload).map_err(|_| invalid_manifest())?;
            if let Some(summary) = &source.report.evtx {
                let receipt = EvtxIngestSummaryV1::from_manifest(
                    &manifest,
                    summary.counts,
                    source.report.accepted as u64,
                )
                .map_err(|_| invalid_manifest())?;
                receipts.push((receipt, &summary.inactive[..]));
            }
            sources.push(manifest);
            events.push((AuditOrigin::System, kind, payload));
        }
        for (receipt, inactive) in &receipts {
            events.push((
                AuditOrigin::System,
                AuditEventKind::EvtxIngestSummaryV1,
                receipt.encode().map_err(|_| invalid_manifest())?,
            ));
            for payload in
                crate::evtx_inactive::EvtxInactiveBatch::encode(&receipt.manifest, inactive)?
            {
                events.push((
                    AuditOrigin::System,
                    AuditEventKind::EvtxIngestSummaryV1,
                    payload,
                ));
            }
        }
        let nonempty = metadata
            .sources
            .iter()
            .zip(&sources)
            .filter(|(source, _)| source.report.accepted != 0)
            .map(|(source, manifest)| (source.clone(), manifest.clone()))
            .collect::<Vec<_>>();
        if nonempty.is_empty() {
            if !metadata.projections.is_empty() || receipts.len() != sources.len() {
                return Err(invalid_manifest());
            }
            return Ok((sources, events, Vec::new()));
        }
        let mapped = PreparedMappedGroup {
            sources: nonempty.iter().map(|(source, _)| source.clone()).collect(),
            snapshots: metadata.snapshots.clone(),
            projections: metadata.projections.clone(),
        };
        let mapped_manifests = nonempty
            .iter()
            .map(|(_, manifest)| manifest.clone())
            .collect::<Vec<_>>();
        let bound = mapped.bind(&mapped_manifests)?;
        let outputs = self.bound_events(request, &sources, &receipts, bound, &mut events)?;
        Ok((sources, events, outputs))
    }

    fn bound_events(
        &self,
        request: &CommitContext<'_>,
        sources: &[SourceManifestV2],
        receipts: &[(
            EvtxIngestSummaryV1,
            &[crate::evtx_inactive::EvtxInactiveRange],
        )],
        bound: crate::mapped_ingest::BoundMappedGroup,
        events: &mut Vec<(AuditOrigin, AuditEventKind, String)>,
    ) -> Result<Vec<ParquetArtifact>, AppError> {
        for (receipt, _) in receipts {
            let mut manifest = None;
            for source in sources {
                if source.identity().map_err(|_| invalid_manifest())? == receipt.manifest {
                    manifest = Some(source);
                    break;
                }
            }
            let manifest = manifest.ok_or_else(invalid_manifest)?;
            let row_set = bound
                .inputs
                .iter()
                .find(|input| input.manifest_identity() == &receipt.manifest);
            if receipt.retained_records > 0 && row_set.is_none() {
                return Err(invalid_manifest());
            }
            receipt
                .validate_manifest(manifest, row_set)
                .map_err(|_| invalid_manifest())?;
        }
        for input in &bound.inputs {
            events.push((
                AuditOrigin::System,
                AuditEventKind::SourceRecordSetV1,
                input.encode().map_err(|_| invalid_manifest())?,
            ));
        }
        let catalog = bound.profile.catalog_identity();
        if !request.known_artifacts.values().chain(request.staged_artifacts).any(|a| matches!(a, ParquetArtifact::V3(v) if v.bindings().iter().any(|b| b.catalog() == &catalog))) {
            for snapshot in &bound.snapshots { events.push((AuditOrigin::System, AuditEventKind::MappingProfileV1,
                MappingProfileRecordV1::Snapshot(snapshot.clone()).encode().map_err(|_| invalid_manifest())?)); }
        }
        events.push((
            AuditOrigin::System,
            AuditEventKind::MappingProfileV1,
            MappingProfileRecordV1::Profile(bound.profile)
                .encode()
                .map_err(|_| invalid_manifest())?,
        ));
        self.engine.verify_mapping_events(
            events
                .iter()
                .map(|(_, kind, payload)| (*kind, payload.as_str())),
        )?;
        let mut outputs = Vec::new();
        for artifact in bound.artifacts {
            let artifact = ParquetArtifact::V3(artifact);
            if request.known_artifacts.contains_key(artifact.path())
                || request
                    .staged_artifacts
                    .iter()
                    .any(|staged| staged.path() == artifact.path())
            {
                return Err(invalid_manifest());
            }
            events.push((
                AuditOrigin::System,
                artifact.audit_kind(),
                artifact.encode().map_err(|_| invalid_manifest())?,
            ));
            outputs.push(artifact);
        }
        events.push((
            AuditOrigin::System,
            AuditEventKind::MappingRunV1,
            bound.receipt.encode().map_err(|_| invalid_manifest())?,
        ));
        Ok(outputs)
    }
}

pub(super) fn accepted_sources(
    sources: Vec<SourceManifestV2>,
    outputs: Vec<ParquetArtifact>,
) -> Vec<Accepted> {
    let mut artifacts = outputs
        .into_iter()
        .map(|artifact| (artifact.path().to_owned(), artifact))
        .collect::<Vec<_>>();
    sources
        .into_iter()
        .map(|source| {
            (
                source.source.source,
                source.source.sha256,
                source.source.size,
                std::mem::take(&mut artifacts),
            )
        })
        .collect()
}

/// Duplicate empty logs have independent path receipts. A hash that already
/// identifies indexed records cannot also identify a zero-record manifest.
fn reject_conflicting_source_hashes(
    request: &CommitContext<'_>,
    metadata: &PreparedMappedGroup,
) -> Result<(), AppError> {
    let mut group = std::collections::BTreeMap::new();
    for source in &metadata.sources {
        let hash = &source.manifest.sha256;
        let empty = source.report.accepted == 0;
        if group
            .insert(hash, empty)
            .is_some_and(|earlier| !earlier || !empty)
            || (empty
                && request
                    .known_artifacts
                    .values()
                    .chain(request.staged_artifacts)
                    .any(|artifact| artifact.source_hashes().contains(hash)))
            || (!empty && request.empty_evtx_sources.contains(hash))
        {
            return Err(crate::FixedAppError::PolicyMappedSourceAlreadyIndexed.into());
        }
    }
    Ok(())
}

pub(super) fn publish_mapped_files(
    store: &dyn crate::LargeCaseStore,
    case: &crate::CaseId,
    prepared: &mut dyn PreparedMappedIngest,
    outputs: &[ParquetArtifact],
    cancel: &crate::CancellationToken,
) -> Result<(), AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    prepared.publish(cancel)?;
    for output in outputs {
        store.verify_artifact(case, output, cancel)?;
    }
    Ok(())
}
