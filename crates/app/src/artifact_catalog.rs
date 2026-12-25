mod inventory;
mod mapped;
use crate::{AppError, SignedEntry};
pub use inventory::{SealInventoryBuilder, verify_seal_inventory_snapshot};

pub struct ArtifactCatalog {
    pub all: Vec<irmind_domain::ParquetArtifact>,
    pub active: Vec<irmind_domain::ParquetArtifact>,
    pub record_limits: std::collections::BTreeMap<irmind_domain::EvidenceHash, u64>,
    pub empty_evtx_sources: std::collections::BTreeSet<irmind_domain::EvidenceHash>,
    pub evtx_sources: std::collections::BTreeSet<irmind_domain::EvidenceHash>,
}

pub struct ActiveArtifactCatalog {
    pub artifacts: Vec<irmind_domain::ParquetArtifact>,
    pub record_limits: std::collections::BTreeMap<irmind_domain::EvidenceHash, u64>,
    pub empty_evtx_sources: std::collections::BTreeSet<irmind_domain::EvidenceHash>,
    pub evtx_sources: std::collections::BTreeSet<irmind_domain::EvidenceHash>,
}

pub(crate) struct VerifiedCatalog<'a> {
    pub(crate) artifacts: Vec<&'a irmind_domain::ParquetArtifactV3>,
    active_paths: std::collections::BTreeSet<&'a str>,
    record_limits: std::collections::BTreeMap<irmind_domain::EvidenceHash, u64>,
    pub(crate) empty_evtx_sources: std::collections::BTreeSet<irmind_domain::EvidenceHash>,
    evtx_sources: std::collections::BTreeSet<irmind_domain::EvidenceHash>,
}

#[derive(Default)]
pub struct ArtifactCatalogBuilder {
    pub(crate) windows_common_v2: bool,
    mapped: irmind_domain::MappingLineageV1,
    names: std::collections::BTreeSet<String>,
    artifact_order: Vec<String>,
    input_record_limits: std::collections::BTreeMap<irmind_domain::EvidenceHash, u64>,
    evtx_manifests:
        std::collections::BTreeMap<irmind_domain::EvidenceHash, irmind_domain::SourceManifestV2>,
    evtx_receipts:
        std::collections::BTreeMap<irmind_domain::EvidenceHash, irmind_domain::EvtxIngestSummaryV1>,
    evtx_inactive: std::collections::BTreeMap<
        irmind_domain::EvidenceHash,
        crate::evtx_inactive::InactiveSlotReceipts,
    >,
    evtx_sets:
        std::collections::BTreeMap<irmind_domain::EvidenceHash, irmind_domain::SourceRecordSetV1>,
}
impl ArtifactCatalogBuilder {
    pub fn accept(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        use irmind_domain::{AuditEventKind, EvtxIngestSummaryV1, SourceManifestV2};
        if entry.kind == AuditEventKind::CaseCreated {
            self.windows_common_v2 = crate::case_format::case_root_version(entry)
                .is_ok_and(|version| version == crate::case_format::COMMON_EVENT_V2_CASE_VERSION);
        }
        let invalid = || AppError::InvalidChain(entry.seq);
        if self.mapped.has_pending()
            && !matches!(
                entry.kind,
                AuditEventKind::ParquetArtifactV3
                    | AuditEventKind::MappingRunV1
                    | AuditEventKind::ParquetLayoutV1
            )
        {
            return Err(invalid());
        }
        if entry.kind.is_mapped_custody() {
            return self.accept_mapped(entry);
        }
        if entry.kind == AuditEventKind::EvtxIngestSummaryV1 {
            if entry.evidence.is_some() {
                return Err(invalid());
            }
            if crate::evtx_inactive::EvtxInactiveBatch::is_extension(&entry.payload) {
                let batch =
                    crate::evtx_inactive::EvtxInactiveBatch::decode(&entry.payload, entry.seq)?;
                let manifest =
                    irmind_domain::EvidenceHash::parse(&batch.manifest).map_err(|_| invalid())?;
                if !self.evtx_receipts.contains_key(&manifest) || entry.origin != "system" {
                    return Err(invalid());
                }
                return self
                    .evtx_inactive
                    .entry(manifest)
                    .or_default()
                    .accept(batch, entry.seq);
            }
            let receipt = EvtxIngestSummaryV1::decode(&entry.payload).map_err(|_| invalid())?;
            if self
                .evtx_receipts
                .insert(receipt.manifest.clone(), receipt)
                .is_some()
            {
                return Err(invalid());
            }
            return Ok(());
        }
        if entry.kind == AuditEventKind::SourceManifestV2 {
            if entry.evidence.is_some() {
                return Err(invalid());
            }
            let source = SourceManifestV2::decode(&entry.payload).map_err(|_| invalid())?;
            if !self.names.insert(source.source.source.clone()) {
                return Err(invalid());
            }
            if source.parser_id == "parser-evtx" {
                let id = source.identity().map_err(|_| invalid())?;
                if self.evtx_manifests.insert(id, source.clone()).is_some() {
                    return Err(invalid());
                }
            }
            self.mapped.source(source).map_err(|_| invalid())?;
        }
        Ok(())
    }
    pub fn validate(&self) -> Result<(), AppError> {
        self.verified_catalog().map(|_| ())
    }

    pub fn finish(&self) -> Result<ArtifactCatalog, AppError> {
        use irmind_domain::ParquetArtifact;
        let verified = self.verified_catalog()?;
        let all: Vec<_> = verified
            .artifacts
            .into_iter()
            .cloned()
            .map(ParquetArtifact::V3)
            .collect();
        let active = all
            .iter()
            .filter(|artifact| verified.active_paths.contains(artifact.path()))
            .cloned()
            .collect();
        Ok(ArtifactCatalog {
            all,
            active,
            record_limits: verified.record_limits,
            empty_evtx_sources: verified.empty_evtx_sources,
            evtx_sources: verified.evtx_sources,
        })
    }

    pub(crate) fn verified_catalog(&self) -> Result<VerifiedCatalog<'_>, AppError> {
        let bad = || AppError::InvalidChain(0);
        let (empty_evtx_sources, evtx_sets) = self.verified_evtx_receipts()?;
        let mapped = self.mapped.all().map_err(|_| bad())?;
        let mut by_path = std::collections::BTreeMap::new();
        for artifact in mapped {
            if artifact
                .core()
                .source_hashes
                .iter()
                .any(|hash| empty_evtx_sources.contains(hash))
            {
                return Err(bad());
            }
            if by_path
                .insert(artifact.core().path.as_str(), artifact)
                .is_some()
            {
                return Err(bad());
            }
        }
        let active_mapped = self.mapped.active().map_err(|_| bad())?;
        let mut record_limits = std::collections::BTreeMap::new();
        let mut evtx_sources = std::collections::BTreeSet::new();
        for binding in active_mapped
            .iter()
            .flat_map(|artifact| artifact.bindings())
        {
            let input = binding.input();
            let limit = *self.input_record_limits.get(input.set()).ok_or_else(bad)?;
            if evtx_sets.contains(input.set()) {
                evtx_sources.insert(input.source().clone());
            }
            if record_limits
                .insert(input.source().clone(), limit)
                .is_some_and(|previous| previous != limit)
            {
                return Err(bad());
            }
        }
        let active_paths = active_mapped
            .iter()
            .map(|a| a.core().path.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let mut artifacts = Vec::with_capacity(by_path.len());
        for path in &self.artifact_order {
            artifacts.push(by_path.remove(path.as_str()).ok_or_else(bad)?);
        }
        if !by_path.is_empty() {
            return Err(bad());
        }
        Ok(VerifiedCatalog {
            artifacts,
            active_paths,
            record_limits,
            empty_evtx_sources,
            evtx_sources,
        })
    }

    fn verified_evtx_receipts(
        &self,
    ) -> Result<
        (
            std::collections::BTreeSet<irmind_domain::EvidenceHash>,
            std::collections::BTreeSet<irmind_domain::EvidenceHash>,
        ),
        AppError,
    > {
        let bad = || AppError::InvalidChain(0);
        if self.evtx_manifests.len() != self.evtx_receipts.len() {
            return Err(bad());
        }
        let mut empty_sources = std::collections::BTreeSet::new();
        let mut retained_sets = std::collections::BTreeSet::new();
        for (id, receipt) in &self.evtx_receipts {
            let manifest = self.evtx_manifests.get(id).ok_or_else(bad)?;
            let set = self.evtx_sets.get(id);
            if receipt.retained_records > 0 && set.is_none() {
                return Err(bad());
            }
            receipt
                .validate_manifest(manifest, set)
                .map_err(|_| bad())?;
            if let Some(inactive) = self.evtx_inactive.get(id) {
                inactive.verify(manifest, receipt)?;
            }
            if receipt.retained_records == 0 {
                empty_sources.insert(manifest.source.sha256.clone());
            } else if let Some(set) = set {
                retained_sets.insert(set.identity().map_err(|_| bad())?);
            }
        }
        Ok((empty_sources, retained_sets))
    }
}

pub fn active_artifact_catalog(entries: &[SignedEntry]) -> Result<ActiveArtifactCatalog, AppError> {
    use irmind_domain::ParquetArtifact;
    use std::collections::BTreeMap;
    let mut builder = ArtifactCatalogBuilder::default();
    for entry in entries {
        builder.accept(entry)?;
    }
    let verified = builder.verified_catalog()?;
    let record_limits = verified.record_limits;
    let empty_evtx_sources = verified.empty_evtx_sources;
    let evtx_sources = verified.evtx_sources;
    let mut by_path = builder
        .mapped
        .into_active()
        .map_err(|_| AppError::InvalidChain(0))?
        .into_iter()
        .map(|artifact| (artifact.core().path.clone(), artifact))
        .collect::<BTreeMap<_, _>>();
    let artifacts = builder
        .artifact_order
        .iter()
        .filter_map(|path| by_path.remove(path))
        .map(ParquetArtifact::V3)
        .collect();
    if !by_path.is_empty() {
        return Err(AppError::InvalidChain(0));
    }
    Ok(ActiveArtifactCatalog {
        artifacts,
        record_limits,
        empty_evtx_sources,
        evtx_sources,
    })
}

pub fn artifact_catalog(entries: &[SignedEntry]) -> Result<ArtifactCatalog, AppError> {
    let mut catalog = ArtifactCatalogBuilder::default();
    for entry in entries {
        catalog.accept(entry)?;
    }
    catalog.finish()
}

pub fn seal_inventory(
    entries: &[SignedEntry],
    evidence: &[String],
) -> Result<Vec<String>, AppError> {
    build_seal_inventory(entries, evidence, false)
}

/// Only used after validating the exact supplied catalog and source links.
pub(crate) fn seal_inventory_for_verified_catalog(
    entries: &[SignedEntry],
    evidence: &[String],
) -> Result<Vec<String>, AppError> {
    build_seal_inventory(entries, evidence, true)
}

fn build_seal_inventory(
    entries: &[SignedEntry],
    evidence: &[String],
    catalog_verified: bool,
) -> Result<Vec<String>, AppError> {
    use irmind_domain::AuditEventKind;
    if !entries.iter().any(|entry| {
        matches!(
            entry.kind,
            AuditEventKind::ParquetArtifactV3 | AuditEventKind::EvtxIngestSummaryV1
        )
    }) {
        return Ok(evidence.to_vec());
    }
    let mut catalog = (!catalog_verified).then(ArtifactCatalogBuilder::default);
    let mut inventory = SealInventoryBuilder::default();
    for entry in entries {
        if let Some(catalog) = &mut catalog {
            catalog.accept(entry)?;
        }
        inventory.accept(entry)?;
    }
    if let Some(catalog) = catalog {
        catalog.validate()?;
    }
    for hash in evidence {
        inventory.add_evidence(hash)?;
    }
    let payload = inventory
        .commitment()?
        .encode()
        .map_err(|_| AppError::InvalidChain(0))?;
    Ok(vec![payload])
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
