mod inventory;
mod mapped;
use crate::{AppError, SignedEntry};
pub use inventory::{SealInventoryBuilder, verify_seal_inventory_snapshot};

pub struct ArtifactCatalog<T = irmind_domain::ParquetArtifact> {
    pub all: Vec<irmind_domain::ParquetArtifact>,
    pub active: Vec<T>,
    pub record_limits: std::collections::BTreeMap<irmind_domain::EvidenceHash, u64>,
    pub empty_evtx_sources: std::collections::BTreeSet<irmind_domain::EvidenceHash>,
    pub evtx_sources: std::collections::BTreeSet<irmind_domain::EvidenceHash>,
}

/// Authenticated physical metadata retained by the text-index prototype.
pub struct SearchArtifact {
    pub physical: irmind_domain::V3PhysicalManifest,
    pub identity: irmind_domain::EvidenceHash,
    pub rows: u64,
}

#[derive(Default)]
pub struct ArtifactCatalogBuilder {
    mapped: irmind_domain::MappingLineageV1,
    names: std::collections::BTreeSet<String>,
    artifact_order: Vec<String>,
    input_record_limits: std::collections::BTreeMap<irmind_domain::EvidenceHash, u64>,
    evtx_manifests:
        std::collections::BTreeMap<irmind_domain::EvidenceHash, irmind_domain::SourceManifestV2>,
    evtx_receipts:
        std::collections::BTreeMap<irmind_domain::EvidenceHash, irmind_domain::EvtxIngestSummaryV1>,
    evtx_sets:
        std::collections::BTreeMap<irmind_domain::EvidenceHash, irmind_domain::SourceRecordSetV1>,
}
impl ArtifactCatalogBuilder {
    pub fn accept(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        use irmind_domain::{AuditEventKind, EvtxIngestSummaryV1, SourceManifestV2};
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
        self.finish().map(|_| ())
    }
    pub fn finish(&self) -> Result<ArtifactCatalog, AppError> {
        self.finish_catalog(true, |artifact| {
            Ok(Some(irmind_domain::ParquetArtifact::V3(artifact.clone())))
        })
    }

    /// Retain the active CommonEvent artifacts for the search prototype.
    /// Validation and record counts still cover the complete signed catalog.
    pub fn finish_search_projection(&self) -> Result<ArtifactCatalog<SearchArtifact>, AppError> {
        self.finish_catalog(false, |artifact| {
            if artifact.core().schema != irmind_domain::ArtifactSchemaV2::CommonEvents {
                return Ok(None);
            }
            Ok(Some(SearchArtifact {
                physical: artifact.core().clone(),
                identity: artifact.identity().map_err(|_| AppError::InvalidChain(0))?,
                rows: artifact.pipeline().rows(),
            }))
        })
    }

    fn finish_catalog<T>(
        &self,
        retain_inventory: bool,
        project: impl Fn(&irmind_domain::ParquetArtifactV3) -> Result<Option<T>, AppError>,
    ) -> Result<ArtifactCatalog<T>, AppError> {
        use irmind_domain::ParquetArtifact;
        let bad = || AppError::InvalidChain(0);
        let (empty_evtx_sources, evtx_sets) = self.verified_evtx_receipts()?;
        let mut by_path = std::collections::BTreeMap::new();
        for artifact in self.mapped.all().map_err(|_| bad())? {
            if artifact
                .core()
                .source_hashes
                .iter()
                .any(|hash| empty_evtx_sources.contains(hash))
                || by_path
                    .insert(artifact.core().path.as_str(), artifact)
                    .is_some()
            {
                return Err(bad());
            }
        }
        let active_mapped = self.mapped.active().map_err(|_| bad())?;
        let (record_limits, evtx_sources) =
            active_record_limits(&active_mapped, &self.input_record_limits, &evtx_sets)?;
        let active_paths = active_mapped
            .into_iter()
            .map(|a| a.core().path.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        let mut all = Vec::new();
        let mut active = Vec::new();
        for path in &self.artifact_order {
            let artifact = by_path.remove(path.as_str()).ok_or_else(bad)?;
            if active_paths.contains(path.as_str())
                && let Some(view) = project(artifact)?
            {
                active.push(view);
            }
            if retain_inventory {
                all.push(ParquetArtifact::V3(artifact.clone()));
            }
        }
        if !by_path.is_empty() {
            return Err(bad());
        }
        Ok(ArtifactCatalog {
            all,
            active,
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
            if receipt.retained_records == 0 {
                empty_sources.insert(manifest.source.sha256.clone());
            } else if let Some(set) = set {
                retained_sets.insert(set.identity().map_err(|_| bad())?);
            }
        }
        Ok((empty_sources, retained_sets))
    }
}

type RecordLimits = std::collections::BTreeMap<irmind_domain::EvidenceHash, u64>;
type SourceHashes = std::collections::BTreeSet<irmind_domain::EvidenceHash>;

fn active_record_limits(
    artifacts: &[&irmind_domain::ParquetArtifactV3],
    input_limits: &RecordLimits,
    evtx_sets: &SourceHashes,
) -> Result<(RecordLimits, SourceHashes), AppError> {
    let bad = || AppError::InvalidChain(0);
    let mut record_limits = RecordLimits::new();
    let mut evtx_sources = SourceHashes::new();
    for binding in artifacts.iter().flat_map(|artifact| artifact.bindings()) {
        let input = binding.input();
        let limit = *input_limits.get(input.set()).ok_or_else(bad)?;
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
    Ok((record_limits, evtx_sources))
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
