use super::{
    AppError, AuditEventKind, BTreeMap, BTreeSet, EvidenceHash, ManifestIndex, ParquetArtifact,
    SourceCheckMode, SourceManifestV1, sha256,
};
use irmind_domain::{ParquetArtifactV3, SourceManifestV2};

pub(crate) fn read_manifest_index(
    entries: &[crate::SignedEntry],
) -> Result<ManifestIndex, AppError> {
    let mut manifests = ManifestIndexBuilder::default();
    for entry in entries {
        manifests.accept(entry)?;
    }
    manifests.finish(entries.last().map_or(0, |entry| entry.seq))
}

#[derive(Default)]
pub(crate) struct ManifestIndexBuilder {
    catalog: crate::ArtifactCatalogBuilder,
    sources: Vec<SourceManifestV1>,
    source_hashes: BTreeSet<EvidenceHash>,
    parser_selections: Vec<ParserBinding>,
    empty_manifests: BTreeSet<EvidenceHash>,
}

struct ParserBinding {
    manifest: EvidenceHash,
    version: String,
    seq: u64,
}

impl ManifestIndexBuilder {
    pub(crate) fn take_batch(&mut self) -> Self {
        let finished = std::mem::take(self);
        self.catalog.windows_common_v2 = finished.catalog.windows_common_v2;
        finished
    }

    pub(crate) fn accept(&mut self, entry: &crate::SignedEntry) -> Result<(), AppError> {
        self.catalog.accept(entry)?;
        let invalid = || AppError::InvalidChain(entry.seq);
        match entry.kind {
            AuditEventKind::SourceManifestV2 => {
                let selection = SourceManifestV2::decode(&entry.payload).map_err(|_| invalid())?;
                self.parser_selections.push(ParserBinding {
                    manifest: selection.identity().map_err(|_| invalid())?,
                    version: selection.parser_version,
                    seq: entry.seq,
                });
                self.source_hashes.insert(selection.source.sha256.clone());
                self.sources.push(selection.source);
            }
            AuditEventKind::EvtxIngestSummaryV1
                if !crate::evtx_inactive::EvtxInactiveBatch::is_extension(&entry.payload) =>
            {
                let receipt = irmind_domain::EvtxIngestSummaryV1::decode(&entry.payload)
                    .map_err(|_| invalid())?;
                if receipt.retained_records == 0 {
                    self.empty_manifests.insert(receipt.manifest);
                }
            }
            AuditEventKind::ParquetArtifactV3 => {
                let artifact = ParquetArtifact::V3(
                    irmind_domain::ParquetArtifactV3::decode(&entry.payload)
                        .map_err(|_| invalid())?,
                );
                if artifact
                    .source_hashes()
                    .iter()
                    .any(|hash| !self.source_hashes.contains(hash))
                {
                    return Err(invalid());
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn finish(self, seq: u64) -> Result<ManifestIndex, AppError> {
        let catalog = self.catalog.verified_catalog()?;
        self.validate_links(seq, &catalog)?;
        Ok(ManifestIndex {
            sources: self.sources,
            artifacts: catalog
                .artifacts
                .into_iter()
                .cloned()
                .map(ParquetArtifact::V3)
                .collect(),
            empty_evtx_sources: catalog.empty_evtx_sources,
        })
    }

    pub(crate) fn verified_source_hashes(
        self,
        seq: u64,
    ) -> Result<BTreeSet<EvidenceHash>, AppError> {
        let catalog = self.catalog.verified_catalog()?;
        self.validate_links(seq, &catalog)?;
        Ok(self.source_hashes)
    }

    pub(crate) fn visit_complete_batch(
        self,
        seq: u64,
        mut source: impl FnMut(SourceManifestV1),
        mut artifact: impl FnMut(&ParquetArtifactV3) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let catalog = self.catalog.verified_catalog()?;
        self.validate_links(seq, &catalog)?;
        for entry in catalog.artifacts {
            artifact(entry)?;
        }
        for entry in self.sources {
            source(entry);
        }
        Ok(())
    }

    fn validate_links(
        &self,
        seq: u64,
        catalog: &crate::artifact_catalog::VerifiedCatalog<'_>,
    ) -> Result<(), AppError> {
        validate_manifest_links(
            seq,
            &self.sources,
            &catalog.artifacts,
            &catalog.empty_evtx_sources,
            &self.parser_selections,
            &self.empty_manifests,
        )
    }
}

fn validate_manifest_links(
    seq: u64,
    sources: &[SourceManifestV1],
    artifacts: &[&ParquetArtifactV3],
    empty_evtx_sources: &BTreeSet<EvidenceHash>,
    parser_selections: &[ParserBinding],
    empty_manifests: &BTreeSet<EvidenceHash>,
) -> Result<(), AppError> {
    let indexed: BTreeSet<_> = artifacts
        .iter()
        .flat_map(|artifact| artifact.core().source_hashes.iter())
        .collect();
    if sources
        .iter()
        .filter(|source| !empty_evtx_sources.contains(&source.sha256))
        .any(|source| !indexed.contains(&source.sha256))
    {
        return Err(AppError::InvalidChain(seq));
    }
    let parser_bindings = artifacts
        .iter()
        .filter(|artifact| {
            artifact.core().source_hashes.len() == 1
                || artifact.core().builder_version == irmind_domain::COMMON_EVENT_DIRECT_BUILDER
        })
        .flat_map(|artifact| {
            let version = artifact.core().parser_version.as_str();
            artifact
                .core()
                .source_hashes
                .iter()
                .map(move |hash| (hash, version))
        })
        .collect::<BTreeSet<_>>();
    for (source, selection) in sources.iter().zip(parser_selections) {
        if !empty_manifests.contains(&selection.manifest)
            && !parser_bindings.contains(&(&source.sha256, selection.version.as_str()))
        {
            return Err(AppError::InvalidChain(selection.seq));
        }
    }
    Ok(())
}

pub(super) fn select_sources(
    sources: Vec<SourceManifestV1>,
    mode: SourceCheckMode,
) -> Result<Vec<SourceManifestV1>, AppError> {
    match mode {
        SourceCheckMode::Full => Ok(sources),
        SourceCheckMode::Sample(count) => {
            if count == 0 || count > sources.len() {
                return Err(AppError::Policy(
                    "invalid source verification sample size".into(),
                ));
            }
            let nonce = uuid::Uuid::new_v4();
            let mut ranked = BTreeMap::new();
            for (index, source) in sources.into_iter().enumerate() {
                let mut bytes = nonce.as_bytes().to_vec();
                bytes.extend_from_slice(source.sha256.as_str().as_bytes());
                bytes.extend_from_slice(&(index as u64).to_be_bytes());
                ranked.insert(sha256(&bytes), source);
            }
            Ok(ranked.into_values().take(count).collect())
        }
    }
}

#[cfg(test)]
mod tests;
