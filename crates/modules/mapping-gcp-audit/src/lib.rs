#![forbid(unsafe_code)]
//! Audit status/service tables; GKE additionally validates hierarchical resource paths.
mod gke;
pub use gke::GkeMapping;
use irmind_domain::EvidenceHash;
use irmind_mapping_contracts::{
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1},
};
use irmind_mapping_tables::TableMapping;
const CLOUD: &str = include_str!("cloud.toml");
const CLOUD_DIGEST: &str = "6acc3ae4bc9166e063dd79fde390dfde31424e3e8e093b0df604dbc0ec121edc";
const RETIRED_CLOUD_DIGEST: &str =
    "ce9f1f163387f9ad2c99dd4bfa8ca7789ed8ce9e2079116c628f3610bb63fac4";
pub struct CloudAuditMapping(TableMapping);
impl CloudAuditMapping {
    pub fn for_capture() -> Result<Self, MappingError> {
        Self::new()?.capture_alias()
    }

    pub fn retired_for_capture() -> Result<Self, MappingError> {
        Self::retired()?.capture_alias()
    }

    fn capture_alias(self) -> Result<Self, MappingError> {
        let decoder =
            irmind_domain::SourceDecoderIdentityV1::try_new("query-bigquery-cloud-audit", "1")
                .map_err(|_| MappingError::UnsupportedDecoder)?;
        self.0
            .capture_alias("mapping-gcp-audit-query", &decoder)
            .map(Self)
    }

    pub fn new() -> Result<Self, MappingError> {
        Self::bundled(CLOUD, CLOUD_DIGEST)
    }

    pub fn retired() -> Result<Self, MappingError> {
        Self::bundled(include_str!("cloud-retired.toml"), RETIRED_CLOUD_DIGEST)
    }

    fn bundled(table: &str, digest: &str) -> Result<Self, MappingError> {
        let hash = EvidenceHash::parse(digest).map_err(|_| MappingError::InvalidDefinition)?;
        TableMapping::bundled(table, &hash).map(Self)
    }
}

impl SourceMapper for CloudAuditMapping {
    fn manifest(&self) -> &MappingManifest {
        self.0.manifest()
    }
    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        self.0.map(source)
    }
}
static CLOUD_MODULE: ModuleManifest = module("mapping-gcp-audit");
static GKE_MODULE: ModuleManifest = module("mapping-gke-audit");
const fn module(id: &'static str) -> ModuleManifest {
    ModuleManifest {
        id,
        version: "0.1.0",
        ports: &[ModulePort::SourceMapper],
        tools: &[],
        config: &[],
    }
}
impl MappingModule for CloudAuditMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        &CLOUD_MODULE
    }
}
impl MappingModule for GkeMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        &GKE_MODULE
    }
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
