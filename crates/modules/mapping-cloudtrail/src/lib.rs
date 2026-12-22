#![forbid(unsafe_code)]
//! Bundled, finite `CloudTrail` classifications. No I/O, clock or credential ports.
use irmind_domain::EvidenceHash;
use irmind_mapping_contracts::{
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1},
};
use irmind_mapping_tables::TableMapping;
const DEFINITION: &str = include_str!("cloudtrail.toml");
const RETIRED_DEFINITION: &str = include_str!("cloudtrail-v1.toml");
const RETIRED_DIGEST: &str = "90b99c7188ef152de586e1b947733608631c7288853b364cdce51ac5d49c7f43";
const DIGEST: &str = "51883ceec629225918a9c7a6e02d97845f9a8ec89334e97381412b43155252b8";
pub struct CloudTrailMapping(TableMapping);
impl CloudTrailMapping {
    pub fn for_capture() -> Result<Self, MappingError> {
        Self::new()?.capture_alias()
    }

    pub fn retired_for_capture() -> Result<Self, MappingError> {
        Self::retired()?.capture_alias()
    }

    fn capture_alias(self) -> Result<Self, MappingError> {
        let decoder =
            irmind_domain::SourceDecoderIdentityV1::try_new("query-athena-cloudtrail", "1")
                .map_err(|_| MappingError::UnsupportedDecoder)?;
        self.0
            .capture_alias("mapping-cloudtrail-query", &decoder)
            .map(Self)
    }

    pub fn new() -> Result<Self, MappingError> {
        Self::bundled(DEFINITION, DIGEST)
    }

    pub fn retired() -> Result<Self, MappingError> {
        Self::bundled(RETIRED_DEFINITION, RETIRED_DIGEST)
    }

    fn bundled(definition: &str, digest: &str) -> Result<Self, MappingError> {
        let digest = EvidenceHash::parse(digest).map_err(|_| MappingError::InvalidDefinition)?;
        TableMapping::bundled(definition, &digest).map(Self)
    }
}
impl SourceMapper for CloudTrailMapping {
    fn manifest(&self) -> &MappingManifest {
        self.0.manifest()
    }
    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        self.0.map(source)
    }
}
static MODULE: ModuleManifest = ModuleManifest {
    id: "mapping-cloudtrail",
    version: "0.1.0",
    ports: &[ModulePort::SourceMapper],
    tools: &[],
    config: &[],
};
impl MappingModule for CloudTrailMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        &MODULE
    }
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
