#![forbid(unsafe_code)]
//! Finite Route 53 DNS field and outcome rules. Native answers stay in evidence.
use irmind_mapping_contracts::{
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1},
};
use irmind_mapping_tables::TableMapping;

pub struct Route53Mapping(TableMapping);

impl Route53Mapping {
    pub fn new() -> Result<Self, MappingError> {
        Self::bundled(include_str!("events.toml"))
    }

    pub fn retired() -> Result<Self, MappingError> {
        Self::bundled(include_str!("events-retired.toml"))
    }

    fn bundled(definition: &str) -> Result<Self, MappingError> {
        let reviewed = TableMapping::review(definition)?;
        TableMapping::bundled(definition, reviewed.identity().implementation()).map(Self)
    }
}

impl MappingModule for Route53Mapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        static MODULE: ModuleManifest = ModuleManifest {
            id: "mapping-route53",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        };
        &MODULE
    }
}

impl SourceMapper for Route53Mapping {
    fn manifest(&self) -> &MappingManifest {
        self.0.manifest()
    }

    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        self.0.map(source)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
