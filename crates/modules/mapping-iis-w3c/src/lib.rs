#![forbid(unsafe_code)]
//! Finite IIS W3C HTTP field and outcome rules.
use irmind_mapping_contracts::{
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1},
};
use irmind_mapping_tables::TableMapping;

pub struct IisW3cMapping(TableMapping);

impl IisW3cMapping {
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

impl MappingModule for IisW3cMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        static MODULE: ModuleManifest = ModuleManifest {
            id: "mapping-iis-w3c",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        };
        &MODULE
    }
}

impl SourceMapper for IisW3cMapping {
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
