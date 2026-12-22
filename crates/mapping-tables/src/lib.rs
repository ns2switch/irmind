#![forbid(unsafe_code)]
//! Bounded declarative mappings. The interpreter receives no I/O or clock ports.
mod compile;
mod definition;
mod fields;
mod map;
mod provider_process;
use irmind_domain::EventHeaderV1;
use irmind_mapping_contracts::source_mapping::{
    MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1, SourceSelector,
};

pub struct TableMapping {
    manifest: MappingManifest,
    rules: Vec<CompiledRule>,
    fields: Vec<fields::CompiledField>,
    partition: fields::CompiledPartition,
    omit_invalid_action: bool,
    action: Option<irmind_mapping_contracts::source_mapping::SourcePath>,
}
struct CompiledRule {
    selector: SourceSelector,
    header: EventHeaderV1,
    fields: Vec<fields::CompiledField>,
}
impl SourceMapper for TableMapping {
    fn manifest(&self) -> &MappingManifest {
        &self.manifest
    }
    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        self.project(source)
    }
}
impl std::fmt::Debug for TableMapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TableMapping")
            .field("identity", self.manifest.identity())
            .finish_non_exhaustive()
    }
}
fn invalid<T>(_: T) -> MappingError {
    MappingError::InvalidDefinition
}
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod optional_field_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod lifetime_tests;
pub use fields::copy_common_value;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod cluster_tests;

#[cfg(test)]
mod provider_process_tests;
