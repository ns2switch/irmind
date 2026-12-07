#![forbid(unsafe_code)]
//! Bundled Windows tables; EVTX decoding never assigns classification or roles.
use irmind_domain::EvidenceHash;
use irmind_mapping_contracts::{
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1},
};
use irmind_mapping_tables::TableMapping;

mod optional;

macro_rules! table_module {
    ($name:ident, $id:literal, $file:literal, $digest:literal) => {
        pub struct $name(TableMapping);
        impl $name {
            pub fn new() -> Result<Self, MappingError> {
                let digest =
                    EvidenceHash::parse($digest).map_err(|_| MappingError::InvalidDefinition)?;
                TableMapping::bundled(include_str!($file), &digest).map(Self)
            }
        }
        impl SourceMapper for $name {
            fn manifest(&self) -> &MappingManifest {
                self.0.manifest()
            }
            fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
                let mapped = optional::windows_table(&self.0, source)?;
                if $id == "mapping-evtx-sysmon" {
                    follow_up::sysmon::enrich(source, mapped)
                } else {
                    Ok(mapped)
                }
            }
        }
        impl MappingModule for $name {
            fn module_manifest(&self) -> &'static ModuleManifest {
                const MANIFEST: ModuleManifest = ModuleManifest {
                    id: $id,
                    version: "0.1.0",
                    ports: &[ModulePort::SourceMapper],
                    tools: &[],
                    config: &[],
                };
                &MANIFEST
            }
        }
    };
}
mod follow_up;
mod operations;
mod security;
pub use follow_up::ForensicMapping;
pub use operations::OperationsMapping;
pub use security::SecurityMapping;
table_module!(
    SystemMapping,
    "mapping-evtx-system",
    "tables/system.toml",
    "a64ea23d7595069b5304a486cb01ad85fa27d5f7e5dc8b07e5c199345423e223"
);
table_module!(
    PowerShellMapping,
    "mapping-evtx-powershell",
    "tables/powershell.toml",
    "136f80f866f783ddf0bbf974efcfd7c46e750c305abeeb4bc4cb190ab523826a"
);
table_module!(
    SysmonMapping,
    "mapping-evtx-sysmon",
    "tables/sysmon.toml",
    "ea9798aedd7bbbe930e2082f3631723eae0fe2d3960246ef6548d9e95ccaa93a"
);

table_module!(
    DnsAnalyticalMapping,
    "mapping-evtx-dns-analytical",
    "tables/dns-analytical.toml",
    "3cefd3e56e29899376bec3f8deccb6708715995d29a261704573ffd27a8bd71a"
);

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
