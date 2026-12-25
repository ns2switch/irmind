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
    ($name:ident, $id:literal, $file:literal, $digest:literal, $retired:expr) => {
        pub struct $name(TableMapping, bool);
        impl $name {
            pub fn new() -> Result<Self, MappingError> {
                Self::bundled(include_str!($file), $digest, false)
            }

            pub fn retired() -> Result<Option<Self>, MappingError> {
                let retired: Option<(&str, &str)> = $retired;
                retired
                    .map(|(table, digest)| Self::bundled(table, digest, true))
                    .transpose()
            }

            fn bundled(table: &str, digest: &str, retired: bool) -> Result<Self, MappingError> {
                let digest =
                    EvidenceHash::parse(digest).map_err(|_| MappingError::InvalidDefinition)?;
                TableMapping::bundled(table, &digest).map(|table| Self(table, retired))
            }
        }
        impl SourceMapper for $name {
            fn manifest(&self) -> &MappingManifest {
                self.0.manifest()
            }
            fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
                optional::windows_table(&self.0, source, self.1)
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
mod operations;
mod security;
mod windows;
pub use operations::OperationsMapping;
pub use security::SecurityMapping;
pub use windows::WindowsChannelMapping;
table_module!(
    SystemMapping,
    "mapping-evtx-system",
    "tables/system.toml",
    "a1edac35fba07966383274d9e3cbb2bffc3c25da8d6b957f010e0f12ddd36d74",
    Some((
        include_str!("tables/system-retired.toml"),
        "a64ea23d7595069b5304a486cb01ad85fa27d5f7e5dc8b07e5c199345423e223"
    ))
);
table_module!(
    PowerShellMapping,
    "mapping-evtx-powershell",
    "tables/powershell.toml",
    "ad94bdec419913131f29fbfef1e675122d412293b24eae65861ba15e39c7cf4b",
    Some((
        include_str!("tables/powershell-retired.toml"),
        "136f80f866f783ddf0bbf974efcfd7c46e750c305abeeb4bc4cb190ab523826a"
    ))
);
table_module!(
    SysmonMapping,
    "mapping-evtx-sysmon",
    "tables/sysmon.toml",
    "3d155dee057b4cbd3cfa18752254fc5b771bf0f63a892d37e5331f17b430952b",
    Some((
        include_str!("tables/sysmon-retired.toml"),
        "3fe145e13492c0e696d3ab17a11319ebf60e5722413df279939f03c254895efb"
    ))
);

table_module!(
    DnsAnalyticalMapping,
    "mapping-evtx-dns-analytical",
    "tables/dns-analytical.toml",
    "fa250d9148df8d4b193c1549c3abef62172f1a56b58ed874be89bd5b9714b681",
    Some((
        include_str!("tables/dns-analytical-retired.toml"),
        "3cefd3e56e29899376bec3f8deccb6708715995d29a261704573ffd27a8bd71a"
    ))
);

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
