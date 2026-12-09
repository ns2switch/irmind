#![forbid(unsafe_code)]
//! Source alerts are unconfirmed claims; host users never become Kubernetes principals.
use irmind_domain::EvidenceHash;
use irmind_mapping_contracts::{
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1},
};
use irmind_mapping_tables::TableMapping;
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
                self.0.map(source)
            }
        }
        impl MappingModule for $name {
            fn module_manifest(&self) -> &'static ModuleManifest {
                const MODULE: ModuleManifest = ModuleManifest {
                    id: $id,
                    version: "0.1.0",
                    ports: &[ModulePort::SourceMapper],
                    tools: &[],
                    config: &[],
                };
                &MODULE
            }
        }
    };
}
table_module!(
    HostMapping,
    "mapping-falco-host",
    "host.toml",
    "a3799688d4a7e9720071c2a58a40dea5eddcc6ae4f51b34a994adb00a4967682"
);
table_module!(
    KubernetesMapping,
    "mapping-falco-kubernetes",
    "kubernetes.toml",
    "b914098b40a7dba917312e55fefa096887c6862dd11e60a3f2bb28f9dd12246c"
);
table_module!(
    AuditPluginMapping,
    "mapping-falco-kubernetes-audit",
    "kubernetes-audit.toml",
    "319dc7b4cbf1381a96470e0f3927b1e7503a8551e9fb3222a7d7cb510d8ef5ce"
);
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
