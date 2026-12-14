//! Additional EVTX declarations with individually pinned definition identities.
use irmind_app::modules::{Module, ModuleConfig, ModuleManifest, ModulePort, ModuleRegistry};
use irmind_app::{AppError, source_mapping::MappingError};
use irmind_domain::EvidenceHash;
use irmind_mapping_tables::TableMapping;
use std::sync::Arc;

struct Definition {
    module: ModuleManifest,
    table: &'static str,
    sha256: &'static str,
}

impl Definition {
    const fn new(id: &'static str, table: &'static str, sha256: &'static str) -> Self {
        Self {
            module: ModuleManifest {
                id,
                version: "0.1.0",
                ports: &[ModulePort::SourceMapper],
                tools: &[],
                config: &[],
            },
            table,
            sha256,
        }
    }

    fn compile(&self) -> Result<TableMapping, MappingError> {
        let hash = EvidenceHash::parse(self.sha256).map_err(|_| MappingError::InvalidDefinition)?;
        TableMapping::bundled(self.table, &hash)
    }
}

const DEFINITIONS: &[Definition] = &[
    Definition::new(
        "mapping-evtx-rdp-listener-261",
        include_str!("evtx/rdp-listener-261.toml"),
        "f979a06862648a16fadf1b2b738fce1b6eb1a2a99f8e4b80c562ac9e8727acdb",
    ),
    Definition::new(
        "mapping-evtx-security-4907",
        include_str!("evtx/security-4907.toml"),
        "bb689ca1c19232f15e956cb698233c69fe61dab6f0f5e4a7273aa9cebe45428b",
    ),
    Definition::new(
        "mapping-evtx-security-5379",
        include_str!("evtx/security-5379.toml"),
        "572378ad510c0bca865d7ac25ce8e4ea9be62118d887828f0d83b110c585ad4f",
    ),
    Definition::new(
        "mapping-evtx-wmi-failure-5858",
        include_str!("evtx/wmi-failure-5858.toml"),
        "8f48466dd5c8d732aa1ce7b8efcc02bcdeac5eafed10523f0f46e713b26e574c",
    ),
    Definition::new(
        "mapping-evtx-rdp-connection-1149",
        include_str!("evtx/rdp-connection-1149.toml"),
        "5f40d6274b56d610f3709e7bd86c1ab657b59bd1eb61c6a7e40fa6edca6793cb",
    ),
];

struct SupplementalMapper(&'static Definition);

impl Module for SupplementalMapper {
    fn manifest(&self) -> &'static ModuleManifest {
        &self.0.module
    }

    fn register(
        self: Box<Self>,
        registry: &mut ModuleRegistry,
        _: &ModuleConfig,
    ) -> Result<(), AppError> {
        registry.add_source_mapper(Arc::new(self.0.compile()?))
    }
}

pub(super) fn register(registry: &mut ModuleRegistry) -> super::Result<()> {
    for definition in DEFINITIONS {
        registry.register(
            Box::new(SupplementalMapper(definition)),
            &ModuleConfig::new(),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
