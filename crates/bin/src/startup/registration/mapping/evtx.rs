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
    retired: Option<(&'static str, &'static str)>,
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
            retired: None,
        }
    }

    const fn with_retired(mut self, table: &'static str, sha256: &'static str) -> Self {
        self.retired = Some((table, sha256));
        self
    }

    fn compile(&self) -> Result<TableMapping, MappingError> {
        compile_definition(self.table, self.sha256)
    }
}

fn compile_definition(table: &str, sha256: &str) -> Result<TableMapping, MappingError> {
    let hash = EvidenceHash::parse(sha256).map_err(|_| MappingError::InvalidDefinition)?;
    TableMapping::bundled(table, &hash)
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
        "36db196ed397a3e3ff4b89d830acbfadd4f59f3d03bdb12ffa34456ff1a37daf",
    )
    .with_retired(
        include_str!("evtx/security-4907-v1.toml"),
        "bb689ca1c19232f15e956cb698233c69fe61dab6f0f5e4a7273aa9cebe45428b",
    ),
    Definition::new(
        "mapping-evtx-security-5379",
        include_str!("evtx/security-5379.toml"),
        "986859f94f4c810ab0295aa7a295efa73a6bc10355bc0f42ff23149c78d6441a",
    )
    .with_retired(
        include_str!("evtx/security-5379-v1.toml"),
        "572378ad510c0bca865d7ac25ce8e4ea9be62118d887828f0d83b110c585ad4f",
    ),
    Definition::new(
        "mapping-evtx-wmi-failure-5858",
        include_str!("evtx/wmi-failure-5858.toml"),
        "1834ef1b8f193cbf6dea18d05acfa26d2e9c52791952698922af12cf2c85f879",
    )
    .with_retired(
        include_str!("evtx/wmi-failure-5858-v1.toml"),
        "8f48466dd5c8d732aa1ce7b8efcc02bcdeac5eafed10523f0f46e713b26e574c",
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
        if let Some((table, sha256)) = definition.retired {
            registry.add_retired_bundled_mapper(Arc::new(compile_definition(table, sha256)?));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
