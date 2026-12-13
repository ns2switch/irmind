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
        "94b8e660dbdfc67def0d121c209f155aff1493c39b9216cc3432d682828a4ecb",
    ),
    Definition::new(
        "mapping-evtx-security-5379",
        include_str!("evtx/security-5379.toml"),
        "cfc88f64e18da4b9e5dc5e94e2aa66da8f237ae9f384e3bc89a9a190c700682b",
    ),
    Definition::new(
        "mapping-evtx-wmi-failure-5858",
        include_str!("evtx/wmi-failure-5858.toml"),
        "3219354e046a9b7b478913712fbcb1b578d9f81437fb5a363911846529ec2de9",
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
