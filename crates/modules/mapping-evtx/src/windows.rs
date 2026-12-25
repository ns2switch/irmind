//! Exact event rules grouped under one identity per channel and provider.

mod fields;

use super::{
    EvidenceHash, MappingError, MappingManifest, MappingModule, MappingOutput, ModuleManifest,
    ModulePort, SourceMapper, SourceRecordV1, TableMapping,
};
use irmind_domain::{COMMON_EVENT_V1, CommonEventSchema, SourceDiscriminator};
use irmind_mapping_contracts::source_mapping::{MappingIdentityV1, MappingProvenance};
use std::collections::BTreeMap;

const BUILD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/native-mapping-manifest.bin"));

pub struct WindowsChannelMapping {
    manifest: MappingManifest,
    module: &'static ModuleManifest,
    rules: BTreeMap<String, TableMapping>,
}

impl WindowsChannelMapping {
    pub fn all() -> Result<Vec<Self>, MappingError> {
        GROUPS
            .iter()
            .map(|(module, definitions)| Self::new(module, definitions))
            .collect()
    }

    pub fn map_for_schema(
        &self,
        source: &SourceRecordV1,
        schema: CommonEventSchema,
    ) -> Result<MappingOutput, MappingError> {
        fields::project(source, self.map(source)?, schema)
    }

    fn new(module: &'static ModuleManifest, definitions: &[&str]) -> Result<Self, MappingError> {
        let mut rules = BTreeMap::new();
        let mut selectors = Vec::new();
        for definition in definitions {
            let reviewed = TableMapping::review(definition)?;
            let table = TableMapping::bundled(definition, reviewed.identity().implementation())?;
            let [selector] = table.manifest().selectors() else {
                return Err(MappingError::InvalidDefinition);
            };
            let event_id = selector
                .discriminators()
                .get(&SourceDiscriminator::RecordType)
                .ok_or(MappingError::InvalidDefinition)?;
            let same_channel_and_provider = selectors.first().is_none_or(
                |first: &irmind_mapping_contracts::source_mapping::SourceSelector| {
                    [SourceDiscriminator::Channel, SourceDiscriminator::Provider]
                        .iter()
                        .all(|key| {
                            first.discriminators().get(key) == selector.discriminators().get(key)
                        })
                },
            );
            if selector.parser() != "parser-evtx"
                || !selector
                    .discriminators()
                    .contains_key(&SourceDiscriminator::Channel)
                || !selector
                    .discriminators()
                    .contains_key(&SourceDiscriminator::Provider)
                || !same_channel_and_provider
            {
                return Err(MappingError::InvalidDefinition);
            }
            selectors.push(selector.clone());
            if rules.insert(event_id.clone(), table).is_some() {
                return Err(MappingError::DuplicateIdentity);
            }
        }
        let hash = EvidenceHash::from_bytes(irmind_mapping_contracts::sha256(BUILD));
        let identity = MappingIdentityV1::try_new(
            module.id,
            &format!("evtx-windows-v1-{}", hash.as_str()),
            COMMON_EVENT_V1,
            hash,
        )
        .map_err(|_| MappingError::InvalidManifest)?;
        let manifest = MappingManifest::try_new(
            identity,
            selectors,
            MappingProvenance::NativeBuild {
                manifest: BUILD.to_vec(),
            },
            false,
        )?;
        Ok(Self {
            manifest,
            module,
            rules,
        })
    }
}

impl MappingModule for WindowsChannelMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        self.module
    }
}

impl SourceMapper for WindowsChannelMapping {
    fn manifest(&self) -> &MappingManifest {
        &self.manifest
    }

    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        let discriminators = source.format().discriminators();
        let event_id = discriminators
            .get(&SourceDiscriminator::RecordType)
            .ok_or(MappingError::UnsupportedSourceValue)?;
        self.rules
            .get(event_id)
            .ok_or(MappingError::UnsupportedSourceValue)?
            .map(source)
    }
}

const fn module(id: &'static str) -> ModuleManifest {
    ModuleManifest {
        id,
        version: "0.1.0",
        ports: &[ModulePort::SourceMapper],
        tools: &[],
        config: &[],
    }
}

static GROUPS: &[(&ModuleManifest, &[&str])] = &[
    (
        &module("mapping-evtx-windows-rdp-session"),
        &[
            include_str!("tables/windows/21.toml"),
            include_str!("tables/windows/22.toml"),
            include_str!("tables/windows/23.toml"),
            include_str!("tables/windows/24.toml"),
            include_str!("tables/windows/25.toml"),
            include_str!("tables/windows/39.toml"),
            include_str!("tables/windows/40.toml"),
        ],
    ),
    (
        &module("mapping-evtx-windows-eventlog-system"),
        &[include_str!("tables/windows/104.toml")],
    ),
    (
        &module("mapping-evtx-windows-eventlog-security"),
        &[include_str!("tables/windows/1102.toml")],
    ),
    (
        &module("mapping-evtx-windows-defender"),
        &[
            include_str!("tables/windows/1116.toml"),
            include_str!("tables/windows/1117.toml"),
            include_str!("tables/windows/5001.toml"),
            include_str!("tables/windows/5007.toml"),
        ],
    ),
    (
        &module("mapping-evtx-windows-rdp-connection"),
        &[include_str!("tables/windows/1149.toml")],
    ),
    (
        &module("mapping-evtx-windows-security"),
        &[
            include_str!("tables/windows/4647.toml"),
            include_str!("tables/windows/4698.toml"),
            include_str!("tables/windows/4699.toml"),
            include_str!("tables/windows/4700.toml"),
            include_str!("tables/windows/4701.toml"),
            include_str!("tables/windows/4702.toml"),
            include_str!("tables/windows/4719.toml"),
            include_str!("tables/windows/4723.toml"),
            include_str!("tables/windows/4725.toml"),
            include_str!("tables/windows/4726.toml"),
            include_str!("tables/windows/4738.toml"),
            include_str!("tables/windows/4740.toml"),
            include_str!("tables/windows/4767.toml"),
            include_str!("tables/windows/4778.toml"),
            include_str!("tables/windows/4779.toml"),
            include_str!("tables/windows/4781.toml"),
            include_str!("tables/windows/5140.toml"),
            include_str!("tables/windows/5145.toml"),
        ],
    ),
    (
        &module("mapping-evtx-windows-wmi"),
        &[
            include_str!("tables/windows/5857.toml"),
            include_str!("tables/windows/5859.toml"),
            include_str!("tables/windows/5860.toml"),
            include_str!("tables/windows/5861.toml"),
        ],
    ),
    (
        &module("mapping-evtx-windows-service-control"),
        &[
            include_str!("tables/windows/7034.toml"),
            include_str!("tables/windows/7040.toml"),
        ],
    ),
];
