use irmind_domain::EvidenceHash;
use irmind_mapping_contracts::{
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1},
};
use irmind_mapping_tables::TableMapping;
type Entry = (u16, &'static str, &'static str, ModuleManifest);
const DEFINITIONS: &[Entry] = &[
    (
        4624,
        include_str!("tables/security-4624.toml"),
        "b938453d5f9630db581a73afded195081c2fc328487d9896dfea30fb1eca3985",
        ModuleManifest {
            id: "mapping-evtx-security-4624",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4625,
        include_str!("tables/security-4625.toml"),
        "2624163ce4053108a0922ecd317a69a7212b1de12704e4e91777f7a046f6119a",
        ModuleManifest {
            id: "mapping-evtx-security-4625",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4634,
        include_str!("tables/security-4634.toml"),
        "67d92ebd44951be4e1f40b012d2a3a09dd34512296407e2c6f7f2a13bc6b8915",
        ModuleManifest {
            id: "mapping-evtx-security-4634",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4648,
        include_str!("tables/security-4648.toml"),
        "a2079a4c4d2625cca377a9d5821f7e0e68603b7112f9c4fb28a48d3bc4b0d259",
        ModuleManifest {
            id: "mapping-evtx-security-4648",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4672,
        include_str!("tables/security-4672.toml"),
        "fa4e2054f8f09268d87a0befb1b52f7ab1ae1c17b66cfb59bdb4b47f2814b947",
        ModuleManifest {
            id: "mapping-evtx-security-4672",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4688,
        include_str!("tables/security-4688.toml"),
        "386d4c8a11a58c18b52b2721f4c820d2f6307486748b853809edd0addc24a861",
        ModuleManifest {
            id: "mapping-evtx-security-4688",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4697,
        include_str!("tables/security-4697.toml"),
        "0d2ac4c6d14879a2058bc654b597bdf1354f9ff4f2e54f4d44ff7422172d9178",
        ModuleManifest {
            id: "mapping-evtx-security-4697",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4720,
        include_str!("tables/security-4720.toml"),
        "b5258cdd119062ad10fdbb32e955ee335d28e6c5da1c48a70998dea4f39c7e1d",
        ModuleManifest {
            id: "mapping-evtx-security-4720",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4722,
        include_str!("tables/security-4722.toml"),
        "b5a8fac521dea64cbc017507d66dca10a122d61de45c9fd3c71c9ab004a692c8",
        ModuleManifest {
            id: "mapping-evtx-security-4722",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4724,
        include_str!("tables/security-4724.toml"),
        "1734bbe9f2362f648e344493c5368b53d291c1d21cce84d6fb05b88d1ee4eda1",
        ModuleManifest {
            id: "mapping-evtx-security-4724",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4728,
        include_str!("tables/security-4728.toml"),
        "f34239fc622a73add5b210a2414db3e9459b5cf215a90756b520384e38ed8b42",
        ModuleManifest {
            id: "mapping-evtx-security-4728",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4732,
        include_str!("tables/security-4732.toml"),
        "580300ecb68e2e923d2e5583bd80b4fcc92b8ab6ec17d0a5cf8a102fe5e1a2af",
        ModuleManifest {
            id: "mapping-evtx-security-4732",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4756,
        include_str!("tables/security-4756.toml"),
        "92a4f8e55325f18301851b8d4bbed96dbea93744277665609a078f84093711c1",
        ModuleManifest {
            id: "mapping-evtx-security-4756",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4768,
        include_str!("tables/security-4768.toml"),
        "08928232ff74b6c7a36007c428d8cfcb1b38f2bb586b8c044d3ee27da4171283",
        ModuleManifest {
            id: "mapping-evtx-security-4768",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4769,
        include_str!("tables/security-4769.toml"),
        "fdbe802acaccc29ef030791099a677ee442c475a146657897a372f1e1c62fca5",
        ModuleManifest {
            id: "mapping-evtx-security-4769",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4771,
        include_str!("tables/security-4771.toml"),
        "c4cd7a426c247330b921b1b8504895c55fb2ec85afcf8e9ec241f0924ddcd4e8",
        ModuleManifest {
            id: "mapping-evtx-security-4771",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
    (
        4776,
        include_str!("tables/security-4776.toml"),
        "84563327a425465800792db5a26dc71e27f276e8407d69f0ae49ce8c19663ed8",
        ModuleManifest {
            id: "mapping-evtx-security-4776",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        },
    ),
];
pub struct SecurityMapping {
    table: TableMapping,
    module: &'static ModuleManifest,
}
impl SecurityMapping {
    pub const EVENT_IDS: &'static [u16] = &[
        4624, 4625, 4634, 4648, 4672, 4688, 4697, 4720, 4722, 4724, 4728, 4732, 4756, 4768, 4769,
        4771, 4776,
    ];
    pub fn new(event_id: u16) -> Result<Self, MappingError> {
        let (_, contents, digest, module) = DEFINITIONS
            .iter()
            .find(|entry| entry.0 == event_id)
            .ok_or(MappingError::InvalidDefinition)?;
        let expected = EvidenceHash::parse(digest).map_err(|_| MappingError::InvalidDefinition)?;
        Ok(Self {
            table: TableMapping::bundled(contents, &expected)?,
            module,
        })
    }
}
impl SourceMapper for SecurityMapping {
    fn manifest(&self) -> &MappingManifest {
        self.table.manifest()
    }
    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        super::optional::windows_table(&self.table, source)
    }
}
impl MappingModule for SecurityMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        self.module
    }
}
