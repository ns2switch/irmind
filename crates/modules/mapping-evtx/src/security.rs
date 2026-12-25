use irmind_domain::EvidenceHash;
use irmind_mapping_contracts::{
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1},
};
use irmind_mapping_tables::TableMapping;
type Archived = Option<(&'static str, &'static str)>;
type Entry = (u16, &'static str, &'static str, Archived, ModuleManifest);
const DEFINITIONS: &[Entry] = &[
    (
        4624,
        include_str!("tables/security-4624.toml"),
        "6c8a33eb2351bbe9d7e629d8d474e5476ef168c0e147d08fd572db08dc868434",
        Some((
            include_str!("tables/security-4624-retired.toml"),
            "b938453d5f9630db581a73afded195081c2fc328487d9896dfea30fb1eca3985",
        )),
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
        "6f52e84dbe3e507f4c3f20ec1a7e4de94f159181e54f3a351969c36c7eda86c6",
        Some((
            include_str!("tables/security-4625-retired.toml"),
            "2624163ce4053108a0922ecd317a69a7212b1de12704e4e91777f7a046f6119a",
        )),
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
        "8a043e1df495cabe51bdb116fb8d3e92a8d1e31077e4318da07d0d16cc8ed937",
        Some((
            include_str!("tables/security-4634-retired.toml"),
            "67d92ebd44951be4e1f40b012d2a3a09dd34512296407e2c6f7f2a13bc6b8915",
        )),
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
        "a6df5f62c75e8a47055848f056bcede831774a87dfd8323388d8862799863986",
        Some((
            include_str!("tables/security-4648-retired.toml"),
            "a2079a4c4d2625cca377a9d5821f7e0e68603b7112f9c4fb28a48d3bc4b0d259",
        )),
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
        "01c48f2f12f3a9e5bb61d567f146989360bc51cfe4c6c0ea9715b4a3d7cc28f8",
        Some((
            include_str!("tables/security-4672-retired.toml"),
            "fa4e2054f8f09268d87a0befb1b52f7ab1ae1c17b66cfb59bdb4b47f2814b947",
        )),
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
        "e6e100dbb3b26b38f04ef7aea1ff22ee9262e99401394e5fbf43c80987a86723",
        Some((
            include_str!("tables/security-4688-retired.toml"),
            "386d4c8a11a58c18b52b2721f4c820d2f6307486748b853809edd0addc24a861",
        )),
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
        "0a5aea32dc248b05be13983ae26a19d3ce15ffa088387c1e74bf69b0817f0f97",
        Some((
            include_str!("tables/security-4697-retired.toml"),
            "0d2ac4c6d14879a2058bc654b597bdf1354f9ff4f2e54f4d44ff7422172d9178",
        )),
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
        "d83a88d95d58610b0cc7b6afbda21d337ad41e155159516e9cf677b0b657127e",
        Some((
            include_str!("tables/security-4720-retired.toml"),
            "b5258cdd119062ad10fdbb32e955ee335d28e6c5da1c48a70998dea4f39c7e1d",
        )),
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
        "7589d57dfb43061d87ab70511750a4d08c40264430cccb284faa53e3b9f7c3a4",
        Some((
            include_str!("tables/security-4722-retired.toml"),
            "b5a8fac521dea64cbc017507d66dca10a122d61de45c9fd3c71c9ab004a692c8",
        )),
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
        "b21c180875ec6057422eb644772d1faac8f8b5022ef037dc55580c92f25ecc05",
        Some((
            include_str!("tables/security-4724-retired.toml"),
            "1734bbe9f2362f648e344493c5368b53d291c1d21cce84d6fb05b88d1ee4eda1",
        )),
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
        "93d22444b8904c54084da67df5c3b10729a8d73c4582f83aa98b5acb2d659d8c",
        Some((
            include_str!("tables/security-4728-retired.toml"),
            "f34239fc622a73add5b210a2414db3e9459b5cf215a90756b520384e38ed8b42",
        )),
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
        "924642f96b0eaf7cbddeb6f4b25fa8a6dc739c2b1deca1ad2fa574c436ec0630",
        Some((
            include_str!("tables/security-4732-retired.toml"),
            "580300ecb68e2e923d2e5583bd80b4fcc92b8ab6ec17d0a5cf8a102fe5e1a2af",
        )),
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
        "09ec6be129dbdc7c9bf15aab17519602da522af579ba1d86e66a663dc6d541f3",
        Some((
            include_str!("tables/security-4756-retired.toml"),
            "92a4f8e55325f18301851b8d4bbed96dbea93744277665609a078f84093711c1",
        )),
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
        "27382094f1e6f57fb9869ac21b8c6d6d7fa623a8aafa418bb38be9814abc6341",
        Some((
            include_str!("tables/security-4768-retired.toml"),
            "08928232ff74b6c7a36007c428d8cfcb1b38f2bb586b8c044d3ee27da4171283",
        )),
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
        "0f21505d9fa069dd5858c91002670199eed58941f5c65240ea2e3445a1cd2ec4",
        Some((
            include_str!("tables/security-4769-retired.toml"),
            "fdbe802acaccc29ef030791099a677ee442c475a146657897a372f1e1c62fca5",
        )),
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
        "67fe83504bbb6d0fe837e978a4bd7baa6b3a3ba9bfef1d5ba897d4ad295d694e",
        Some((
            include_str!("tables/security-4771-retired.toml"),
            "c4cd7a426c247330b921b1b8504895c55fb2ec85afcf8e9ec241f0924ddcd4e8",
        )),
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
        "7babe7a5afe15fc2ea01fe3e9fe74249dddb2a65ebb151d3b23332547796f032",
        Some((
            include_str!("tables/security-4776-retired.toml"),
            "84563327a425465800792db5a26dc71e27f276e8407d69f0ae49ce8c19663ed8",
        )),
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
    retired: bool,
}
impl SecurityMapping {
    pub const EVENT_IDS: &'static [u16] = &[
        4624, 4625, 4634, 4648, 4672, 4688, 4697, 4720, 4722, 4724, 4728, 4732, 4756, 4768, 4769,
        4771, 4776,
    ];
    pub fn new(event_id: u16) -> Result<Self, MappingError> {
        let (_, contents, digest, _, module) = Self::definition(event_id)?;
        Self::bundled(contents, digest, module, false)
    }

    pub fn retired(event_id: u16) -> Result<Option<Self>, MappingError> {
        let (_, _, _, previous, module) = Self::definition(event_id)?;
        previous
            .map(|(table, digest)| Self::bundled(table, digest, module, true))
            .transpose()
    }

    fn definition(event_id: u16) -> Result<&'static Entry, MappingError> {
        DEFINITIONS
            .iter()
            .find(|entry| entry.0 == event_id)
            .ok_or(MappingError::InvalidDefinition)
    }

    fn bundled(
        contents: &str,
        digest: &str,
        module: &'static ModuleManifest,
        retired: bool,
    ) -> Result<Self, MappingError> {
        let expected = EvidenceHash::parse(digest).map_err(|_| MappingError::InvalidDefinition)?;
        Ok(Self {
            table: TableMapping::bundled(contents, &expected)?,
            module,
            retired,
        })
    }
}

impl SourceMapper for SecurityMapping {
    fn manifest(&self) -> &MappingManifest {
        self.table.manifest()
    }
    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        super::optional::windows_table(&self.table, source, self.retired)
    }
}
impl MappingModule for SecurityMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        self.module
    }
}
