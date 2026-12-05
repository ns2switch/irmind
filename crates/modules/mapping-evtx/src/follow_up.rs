//! Finite additional Windows event projections; inputs remain searchable in full.
mod channels;
mod fields;
mod security;
pub(super) mod sysmon;

use fields::Fields;
use irmind_domain::{
    BoundedObservations, COMMON_EVENT_V1, CategorySet, CommonEventV1, EventCategory, EventHeaderV1,
    EventKind, EventOutcome, EventType, EventTypeSet, EvidenceHash, SourceDiscriminator,
};
use irmind_mapping_contracts::{
    PartitionProfile, SourceMapper,
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{
        MappingDiagnostic, MappingError, MappingIdentityV1, MappingManifest, MappingOutput,
        MappingPartition, MappingProvenance, SourceRecordV1, SourceSelector, SourceValue,
    },
};
use std::collections::{BTreeMap, BTreeSet};

const BUILD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/native-mapping-manifest.bin"));
const MODULE: ModuleManifest = ModuleManifest {
    id: "mapping-evtx-forensic",
    version: "0.1.0",
    ports: &[ModulePort::SourceMapper],
    tools: &[],
    config: &[],
};
type Family = (&'static str, &'static str, &'static [&'static str]);
const SECURITY: &str = "Security";
const SECURITY_PROVIDER: &str = "Microsoft-Windows-Security-Auditing";
const EVENTLOG_PROVIDER: &str = "Microsoft-Windows-Eventlog";
const FAMILIES: &[Family] = &[
    (SECURITY, SECURITY_PROVIDER, security::EVENTS),
    (SECURITY, EVENTLOG_PROVIDER, &["1102"]),
];

pub struct ForensicMapping(MappingManifest);

impl ForensicMapping {
    pub fn new() -> Result<Self, MappingError> {
        let hash = EvidenceHash::from_bytes(irmind_mapping_contracts::sha256(BUILD));
        let identity = MappingIdentityV1::try_new(
            MODULE.id,
            &format!("evtx-forensic-v1-{}", hash.as_str()),
            COMMON_EVENT_V1,
            hash,
        )
        .map_err(|_| MappingError::InvalidManifest)?;
        let selectors = FAMILIES
            .iter()
            .chain(channels::FAMILIES)
            .flat_map(|(channel, provider, ids)| {
                ids.iter().map(|id| selector(channel, provider, id))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self(MappingManifest::try_new(
            identity,
            selectors,
            MappingProvenance::NativeBuild {
                manifest: BUILD.to_vec(),
            },
            false,
        )?))
    }
}

fn selector(channel: &str, provider: &str, id: &str) -> Result<SourceSelector, MappingError> {
    SourceSelector::try_new(
        "parser-evtx",
        BTreeSet::from(["evtx-source-v1".into()]),
        Some(("evtx".into(), "evtx-source-v1".into())),
        BTreeMap::from([
            (SourceDiscriminator::Channel, channel.into()),
            (SourceDiscriminator::Provider, provider.into()),
            (SourceDiscriminator::RecordType, id.into()),
        ]),
        Vec::new(),
    )
}

impl MappingModule for ForensicMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        &MODULE
    }
}
impl SourceMapper for ForensicMapping {
    fn manifest(&self) -> &MappingManifest {
        &self.0
    }

    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        if !self
            .0
            .selectors()
            .iter()
            .any(|selector| selector.matches(source))
        {
            return Err(MappingError::UnsupportedSourceValue);
        }
        let event = source
            .fields()
            .field("Event")
            .ok_or(MappingError::UnsupportedSourceValue)?;
        let discriminators = source.format().discriminators();
        let id = discriminators
            .get(&SourceDiscriminator::RecordType)
            .ok_or(MappingError::UnsupportedSourceValue)?
            .as_str();
        let channel = discriminators
            .get(&SourceDiscriminator::Channel)
            .ok_or(MappingError::UnsupportedSourceValue)?
            .as_str();
        let mut fields = Fields::new(source, event.field("System"));
        let classification = if channel == SECURITY {
            security::project(&mut fields, event, id)
        } else {
            channels::project(&mut fields, event, channel, id)
                .ok_or(MappingError::UnsupportedSourceValue)?
        };
        let common = CommonEventV1::try_new(
            source.origin().clone(),
            source.timestamp(),
            classification.header(),
            fields.context,
            BoundedObservations::try_new(fields.observations)
                .map_err(|_| MappingError::InvalidOutput)?,
        )
        .map_err(|_| MappingError::InvalidOutput)?;
        let indexed = MappingOutput::unclassified(source, MappingDiagnostic::Unclassified)?
            .into_record()
            .indexed;
        let partition = MappingPartition::try_new(
            PartitionProfile::EndpointHost,
            "",
            "",
            fields.host.unwrap_or(""),
        )?;
        MappingOutput::try_new(source, indexed, common, partition, Vec::new())
    }
}

struct Classification(EventCategory, EventType, EventOutcome);
impl Classification {
    fn header(self) -> EventHeaderV1 {
        EventHeaderV1::new(
            CategorySet::new([self.0]),
            EventTypeSet::new([self.1]),
            self.2,
            EventKind::Event,
        )
    }
}

fn nested<'a>(root: &'a SourceValue, path: &[&str]) -> Option<&'a SourceValue> {
    path.iter().try_fold(root, |field, name| field.field(name))
}
