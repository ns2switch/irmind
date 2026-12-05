//! Event-specific projections for SCM, Windows Firewall and Task Scheduler.
use std::collections::{BTreeMap, BTreeSet};

use irmind_domain::{
    BoundedObservations, COMMON_EVENT_V1, CategorySet, CommonEventV1, CommonField, CommonValue,
    EntityIdentityScope, EntityObservation, EntityRole, EventCategory, EventContextV1,
    EventHeaderV1, EventKind, EventOutcome, EventText, EventType, EventTypeSet, EvidenceHash,
    ObservedEntity, ObservedEntityKind, SourceDiscriminator,
};
use irmind_mapping_contracts::{
    PartitionProfile, SourceMapper,
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{
        MappingDiagnostic, MappingError, MappingIdentityV1, MappingManifest, MappingOutput,
        MappingPartition, MappingProvenance, SelectorCondition, SelectorPredicate, SelectorScalar,
        SourcePath, SourceRecordV1, SourceSelector, SourceValue,
    },
};

const BUILD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/native-mapping-manifest.bin"));
const MODULE: ModuleManifest = ModuleManifest {
    id: "mapping-evtx-operations",
    version: "0.1.0",
    ports: &[ModulePort::SourceMapper],
    tools: &[],
    config: &[],
};
const FIREWALL: &str = "Microsoft-Windows-Windows Firewall With Advanced Security";
const FIREWALL_CHANNEL: &str = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall";
const TASKS: &str = "Microsoft-Windows-TaskScheduler";
const TASK_CHANNEL: &str = "Microsoft-Windows-TaskScheduler/Operational";

const EVENTS: [(&str, &str, &str, Option<&str>, EventType); 9] = [
    (
        "System",
        "Service Control Manager",
        "7036",
        None,
        EventType::Change,
    ),
    (
        FIREWALL_CHANNEL,
        FIREWALL,
        "2004",
        None,
        EventType::Creation,
    ),
    (FIREWALL_CHANNEL, FIREWALL, "2005", None, EventType::Change),
    (
        FIREWALL_CHANNEL,
        FIREWALL,
        "2006",
        None,
        EventType::Deletion,
    ),
    (
        TASK_CHANNEL,
        TASKS,
        "106",
        Some("TaskRegisteredEvent"),
        EventType::Creation,
    ),
    (
        TASK_CHANNEL,
        TASKS,
        "140",
        Some("TaskUpdated"),
        EventType::Change,
    ),
    (
        TASK_CHANNEL,
        TASKS,
        "141",
        Some("TaskDeleted"),
        EventType::Deletion,
    ),
    (
        TASK_CHANNEL,
        TASKS,
        "200",
        Some("ActionStart"),
        EventType::Start,
    ),
    (
        TASK_CHANNEL,
        TASKS,
        "201",
        Some("ActionSuccess"),
        EventType::End,
    ),
];

pub struct OperationsMapping(MappingManifest);

impl OperationsMapping {
    pub fn new() -> Result<Self, MappingError> {
        let hash = EvidenceHash::from_bytes(irmind_mapping_contracts::sha256(BUILD));
        let identity = MappingIdentityV1::try_new(
            MODULE.id,
            &format!("evtx-operations-v1-{}", hash.as_str()),
            COMMON_EVENT_V1,
            hash,
        )
        .map_err(|_| MappingError::InvalidManifest)?;
        let selectors = EVENTS
            .iter()
            .map(|(channel, provider, event, template, _)| {
                let when = template
                    .map(|name| {
                        Ok(SelectorCondition {
                            path: SourcePath::keys(&["Event", "EventData", "#attributes", "Name"])
                                .map_err(|_| MappingError::InvalidDefinition)?,
                            predicate: SelectorPredicate::Exact(SelectorScalar::Text(name.into())),
                        })
                    })
                    .transpose()?
                    .into_iter()
                    .collect();
                SourceSelector::try_new(
                    "parser-evtx",
                    BTreeSet::from(["evtx-source-v1".into()]),
                    Some(("evtx".into(), "evtx-source-v1".into())),
                    BTreeMap::from([
                        (SourceDiscriminator::Channel, (*channel).into()),
                        (SourceDiscriminator::Provider, (*provider).into()),
                        (SourceDiscriminator::RecordType, (*event).into()),
                    ]),
                    when,
                )
            })
            .collect::<Result<Vec<_>, MappingError>>()?;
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
impl MappingModule for OperationsMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        &MODULE
    }
}
impl SourceMapper for OperationsMapping {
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
        let read = |key| event.field("EventData").and_then(|data| data.field(key));
        let host = event
            .field("System")
            .and_then(|system| system.field("Computer"))
            .and_then(SourceValue::as_text)
            .filter(|v| valid_text(v))
            .unwrap_or("");
        let event_id = source
            .format()
            .discriminators()
            .get(&SourceDiscriminator::RecordType)
            .ok_or(MappingError::UnsupportedSourceValue)?;
        let (provider, event_type) = EVENTS
            .iter()
            .find_map(|(_, provider, id, _, effect)| {
                (event_id == id).then_some((*provider, *effect))
            })
            .ok_or(MappingError::UnsupportedSourceValue)?;
        let outcome = match event_id.as_str() {
            "7036" | "200" => EventOutcome::Unknown,
            "201" if !matches!(read("ResultCode"), Some(SourceValue::Number(n)) if n.as_str() == "0") => {
                EventOutcome::Unknown
            }
            _ => EventOutcome::Success,
        };
        let (context, observations) = project_fields(source, host, event, provider, event_id)?;
        let common = CommonEventV1::try_new(
            source.origin().clone(),
            source.timestamp(),
            EventHeaderV1::new(
                CategorySet::new([EventCategory::Configuration]),
                EventTypeSet::new([event_type]),
                outcome,
                EventKind::Event,
            ),
            context,
            BoundedObservations::try_new(observations).map_err(|_| MappingError::InvalidOutput)?,
        )
        .map_err(|_| MappingError::InvalidOutput)?;
        let original =
            MappingOutput::unclassified(source, MappingDiagnostic::Unclassified)?.into_record();
        let partition = MappingPartition::try_new(PartitionProfile::EndpointHost, "", "", host)?;
        MappingOutput::try_new(source, original.indexed, common, partition, Vec::new())
    }
}

fn project_fields(
    source: &SourceRecordV1,
    host: &str,
    event: &SourceValue,
    provider: &str,
    event_id: &str,
) -> Result<(EventContextV1, Vec<EntityObservation>), MappingError> {
    let text = |field| {
        event
            .field("EventData")
            .and_then(|data| data.field(field))
            .and_then(SourceValue::as_text)
    };
    let mut context = EventContextV1::default();
    let mut observations = Vec::new();
    add_observation(
        &mut context,
        &mut observations,
        CommonField::HostName,
        host,
        ObservedEntityKind::Host,
        EntityRole::Observer,
        EventText::identifier(host)
            .ok()
            .map(EntityIdentityScope::Host),
    );
    if provider == FIREWALL {
        for (field, key) in [
            (CommonField::RuleId, "RuleId"),
            (CommonField::RuleName, "RuleName"),
            (CommonField::ProcessExecutable, "ModifyingApplication"),
        ] {
            if let Some(value) = text(key).filter(|value| valid_text(value))
                && let Ok(value) = EventText::new(value)
            {
                context
                    .try_insert(field, CommonValue::Text(value))
                    .map_err(|_| MappingError::InvalidOutput)?;
            }
        }
    }
    let actor = match event_id {
        "2004" | "2005" | "2006" => text("ModifyingUser")
            .filter(|value| windows_sid(value))
            .map(|value| (CommonField::UserId, value)),
        "106" => text("UserContext").map(|value| (CommonField::UserName, value)),
        "140" | "141" => text("UserName").map(|value| (CommonField::UserName, value)),
        _ => None,
    };
    if let Some((field, value)) = actor {
        add_observation(
            &mut context,
            &mut observations,
            field,
            value,
            ObservedEntityKind::User,
            EntityRole::Actor,
            Some(EntityIdentityScope::SourceRecord {
                source: source.origin().source().clone(),
                record: source.origin().record(),
            }),
        );
    }
    Ok((context, observations))
}

fn valid_text(value: &str) -> bool {
    !super::optional::missing_identifier(value)
        && !matches!(value, "S-1-0-0" | "NULL SID")
        && !value.chars().any(char::is_control)
}
fn add_observation(
    context: &mut EventContextV1,
    observations: &mut Vec<EntityObservation>,
    field: CommonField,
    value: &str,
    kind: ObservedEntityKind,
    role: EntityRole,
    scope: Option<EntityIdentityScope>,
) {
    if !valid_text(value) {
        return;
    }
    if let Some(scope) = scope
        && let Ok(entity) = ObservedEntity::try_new(kind, value, scope)
        && let Ok(observation) = EntityObservation::try_new(entity, role, field)
        && let Ok(value) = EventText::new(value)
        && context.try_insert(field, CommonValue::Text(value)).is_ok()
    {
        observations.push(observation);
    }
}
pub(super) fn windows_sid(value: &str) -> bool {
    let Some(value) = value.strip_prefix("S-1-") else {
        return false;
    };
    let mut parts = value.split('-');
    let Some(authority) = parts.next() else {
        return false;
    };
    let authority = if let Some(hex) = authority.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else if authority.bytes().all(|byte| byte.is_ascii_digit()) {
        authority.parse::<u64>().ok()
    } else {
        None
    };
    (1..=15).contains(&parts.clone().count())
        && authority.is_some_and(|id| id > 0 && id < (1 << 48))
        && parts
            .all(|value| value.bytes().all(|b| b.is_ascii_digit()) && value.parse::<u32>().is_ok())
}
