#![allow(clippy::unwrap_used)]
use super::*;
use irmind_app::source_mapping::{
    SourceFormatV1, SourceMapper, SourceRecordV1,
    json::{SourceJsonLimits, decode_json_fields},
};
use irmind_domain::{
    CategorySet, CommonField, DecodeAnnotationsV1, EventCategory, EventOrigin, EventOutcome,
    EventType, EventTypeSet, IndexedTime, SourceDiscriminator,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const SECURITY: &str = "Microsoft-Windows-Security-Auditing";
const RDP: &str = "Microsoft-Windows-TerminalServices-RemoteConnectionManager";
const WMI: &str = "Microsoft-Windows-WMI-Activity";

#[path = "tests/indexed.rs"]
mod indexed;

fn source(id: &str, provider: &str, channel: &str, payload: &Value) -> SourceRecordV1 {
    fixture(
        id,
        provider,
        channel,
        payload,
        &FixtureOrigin {
            evidence: [7; 32],
            index: 17,
            file: "synthetic.evtx",
        },
    )
}

struct FixtureOrigin<'a> {
    evidence: [u8; 32],
    index: u64,
    file: &'a str,
}

fn fixture(
    id: &str,
    provider: &str,
    channel: &str,
    payload: &Value,
    origin: &FixtureOrigin<'_>,
) -> SourceRecordV1 {
    let mut event = json!({
        "System": {
            "Computer": "observer.example.invalid",
            "Provider": {"#attributes": {"Name": provider}},
            "Channel": channel,
            "EventID": id,
        }
    });
    event
        .as_object_mut()
        .unwrap()
        .extend(payload.as_object().unwrap().clone());
    SourceRecordV1::try_new(
        EventOrigin::try_new(
            EvidenceHash::from_bytes(origin.evidence),
            origin.index,
            None,
            "parser-evtx",
            "evtx-source-v1",
        )
        .unwrap(),
        origin.file,
        Some(IndexedTime::from_rfc3339("2026-01-02T03:04:05.1234567Z", false).unwrap()),
        SourceFormatV1::try_new(
            "evtx",
            "evtx-source-v1",
            BTreeMap::from([
                (SourceDiscriminator::Provider, provider.into()),
                (SourceDiscriminator::Channel, channel.into()),
                (SourceDiscriminator::RecordType, id.into()),
            ]),
        )
        .unwrap(),
        decode_json_fields(
            &serde_json::to_vec(&json!({"Event": event})).unwrap(),
            SourceJsonLimits::default(),
        )
        .unwrap(),
        DecodeAnnotationsV1::default(),
    )
    .unwrap()
}

struct Vector {
    definition: &'static str,
    id: &'static str,
    provider: &'static str,
    channel: &'static str,
    payload: Value,
    category: EventCategory,
    event_type: EventType,
    outcome: EventOutcome,
    expected: &'static [CommonField],
}

fn vectors() -> [Vector; 4] {
    [
        Vector {
            definition: "mapping-evtx-rdp-listener-261",
            id: "261",
            provider: RDP,
            channel: "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
            payload: json!({"UserData":{"EventXML":{"listenerName":"RDP-Tcp"}}}),
            category: EventCategory::Network,
            event_type: EventType::Connection,
            outcome: EventOutcome::Unknown,
            expected: &[CommonField::HostName],
        },
        Vector {
            definition: "mapping-evtx-security-4907",
            id: "4907",
            provider: SECURITY,
            channel: "Security",
            payload: json!({"EventData":{"SubjectUserName":"operator","SubjectDomainName":"EXAMPLE",
                "ObjectType":"Key","ObjectName":"TEST-KEY","ProcessId":"0x2a","ProcessName":"test.exe"}}),
            category: EventCategory::Configuration,
            event_type: EventType::Change,
            outcome: EventOutcome::Success,
            expected: &[
                CommonField::HostName,
                CommonField::UserName,
                CommonField::ProcessPid,
            ],
        },
        Vector {
            definition: "mapping-evtx-security-5379",
            id: "5379",
            provider: SECURITY,
            channel: "Security",
            payload: json!({"EventData":{"SubjectUserName":"operator","SubjectDomainName":"EXAMPLE",
                "ReadOperation":"enumeration","ReturnCode":"0"}}),
            category: EventCategory::Iam,
            event_type: EventType::Access,
            outcome: EventOutcome::Unknown,
            expected: &[CommonField::HostName, CommonField::UserName],
        },
        Vector {
            definition: "mapping-evtx-wmi-failure-5858",
            id: "5858",
            provider: WMI,
            channel: "Microsoft-Windows-WMI-Activity/Operational",
            payload: json!({"UserData":{"Operation_ClientFailure":{"ClientProcessId":42,
                "User":"EXAMPLE\\operator","ResultCode":"0x80041003"}}}),
            category: EventCategory::Api,
            event_type: EventType::Error,
            outcome: EventOutcome::Failure,
            expected: &[
                CommonField::HostName,
                CommonField::UserName,
                CommonField::ProcessPid,
            ],
        },
    ]
}

#[test]
fn registered_supplemental_evtx_tables_match_only_their_own_events() {
    let mut registry = ModuleRegistry::new();
    let root = tempfile::tempdir().unwrap();
    registry
        .add_source_decoder(Arc::new(irmind_mod_parser_evtx::EvtxParser::new(
            &root.path().join("unused"),
            root.path(),
        )))
        .unwrap();
    super::super::register_evtx(&mut registry).unwrap();
    let catalog = registry.mapping_catalog().unwrap();
    let manifests = catalog.manifests();
    let mut groups = BTreeMap::new();
    for manifest in manifests.clone() {
        for selector in manifest.selectors() {
            let keys = selector.discriminators();
            let group = (
                &keys[&SourceDiscriminator::Channel],
                &keys[&SourceDiscriminator::Provider],
            );
            if let Some(previous) = groups.insert(group, manifest.identity()) {
                assert_eq!(previous, manifest.identity());
            }
        }
    }
    assert_eq!(groups.len(), manifests.len());
    assert!(groups.len() <= 64);
    for vector in vectors() {
        let event = source(vector.id, vector.provider, vector.channel, &vector.payload);
        let (identity, mapped) = catalog.map(&event).unwrap();
        assert!(identity.unwrap().id().starts_with("mapping-evtx-windows-"));
        let common = &mapped.record().common;
        assert_eq!(common.origin(), event.origin());
        assert_eq!(common.event().outcome(), vector.outcome);
        assert_eq!(
            common.event().categories(),
            CategorySet::new([vector.category])
        );
        assert_eq!(
            common.event().types(),
            EventTypeSet::new([vector.event_type])
        );
        for field in vector.expected {
            assert!(common.context().get(*field).is_some(), "{field:?}");
        }
        let other_provider = source(vector.id, "Example-Other", vector.channel, &vector.payload);
        assert!(catalog.map(&other_provider).unwrap().0.is_none());
        let other_channel = source(vector.id, vector.provider, "Example-Other", &vector.payload);
        assert!(catalog.map(&other_channel).unwrap().0.is_none());
        let v2 = catalog.for_common_event_v2_case();
        let event = &v2.map(&event).unwrap().1.into_record().common;
        assert_eq!(event.schema(), irmind_domain::CommonEventSchema::V2);
        assert!(event.context().get(CommonField::WinlogChannel).is_some());
        assert_eq!(common.schema(), irmind_domain::CommonEventSchema::V1);
        assert!(common.context().get(CommonField::WinlogChannel).is_none());
    }
}

#[test]
fn existing_windows_rules_split_qualified_accounts_and_preserve_unqualified_observations() {
    use irmind_domain::{EntityIdentityScope, EntityRole};

    let mut registry = ModuleRegistry::new();
    let root = tempfile::tempdir().unwrap();
    registry
        .add_source_decoder(Arc::new(irmind_mod_parser_evtx::EvtxParser::new(
            &root.path().join("unused"),
            root.path(),
        )))
        .unwrap();
    super::super::register_evtx(&mut registry).unwrap();
    let catalog = registry
        .mapping_catalog()
        .unwrap()
        .for_common_event_v2_case();
    let task_provider = "Microsoft-Windows-TaskScheduler";
    let task_channel = "Microsoft-Windows-TaskScheduler/Operational";
    let wmi_channel = "Microsoft-Windows-WMI-Activity/Operational";

    for (id, template, key) in [
        ("106", "TaskRegisteredEvent", "UserContext"),
        ("140", "TaskUpdated", "UserName"),
        ("141", "TaskDeleted", "UserName"),
        ("5858", "", "User"),
    ] {
        for (raw, expected, scope) in [
            (r"EXAMPLE\operator", Some("operator"), Some("EXAMPLE")),
            ("operator", Some("operator"), None),
            (
                r"EXAMPLE\other\operator",
                Some(r"EXAMPLE\other\operator"),
                None,
            ),
            ("S-1-0-0", None, None),
            ("NULL SID", None, None),
        ] {
            let record = if id == "5858" {
                source(
                    id,
                    WMI,
                    wmi_channel,
                    &json!({
                        "UserData": {"Operation_ClientFailure": {"User":raw,"ClientProcessId":42}}
                    }),
                )
            } else {
                source(
                    id,
                    task_provider,
                    task_channel,
                    &json!({
                        "EventData": {"#attributes": {"Name":template}, (key):raw}
                    }),
                )
            };
            let (identity, output) = catalog.map(&record).unwrap();
            assert!(identity.is_some(), "{id}");
            assert!(
                output.diagnostics().is_empty(),
                "{id}: {:?}",
                output.diagnostics()
            );
            let common = &output.record().common;
            let name = common
                .observations()
                .values()
                .iter()
                .find(|obs| obs.field() == CommonField::UserName);
            assert_eq!(name.map(|obs| obs.entity().value()), expected, "{id}");
            if let Some(obs) = name {
                assert_eq!(obs.role(), EntityRole::Actor, "{id}");
                let actual = obs.entity().scope();
                let correct_scope = match (actual, scope) {
                    (EntityIdentityScope::Account(domain), Some(value)) => domain.as_str() == value,
                    (EntityIdentityScope::SourceRecord { .. }, None) => true,
                    _ => false,
                };
                assert!(correct_scope, "{id}: unexpected account scope {actual:?}");
            }
        }
    }
}

#[test]
fn missing_account_namespace_and_placeholder_pid_keep_the_audit_change() {
    let mapper = DEFINITIONS[1].compile().unwrap();
    let event = source(
        "4907",
        SECURITY,
        "Security",
        &json!({
            "EventData":{"SubjectUserName":"operator","SubjectDomainName":"-","ProcessId":"0x0","ProcessName":"N/A"}
        }),
    );
    let output = mapper.map(&event).unwrap();
    let common = &output.record().common;
    assert_eq!(common.event().outcome(), EventOutcome::Success);
    assert!(common.context().get(CommonField::ProcessPid).is_none());
    assert!(common.context().get(CommonField::UserDomain).is_none());
    assert!(common.context().get(CommonField::UserName).is_some());
}

#[test]
fn malformed_supplemental_fields_keep_other_values_and_preserve_historical_definitions() {
    let mut registry = ModuleRegistry::new();
    let root = tempfile::tempdir().unwrap();
    registry
        .add_source_decoder(Arc::new(irmind_mod_parser_evtx::EvtxParser::new(
            &root.path().join("unused"),
            root.path(),
        )))
        .unwrap();
    register(&mut registry).unwrap();
    let catalog = registry.mapping_catalog().unwrap();
    assert_eq!(catalog.manifests().len(), DEFINITIONS.len());

    for (vector, paths) in vectors().into_iter().zip([
        &[][..],
        &[
            ("/EventData/SubjectUserName", CommonField::UserName),
            ("/EventData/SubjectDomainName", CommonField::UserDomain),
            ("/EventData/ProcessName", CommonField::ProcessExecutable),
            ("/EventData/ProcessId", CommonField::ProcessPid),
        ],
        &[
            ("/EventData/SubjectUserName", CommonField::UserName),
            ("/EventData/SubjectDomainName", CommonField::UserDomain),
        ],
        &[
            (
                "/UserData/Operation_ClientFailure/ClientProcessId",
                CommonField::ProcessPid,
            ),
            (
                "/UserData/Operation_ClientFailure/User",
                CommonField::UserName,
            ),
        ],
    ]) {
        check_optional_fields(&catalog, &vector, paths);
    }
}

fn check_optional_fields(
    catalog: &irmind_app::source_mapping::MappingCatalog,
    vector: &Vector,
    paths: &[(&str, CommonField)],
) {
    use irmind_app::source_mapping::MappingDiagnostic;
    use irmind_domain::{MappingInputRefV1, MappingProfileV1};

    let definition = DEFINITIONS
        .iter()
        .find(|entry| entry.module.id == vector.definition)
        .unwrap();
    let Some((old_table, old_sha)) = definition.retired else {
        assert!(paths.is_empty());
        return;
    };
    let original = source(vector.id, vector.provider, vector.channel, &vector.payload);
    let (active, expected) = catalog.map(&original).unwrap();
    let old = compile_definition(old_table, old_sha).unwrap();
    let reference = old.manifest().snapshot().unwrap().reference().unwrap();
    assert_ne!(active.as_ref(), Some(reference.mapping()));
    let input = MappingInputRefV1::try_new(
        original.origin().source().clone(),
        EvidenceHash::from_bytes([7; 32]),
        1,
    )
    .unwrap();
    let profile = MappingProfileV1::try_new(vec![input], vec![reference.clone()]).unwrap();
    let historical = catalog.frozen_for_profile(&profile).unwrap();
    let (old_id, old_result) = historical.map(&original).unwrap();
    assert_eq!(old_id.as_ref(), Some(reference.mapping()));
    assert_eq!(old_result.record(), expected.record());

    for (path, omitted) in paths {
        assert!(expected.record().common.context().get(*omitted).is_some());
        for value in [
            json!("x".repeat(9000)),
            json!("hostile\0value"),
            json!(-1),
            json!({"value": "malformed"}),
            json!(["malformed"]),
            Value::Null,
        ] {
            let absent = value.is_null();
            let mut payload = vector.payload.clone();
            *payload.pointer_mut(path).unwrap() = value;
            let mutated = source(vector.id, vector.provider, vector.channel, &payload);
            let (same_id, result) = catalog.map(&mutated).unwrap();
            assert_eq!(same_id, active, "{path}");
            assert!(result.partition() == expected.partition(), "{path}");
            let common = &result.record().common;
            assert_eq!(common.event(), expected.record().common.event(), "{path}");
            for field in CommonField::all() {
                let before = expected.record().common.context().get(field);
                let after = common.context().get(field);
                assert_eq!(
                    after,
                    if field == *omitted { None } else { before },
                    "{path}"
                );
            }
            if !absent {
                assert!(
                    result
                        .diagnostics()
                        .contains(&MappingDiagnostic::UnsupportedValue)
                );
                assert!(old.map(&mutated).is_err());
            }
        }
    }
    let mut invalid_host = vector.payload.clone();
    invalid_host["System"] = json!({"Computer": {"invalid": true}});
    let wrong_partition = source(vector.id, vector.provider, vector.channel, &invalid_host);
    assert!(definition.compile().unwrap().map(&wrong_partition).is_err());
}
