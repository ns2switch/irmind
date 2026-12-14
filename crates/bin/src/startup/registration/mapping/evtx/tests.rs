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

fn source(id: &str, provider: &str, channel: &str, payload: &Value) -> SourceRecordV1 {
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
            EvidenceHash::from_bytes([7; 32]),
            17,
            None,
            "parser-evtx",
            "evtx-source-v1",
        )
        .unwrap(),
        "synthetic.evtx",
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

fn vectors() -> [Vector; 5] {
    [
        Vector {
            definition: "mapping-evtx-rdp-connection-1149",
            id: "1149",
            provider: RDP,
            channel: "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
            payload: json!({"UserData":{"EventXML":{
                "Param1":"operator","Param2":"EXAMPLE","Param3":"192.0.2.14"
            }}}),
            category: EventCategory::Network,
            event_type: EventType::Connection,
            outcome: EventOutcome::Unknown,
            expected: &[
                CommonField::HostName,
                CommonField::UserName,
                CommonField::UserDomain,
                CommonField::SourceIp,
            ],
        },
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
    assert_eq!(catalog.manifests().len(), 27);
    for vector in vectors() {
        let event = source(vector.id, vector.provider, vector.channel, &vector.payload);
        let (identity, mapped) = catalog.map(&event).unwrap();
        assert_eq!(identity.unwrap().id(), vector.definition);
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
