use super::*;
use irmind_app::source_mapping::{
    SourceFormatV1, SourceRecordV1,
    json::{SourceJsonLimits, decode_json_fields},
};
use irmind_domain::{
    CommonField as F, EntityIdentityScope, EntityRole, EventOrigin, EventOutcome, IndexedTime,
    SourceDiscriminator,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn sources(name: &str) -> Vec<SourceRecordV1> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testkit/fixtures/mapping-evtx/protocol");
    std::fs::read_to_string(root.join(format!("{name}.jsonl")))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|frame| frame["kind"] == "record")
        .enumerate()
        .map(|(ordinal, frame)| source(ordinal as u64, &frame["event"]))
        .collect()
}
fn source(ordinal: u64, original: &Value) -> SourceRecordV1 {
    let system = &original["Event"]["System"];
    let provider = system["Provider"]["#attributes"]["Name"].as_str().unwrap();
    let channel = system["Channel"].as_str().unwrap();
    let id = system["EventID"].get("#text").unwrap_or(&system["EventID"]);
    SourceRecordV1::try_new(
        EventOrigin::try_new(
            EvidenceHash::from_bytes([7; 32]),
            ordinal,
            Some(4608),
            "parser-evtx",
            "evtx-source-v1",
        )
        .unwrap(),
        "synthetic.evtx",
        Some(IndexedTime::from_rfc3339("2026-11-01T00:00:00.1234567Z", false).unwrap()),
        SourceFormatV1::try_new(
            "evtx",
            "evtx-source-v1",
            BTreeMap::from([
                (SourceDiscriminator::Provider, provider.into()),
                (SourceDiscriminator::Channel, channel.into()),
                (
                    SourceDiscriminator::RecordType,
                    id.as_str().map_or_else(|| id.to_string(), str::to_owned),
                ),
            ]),
        )
        .unwrap(),
        decode_json_fields(
            &serde_json::to_vec(&original).unwrap(),
            SourceJsonLimits::default(),
        )
        .unwrap(),
        irmind_domain::DecodeAnnotationsV1::default(),
    )
    .unwrap()
}
fn original(source: &SourceRecordV1) -> Value {
    serde_json::from_str(
        &irmind_app::source_mapping::json::render_source_fields(source.fields()).unwrap(),
    )
    .unwrap()
}
#[test]
fn pinned_tables_cover_every_requested_id_and_preserve_original_data() {
    for (name, mapper, count) in [
        (
            "system",
            Box::new(SystemMapping::new().unwrap()) as Box<dyn SourceMapper>,
            1,
        ),
        ("powershell", Box::new(PowerShellMapping::new().unwrap()), 2),
        ("sysmon", Box::new(SysmonMapping::new().unwrap()), 5),
    ] {
        assert_eq!(sources(name).len(), count);
        for source in sources(name) {
            let out = mapper.map(&source).unwrap();
            assert!(out.record().common.event().categories().bits() != 0);
            assert_eq!(out.record().common.origin(), source.origin());
            assert_eq!(out.record().common.timestamp(), source.timestamp());
            assert!(
                out.record()
                    .indexed
                    .record
                    .text
                    .contains("synthetic-endpoint")
            );
        }
    }
    for (source, &id) in sources("security").iter().zip(SecurityMapping::EVENT_IDS) {
        let out = SecurityMapping::new(id).unwrap().map(source).unwrap();
        assert_ne!(out.record().common.event().categories().bits(), 0);
        assert_eq!(out.record().common.origin(), source.origin());
    }
}
#[test]
fn windows_authentication_failure_keeps_actor_target_and_source_ip_distinct() {
    let source = sources("security").remove(1);
    let output = SecurityMapping::new(4625).unwrap().map(&source).unwrap();
    let common = &output.record().common;
    assert_eq!(common.event().outcome(), EventOutcome::Failure);
    for (field, role, value) in [
        (F::UserName, EntityRole::Actor, "operator"),
        (F::UserTargetName, EntityRole::Target, "alice"),
        (F::SourceIp, EntityRole::Source, "203.0.113.77"),
    ] {
        assert!(
            common
                .observations()
                .values()
                .iter()
                .any(|o| o.field() == field && o.role() == role && o.entity().value() == value)
        );
    }
}
#[test]
fn missing_audit_state_is_unknown_and_no_network_address_is_invented() {
    let mapper = SecurityMapping::new(4776).unwrap();
    for (keyword, outcome) in [
        (None, EventOutcome::Unknown),
        (Some("0x8010000000000000"), EventOutcome::Failure),
        (Some("0x8020000000000000"), EventOutcome::Success),
    ] {
        let mut raw = original(sources("security").last().unwrap());
        if let Some(keyword) = keyword {
            raw["Event"]["System"]["Keywords"] = json!(keyword);
        }
        let out = mapper.map(&source(0, &raw)).unwrap();
        assert_eq!(out.record().common.event().outcome(), outcome);
        assert!(out.record().common.context().get(F::SourceIp).is_none());
    }
}
#[test]
fn process_creation_keeps_classification_when_optional_text_is_empty() {
    let events = sources("security");
    let offset = SecurityMapping::EVENT_IDS
        .iter()
        .position(|id| *id == 4688)
        .unwrap();
    let mut raw = original(&events[offset]);
    let mapper = SecurityMapping::new(4688).unwrap();
    raw["Event"]["System"]["Version"] = json!(2);
    raw["Event"]["EventData"]["CommandLine"] = json!("");
    for (index, parent) in ["synthetic-parent.exe", ""].into_iter().enumerate() {
        raw["Event"]["EventData"]["ParentProcessName"] = json!(parent);
        raw["Event"]["EventData"]["ProcessId"] = json!("0x0");
        let source = source(index as u64, &raw);
        let output = mapper.map(&source).unwrap();
        let event = &output.record().common;
        assert_eq!(
            event.event().categories().bits(),
            irmind_domain::CategorySet::new([irmind_domain::EventCategory::Process]).bits()
        );
        assert_eq!(event.event().outcome(), EventOutcome::Success);
        assert!(event.context().get(F::ProcessPid).is_some());
        assert!(event.context().get(F::ProcessCommandLine).is_none());
        assert!(event.context().get(F::ProcessParentPid).is_none());
        assert_eq!(
            event.context().get(F::ProcessParentExecutable).is_none(),
            parent.is_empty()
        );
        assert_eq!(event.origin(), source.origin());
        assert_eq!(
            serde_json::from_str::<Value>(&output.record().indexed.record.text).unwrap(),
            raw
        );
    }
}

#[test]
fn explicit_credentials_keep_unknown_logon_outcome_after_audit_success() {
    let events = sources("security");
    let offset = SecurityMapping::EVENT_IDS
        .iter()
        .position(|id| *id == 4648)
        .unwrap();
    let mut raw = original(&events[offset]);
    raw["Event"]["System"]["Keywords"] = json!("0x8020000000000000");
    let output = SecurityMapping::new(4648)
        .unwrap()
        .map(&source(0, &raw))
        .unwrap();
    assert_eq!(
        output.record().common.event().outcome(),
        EventOutcome::Unknown
    );
}

#[test]
fn documented_dash_markers_omit_only_projected_values() {
    let mut raw = original(&sources("security")[1]);
    for key in [
        "SubjectUserName",
        "SubjectUserSid",
        "SubjectDomainName",
        "TargetUserName",
        "TargetUserSid",
        "TargetDomainName",
        "IpAddress",
        "IpPort",
    ] {
        raw["Event"]["EventData"][key] = json!("-");
    }
    let out = SecurityMapping::new(4625)
        .unwrap()
        .map(&source(0, &raw))
        .unwrap();
    assert!(
        out.record()
            .common
            .observations()
            .values()
            .iter()
            .all(|o| o.entity().value() != "-")
    );
    assert!(
        out.record()
            .common
            .context()
            .get(F::UserTargetName)
            .is_none()
    );
    assert!(out.record().indexed.record.text.contains("TargetUserName"));
}

#[test]
fn provider_channel_and_unlisted_ids_do_not_infer_classification() {
    let mapper = SecurityMapping::new(4625).unwrap();
    let mut raw = original(&sources("security")[1]);
    raw["Event"]["System"]["Provider"]["#attributes"]["Name"] = json!("Unrelated-Provider");
    assert!(mapper.map(&source(0, &raw)).is_err());
    let mut raw = original(&sources("security")[1]);
    raw["Event"]["System"]["EventID"] = json!("9999");
    assert!(mapper.map(&source(0, &raw)).is_err());
}

#[test]
fn event_id_scalar_types_and_xml_qualifiers_have_identical_classification() {
    for (name, mapper) in [
        (
            "security",
            Box::new(SecurityMapping::new(4624).unwrap()) as Box<dyn SourceMapper>,
        ),
        ("system", Box::new(SystemMapping::new().unwrap())),
        ("powershell", Box::new(PowerShellMapping::new().unwrap())),
        ("sysmon", Box::new(SysmonMapping::new().unwrap())),
    ] {
        let original = original(&sources(name)[0]);
        let id: u16 = original["Event"]["System"]["EventID"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let first = mapper.map(&source(0, &original)).unwrap();
        for scalar in [
            json!(id),
            json!({"#attributes":{"Qualifiers":0},"#text":id}),
            json!({"#attributes":{"Qualifiers":"0"},"#text":id.to_string()}),
        ] {
            let mut raw = original.clone();
            raw["Event"]["System"]["EventID"] = scalar;
            let next = mapper.map(&source(0, &raw)).unwrap();
            assert_eq!(first.record().common.event(), next.record().common.event());
        }
    }
}
#[test]
fn reported_status_precedes_audit_keyword_fallback_and_missing_stays_unknown() {
    for id in [4768, 4769, 4776] {
        let mapper = SecurityMapping::new(id).unwrap();
        let fixture = sources("security").remove(
            SecurityMapping::EVENT_IDS
                .iter()
                .position(|n| *n == id)
                .unwrap(),
        );
        for (status, outcome) in [
            (Some("0x0"), EventOutcome::Success),
            (
                Some(if id == 4768 {
                    "0x6"
                } else if id == 4769 {
                    "0x7"
                } else {
                    "0xc000006a"
                }),
                EventOutcome::Failure,
            ),
            (None, EventOutcome::Unknown),
        ] {
            let mut raw = original(&fixture);
            if let Some(status) = status {
                raw["Event"]["EventData"]["Status"] = json!(status);
            }
            assert_eq!(
                mapper
                    .map(&source(0, &raw))
                    .unwrap()
                    .record()
                    .common
                    .event()
                    .outcome(),
                outcome
            );
        }
    }
}

mod identities;

#[test]
fn dns_analytical_ids_use_the_same_roles_and_keep_original_wire_metadata() {
    let mapper = DnsAnalyticalMapping::new().unwrap();
    for (event, outcome, role, remote) in [
        (256, EventOutcome::Unknown, EntityRole::Source, "Source"),
        (
            257,
            EventOutcome::Success,
            EntityRole::Destination,
            "Destination",
        ),
        (
            258,
            EventOutcome::Failure,
            EntityRole::Destination,
            "Destination",
        ),
    ] {
        let raw = json!({
            "Event": {
                "System": {
                    "Provider": {"#attributes": {"Name": "Microsoft-Windows-DNSServer"}},
                    "Channel": "Microsoft-Windows-DNSServer/Analytical",
                    "EventID": event,
                    "Computer": "synthetic-dns"
                },
                "EventData": {
                    remote: "203.0.113.77",
                    "InterfaceIP": "192.0.2.31",
                    "QNAME": "resolver.example.test.",
                    "QTYPE": 28,
                    "RCODE": if event == 258 { 3 } else { 0 },
                    "Port": "51390",
                    "PacketData": "0x1234"
                }
            }
        });
        let record = source(event, &raw);
        let normalized = mapper.map(&record).unwrap().into_record();
        assert_eq!(normalized.common.event().outcome(), outcome);
        assert!(
            normalized
                .common
                .observations()
                .values()
                .iter()
                .any(|obs| obs.role() == role && obs.entity().value() == "203.0.113.77")
        );
        assert_eq!(normalized.common.origin(), record.origin());
        assert!(normalized.indexed.record.text.contains("PacketData"));
    }
}

#[test]
fn approved_operations_map_only_reviewed_events_and_preserve_every_citation() {
    let events: Vec<Value> = serde_json::from_str(include_str!(
        "../../../testkit/fixtures/parser-evtx/proposed-v081/candidate-events.json"
    ))
    .unwrap();
    let mapping = OperationsMapping::new().unwrap();
    assert_eq!(mapping.manifest().selectors().len(), 9);
    assert_eq!(events.len(), 10);
    for (index, fixture) in events.iter().enumerate() {
        let row = source(index as u64, &json!({"Event": fixture["Event"]}));
        let result = mapping.map(&row).unwrap();
        let event = &result.record().common;
        let id = fixture["Event"]["System"]["EventID"].as_u64().unwrap();
        let data = &fixture["Event"]["EventData"];
        let baseline = MappingOutput::unclassified(
            &row,
            irmind_mapping_contracts::source_mapping::MappingDiagnostic::Unclassified,
        )
        .unwrap();
        assert_eq!(event.origin(), row.origin());
        assert_eq!(
            result.record().indexed.source_offset,
            baseline.record().indexed.source_offset
        );
        assert_eq!(
            result.record().indexed.record.text,
            baseline.record().indexed.record.text
        );
        assert_eq!(
            result.record().indexed.record.index,
            baseline.record().indexed.record.index
        );
        assert_eq!(
            event.event().categories().bits(),
            irmind_domain::CategorySet::new([irmind_domain::EventCategory::Configuration]).bits()
        );
        let expected = !(id == 7036 || id == 200 || id == 201 && data["ResultCode"] != json!(0));
        assert_eq!(
            event.event().outcome(),
            if expected {
                EventOutcome::Success
            } else {
                EventOutcome::Unknown
            }
        );
        let observations = event.observations().values();
        assert!(
            observations
                .iter()
                .any(|o| o.field() == F::HostName && o.role() == EntityRole::Observer)
        );
        let actors = observations
            .iter()
            .filter(|o| o.role() == EntityRole::Actor)
            .collect::<Vec<_>>();
        let actor = match id {
            2004..=2006 => Some((F::UserId, data["ModifyingUser"].as_str().unwrap())),
            106 => Some((F::UserName, data["UserContext"].as_str().unwrap())),
            140 | 141 => Some((F::UserName, data["UserName"].as_str().unwrap())),
            _ => None,
        };
        if let Some((field, value)) = actor {
            assert_eq!(actors.len(), 1);
            assert_eq!(actors[0].field(), field);
            assert_eq!(actors[0].entity().value(), value);
            assert!(matches!(
                actors[0].entity().scope(),
                EntityIdentityScope::SourceRecord { .. }
            ));
        } else {
            assert!(actors.is_empty());
        }
    }
}

#[test]
fn operations_reject_forged_selectors_and_do_not_infer_missing_outcomes_or_actor_ids() {
    let events: Vec<Value> = serde_json::from_str(include_str!(
        "../../../testkit/fixtures/parser-evtx/proposed-v081/candidate-events.json"
    ))
    .unwrap();
    let mapping = OperationsMapping::new().unwrap();
    let task = events
        .iter()
        .find(|r| r["Event"]["System"]["EventID"] == 201)
        .unwrap();
    for change in ["provider", "channel", "template"] {
        let mut row = task.clone();
        match change {
            "provider" => {
                row["Event"]["System"]["Provider"]["#attributes"]["Name"] = json!("Other");
            }
            "channel" => row["Event"]["System"]["Channel"] = json!("Other"),
            _ => row["Event"]["EventData"]["#attributes"]["Name"] = json!("Other"),
        }
        assert!(mapping.map(&source(0, &row)).is_err());
    }
    for value in [Value::Null, json!("0"), json!(-1), json!({}), json!(false)] {
        let mut row = task.clone();
        row["Event"]["EventData"]["ResultCode"] = value;
        let result = mapping.map(&source(0, &row)).unwrap();
        assert_eq!(
            result.record().common.event().outcome(),
            EventOutcome::Unknown
        );
    }
    let firewall = events
        .iter()
        .find(|r| r["Event"]["System"]["EventID"] == 2004)
        .unwrap();
    for invalid in [
        json!("alice"),
        json!("S-1-0-0"),
        json!("S-1-5-4294967296"),
        json!(42),
        json!({}),
    ] {
        let mut row = firewall.clone();
        row["Event"]["EventData"]["ModifyingUser"] = invalid;
        row["Event"]["EventData"]["ModifyingApplication"] = json!(42);
        let result = mapping.map(&source(0, &row)).unwrap();
        assert_eq!(
            result.record().common.event().outcome(),
            EventOutcome::Success
        );
        assert!(
            result
                .record()
                .common
                .observations()
                .values()
                .iter()
                .all(|o| o.role() != EntityRole::Actor)
        );
    }
}

#[test]
fn optional_windows_placeholders_keep_classification_and_original_in_each_table() {
    let mut fixtures: Vec<(Box<dyn SourceMapper>, SourceRecordV1)> = SecurityMapping::EVENT_IDS
        .iter()
        .copied()
        .zip(sources("security"))
        .map(|(id, event)| (Box::new(SecurityMapping::new(id).unwrap()) as Box<_>, event))
        .collect();
    fixtures.extend([
        (
            Box::new(SystemMapping::new().unwrap()) as Box<dyn SourceMapper>,
            sources("system").remove(0),
        ),
        (
            Box::new(PowerShellMapping::new().unwrap()),
            sources("powershell").remove(0),
        ),
        (
            Box::new(SysmonMapping::new().unwrap()),
            sources("sysmon").remove(0),
        ),
        (
            Box::new(DnsAnalyticalMapping::new().unwrap()),
            source(
                256,
                &json!({
                    "Event": {"System": {
                        "Provider": {"#attributes": {"Name": "Microsoft-Windows-DNSServer"}},
                        "Channel": "Microsoft-Windows-DNSServer/Analytical",
                        "EventID": 256, "Computer": "synthetic-dns"
                    }, "EventData": {"Source": "192.0.2.1", "QNAME": "example.test."}}
                }),
            ),
        ),
    ]);
    for (mapper, fixture) in fixtures {
        let baseline = mapper.map(&fixture).unwrap();
        assert_ne!(baseline.record().common.event().categories().bits(), 0);
        for marker in ["", "-", "N/A", "%%1793"] {
            let mut fields = original(&fixture);
            fields["Event"]["System"]["Computer"] = json!(marker);
            if fields["Event"]["System"]["Channel"] == "Security" {
                fields["Event"]["EventData"]["SubjectDomainName"] = json!(marker);
                fields["Event"]["EventData"]["TargetDomainName"] = json!(marker);
                fields["Event"]["EventData"]["SubjectUserSid"] = json!("NULL SID");
                fields["Event"]["EventData"]["TargetUserSid"] = json!("S-1-0-0");
            }
            let row = source(0, &fields);
            let result = mapper.map(&row);
            assert!(
                result.is_ok(),
                "{} with {marker:?}: {:?}",
                mapper.manifest().identity().id(),
                result.as_ref().err()
            );
            let projected = result.unwrap();
            assert_eq!(
                projected.record().common.event(),
                baseline.record().common.event()
            );
            assert!(projected.partition().host().is_empty());
            assert_eq!(projected.record().common.origin(), row.origin());
            assert_eq!(
                serde_json::from_str::<Value>(&projected.record().indexed.record.text).unwrap(),
                fields
            );
            assert!(
                projected
                    .record()
                    .common
                    .observations()
                    .values()
                    .iter()
                    .all(|item| {
                        !matches!(
                            item.entity().value(),
                            "" | "-" | "N/A" | "%%1793" | "NULL SID" | "S-1-0-0"
                        )
                    })
            );
        }
    }
}

#[test]
fn operations_keep_classification_when_optional_identifiers_are_unavailable() {
    let events: Vec<Value> = serde_json::from_str(include_str!(
        "../../../testkit/fixtures/parser-evtx/proposed-v081/candidate-events.json"
    ))
    .unwrap();
    let mapping = OperationsMapping::new().unwrap();
    for (index, fixture) in events.iter().enumerate() {
        let mut raw = json!({"Event": fixture["Event"]});
        let baseline = mapping.map(&source(index as u64, &raw)).unwrap();
        raw["Event"]["System"]["Computer"] = json!("N/A");
        for key in ["UserContext", "UserName", "ModifyingUser"] {
            if let Some(value) = raw["Event"]["EventData"].get_mut(key) {
                *value = json!("NULL SID");
            }
        }
        let row = source(index as u64, &raw);
        let output = mapping.map(&row).unwrap();
        assert_eq!(
            output.record().common.event(),
            baseline.record().common.event()
        );
        assert!(output.record().common.observations().values().is_empty());
        assert_eq!(output.record().common.origin(), row.origin());
        assert_eq!(
            serde_json::from_str::<Value>(&output.record().indexed.record.text).unwrap(),
            raw
        );
    }
}

#[test]
fn grouped_rules_require_the_exact_channel_provider_and_event() {
    for mapper in WindowsChannelMapping::all().unwrap() {
        for selector in mapper.manifest().selectors() {
            let native = selector.discriminators();
            let id = native[&SourceDiscriminator::RecordType].as_str();
            let channel = native[&SourceDiscriminator::Channel].as_str();
            let provider = native[&SourceDiscriminator::Provider].as_str();
            let mut raw = json!({
                "Event": {
                    "System": {
                        "Computer": "synthetic-host.invalid",
                        "EventID": id,
                        "Channel": channel,
                        "Provider": {"#attributes": {"Name": provider}},
                    },
                    "EventData": {},
                }
            });
            let expected = mapper.map(&source(0, &raw)).unwrap();
            let header = expected.record().common.event();
            assert!(header.categories().bits() != 0 || header.types().bits() != 0);

            for (field, wrong, valid) in [
                ("EventID", "65535", id),
                ("Channel", "Synthetic channel", channel),
            ] {
                raw["Event"]["System"][field] = json!(wrong);
                assert!(mapper.map(&source(0, &raw)).is_err());
                raw["Event"]["System"][field] = json!(valid);
            }
            raw["Event"]["System"]["Provider"]["#attributes"]["Name"] = json!("Synthetic provider");
            assert!(mapper.map(&source(0, &raw)).is_err());
        }
    }
}

#[test]
fn task_fields_are_versioned_and_the_xml_stays_in_the_original() {
    use irmind_domain::CommonEventSchema;

    let mut raw = json!({
        "Event": {
            "System": {
                "Computer": "synthetic-host.invalid",
                "EventID": 4698,
                "Channel": "Security",
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
            },
            "EventData": {
                "TaskName": "\\SyntheticTask",
                "TaskContent": "<Task><Actions/></Task>",
            }
        }
    });
    let row = source(0, &raw);
    let mapping = |schema| {
        WindowsChannelMapping::group(&[], schema)
            .unwrap()
            .into_iter()
            .find(|group| {
                group
                    .manifest()
                    .selectors()
                    .iter()
                    .any(|selector| selector.matches(&row))
            })
            .unwrap()
    };
    let old = mapping(CommonEventSchema::V1).map(&row).unwrap();
    let v2 = mapping(CommonEventSchema::V2);
    let new = v2.map(&row).unwrap();
    assert_eq!(old.record().common.event(), new.record().common.event());
    assert_eq!(new.record().common.event().code(), Some("4698"));
    assert!(
        old.record()
            .common
            .context()
            .get(F::WinlogTaskName)
            .is_none()
    );
    assert!(
        new.record()
            .common
            .context()
            .get(F::WinlogTaskName)
            .is_some()
    );
    assert!(
        new.record()
            .indexed
            .record
            .text
            .contains("<Task><Actions/></Task>")
    );

    raw["Event"]["EventData"]["TaskName"] = json!(["wrong type"]);
    let malformed = v2.map(&source(0, &raw)).unwrap();
    assert_eq!(
        malformed.record().common.event(),
        new.record().common.event()
    );
    assert!(
        malformed
            .record()
            .common
            .context()
            .get(F::WinlogTaskName)
            .is_none()
    );
}

#[test]
fn logon_identifier_and_type_are_host_scoped_and_versioned() {
    use irmind_domain::{CommonEventSchema, CommonValue};
    use std::sync::Arc;

    let security: Arc<dyn SourceMapper> = Arc::new(SecurityMapping::new(4624).unwrap());
    let mut raw = json!({
        "Event": {
            "System": {
                "Computer": "synthetic-host.invalid",
                "EventID": 4624,
                "Channel": "Security",
                "Provider": {"#attributes": {"Name": "Microsoft-Windows-Security-Auditing"}},
            },
            "EventData": {
                "TargetUserName": "synthetic-user", "TargetDomainName": "EXAMPLE",
                "TargetLogonId": "0x0000ABC", "LogonType": 10
            }
        }
    });
    let row = source(0, &raw);
    let select = |schema| {
        WindowsChannelMapping::group(std::slice::from_ref(&security), schema)
            .unwrap()
            .into_iter()
            .find(|group| {
                group
                    .manifest()
                    .selectors()
                    .iter()
                    .any(|selector| selector.matches(&row))
            })
            .unwrap()
    };
    let v1 = select(CommonEventSchema::V1).map(&row).unwrap();
    let mapping = select(CommonEventSchema::V2);
    let v2 = mapping.map(&row).unwrap();
    let common = &v2.record().common;
    assert!(matches!(common.context().get(F::WinlogLogonType),
        Some(CommonValue::Text(value)) if value.as_str() == "RemoteInteractive"));
    assert!(matches!(common.context().get(F::WinlogLogonId),
        Some(CommonValue::Text(value)) if value.as_str() == "0xabc"));
    assert!(common.observations().values().iter().any(|observation| {
        observation.field() == F::WinlogLogonId
            && matches!(observation.entity().scope(),
                EntityIdentityScope::Host(host) if host.as_str() == "synthetic-host.invalid")
    }));
    assert_eq!(common.clone().into_v1().unwrap(), v1.record().common);

    for invalid in [
        json!("x".repeat(5_000)),
        json!("0x2\t"),
        json!(42),
        json!({"value": "0x1"}),
        json!(["0x1"]),
        json!(null),
    ] {
        raw["Event"]["EventData"]["TargetLogonId"] = invalid;
        let result = mapping.map(&source(0, &raw)).unwrap();
        let event = &result.record().common;
        assert!(event.context().get(F::WinlogLogonId).is_none());
        assert_eq!(event.event(), common.event());
        assert_eq!(
            event.context().get(F::WinlogLogonType),
            common.context().get(F::WinlogLogonType)
        );
        assert_eq!(
            event.context().get(F::UserName),
            common.context().get(F::UserName)
        );
    }
}

#[test]
fn reviewed_windows_rules_keep_the_observer_and_scope_named_accounts() {
    use irmind_domain::{CommonEventSchema, EntityIdentityScope, EntityRole};

    for mapper in WindowsChannelMapping::group(&[], CommonEventSchema::V2).unwrap() {
        for selector in mapper.manifest().selectors() {
            let native = selector.discriminators();
            let id = native[&SourceDiscriminator::RecordType].as_str();
            let channel = &native[&SourceDiscriminator::Channel];
            let provider = &native[&SourceDiscriminator::Provider];
            let mut raw = json!({"Event":{
                "System":{"Computer":"review-host.invalid","EventID":id,"Channel":channel,
                    "Provider":{"#attributes":{"Name":provider}}},
                "EventData":{
                    "SubjectUserName":"actor", "SubjectDomainName":"LAB", "SubjectUserSid":"S-1-0-0",
                    "TargetUserName":"target", "TargetDomainName":"LAB", "TargetSid":"NULL SID",
                    "TargetUserSid":"NULL SID", "SubjectLogonId":"0x1234", "LogonID":"0x1234",
                    "NewTargetUserName":"target", "AccountName":"actor", "AccountDomain":"LAB",
                    "Detection User":r"LAB\subject", "Detection ID":"synthetic-detection",
                    "IpAddress":"192.0.2.17", "ClientAddress":"192.0.2.17"
                },
                "UserData":{
                    "EventXML":{"User":r"LAB\actor", "Address":"192.0.2.17", "Param1":"actor",
                        "Param2":"LAB", "Param3":"192.0.2.17", "SessionID":"4", "Session":"4",
                        "TargetSession":"4", "Reason":"11"},
                    "Operation_TemporaryEssStarted":{"User":r"LAB\actor"}
                }
            }});
            let output = mapper.map(&source(0, &raw)).unwrap();
            let event = &output.record().common;
            assert!(
                output.diagnostics().is_empty(),
                "{id}: {:?}",
                output.diagnostics()
            );
            assert!(
                event.observations().values().iter().any(|obs| {
                    obs.field() == F::HostName && obs.role() == EntityRole::Observer
                }),
                "{id}"
            );
            assert!(event.context().get(F::UserId).is_none(), "{id}");
            assert!(event.context().get(F::UserTargetId).is_none(), "{id}");
            for (field, role) in [
                (
                    F::UserName,
                    if matches!(id, "1116" | "1117") {
                        EntityRole::Subject
                    } else {
                        EntityRole::Actor
                    },
                ),
                (F::UserTargetName, EntityRole::Target),
            ] {
                if event.context().get(field).is_some() {
                    assert!(event.observations().values().iter().any(|obs| {
                        obs.field() == field && obs.role() == role && match (id, field) {
                            ("4740", F::UserTargetName) => matches!(obs.entity().scope(), EntityIdentityScope::SourceRecord { .. }),
                            _ => matches!(obs.entity().scope(), EntityIdentityScope::Account(domain) if domain.as_str()=="LAB"),
                        }
                    }), "{id}: {field:?}");
                }
            }
            if matches!(id, "4647" | "4778" | "4779") {
                assert!(event.observations().values().iter().any(|obs| {
                    obs.field() == F::WinlogLogonId && obs.entity().value() == "0x1234"
                        && matches!(obs.entity().scope(), EntityIdentityScope::Host(host) if host.as_str() == "review-host.invalid")
                }), "{id}");
            }
            check_session_action(id, event.event().action());
            assert_eq!(
                serde_json::from_str::<Value>(&output.record().indexed.record.text).unwrap(),
                raw
            );
            if id == "40" {
                for reason in [json!(5), json!(0), json!(99), json!(null)] {
                    raw["Event"]["UserData"]["EventXML"]["Reason"] = reason;
                    let output = mapper.map(&source(0, &raw)).unwrap();
                    assert_eq!(output.record().common.event().action(), None);
                }
            }
        }
    }
}

fn check_session_action(id: &str, action: Option<&str>) {
    let expected = match id {
        "23" => Some("session-logoff"),
        "4647" => Some("session-logoff-request"),
        "24" | "39" | "40" | "4779" => Some("session-disconnect"),
        "25" | "4778" => Some("session-reconnect"),
        _ => None,
    };
    assert_eq!(action, expected, "{id}");
}

#[test]
fn additional_windows_rules_preserve_classification_and_recorded_observer() {
    use irmind_domain::{CommonEventSchema, EntityRole};

    for mapper in WindowsChannelMapping::group(&[], CommonEventSchema::V2).unwrap() {
        for selector in mapper.manifest().selectors() {
            let native = selector.discriminators();
            let id = native[&SourceDiscriminator::RecordType].as_str();
            let channel = &native[&SourceDiscriminator::Channel];
            let provider = &native[&SourceDiscriminator::Provider];
            let raw = native_rule_fixture(id, channel, provider);
            let normal = mapper.map(&source(0, &raw)).unwrap();
            let common = &normal.record().common;
            assert!(
                common
                    .observations()
                    .values()
                    .iter()
                    .any(|observation| observation.field() == F::HostName
                        && observation.role() == EntityRole::Observer),
                "{channel}: {id}"
            );
            assert_additional_account(id, common);
            assert!(
                common
                    .observations()
                    .values()
                    .iter()
                    .all(|observation| !matches!(
                        observation.entity().value(),
                        "S-1-0-0" | "NULL SID"
                    )),
                "{id}"
            );
            let mut changed = raw.clone();
            for malformed in [
                json!(""),
                json!("a".repeat(5000)),
                json!("control\tline"),
                json!(32),
                json!({"invalid": true}),
                json!(["invalid"]),
                json!(null),
            ] {
                changed["Event"]["EventData"] = json!({
                    "SubjectUserName":malformed,
                    "TargetUserName":malformed,
                    "User":malformed,
                    "jobOwner":malformed,
                    "param7":malformed,
                    "ObjectName":malformed,
                    "SourceAddress":malformed,
                    "DestAddress":malformed,
                    "Name":raw["Event"]["EventData"]["Name"],
                    "Value":malformed,
                    "ProcessName":malformed,
                    "ProcessId":malformed,
                });
                let mapped = mapper.map(&source(0, &changed)).unwrap();
                assert_eq!(mapped.record().common.event(), common.event(), "{id}");
                assert_eq!(
                    mapped.record().common.context().get(F::HostName),
                    common.context().get(F::HostName),
                    "{id}"
                );
            }
        }
    }
}

fn native_rule_fixture(id: &str, channel: &str, provider: &str) -> Value {
    json!({"Event":{
        "System":{"Computer":"observer.invalid","EventID":id,"Channel":channel,
            "Provider":{"#attributes":{"Name":provider}}},
        "EventData":{
            "SubjectUserName":r"LAB\actor","SubjectUserSid":"S-1-0-0",
            "TargetUserName":r"LAB\target","TargetSid":"NULL SID",
            "User":r"LAB\subject","param7":r"LAB\caller","jobOwner":r"LAB\owner",
            "ObjectName":"C:\\example.txt","ObjectType":"File",
            "Name":if id == "1024" { "Server Name" } else { "ServerAddress" },
            "Value":"192.0.2.21",
            "SourceAddress":"192.0.2.22","DestAddress":"192.0.2.23",
            "ProcessId":"0x1234","ProcessID":"4660","CallerProcessId":"0x1234"
        },
        "UserData":{"RuleAndFileData":{"TargetUser":"S-1-0-0","FilePath":"C:\\example.txt"}}
    }})
}

fn assert_additional_account(id: &str, common: &irmind_domain::CommonEventV1) {
    use irmind_domain::{CommonValue, EntityIdentityScope};
    if let Some(CommonValue::Text(user)) = common.context().get(F::UserName)
        && matches!(
            id,
            "3" | "1006"
                | "1007"
                | "1008"
                | "1074"
                | "4656"
                | "4657"
                | "4660"
                | "4663"
                | "4673"
                | "4674"
                | "4616"
                | "4798"
                | "4799"
                | "4727"
                | "4729"
                | "4731"
                | "4733"
                | "4735"
                | "4737"
                | "4741"
                | "4742"
                | "4743"
        )
    {
        assert!(!user.as_str().contains('\\'), "{id}");
        assert!(
            common
                .observations()
                .values()
                .iter()
                .any(|observation| observation.field() == F::UserName
                    && matches!(observation.entity().scope(), EntityIdentityScope::Account(domain)
                    if domain.as_str() == "LAB")),
            "{id}"
        );
    }
}

#[test]
fn network_permission_and_rdp_initiation_keep_unknown_outcome() {
    use irmind_domain::{CommonEventSchema, EventOutcome};
    let catalog = WindowsChannelMapping::group(&[], CommonEventSchema::V2).unwrap();
    let cases = [
        ("5156", "Security", "Microsoft-Windows-Security-Auditing"),
        ("5158", "Security", "Microsoft-Windows-Security-Auditing"),
        (
            "1024",
            "Microsoft-Windows-TerminalServices-RDPClient/Operational",
            "Microsoft-Windows-TerminalServices-ClientActiveXCore",
        ),
        (
            "1102",
            "Microsoft-Windows-TerminalServices-RDPClient/Operational",
            "Microsoft-Windows-TerminalServices-ClientActiveXCore",
        ),
    ];
    for (id, channel, provider) in cases {
        let input = source(
            0,
            &json!({"Event":{"System":{"Computer":"observer.invalid",
            "EventID":id,"Channel":channel,"Provider":{"#attributes":{"Name":provider}}},"EventData":{}}}),
        );
        let results: Vec<_> = catalog
            .iter()
            .filter_map(|mapping| mapping.map(&input).ok())
            .collect();
        assert_eq!(results.len(), 1);
        assert_eq!(
            results[0].record().common.event().outcome(),
            EventOutcome::Unknown
        );
    }
}

#[test]
fn rdp_client_projects_only_the_matching_destination_type() {
    let channel = "Microsoft-Windows-TerminalServices-RDPClient/Operational";
    let provider = "Microsoft-Windows-TerminalServices-ClientActiveXCore";
    for id in ["1024", "1102"] {
        let mut raw = native_rule_fixture(id, channel, provider);
        let mapper = WindowsChannelMapping::group(&[], irmind_domain::CommonEventSchema::V2)
            .unwrap()
            .into_iter()
            .find(|mapper| {
                mapper.manifest().selectors().iter().any(|selector| {
                    selector
                        .discriminators()
                        .get(&SourceDiscriminator::Channel)
                        .is_some_and(|value| value == channel)
                })
            })
            .unwrap();
        for (value, ip, domain) in [
            ("192.0.2.21", true, false),
            ("2001:db8::1", true, false),
            ("workstation", false, true),
            ("work_station", false, true),
            ("work_station.example.test", false, true),
            ("rdp.example.test", false, true),
            ("", false, false),
            ("host\tname", false, false),
            ("https://example.test/", false, false),
        ] {
            raw["Event"]["EventData"]["Value"] = json!(value);
            let result = mapper.map(&source(0, &raw)).unwrap();
            let fields = result.record().common.context();
            assert_eq!(fields.get(F::DestinationIp).is_some(), ip, "{id} {value:?}");
            assert_eq!(
                fields.get(F::DestinationDomain).is_some(),
                domain,
                "{id} {value:?}"
            );
        }
    }
}
