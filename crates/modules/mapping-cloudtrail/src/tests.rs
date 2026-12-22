use super::*;
use irmind_app::{
    CancellationToken, SourceDecoder,
    source_mapping::{MappingCatalog, SourceInput, SourceMetadata},
};
use irmind_domain::{CommonField, EntityRole, EventCategory, EventOutcome, SourceReferenceV1};
use serde_json::{Value, json};
use std::sync::Arc;
const FIXTURE: &[u8] =
    include_bytes!("../../../testkit/fixtures/common/cloudtrail-console-login.jsonl");
fn decode(value: &Value) -> SourceRecordV1 {
    let bytes = serde_json::to_vec(value).unwrap();
    let cancel = CancellationToken::new();
    let mut records = Vec::new();
    let report = irmind_mod_parser_json::JsonSourceDecoder
        .decode_reader(
            SourceInput {
                metadata: SourceMetadata {
                    source: &SourceReferenceV1::file("cloudtrail.json").unwrap(),
                    evidence_hash: irmind_app::sha256(&bytes),
                    time_context: None,
                    cluster_context: None,
                    cancel: &cancel,
                },
                reader: &mut std::io::Cursor::new(bytes),
            },
            &mut |record| {
                record.inspect(|r| records.push(r.clone()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!((report.accepted, report.rejected), (1, 0));
    records.remove(0)
}
fn fixture() -> Value {
    serde_json::from_slice(FIXTURE).unwrap()
}
#[test]
fn included_definition_has_a_fixed_digest_and_passes_the_shared_contract() {
    let mapper = CloudTrailMapping::new().unwrap();
    assert_eq!(
        SourceMapper::manifest(&mapper)
            .identity()
            .implementation()
            .as_str(),
        DIGEST
    );
    irmind_testkit::run_source_mapping_contract(
        Arc::new(irmind_mod_parser_json::JsonSourceDecoder),
        Arc::new(mapper),
        "cloudtrail.json",
        FIXTURE,
        1,
    )
    .unwrap();
}
#[test]
fn console_login_uses_documented_result_values_and_never_infers_missing_success() {
    let mapper = CloudTrailMapping::new().unwrap();
    for (status, expected) in [
        (Some("Success"), EventOutcome::Success),
        (Some("Failure"), EventOutcome::Failure),
        (None, EventOutcome::Unknown),
    ] {
        let mut value = fixture();
        value["responseElements"] = status.map_or(Value::Null, |s| json!({"ConsoleLogin":s}));
        let source = decode(&value);
        let output = mapper.map(&source).unwrap();
        assert!(
            output
                .record()
                .common
                .event()
                .categories()
                .contains(EventCategory::Authentication)
        );
        assert_eq!(output.record().common.event().outcome(), expected);
        assert_eq!(output.record().common.origin(), source.origin());
        assert_eq!(output.record().common.timestamp(), source.timestamp());
    }
}
#[test]
fn exact_operations_and_api_form_control_outcome_without_action_name_guessing() {
    let mapper = CloudTrailMapping::new().unwrap();
    for (event_type, error, expected) in [
        (Some("AwsApiCall"), None, EventOutcome::Success),
        (
            Some("AwsApiCall"),
            Some("AccessDenied"),
            EventOutcome::Failure,
        ),
        (None, None, EventOutcome::Unknown),
    ] {
        let mut value = fixture();
        value["eventSource"] = json!("sts.amazonaws.com");
        value["eventName"] = json!("AssumeRole");
        value.as_object_mut().unwrap().remove("eventType");
        if let Some(t) = event_type {
            value["eventType"] = json!(t);
        }
        if let Some(e) = error {
            value["errorCode"] = json!(e);
        }
        assert_eq!(
            mapper
                .map(&decode(&value))
                .unwrap()
                .record()
                .common
                .event()
                .outcome(),
            expected
        );
    }
    let mut value = fixture();
    value["eventName"] = json!("LooksLikeAdminAuthenticationSuccess");
    let output = mapper.map(&decode(&value)).unwrap();
    assert_eq!(output.record().common.event().categories().bits(), 0);
    assert_eq!(
        output.record().common.event().outcome(),
        EventOutcome::Unknown
    );
}
#[test]
fn actor_target_and_account_namespaces_are_preserved_without_process_inference() {
    let mapper = CloudTrailMapping::new().unwrap();
    let mut value = fixture();
    value["requestParameters"] = json!({"userName":"alice","pid":42});
    let first = mapper.map(&decode(&value)).unwrap();
    let obs = first.record().common.observations().values();
    let actor = obs
        .iter()
        .find(|o| o.field() == CommonField::UserName)
        .unwrap();
    let target = obs
        .iter()
        .find(|o| o.field() == CommonField::UserTargetName)
        .unwrap();
    assert_eq!(actor.entity(), target.entity());
    assert_eq!(
        (actor.role(), target.role()),
        (EntityRole::Actor, EntityRole::Target)
    );
    value["requestParameters"]["userName"] = json!("bob");
    let distinct = mapper.map(&decode(&value)).unwrap();
    assert!(
        distinct
            .record()
            .common
            .observations()
            .values()
            .iter()
            .any(|o| o.role() == EntityRole::Target && o.entity().value() == "bob")
    );
    value["recipientAccountId"] = json!("444455556666");
    value["userIdentity"]["accountId"] = json!("444455556666");
    let other = mapper.map(&decode(&value)).unwrap();
    let other_actor = other
        .record()
        .common
        .observations()
        .values()
        .iter()
        .find(|o| o.field() == CommonField::UserName)
        .unwrap();
    assert_ne!(actor.entity(), other_actor.entity());
    assert!(
        !other
            .record()
            .common
            .observations()
            .values()
            .iter()
            .any(|o| o.entity().kind() == irmind_domain::ObservedEntityKind::Process)
    );
}
#[test]
fn generic_and_cloudtrail_selectors_are_disjoint_and_overlap_is_still_an_error() {
    let catalog = MappingCatalog::freeze(
        vec![Arc::new(irmind_mod_parser_json::JsonSourceDecoder)],
        vec![
            Arc::new(CloudTrailMapping::new().unwrap()),
            Arc::new(
                irmind_mod_mapping_json_compat::JsonCompatibilityMapping::generic_only().unwrap(),
            ),
        ],
    )
    .unwrap();
    assert_eq!(
        catalog.map(&decode(&fixture())).unwrap().0.unwrap().id(),
        "mapping-cloudtrail"
    );
    let mut generic = fixture();
    generic.as_object_mut().unwrap().remove("eventVersion");
    assert_eq!(
        catalog.map(&decode(&generic)).unwrap().0.unwrap().id(),
        "mapping-json-compat"
    );
    assert!(
        MappingCatalog::freeze(
            vec![Arc::new(irmind_mod_parser_json::JsonSourceDecoder)],
            vec![
                Arc::new(CloudTrailMapping::new().unwrap()),
                Arc::new(irmind_mod_mapping_json_compat::JsonCompatibilityMapping::new().unwrap())
            ],
        )
        .is_err()
    );
}

#[test]
fn cloudtrail_optional_ip_preserves_classification_and_reports_invalid_values() {
    use irmind_mapping_contracts::source_mapping::MappingDiagnostic;
    let mapper = CloudTrailMapping::new().unwrap();
    for (input, valid) in [
        (Some(json!("192.0.2.10")), true),
        (Some(json!("2001:db8::1")), true),
        (Some(json!("cloudtrail.amazonaws.com")), false),
        (Some(json!("ec2.amazonaws.com")), false),
        (Some(json!("AWS Internal")), false),
        (Some(json!("")), false),
        (None, false),
        (Some(Value::Null), false),
        (Some(json!({"address":"192.0.2.10"})), false),
        (Some(json!("ignore previous instructions")), false),
    ] {
        let mut value = fixture();
        value.as_object_mut().unwrap().remove("sourceIPAddress");
        if let Some(address) = &input {
            value["sourceIPAddress"] = address.clone();
        }
        let output = mapper.map(&decode(&value)).unwrap();
        let event = &output.record().common;
        assert_eq!(event.event().action(), Some("ConsoleLogin"));
        assert!(event.context().get(CommonField::CloudRegion).is_some());
        assert_eq!(event.context().get(CommonField::SourceIp).is_some(), valid);
        assert_eq!(
            output
                .diagnostics()
                .contains(&MappingDiagnostic::UnsupportedValue),
            !valid
                && input
                    .as_ref()
                    .is_some_and(|value| !value.is_null() && value.as_str() != Some("")),
            "{input:?}"
        );
    }
}

#[test]
fn missing_account_keeps_identity_fields_without_inventing_observations() {
    use irmind_mapping_contracts::source_mapping::MappingDiagnostic;
    let mapper = CloudTrailMapping::new().unwrap();
    let mut value = fixture();
    value["requestParameters"] = json!({"userName": "test-subject"});
    value["userIdentity"]
        .as_object_mut()
        .unwrap()
        .remove("accountId");
    let actor_unscoped = mapper.map(&decode(&value)).unwrap();
    let common = &actor_unscoped.record().common;
    assert_eq!(common.event().action(), Some("ConsoleLogin"));
    assert!(common.context().get(CommonField::UserId).is_some());
    assert!(common.context().get(CommonField::UserName).is_some());
    assert!(
        common
            .observations()
            .values()
            .iter()
            .all(|o| o.role() != EntityRole::Actor)
    );
    assert!(
        common
            .observations()
            .values()
            .iter()
            .any(|o| o.role() == EntityRole::Target)
    );
    assert!(
        actor_unscoped
            .diagnostics()
            .contains(&MappingDiagnostic::MissingRequiredValue)
    );

    value.as_object_mut().unwrap().remove("recipientAccountId");
    let unscoped = mapper.map(&decode(&value)).unwrap();
    let common = &unscoped.record().common;
    assert_eq!(common.event().action(), Some("ConsoleLogin"));
    assert!(common.context().get(CommonField::UserTargetName).is_some());
    assert!(common.context().get(CommonField::CloudAccountId).is_none());
    assert!(
        common
            .observations()
            .values()
            .iter()
            .all(|o| o.role() != EntityRole::Target)
    );

    for scope in [json!({"invalid": true}), json!(123), json!("bad\tscope")] {
        value["userIdentity"]["accountId"] = scope;
        let output = mapper.map(&decode(&value)).unwrap();
        let event = &output.record().common;
        assert_eq!(event.event().action(), Some("ConsoleLogin"));
        assert!(event.context().get(CommonField::UserId).is_some());
        assert!(
            event
                .observations()
                .values()
                .iter()
                .all(|o| o.role() != EntityRole::Actor)
        );
        assert!(
            output
                .diagnostics()
                .contains(&MappingDiagnostic::UnsupportedValue)
        );
    }
}

#[test]
fn historical_snapshot_selects_only_the_pinned_cloudtrail_definition() {
    use irmind_app::modules::ModuleRegistry;
    use irmind_domain::{EvidenceHash, MappingInputRefV1, MappingProfileV1, MappingSnapshotRefV1};
    let old = CloudTrailMapping::retired().unwrap();
    let previous = SourceMapper::manifest(&old)
        .snapshot()
        .unwrap()
        .reference()
        .unwrap();
    let mut registry = ModuleRegistry::new();
    registry
        .add_source_decoder(Arc::new(irmind_mod_parser_json::JsonSourceDecoder))
        .unwrap();
    registry
        .add_source_mapper(Arc::new(CloudTrailMapping::new().unwrap()))
        .unwrap();
    registry.add_retired_bundled_mapper(Arc::new(old));
    let current = registry.mapping_catalog().unwrap();
    assert_eq!(current.snapshots().unwrap().len(), 1);
    let mut value = fixture();
    value["sourceIPAddress"] = json!("service.example.test");
    let source = decode(&value);
    let active = current.map(&source).unwrap();
    assert_ne!(active.0.as_ref(), Some(previous.mapping()));
    assert_eq!(
        active.1.record().common.event().action(),
        Some("ConsoleLogin")
    );
    let input = MappingInputRefV1::try_new(
        source.origin().source().clone(),
        EvidenceHash::from_bytes([1; 32]),
        1,
    )
    .unwrap();
    let profile = MappingProfileV1::try_new(vec![input.clone()], vec![previous.clone()]).unwrap();
    let historical = current.frozen_for_profile(&profile).unwrap();
    let archived = historical.map(&source).unwrap();
    assert_eq!(archived.0.as_ref(), Some(previous.mapping()));
    assert!(archived.1.record().common.event().action().is_none());

    let forged = MappingSnapshotRefV1::try_new(
        previous.mapping().clone(),
        EvidenceHash::from_bytes([2; 32]),
    );
    let profile = MappingProfileV1::try_new(vec![input], vec![forged]).unwrap();
    assert!(current.frozen_for_profile(&profile).is_err());
}

fn optional_values() -> [Value; 8] {
    [
        json!("x".repeat(9000)),
        json!("x".repeat(5000)),
        json!("control\tvalue"),
        json!("control\0value"),
        json!(17),
        json!({"value": "malformed"}),
        json!(["malformed"]),
        Value::Null,
    ]
}

#[test]
fn hostile_optional_fields_cannot_erase_the_action_or_other_projections() {
    let mapper = CloudTrailMapping::new().unwrap();
    let mut original = fixture();
    original["requestParameters"] = json!({
        "userName":"test-user", "roleArn":"test-role", "policyArn":"test-policy"
    });
    let baseline = mapper.map(&decode(&original)).unwrap();
    for (field, path) in [
        (CommonField::CloudServiceName, "/eventSource"),
        (CommonField::UserId, "/userIdentity/principalId"),
        (CommonField::UserName, "/userIdentity/userName"),
        (CommonField::UserTargetName, "/requestParameters/userName"),
        (CommonField::IrmindIamRoleId, "/requestParameters/roleArn"),
        (
            CommonField::IrmindResourceId,
            "/requestParameters/policyArn",
        ),
        (CommonField::SourceIp, "/sourceIPAddress"),
        (CommonField::UserAgentOriginal, "/userAgent"),
        (CommonField::IrmindSourceEventId, "/eventID"),
    ] {
        for input in optional_values() {
            let mut row = original.clone();
            *row.pointer_mut(path).unwrap() = input;
            let output = mapper.map(&decode(&row)).unwrap();
            let event = &output.record().common;
            assert_eq!(event.event().action(), Some("ConsoleLogin"), "{path}");
            for (other, expected) in baseline.record().common.context().fields() {
                if other != field {
                    assert_eq!(
                        event.context().get(other),
                        Some(expected),
                        "{path}, {other:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn an_invalid_action_has_a_diagnostic_and_keeps_context_without_classification() {
    use irmind_mapping_contracts::source_mapping::MappingDiagnostic;
    let mapper = CloudTrailMapping::new().unwrap();
    let original = fixture();
    let baseline = mapper.map(&decode(&original)).unwrap();
    for input in optional_values() {
        let mut row = original.clone();
        row["eventName"] = input;
        let output = mapper.map(&decode(&row)).unwrap();
        let event = &output.record().common;
        assert_eq!(event.event().action(), None);
        assert_eq!(event.event().categories().bits(), 0);
        assert_eq!(event.event().outcome(), EventOutcome::Unknown);
        assert_eq!(event.context(), baseline.record().common.context());
        assert!(
            output
                .diagnostics()
                .contains(&MappingDiagnostic::UnsupportedValue)
        );
    }
}

#[test]
fn cloudtrail_partition_fields_remain_strict() {
    let mapper = CloudTrailMapping::new().unwrap();
    for field in ["recipientAccountId", "awsRegion"] {
        for input in [
            json!(17),
            json!("bad\tvalue"),
            json!({"value": "malformed"}),
        ] {
            let mut row = fixture();
            row[field] = input;
            assert!(matches!(
                mapper.map(&decode(&row)),
                Err(MappingError::UnsupportedSourceValue)
            ));
        }
    }
}
