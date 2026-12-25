use super::*;
use irmind_app::{
    CancellationToken, SourceDecoder,
    source_mapping::{MappingDiagnostic, SourceInput, SourceMetadata, SourceReferenceV1},
};
use irmind_domain::{
    CommonField as F, EntityRole as R, EventCategory, EventOutcome, ObservedEntityKind as K,
};
use serde_json::{Value, json};
use std::sync::Arc;
const SIGNIN: &str =
    include_str!("../../../testkit/fixtures/parser-entra/source/signin-resource.ndjson");
const SIGNIN_TABLE: &str =
    include_str!("../../../testkit/fixtures/parser-entra/source/signin-table.ndjson");
const AUDIT: &str =
    include_str!("../../../testkit/fixtures/parser-entra/source/audit-resource.ndjson");
const AUDIT_TABLE: &str =
    include_str!("../../../testkit/fixtures/parser-entra/source/audit-table.ndjson");
fn decode(value: &Value) -> SourceRecordV1 {
    let bytes = serde_json::to_vec(value).unwrap();
    let source = SourceReferenceV1::file("synthetic.json").unwrap();
    let cancel = CancellationToken::new();
    let mut rows = Vec::new();
    let report = irmind_mod_parser_entra::EntraSourceDecoder
        .decode_reader(
            SourceInput {
                metadata: SourceMetadata {
                    source: &source,
                    evidence_hash: irmind_app::sha256(&bytes),
                    time_context: None,
                    cluster_context: None,
                    cancel: &cancel,
                },
                reader: &mut std::io::Cursor::new(&bytes),
            },
            &mut |row| {
                row.inspect(|r| rows.push(r.clone()));
                Ok(())
            },
        )
        .unwrap();
    assert_eq!((report.accepted, report.rejected), (1, 0));
    rows.remove(0)
}
fn map(value: &Value) -> MappingOutput {
    let source = decode(value);
    let mapper = EntraMapping::all()
        .unwrap()
        .into_iter()
        .find(|m| m.format == source.format().id())
        .unwrap();
    mapper.map(&source).unwrap()
}
#[test]
fn all_included_definitions_pass_shared_contracts_and_have_disjoint_source_formats() {
    for (fixture, format) in [
        (SIGNIN, "entra-signin-resource"),
        (SIGNIN_TABLE, "entra-signin-table"),
        (AUDIT, "entra-audit-resource"),
        (AUDIT_TABLE, "entra-audit-table"),
    ] {
        let mapper = EntraMapping::all()
            .unwrap()
            .into_iter()
            .find(|m| m.format == format)
            .unwrap();
        irmind_testkit::run_source_mapping_contract(
            Arc::new(irmind_mod_parser_entra::EntraSourceDecoder),
            Arc::new(mapper),
            "synthetic.json",
            fixture.as_bytes(),
            1,
        )
        .unwrap();
    }
}
#[test]
fn signin_success_failure_missing_and_conditional_access_remain_distinct() {
    for (fixture, table) in [(SIGNIN, false), (SIGNIN_TABLE, true)] {
        for (code, outcome) in [
            (Some(0), EventOutcome::Success),
            (Some(50076), EventOutcome::Failure),
            (None, EventOutcome::Unknown),
        ] {
            let mut value: Value = serde_json::from_str(fixture).unwrap();
            if table {
                if let Some(code) = code {
                    value["ResultType"] = json!(code.to_string());
                } else {
                    value.as_object_mut().unwrap().remove("ResultType");
                }
                value["ConditionalAccessStatus"] = json!("failure");
            } else if let Some(code) = code {
                value["resultType"] = json!(code.to_string());
                value["properties"]["status"]["errorCode"] = json!(code);
            } else {
                value.as_object_mut().unwrap().remove("resultType");
                value["properties"]
                    .as_object_mut()
                    .unwrap()
                    .remove("status");
            }
            let out = map(&value);
            assert_eq!(out.record().common.event().outcome(), outcome);
            assert!(
                out.record()
                    .common
                    .event()
                    .categories()
                    .contains(EventCategory::Authentication)
            );
            assert!(
                out.record()
                    .common
                    .observations()
                    .values()
                    .iter()
                    .any(|o| o.role() == R::Actor)
            );
            assert!(
                out.record()
                    .common
                    .observations()
                    .values()
                    .iter()
                    .any(|o| o.role() == R::Source && o.entity().kind() == K::Ip)
            );
            assert!(
                out.record()
                    .indexed
                    .record
                    .text
                    .contains("multiFactorAuthentication")
            );
        }
    }
}
#[test]
fn audit_actor_target_and_same_user_in_two_roles_keep_their_occurrences() {
    let mut value: Value = serde_json::from_str(AUDIT).unwrap();
    value["properties"]["targetResources"] = json!([{"type":"User","id":"synthetic-user-1","userPrincipalName":"analyst@example.invalid"}]);
    let out = map(&value);
    let observations = out.record().common.observations().values();
    let actor = observations
        .iter()
        .find(|o| o.field() == F::UserName)
        .unwrap();
    let target = observations
        .iter()
        .find(|o| o.field() == F::UserTargetName)
        .unwrap();
    assert_eq!(actor.entity(), target.entity());
    assert_eq!((actor.role(), target.role()), (R::Actor, R::Target));
    value["properties"]["targetResources"][0]["id"] = json!("synthetic-target-2");
    value["properties"]["targetResources"][0]["userPrincipalName"] =
        json!("target@example.invalid");
    let out = map(&value);
    let observations = out.record().common.observations().values();
    assert!(
        observations
            .iter()
            .any(|o| o.entity().value() == "target@example.invalid" && o.role() == R::Target)
    );
    assert!(
        observations
            .iter()
            .any(|o| o.entity().value() == "analyst@example.invalid" && o.role() == R::Actor)
    );
}
#[test]
fn tenant_scope_uses_aad_tenant_and_never_the_log_analytics_workspace() {
    let mut value: Value = serde_json::from_str(SIGNIN_TABLE).unwrap();
    value["TenantId"] = json!("workspace-id-must-not-be-an-identity-tenant");
    let a = map(&value);
    value["AADTenantId"] = json!("00000000-0000-4000-8000-000000000002");
    let b = map(&value);
    let actor = |v: &MappingOutput| {
        v.record()
            .common
            .observations()
            .values()
            .iter()
            .find(|o| o.field() == F::UserId)
            .unwrap()
            .entity()
            .clone()
    };
    assert_ne!(actor(&a), actor(&b));
    assert!(
        !a.record()
            .common
            .observations()
            .values()
            .iter()
            .any(|o| o.entity().value() == "workspace-id-must-not-be-an-identity-tenant")
    );
}
#[test]
fn table_dynamic_fields_can_be_encoded_json_without_rewriting_original_types() {
    let mut value: Value = serde_json::from_str(AUDIT_TABLE).unwrap();
    value["InitiatedBy"] = json!(serde_json::to_string(&value["InitiatedBy"]).unwrap());
    value["TargetResources"] = json!(serde_json::to_string(&value["TargetResources"]).unwrap());
    let out = map(&value);
    assert!(
        out.record()
            .common
            .observations()
            .values()
            .iter()
            .any(|o| o.role() == R::Actor)
    );
    assert!(
        out.record()
            .common
            .observations()
            .values()
            .iter()
            .any(|o| o.role() == R::Target)
    );
    assert!(matches!(
        decode(&value).fields().field("TargetResources"),
        Some(irmind_app::source_mapping::SourceValue::Text(_))
    ));
}
#[test]
fn service_principal_and_noninteractive_records_do_not_infer_a_process_lifetime() {
    let mut value: Value = serde_json::from_str(SIGNIN_TABLE).unwrap();
    for kind in [
        "AADNonInteractiveUserSignInLogs",
        "AADServicePrincipalSignInLogs",
    ] {
        value["Type"] = json!(kind);
        value["ProcessGuid"] = json!("untrusted-extra");
        value["pid"] = json!(123);
        if kind == "AADServicePrincipalSignInLogs" {
            value["UserId"] = Value::Null;
            value["UserPrincipalName"] = Value::Null;
            value["ServicePrincipalId"] = json!("synthetic-service-principal");
            value["ServicePrincipalName"] = json!("Synthetic application");
            value["ResultType"] = json!("Success");
        }
        let out = map(&value);
        assert!(
            out.record()
                .common
                .observations()
                .values()
                .iter()
                .any(|o| o.role() == R::Actor)
        );
        assert!(
            !out.record()
                .common
                .observations()
                .values()
                .iter()
                .any(|o| o.entity().kind() == K::Process)
        );
    }
}
#[test]
fn contradictory_reported_status_is_unknown_with_a_visible_coverage_diagnostic() {
    let mut value: Value = serde_json::from_str(SIGNIN).unwrap();
    value["properties"]["status"]["errorCode"] = json!(0);
    let out = map(&value);
    assert_eq!(out.record().common.event().outcome(), EventOutcome::Unknown);
    assert!(
        out.diagnostics()
            .contains(&irmind_app::source_mapping::MappingDiagnostic::UnsupportedValue)
    );
}

#[test]
fn malformed_optional_json_is_omitted_but_dynamic_limits_remain_strict() {
    let mut value: Value = serde_json::from_str(AUDIT_TABLE).unwrap();
    let expected = map(&value);
    value["InitiatedBy"] = json!("{\"user\":{\"id\":\"synthetic-actor\"}},\"extra\":{}");
    let source = decode(&value);
    let mapper = EntraMapping::all()
        .unwrap()
        .into_iter()
        .find(|m| m.format == "entra-audit-table")
        .unwrap();
    let output = mapper.map(&source).unwrap();
    assert_eq!(
        output.record().common.event(),
        expected.record().common.event()
    );
    assert!(output.record().common.context().get(F::UserId).is_none());
    assert!(
        output
            .diagnostics()
            .contains(&MappingDiagnostic::UnsupportedValue)
    );

    value["InitiatedBy"] = json!(" ".repeat(65537));
    assert!(mapper.map(&decode(&value)).is_err());

    value["InitiatedBy"] = json!("{\"user\":{},\"user\":{}}");
    assert!(mapper.map(&decode(&value)).is_err());
}
#[test]
fn empty_optional_principal_target_and_ip_fields_do_not_reject_valid_audits() {
    let mut audit: Value = serde_json::from_str(AUDIT).unwrap();
    audit["properties"]["initiatedBy"]["user"]["id"] = json!("");
    audit["properties"]["initiatedBy"]["user"]["ipAddress"] = json!("");
    audit["properties"]["targetResources"][0]["id"] = json!("");
    let mapped = map(&audit);
    assert_eq!(
        mapped.record().common.event().outcome(),
        EventOutcome::Success
    );
    assert!(mapped.record().common.context().get(F::UserId).is_none());
    assert!(mapped.record().common.context().get(F::SourceIp).is_none());
    assert!(
        mapped
            .record()
            .common
            .context()
            .get(F::IrmindResourceId)
            .is_none()
    );
    assert!(
        mapped
            .record()
            .common
            .observations()
            .values()
            .iter()
            .all(|o| !o.entity().value().is_empty())
    );
    audit["properties"]["initiatedBy"] = json!({"app":{"servicePrincipalId":"synthetic-principal", "displayName":"", "ipAddress":""}});
    let mapped = map(&audit);
    assert!(mapped.record().common.context().get(F::UserName).is_none());
    assert!(
        mapped
            .record()
            .common
            .observations()
            .values()
            .iter()
            .any(|o| o.entity().value() == "synthetic-principal" && o.role() == R::Actor)
    );
}

#[test]
fn capture_mapping_preserves_canonical_production_manifest_and_signed_selector() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../../docs/development/vectors/native-mapping-manifest-v2.json"
    ))
    .unwrap();
    let hex = fixture["canonical_hex"].as_str().unwrap();
    let production: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect();
    let decoder =
        irmind_domain::SourceDecoderIdentityV1::try_new("query-azure-signin", "capture-source-v1")
            .unwrap();
    for format in [
        "entra-signin-table",
        "entra-audit-table",
        "azure-activity-table",
    ] {
        let mapper = EntraMapping::for_capture_with_build(format, &decoder, &production).unwrap();
        let manifest = mapper.manifest();
        assert!(matches!(
            manifest.provenance(),
            MappingProvenance::NativeBuild { manifest: bytes } if bytes == &production
        ));
        assert_eq!(
            manifest.identity().implementation().as_str(),
            fixture["sha256"].as_str().unwrap()
        );
        assert_eq!(manifest.native_build_is_provisional(), Some(false));
        assert_eq!(manifest.selectors()[0].parser(), decoder.id());
        assert!(
            manifest.selectors()[0]
                .versions()
                .contains(decoder.version())
        );
        assert_eq!(
            MappingManifest::from_snapshot(&manifest.snapshot().unwrap()).unwrap(),
            *manifest
        );
    }

    let bootstrap = b"irmind-native-mapping-build-v1\0synthetic";
    let mapper =
        EntraMapping::for_capture_with_build("entra-signin-table", &decoder, bootstrap).unwrap();
    let expected = b"irmind-native-mapping-build-v1\0synthetic\0irmind-analytics-capture-mapping-v1\0query-azure-signin\0capture-source-v1";
    assert!(matches!(
        mapper.manifest().provenance(),
        MappingProvenance::NativeBuild { manifest: bytes } if bytes == expected
    ));
    assert_eq!(mapper.manifest().native_build_is_provisional(), Some(true));
}

#[test]
fn malformed_actor_ip_keeps_the_audit_action_and_parties() {
    let source: Value = serde_json::from_str(AUDIT).unwrap();
    let expected = map(&source);
    let common = &expected.record().common;
    for value in [
        json!("invalid-ip"),
        json!("x".repeat(9000)),
        json!("bad\u{0}ip"),
    ] {
        let mut malformed = source.clone();
        malformed["properties"]["initiatedBy"]["user"]["ipAddress"] = value;
        let output = map(&malformed);
        let event = &output.record().common;
        assert_eq!(event.event(), common.event());
        assert_eq!(
            event.context().get(F::UserId),
            common.context().get(F::UserId)
        );
        assert_eq!(
            event.context().get(F::UserTargetId),
            common.context().get(F::UserTargetId)
        );
        assert!(event.context().get(F::SourceIp).is_none());
        assert!(
            output
                .diagnostics()
                .contains(&MappingDiagnostic::UnsupportedValue)
        );
    }
}
