use super::*;
use irmind_domain::{
    BoundedObservations, CategorySet, CommonEventV1, CommonField, EntityIdentityScope,
    EntityObservation, EventContextV1, EventHeaderV1, EventKind, EventOrigin, EventTypeSet,
    ObservedEntity,
};
use serde_json::json;

fn argument_map(input: &Value) -> BTreeMap<String, String> {
    input
        .as_object()
        .unwrap()
        .iter()
        .map(|(key, value)| {
            (
                key.clone(),
                value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned),
            )
        })
        .collect()
}

fn event(input: &Value) -> CommonEventV1 {
    let source = EvidenceHash::parse(input["source_sha256"].as_str().unwrap()).unwrap();
    let origin = EventOrigin::try_new(
        source,
        input["record_index"].as_u64().unwrap(),
        None,
        input["parser"].as_str().unwrap(),
        "fixture-1",
    )
    .unwrap();
    let time = IndexedTime::from_rfc3339(input["time"].as_str().unwrap(), false).unwrap();
    let header = EventHeaderV1::new(
        CategorySet::new(
            input["category"]
                .as_str()
                .map(|value| EventCategory::parse(value).unwrap()),
        ),
        EventTypeSet::default(),
        input["outcome"]
            .as_str()
            .map_or(EventOutcome::Unknown, |value| {
                EventOutcome::parse(value).unwrap()
            }),
        EventKind::Event,
    );
    let mut entities = Vec::new();
    let mut context = EventContextV1::default();
    if let Some(value) = input["entity"]["value"].as_str() {
        let kind = ObservedEntityKind::parse(input["entity"]["kind"].as_str().unwrap()).unwrap();
        let role = EntityRole::parse(input["entity"]["role"].as_str().unwrap()).unwrap();
        let field = if role == EntityRole::Actor {
            CommonField::UserName
        } else {
            CommonField::UserTargetName
        };
        context
            .try_insert(
                field,
                irmind_domain::CommonValue::Text(irmind_domain::EventText::new(value).unwrap()),
            )
            .unwrap();
        let entity = ObservedEntity::try_new(
            kind,
            value,
            EntityIdentityScope::SourceRecord {
                source: origin.source().clone(),
                record: origin.record(),
            },
        )
        .unwrap();
        entities.push(EntityObservation::try_new(entity, role, field).unwrap());
    }
    CommonEventV1::try_new(
        origin,
        Some(time),
        header,
        context,
        BoundedObservations::try_new(entities).unwrap(),
    )
    .unwrap()
}

fn row(input: &Value) -> Value {
    let mut body = json!({"source": input["source"], "common": {}});
    if let Some(entity) = input["entity"]["value"].as_str() {
        body["entities"] = json!([entity]);
    }
    if let Some(field) = input["field"].as_str() {
        if let Some(common) = field.strip_prefix("common.") {
            body["common"][common] = input["typed_value"].clone();
        } else {
            let mut cursor = &mut body;
            for component in field.split('.') {
                cursor = &mut cursor[component];
            }
            *cursor = input["typed_value"].clone();
        }
    }
    body
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn approved_event_query_vectors() {
    let document: Value = serde_json::from_str(include_str!(
        "../../../../docs/development/v085-evidence-query-vectors/vectors.json"
    ))
    .unwrap();
    let vectors = &document["structured_query"];
    let queries = vectors["queries"].as_array().unwrap();
    let records = vectors["ssh_rows"]
        .as_array()
        .unwrap()
        .iter()
        .chain(vectors["other_sources"].as_array().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(queries.len(), 25);
    for vector in queries {
        let id = vector["id"].as_str().unwrap();
        let parsed = EventQuery::parse(&argument_map(&vector["args"]));
        let status = vector["status"].as_str().unwrap();
        if status == "invalid_arguments" {
            assert!(parsed.is_err(), "{id}");
            continue;
        }
        assert!(parsed.is_ok(), "invalid approved query {id}");
        let query = parsed.unwrap();
        // These vectors mutate the storage or transport, which are exercised by
        // the signed-artifact integration tests rather than the pure matcher.
        if matches!(status, "cancelled" | "integrity_error") {
            assert!(query.source.is_none(), "{id}");
            assert_eq!(vector["coordinates"], json!([]), "{id}");
            continue;
        }
        let (from, to) = query.time.time_range().unwrap();
        let instant = |value| IndexedTime::from_rfc3339(value, false).unwrap().instant();
        let limits = instant(from)..instant(to);
        let mut matches = Vec::new();
        let mut incomplete = false;
        let mut unavailable = false;
        for input in &records {
            let event = event(input);
            let origin = event.origin();
            let time = event.timestamp().unwrap().instant();
            if !limits.contains(&time) || query.matches_common(&event) != EventMatch::Match {
                continue;
            }
            let mut raw = row(input);
            if id == "metadata-partial"
                && origin.parser() == "parser-linux"
                && origin.record() == 0
                && input["outcome"] == "success"
            {
                incomplete = true;
                continue;
            }
            if origin.record() == 3 && origin.parser() == "parser-linux" {
                if id == "null-is-a-nonmatch" {
                    raw["source"]["sshd"]["method"] = Value::Null;
                }
                if id == "absent-is-a-nonmatch" {
                    raw["source"]["sshd"]
                        .as_object_mut()
                        .unwrap()
                        .remove("method");
                }
            }
            let mut visible = raw.clone();
            if id == "hidden-typed-comparison" && origin.record() == 3 {
                visible["source"]["sshd"]["method"] = json!("[REDACTED_r00]");
            }
            if query.matches_entity(&event, &visible) != EventMatch::Match {
                continue;
            }
            match query.matches_fields(
                origin.parser(),
                &raw,
                &visible,
                crate::GuardRecordSchema::Generic,
            ) {
                EventMatch::Match => {
                    matches.push((time, origin.source().as_str().to_owned(), origin.record()));
                }
                EventMatch::Different => {}
                EventMatch::Unavailable => unavailable = true,
            }
        }
        matches.sort_unstable();
        if query.descending {
            matches.reverse();
        }
        let mut actual = if incomplete {
            "index_incomplete"
        } else if unavailable {
            "field_unavailable"
        } else if matches.len() > query.limit {
            "row_limit"
        } else {
            "complete"
        };
        matches.truncate(query.limit);
        if id == "response-limit" && matches.len() > 1 {
            matches.truncate(1);
            actual = "response_limit";
        }
        let coordinates = matches
            .iter()
            .map(|(_, hash, index)| json!([hash, index]))
            .collect::<Vec<_>>();
        assert_eq!(actual, status, "{id}");
        assert_eq!(json!(coordinates), vector["coordinates"], "{id}");
    }
}

#[test]
fn cloudtrail_investigation_paths_keep_types_and_stay_scoped_to_json() {
    let source = json!({"source": {
        "readOnly": true,
        "additionalEventData": {"bytesTransferredOut": 4096, "bytesTransferredIn": 16384},
        "userIdentity": {"sessionContext": {"sessionIssuer": {"type": "Role"}}},
        "requestParameters": {"bucketName": "synthetic-bucket", "key": "object"},
        "responseElements": {"accessKey": {"accessKeyId": "synthetic-id"}}
    }});
    for (field, expected) in [
        ("source.readOnly", json!(true)),
        (
            "source.additionalEventData.bytesTransferredOut",
            json!(4096),
        ),
        (
            "source.additionalEventData.bytesTransferredIn",
            json!(16384),
        ),
        (
            "source.userIdentity.sessionContext.sessionIssuer.type",
            json!("Role"),
        ),
        (
            "source.requestParameters.bucketName",
            json!("synthetic-bucket"),
        ),
        ("source.requestParameters.key", json!("object")),
        (
            "source.responseElements.accessKey.accessKeyId",
            json!("synthetic-id"),
        ),
    ] {
        let field_spec = fields::lookup("parser-json", field).unwrap();
        assert_eq!(field_spec.get(&source), Some(&expected), "{field}");
        assert!(fields::lookup("parser-evtx", field).is_none());
    }
    assert!(matches!(
        fields::lookup("parser-json", "source.readOnly")
            .unwrap()
            .kind,
        fields::Kind::Boolean
    ));
    assert!(matches!(
        fields::lookup(
            "parser-json",
            "source.additionalEventData.bytesTransferredOut"
        )
        .unwrap()
        .kind,
        fields::Kind::Unsigned
    ));
    assert!(
        fields::lookup(
            "parser-json",
            "source.responseElements.accessKey.secretAccessKey"
        )
        .is_none()
    );
}

#[test]
fn cloudtrail_screened_excerpt_preserves_approved_fields_at_small_budgets() {
    let source = json!({
        "eventName": "GetObject",
        "sourceIPAddress": "192.0.2.1",
        "userAgent": "x".repeat(4_000),
        "readOnly": true,
        "userIdentity": {"accessKeyId":"[MASKED]"},
        "requestParameters": {"bucketName":"synthetic-bucket","unlisted":"never projected"}
    });
    let text = fields::cloudtrail_excerpt(&source.to_string(), 300).unwrap();
    let displayed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(displayed["eventName"], "GetObject");
    assert_eq!(displayed["sourceIPAddress"], "192.0.2.1");
    assert_eq!(displayed["readOnly"], true);
    assert_eq!(displayed["userIdentity"]["accessKeyId"], "[MASKED]");
    assert_eq!(
        displayed["requestParameters"]["bucketName"],
        "synthetic-bucket"
    );
    assert_eq!(displayed["cloudtrail_projection_omitted_fields"], 1);
    assert!(!text.contains("never projected"));
    assert!(fields::cloudtrail_excerpt(&source.to_string(), 10).is_none());
}

#[test]
fn cloudtrail_key_selectors_only_compare_guarded_authenticated_witnesses() {
    let literal = "AKIA0000000000000000";
    let issued = "[AWSKEY_V1_11111111111111111111111111111111]";
    let forged = "[AWSKEY_V1_22222222222222222222222222222222]";
    for &path in crate::case_aws_key::AWS_ACCESS_KEY_FIELDS {
        let field = format!("source.{path}");
        let predicate = |value: &str| Predicate::Eq {
            field: field.clone(),
            value: json!(value),
        };
        let raw = json!(literal);
        let visible = json!(issued);
        let schema = crate::GuardRecordSchema::CloudTrail;

        assert!(predicate(literal).validate(Some("parser-json")).is_err());
        assert!(predicate(issued).validate(Some("parser-json")).is_ok());
        assert_eq!(
            predicate(issued).matches_aws_witness(Some(&json!("")), Some(&json!("")), schema),
            EventMatch::Different
        );
        assert_eq!(
            predicate(issued).matches_aws_witness(Some(&json!(42)), None, schema),
            EventMatch::Unavailable
        );
        assert_eq!(
            predicate(issued).matches_aws_witness(Some(&raw), Some(&visible), schema),
            EventMatch::Match
        );
        assert_eq!(
            predicate(forged).matches_aws_witness(Some(&raw), Some(&visible), schema),
            EventMatch::Different
        );
        assert_eq!(
            predicate(issued).matches_aws_witness(Some(&visible), Some(&visible), schema),
            EventMatch::Unavailable
        );
        assert_eq!(
            predicate(issued).matches_aws_witness(
                Some(&raw),
                Some(&visible),
                crate::GuardRecordSchema::Generic
            ),
            EventMatch::Unavailable
        );
    }
}

#[test]
fn model_header_counts_native_checks_as_inspected_without_exposing_the_index() {
    let query = EventQuery::parse(&argument_map(&json!({
        "from": "2025-01-01T10:00:00Z",
        "to": "2025-01-01T11:00:00Z",
        "parser": "parser-json"
    })))
    .unwrap();
    let baseline = EventQueryAnswer {
        sources_inspected: 1,
        files_inspected: 1,
        rows_inspected: 8,
        ..EventQueryAnswer::default()
    };
    let indexed = EventQueryAnswer {
        sources_inspected: 1,
        files_inspected: 1,
        rows_inspected: 3,
        rows_pruned_by_index: 5,
        ..EventQueryAnswer::default()
    };
    let text = indexed.render_for_model(&query, 2048).unwrap();
    assert_eq!(text, baseline.render_for_model(&query, 2048).unwrap());
    assert_eq!(
        text,
        "Event query [2025-01-01T10:00:00Z, 2025-01-01T11:00:00Z): complete 1 sources, 1 files and 8 rows inspected; 0 hits returned.\n"
    );
}

#[test]
fn cloudtrail_iam_selector_uses_only_the_visible_resource_name() -> Result<(), AppError> {
    let args = |value| {
        [
            ("parser".into(), "parser-json".into()),
            ("from".into(), "2026-01-02T03:04:00Z".into()),
            ("to".into(), "2026-01-02T03:05:00Z".into()),
            (
                "predicates".into(),
                json!([{
                    "field":"source.userIdentity.arn","op":"eq","value":value,
                }])
                .to_string(),
            ),
        ]
        .into()
    };
    let raw =
        json!({"source":{"userIdentity":{"arn":"arn:aws:iam::123456789012:user/team/Reader"}}});
    let visible =
        json!({"source":{"userIdentity":{"arn":"arn:aws:iam::<PHONE_aabbccdd>:user/team/Reader"}}});
    let hidden = json!({"source":{"userIdentity":{"arn":"arn:aws:iam::<PHONE_aabbccdd>:user/[REDACTED_r1]"}}});
    let query = EventQuery::parse(&args("arn:aws:iam::<PHONE_aabbccdd>:user/team/Reader"))?;
    assert_eq!(query.named_arn_selector(), Some("name:user/Reader"));
    assert_eq!(
        EventQuery::parse_with_argument_feedback(&args(
            "arn:aws:iam::<PHONE_aabbccdd>:user/[REDACTED_r1]"
        ))
        .err(),
        Some(selector::ARN_MASKED_HELP),
    );
    let schema = crate::GuardRecordSchema::CloudTrail;
    assert_eq!(
        query.matches_fields("parser-json", &raw, &visible, schema),
        EventMatch::Match
    );
    assert_eq!(
        query.matches_fields("parser-json", &raw, &hidden, schema),
        EventMatch::Unavailable
    );
    let query = EventQuery::parse(&args("name:role/Reader"))?;
    assert_eq!(
        query.matches_fields("parser-json", &raw, &visible, schema),
        EventMatch::Different
    );
    Ok(())
}

#[test]
fn visible_root_resource_does_not_make_named_identity_queries_partial() {
    let predicate = Predicate::Eq {
        field: selector::ARN.to_owned(),
        value: serde_json::json!("name:assumed-role/Observer/Read"),
    };
    let root = serde_json::json!("arn:aws:iam::123456789012:root");
    let protected_account = serde_json::json!("arn:aws:iam::<PHONE_aabbccdd>:root");
    assert_eq!(
        predicate.matches_iam_name(
            Some(&root),
            Some(&protected_account),
            crate::GuardRecordSchema::CloudTrail,
        ),
        Some(EventMatch::Different)
    );
    assert_eq!(
        predicate.matches_iam_name(Some(&root), None, crate::GuardRecordSchema::CloudTrail),
        Some(EventMatch::Unavailable)
    );
}
