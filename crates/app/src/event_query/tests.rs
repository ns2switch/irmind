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
fn raw_category_fallback_requires_explicit_source_predicates() {
    let mut args = argument_map(&json!({
        "from": "2026-01-02T00:00:00Z",
        "to": "2026-01-03T00:00:00Z",
        "parser": "parser-evtx",
        "category": "network",
        "predicates": [{"field": "source.Event.System.EventID", "op": "eq", "value": 1120}],
    }));
    assert!(
        EventQuery::parse(&args)
            .unwrap()
            .permits_raw_category_fallback()
    );
    args.insert("outcome".into(), "success".into());
    assert!(
        !EventQuery::parse(&args)
            .unwrap()
            .permits_raw_category_fallback()
    );
    args.remove("outcome");
    args.remove("predicates");
    assert!(
        !EventQuery::parse(&args)
            .unwrap()
            .permits_raw_category_fallback()
    );
}

#[test]
fn continuation_uses_the_full_coordinate_at_equal_timestamps() {
    let source = EvidenceHash::parse(&"1".repeat(64)).unwrap();
    let later = EvidenceHash::parse(&"2".repeat(64)).unwrap();
    let timestamp = "2026-01-02T03:04:05Z";
    let at = IndexedTime::from_rfc3339(timestamp, false)
        .unwrap()
        .instant();
    let mut args = argument_map(&json!({
        "from": "2026-01-02T00:00:00Z",
        "to": "2026-01-03T00:00:00Z",
        "parser": "parser-evtx",
        "after": format!("{timestamp}/{}#7", source.as_str()),
    }));
    let query = EventQuery::parse(&args).unwrap();
    assert!(!query.follows_cursor(at, &source, 7));
    assert!(!query.follows_cursor(at, &source, 6));
    assert!(query.follows_cursor(at, &source, 8));
    assert!(query.follows_cursor(at, &later, 0));
    args.insert("order".into(), "desc".into());
    let query = EventQuery::parse(&args).unwrap();
    assert!(query.follows_cursor(at, &source, 6));
    assert!(!query.follows_cursor(at, &later, 0));
    args.insert(
        "after".into(),
        format!("2026-01-03T00:00:00Z/{}#7", source.as_str()),
    );
    assert!(EventQuery::parse(&args).is_err());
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
            match query.matches_fields(origin.parser(), &raw, &visible) {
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
fn event_page_prioritizes_diversity_without_reordering_endpoint_observations() {
    let rows = || {
        vec![
            (Some(("System".into(), 1)), "first ".into()),
            (Some(("System".into(), 1)), "second ".into()),
            (Some(("System".into(), 2)), "third ".into()),
        ]
    };
    assert_eq!(
        super::render_event_page(rows(), false),
        ("first third second ".into(), true)
    );
    assert_eq!(
        super::render_event_page(rows(), true),
        ("first second third ".into(), false)
    );
}
