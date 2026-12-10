use super::*;
use irmind_app::event_query::{EventQuery, EventQueryLimit, EventReadContext};

#[test]
#[allow(clippy::too_many_lines)]
fn event_queries_validate_signed_rows_and_do_not_derive_matches_from_redacted_fields() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, catalog) = fixture(root.path());
    let case = engine
        .create_case("Structured synthetic queries", "local only")
        .unwrap();
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    let cancel = CancellationToken::new();
    let raw = br#"[
      {"eventTime":"2026-01-03T02:00:00Z","eventName":"ConsoleLogin","userAgent":"https://example.invalid/fixture"},
      {"eventTime":"2026-01-03T01:00:00Z","eventName":"ConsoleLogin","userAgent":"ordinary"},
      {"eventTime":"2026-01-04T00:00:00Z","eventName":"ConsoleLogin","userAgent":"ordinary"}
    ]"#;
    let file = "synthetic-trail.json";
    fs::write(root.path().join(file), raw).unwrap();
    let selection = ParserSelection {
        parser_id: "parser-json".into(),
        parser_version: "json-source-v1".into(),
        confidence: 90,
        mode: ParserSelectionMode::Automatic,
        timestamp_context: None,
        cluster_context: None,
        format_sample_sha256: sha256(raw),
    };
    large
        .ingest_local_batch_selected(
            &case.id,
            root.path(),
            &[file.into()],
            false,
            &BTreeMap::from([(file.into(), selection)]),
            &cancel,
        )
        .unwrap();
    let arguments = |predicate: &str, limit: u8| {
        BTreeMap::from([
            ("from".into(), "2026-01-03T00:00:00Z".into()),
            ("to".into(), "2026-01-04T00:00:00Z".into()),
            ("parser".into(), "parser-json".into()),
            ("predicates".into(), predicate.into()),
            ("fields".into(), r#"["source.eventName"]"#.into()),
            ("limit".into(), limit.to_string()),
        ])
    };
    let query = EventQuery::parse(&arguments(
        r#"[{"field":"source.eventName","op":"eq","value":"ConsoleLogin"}]"#,
        1,
    ))
    .unwrap();
    let answer = store
        .query_indexed_events(
            &case.id,
            &query,
            EventReadContext {
                guard: engine.guard.as_ref(),
                decoders: None,
                organization_scope: None,
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(
        answer.reasons,
        [EventQueryLimit::RowLimit].into_iter().collect()
    );
    assert_eq!(answer.rows.len(), 1);
    assert_eq!(answer.rows[0].record_index, 1);
    assert_eq!(answer.rows[0].fields["source.eventName"], "ConsoleLogin");
    assert_eq!(answer.rows[0].source_sha256, irmind_app::hex(&sha256(raw)));

    for value in ["https://example.invalid/fixture", "bogus"] {
        let predicate =
            serde_json::json!([{"field":"source.userAgent","op":"eq","value":value}]).to_string();
        let query = EventQuery::parse(&arguments(&predicate, 20)).unwrap();
        let answer = store
            .query_indexed_events(
                &case.id,
                &query,
                EventReadContext {
                    guard: engine.guard.as_ref(),
                    decoders: None,
                    organization_scope: None,
                },
                &cancel,
            )
            .unwrap();
        assert!(answer.rows.is_empty());
        assert_eq!(
            answer.reasons,
            [EventQueryLimit::FieldUnavailable].into_iter().collect()
        );
    }

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        store.query_indexed_events(
            &case.id,
            &query,
            EventReadContext {
                guard: engine.guard.as_ref(),
                decoders: None,
                organization_scope: None,
            },
            &cancelled
        ),
        Err(AppError::Cancelled)
    ));

    let artifacts = irmind_app::artifact_catalog(&store.entries(&case.id).unwrap()).unwrap();
    let event = artifacts
        .active
        .iter()
        .find(|file| {
            file.schema_version() == irmind_domain::ArtifactSchemaV2::CommonEvents.as_str()
        })
        .unwrap();
    let path = root
        .path()
        .join("parquet")
        .join(case.id.as_str())
        .join(event.path());
    let mut bytes = fs::read(&path).unwrap();
    bytes[6] ^= 1;
    fs::write(path, bytes).unwrap();
    assert!(matches!(
        store.query_indexed_events(
            &case.id,
            &query,
            EventReadContext {
                guard: engine.guard.as_ref(),
                decoders: None,
                organization_scope: None,
            },
            &cancel
        ),
        Err(AppError::EvidenceMismatch(_))
    ));
}
