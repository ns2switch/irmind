use super::*;
use irmind_domain::{CommonEventFilter, EntityRole, EventCategory, EventOutcome};

#[test]
fn bundled_cloudtrail_tables_survive_signed_ingestion_rebuild_and_v12_export() {
    let root = tempfile::tempdir().unwrap();
    let catalog = Arc::new(
        MappingCatalog::freeze(
            vec![Arc::new(JsonSourceDecoder)],
            vec![Arc::new(
                irmind_mod_mapping_cloudtrail::CloudTrailMapping::new().unwrap(),
            )],
        )
        .unwrap(),
    );
    let (store, engine, catalog) = fixture_catalog(root.path(), catalog);
    let case = engine
        .create_case("Synthetic CloudTrail outcomes", "local only")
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
    ingest(&large, &case.id, root.path(), &cancel);
    let filter = GraphQueryFilter::default().with_common(CommonEventFilter {
        category: Some(EventCategory::Authentication),
        outcome: Some(EventOutcome::Failure),
        ..CommonEventFilter::default()
    });
    let timeline = store.timeline_filtered(&case.id, &filter, 10).unwrap();
    assert_eq!(timeline.len(), 1);
    assert!(timeline[0].event.contains("ConsoleLogin"));
    let actor = filter.clone().with_common(CommonEventFilter {
        role: Some(EntityRole::Actor),
        ..filter.common()
    });
    assert!(
        store
            .entity_lookup_filtered(&case.id, &actor, "user", "alice")
            .unwrap()
            .contains("observations=1")
    );
    engine.verify(&case.id).unwrap();
    assert_eq!(
        large
            .verify_parquet_rebuild(&case.id, root.path(), &cancel)
            .unwrap(),
        3
    );
    engine.seal(&case.id).unwrap();
    let target = root.path().join("cloudtrail.irmind");
    let key = irmind_app::export_case(&engine, store.as_ref(), &case.id, &target, &cancel).unwrap();
    assert_eq!(
        LocalExportVerifier
            .verify_export_details(&target, Some(&key))
            .unwrap()
            .format_version,
        12
    );
}

fn ingest(large: &LargeCaseUseCases<'_, '_>, id: &CaseId, root: &Path, cancel: &CancellationToken) {
    let base: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../testkit/fixtures/common/cloudtrail-console-login.jsonl"
    ))
    .unwrap();
    for (name, result) in [
        ("failure.json", Some("Failure")),
        ("success.json", Some("Success")),
        ("unknown.json", None),
    ] {
        let mut record = base.clone();
        record["responseElements"] = result.map_or(
            serde_json::Value::Null,
            |r| serde_json::json!({"ConsoleLogin":r}),
        );
        let bytes = serde_json::to_vec(&record).unwrap();
        fs::write(root.join(name), &bytes).unwrap();
        let selected = ParserSelection {
            parser_id: "parser-json".into(),
            parser_version: "json-source-v1".into(),
            confidence: 90,
            mode: ParserSelectionMode::Automatic,
            timestamp_context: None,
            cluster_context: None,
            format_sample_sha256: sha256(&bytes),
        };
        large
            .ingest_local_batch_selected(
                id,
                root,
                &[name.into()],
                false,
                &BTreeMap::from([(name.into(), selected)]),
                cancel,
            )
            .unwrap();
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn investigation_captures_absence_in_acquired_cloudtrail_without_account_coverage() {
    use irmind_app::{CompletionRequest, LlmPort, ModelResponse, ModelStream, ModelToolCall};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Capture {
        requests: AtomicUsize,
    }

    #[irmind_app::async_trait]
    impl LlmPort for Capture {
        async fn complete(
            &self,
            request: CompletionRequest,
            _: &CancellationToken,
        ) -> Result<ModelStream, AppError> {
            let round = self.requests.fetch_add(1, Ordering::SeqCst);
            let name = "cloudtrail_aggregate";
            let mut calls = Vec::new();
            if round == 0 {
                assert!(request.tools.iter().any(|tool| tool.name == name));
                for (id, query) in [
                    (
                        "activity",
                        r#"{"operation":"activity","pivot":"source_ip","value":"203.0.113.77"}"#,
                    ),
                    (
                        "absence",
                        r#"{"operation":"absence","dimension":"event_name","value":"NotAnEvent"}"#,
                    ),
                ] {
                    calls.push(ModelToolCall::from_proposal(
                        id,
                        irmind_domain::ProposedCall {
                            tool: irmind_domain::Tool::CloudTrailAggregate,
                            args: BTreeMap::from([
                                ("from".into(), "2026-11-01T00:00:00Z".into()),
                                ("to".into(), "2026-11-01T01:00:00Z".into()),
                                ("query".into(), query.into()),
                            ]),
                        },
                    )?);
                }
            } else {
                for id in ["activity", "absence"] {
                    let result = request
                        .messages
                        .iter()
                        .find(|message| message.tool_call_id.as_deref() == Some(id))
                        .unwrap();
                    assert!(result.content.contains("<UNTRUSTED_"), "{}", result.content);
                    assert!(
                        result
                            .content
                            .contains(r#""acquired_coverage":"complete_acquired_sources""#)
                    );
                    assert!(
                        result
                            .content
                            .contains(r#""account_coverage":"unattested""#)
                    );
                    assert!(result.content.contains(r#""records":3"#));
                    if id == "activity" {
                        assert!(
                            result
                                .content
                                .contains(r#""value":"ConsoleLogin","count":3"#)
                        );
                        assert!(result.content.contains("parquet_sha256"));
                    } else {
                        assert!(result.content.contains(r#""rows":[]"#));
                        assert!(
                            result
                                .content
                                .contains(r#""matches_in_acquired_sources":0"#)
                        );
                        assert!(
                            result
                                .content
                                .contains("does not establish absence in the account")
                        );
                    }
                }
            }
            Ok(irmind_app::single_completion_stream(
                ModelResponse {
                    raw: String::new(),
                    text: if calls.is_empty() {
                        "Local capture completed.".into()
                    } else {
                        String::new()
                    },
                    calls,
                    truncated: false,
                },
                None,
            ))
        }
    }

    let root = tempfile::tempdir().unwrap();
    let catalog = Arc::new(
        MappingCatalog::freeze(
            vec![Arc::new(JsonSourceDecoder)],
            vec![Arc::new(
                irmind_mod_mapping_cloudtrail::CloudTrailMapping::new().unwrap(),
            )],
        )
        .unwrap(),
    );
    let (store, engine, catalog) = fixture_catalog(root.path(), catalog);
    let cancel = CancellationToken::new();
    let case = engine
        .create_case("Synthetic authenticated tool", "local only")
        .unwrap();
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    ingest(&large, &case.id, root.path(), &cancel);
    let interval = irmind_app::cloudtrail_aggregate::Interval::from_utc(
        "2026-11-01T00:00:00Z",
        "2026-11-01T01:00:00Z",
    )
    .unwrap();
    engine
        .materialize_cloudtrail_aggregate(&case.id, interval, &cancel)
        .unwrap();
    let capture = Capture {
        requests: AtomicUsize::new(0),
    };
    engine
        .investigate(
            &case.id,
            "Review the acquired CloudTrail interval.",
            &capture,
        )
        .unwrap();
    assert_eq!(capture.requests.load(Ordering::SeqCst), 2);
    let audit = store.entries(&case.id).unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::ToolResult
                && entry.payload.contains("cloudtrail_aggregate"))
            .count(),
        2
    );
    engine.verify(&case.id).unwrap();
}

#[test]
fn signed_case_nine_cloudtrail_derivative_is_recalculated_before_sealing() {
    let root = tempfile::tempdir().unwrap();
    let catalog = Arc::new(
        MappingCatalog::freeze(
            vec![Arc::new(JsonSourceDecoder)],
            vec![Arc::new(
                irmind_mod_mapping_cloudtrail::CloudTrailMapping::new().unwrap(),
            )],
        )
        .unwrap(),
    );
    let (store, engine, catalog) = fixture_catalog(root.path(), catalog);
    let cancel = CancellationToken::new();
    let case = engine
        .create_case("Synthetic derivative custody", "local only")
        .unwrap();
    let root_entry = store.entries(&case.id).unwrap().remove(0);
    assert_eq!(
        irmind_app::case_format::case_root_version(&root_entry).unwrap(),
        9
    );
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    ingest(&large, &case.id, root.path(), &cancel);
    let interval = irmind_app::cloudtrail_aggregate::Interval::from_utc(
        "2026-01-01T00:00:00Z",
        "2027-01-01T00:00:00Z",
    )
    .unwrap();
    let descriptor = engine
        .materialize_cloudtrail_aggregate(&case.id, interval, &cancel)
        .unwrap();
    let count = store
        .entries(&case.id)
        .unwrap()
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::CloudTrailAggregateV1)
        .count();
    assert_eq!(count, 1);
    assert_eq!(
        engine
            .materialize_cloudtrail_aggregate(&case.id, interval, &cancel)
            .unwrap(),
        descriptor
    );
    engine.open_case_workspace(&case.id, &cancel).unwrap();
    engine.verify(&case.id).unwrap();

    let content = store
        .parquet
        .owned_case_path(&case.id)
        .join("cloudtrail-hourly-v1")
        .join(format!("{}.json", descriptor.content_sha256));
    let intact = fs::read(&content).unwrap();
    fs::write(&content, b"tampered").unwrap();
    assert!(matches!(
        engine.open_case_workspace(&case.id, &cancel),
        Err(AppError::EvidenceMismatch(_))
    ));
    assert!(matches!(
        engine.verify(&case.id),
        Err(AppError::EvidenceMismatch(_))
    ));
    assert!(engine.seal(&case.id).is_err());
    assert!(store.operations(&case.id).unwrap().iter().any(|entry| {
        entry
            .operation
            .starts_with("cloudtrail-aggregate-discrepancy-v1 ")
    }));
    assert_eq!(fs::read(&content).unwrap(), b"tampered");

    fs::write(content, intact).unwrap();
    engine.seal(&case.id).unwrap();
    let export = root.path().join("aggregate-case.irmind");
    let key = irmind_app::export_case(&engine, store.as_ref(), &case.id, &export, &cancel).unwrap();
    assert_eq!(
        LocalExportVerifier
            .verify_export_details(&export, Some(&key))
            .unwrap()
            .format_version,
        12
    );
}
