use super::*;
use irmind_app::event_query::{EventQuery, EventQueryLimit, EventReadContext};

struct FlowSample {
    decoder: Arc<dyn SourceDecoder>,
    file: &'static str,
    raw: &'static [u8],
    field: &'static str,
    value: serde_json::Value,
}

fn flow_samples() -> [FlowSample; 3] {
    [
        FlowSample {
            decoder: Arc::new(irmind_mod_parser_vpc_flow::VpcFlowSourceDecoder),
            file: "flow.log",
            raw: include_bytes!("../../../../testkit/fixtures/parser-vpc-flow/source/default.log"),
            field: "source.columns.dstport",
            value: serde_json::json!("443"),
        },
        FlowSample {
            decoder: Arc::new(irmind_mod_parser_azure_flow::AzureFlowSourceDecoder),
            file: "nsg.json",
            raw: include_bytes!(
                "../../../../testkit/fixtures/parser-azure-flow/source/nsg-v1.json"
            ),
            field: "source.columns.destinationPort",
            value: serde_json::json!("443"),
        },
        FlowSample {
            decoder: Arc::new(irmind_mod_parser_gcp_flow::GcpFlowSourceDecoder),
            file: "gcp.ndjson",
            raw: include_bytes!(
                "../../../../testkit/fixtures/parser-gcp-flow/source/events.ndjson"
            ),
            field: "source.jsonPayload.connection.dest_port",
            value: serde_json::json!(443),
        },
    ]
}

fn flow_catalog(samples: &[FlowSample]) -> Arc<MappingCatalog> {
    use irmind_app::source_mapping::SourceMapper;
    use irmind_mod_mapping_cloud_flow::CloudFlowMapping;

    let mut mappers: Vec<Arc<dyn SourceMapper>> = vec![
        Arc::new(CloudFlowMapping::aws().unwrap()),
        Arc::new(CloudFlowMapping::gcp().unwrap()),
    ];
    for mapper in CloudFlowMapping::azure().unwrap() {
        mappers.push(Arc::new(mapper));
    }
    let decoders = samples
        .iter()
        .map(|sample| Arc::clone(&sample.decoder))
        .collect();
    Arc::new(MappingCatalog::freeze(decoders, mappers).unwrap())
}

#[test]
fn event_query_reads_provider_columns_from_signed_flow_rows() {
    let root = tempfile::tempdir().unwrap();
    let samples = flow_samples();
    let (store, engine, catalog) = fixture_catalog(root.path(), flow_catalog(&samples));
    let case = engine
        .create_case("Synthetic flow queries", "local only")
        .unwrap();
    let cancel = CancellationToken::new();
    for FlowSample {
        decoder,
        file,
        raw,
        field,
        value,
    } in samples
    {
        let identity = decoder.identity();
        let parser = catalog
            .decoder_selection(identity.name, identity.version)
            .unwrap();
        fs::write(root.path().join(file), raw).unwrap();
        let selection = ParserSelection {
            parser_id: identity.name.into(),
            parser_version: identity.version.into(),
            confidence: 90,
            mode: ParserSelectionMode::Automatic,
            timestamp_context: None,
            cluster_context: None,
            format_sample_sha256: sha256(raw),
        };
        LargeCaseUseCases {
            engine: &engine,
            store: store.as_ref(),
            parser: &parser,
        }
        .ingest_local_batch_selected(
            &case.id,
            root.path(),
            &[file.into()],
            false,
            &BTreeMap::from([(file.into(), selection)]),
            &cancel,
        )
        .unwrap();
        let source = irmind_app::hex(&sha256(raw));
        let query = EventQuery::parse(&BTreeMap::from([
            ("from".into(), "2026-01-01T00:00:00Z".into()),
            ("to".into(), "2026-01-02T00:00:00Z".into()),
            ("source_sha256".into(), source.clone()),
            (
                "predicates".into(),
                serde_json::json!([{"field":field,"op":"eq","value":value}]).to_string(),
            ),
            ("fields".into(), serde_json::json!([field]).to_string()),
        ]))
        .unwrap();
        let result = query_without_native_keys(&store, &engine, &case.id, &query, &cancel);
        let match_row = result
            .rows
            .iter()
            .find(|row| row.record_index == 0)
            .unwrap();
        assert_eq!(match_row.source_sha256, source);
        assert_eq!(match_row.fields[field], value);
    }
}

fn query_without_native_keys(
    store: &LocalStore,
    engine: &Engine<'_>,
    case_id: &CaseId,
    query: &EventQuery,
    cancel: &CancellationToken,
) -> irmind_app::event_query::EventQueryAnswer {
    let mut inventory = store.query_catalog(case_id).unwrap();
    assert!(inventory.native_keys_admitted);
    let run = |inventory: &crate::graph_port::QueryCatalog| {
        store
            .parquet
            .event_query(
                case_id,
                inventory,
                query,
                &irmind_domain::CaseScope::LocalOnly,
                EventReadContext {
                    guard: engine.guard.as_ref(),
                    decoders: None,
                    organization_scope: None,
                },
                cancel,
            )
            .unwrap()
    };
    let result = run(&inventory);
    inventory.native_keys_admitted = false;
    let complete = run(&inventory);
    assert_eq!(result.rows_pruned_by_index, 0);
    assert_eq!(result.reasons, complete.reasons);
    assert_eq!(result.rows_inspected, complete.rows_inspected);
    assert_eq!(
        serde_json::to_value(&result.rows).unwrap(),
        serde_json::to_value(&complete.rows).unwrap(),
    );
    result
}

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

#[test]
#[allow(clippy::too_many_lines)]
fn model_event_query_uses_existing_custody_and_explains_partial_coverage() {
    use irmind_app::{CompletionRequest, LlmPort, ModelResponse, ModelStream, ModelToolCall};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Model {
        source: String,
        requests: AtomicUsize,
    }
    #[irmind_app::async_trait]
    impl LlmPort for Model {
        async fn complete(
            &self,
            request: CompletionRequest,
            _: &CancellationToken,
        ) -> Result<ModelStream, AppError> {
            let first = self.requests.fetch_add(1, Ordering::SeqCst) == 0;
            let calls = if first {
                let tool = request
                    .tools
                    .iter()
                    .find(|t| t.name == "event_query")
                    .unwrap();
                assert!(tool.description.contains("narrow the time window"));
                vec![ModelToolCall::from_proposal(
                    "query",
                    irmind_domain::ProposedCall {
                        tool: irmind_domain::Tool::EventQuery,
                        args: BTreeMap::from([
                            ("from".into(), "2026-01-03T00:00:00Z".into()),
                            ("to".into(), "2026-01-04T00:00:00Z".into()),
                            ("source_sha256".into(), self.source.clone()),
                            ("limit".into(), "1".into()),
                            ("fields".into(), r#"["source.eventName"]"#.into()),
                        ]),
                    },
                )?]
            } else {
                let result = request
                    .messages
                    .iter()
                    .find(|r| r.tool_call_id.as_deref() == Some("query"))
                    .unwrap();
                assert!(result.content.contains("row_limit"), "{}", result.content);
                assert!(
                    result.content.contains("Narrow the time"),
                    "{}",
                    result.content
                );
                assert!(
                    result
                        .content
                        .contains(&format!("source={}#0", self.source)),
                    "{}",
                    result.content
                );
                assert!(result.content.contains("<UNTRUSTED_"));
                assert!(result.content.contains("ConsoleLogin"));
                assert!(!result.content.contains("Second"));
                Vec::new()
            };
            Ok(irmind_app::single_completion_stream(
                ModelResponse {
                    raw: "Synthetic structured tool acceptance".into(),
                    text: if first {
                        String::new()
                    } else {
                        format!("One indexed login appeared. [{}#0]", self.source)
                    },
                    calls,
                    truncated: false,
                },
                None,
            ))
        }
    }
    let root = tempfile::tempdir().unwrap();
    let (store, engine, catalog) = fixture(root.path());
    let case = engine
        .create_case("Synthetic local query through the model", "local only")
        .unwrap();
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let raw = br#"[
      {"eventTime":"2026-01-03T01:00:00Z","eventName":"ConsoleLogin"},
      {"eventTime":"2026-01-03T02:00:00Z","eventName":"Second"}
    ]"#;
    let source_file = "synthetic-trail.json";
    fs::write(root.path().join(source_file), raw).unwrap();
    let selection = ParserSelection {
        parser_id: "parser-json".into(),
        parser_version: "json-source-v1".into(),
        confidence: 90,
        mode: ParserSelectionMode::Automatic,
        timestamp_context: None,
        cluster_context: None,
        format_sample_sha256: sha256(raw),
    };
    LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    }
    .ingest_local_batch_selected(
        &case.id,
        root.path(),
        &[source_file.into()],
        false,
        &BTreeMap::from([(source_file.into(), selection)]),
        &CancellationToken::new(),
    )
    .unwrap();
    let model = Model {
        source: irmind_app::hex(&sha256(raw)),
        requests: AtomicUsize::new(0),
    };
    let answer = engine
        .investigate(&case.id, "Which logins appear?", &model)
        .unwrap();
    assert!(answer.contains(&format!("[{}#0]", model.source)));
    assert_eq!(model.requests.load(Ordering::SeqCst), 2);
    let audit = store.entries(&case.id).unwrap();
    assert!(
        audit
            .iter()
            .any(|entry| entry.kind == AuditEventKind::ToolResult
                && entry.payload.contains("event_query"))
    );
    engine.verify(&case.id).unwrap();
}

#[test]
#[allow(clippy::too_many_lines)]
fn event_query_reads_an_authenticated_row_group_in_bounded_page_ranges() {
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
        .create_case("Synthetic paged query", "local only")
        .unwrap();
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let events = (0..8000)
        .map(|ordinal| {
            serde_json::json!({
                "eventTime": if ordinal == 5321 { "2026-01-03T02:05:00Z" } else { "2026-01-03T02:06:00Z" },
                "eventVersion": "1.11",
                "eventName": if ordinal == 5321 { "ConsoleLogin" } else { "SyntheticEvent" },
                "eventSource": "signin.amazonaws.com",
                "responseElements": {"ConsoleLogin":"Success"},
                "requestParameters": {"detail": format!("{ordinal:04}-{}", "synthetic marker ".repeat(31))}
            })
        })
        .collect::<Vec<_>>();
    let raw = serde_json::to_vec(&events).unwrap();
    let file = "synthetic-paged-trail.json";
    fs::write(root.path().join(file), &raw).unwrap();
    let selection = ParserSelection {
        parser_id: "parser-json".into(),
        parser_version: "json-source-v1".into(),
        confidence: 90,
        mode: ParserSelectionMode::Automatic,
        timestamp_context: None,
        cluster_context: None,
        format_sample_sha256: sha256(&raw[..64 * 1024]),
    };
    let cancel = CancellationToken::new();
    LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    }
    .ingest_local_batch_selected(
        &case.id,
        root.path(),
        &[file.into()],
        false,
        &BTreeMap::from([(file.into(), selection)]),
        &cancel,
    )
    .unwrap();
    let artifacts = irmind_app::artifact_catalog(&store.entries(&case.id).unwrap()).unwrap();
    let event = artifacts
        .active
        .iter()
        .find(|artifact| {
            artifact.schema_version() == irmind_domain::ArtifactSchemaV2::CommonEvents.as_str()
        })
        .unwrap();
    let path = root
        .path()
        .join("parquet")
        .join(case.id.as_str())
        .join(event.path());
    let reader = parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder::try_new(
        fs::File::open(path).unwrap(),
    )
    .unwrap();
    let payload = reader.schema().index_of("common_payload").unwrap();
    assert!(reader.metadata().row_groups().iter().any(|group| {
        let column = group.column(payload);
        column.compressed_size() + column.uncompressed_size() > 3 * 1024 * 1024
    }));
    let query = EventQuery::parse(&BTreeMap::from([
        ("from".into(), "2026-01-03T02:00:00Z".into()),
        ("to".into(), "2026-01-03T02:10:00Z".into()),
        ("parser".into(), "parser-json".into()),
        ("order".into(), "asc".into()),
        ("limit".into(), "1".into()),
    ]))
    .unwrap();
    let outcome = store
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
        outcome.reasons,
        [EventQueryLimit::RowLimit].into_iter().collect()
    );
    assert_eq!(outcome.rows.len(), 1);
    assert_eq!(outcome.rows[0].record_index, 5321);
    assert_eq!(
        outcome.rows[0].source_sha256,
        irmind_app::hex(&sha256(&raw))
    );

    let mut args = BTreeMap::from([
        ("from".into(), "2026-01-03T02:00:00Z".into()),
        ("to".into(), "2026-01-03T02:10:00Z".into()),
        ("parser".into(), "parser-json".into()),
        ("category".into(), "authentication".into()),
        ("outcome".into(), "success".into()),
        ("fields".into(), r#"["source.eventName"]"#.into()),
    ]);
    for (outcome, expected) in [("success", 1), ("failure", 0)] {
        args.insert("outcome".into(), outcome.into());
        let query = EventQuery::parse(&args).unwrap();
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
        assert!(answer.reasons.is_empty(), "{:?}", answer.reasons);
        assert_eq!(answer.rows.len(), expected);
        if expected == 1 {
            assert_eq!(answer.rows[0].record_index, 5321);
            assert_eq!(answer.rows[0].fields["source.eventName"], "ConsoleLogin");
        }
    }
}

#[test]
fn classification_query_preserves_scattered_large_rows_with_small_text_pages() {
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
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let cases = [
        super::direct::case_with_format(
            &store,
            &engine,
            irmind_app::case_format::COMMON_EVENT_V2_CASE_VERSION,
        ),
        engine
            .create_case("Synthetic small pages", "local only")
            .unwrap(),
    ];
    let file = "classification-pages.json";
    fs::write(root.path().join(file), scattered_classification_fixture()).unwrap();
    let cancel = CancellationToken::new();
    let query = EventQuery::parse(&BTreeMap::from([
        ("from".into(), "2026-01-03T02:00:00Z".into()),
        ("to".into(), "2026-01-03T02:10:00Z".into()),
        ("parser".into(), "parser-json".into()),
        ("category".into(), "authentication".into()),
        ("fields".into(), r#"["source.eventName"]"#.into()),
    ]))
    .unwrap();
    let [historical, indexed] = cases.each_ref().map(|case| {
        LargeCaseUseCases {
            engine: &engine,
            store: store.as_ref(),
            parser: &parser,
        }
        .ingest_local_batch(&case.id, root.path(), &[file.into()], false, &cancel)
        .unwrap();
        let catalog = store.query_catalog(&case.id).unwrap();
        // Exercise the fixed page and byte budgets independently of CI scheduling.
        store
            .parquet
            .event_query_with_time_limit(
                &case.id,
                &catalog,
                &query,
                &irmind_domain::CaseScope::LocalOnly,
                (
                    EventReadContext {
                        guard: engine.guard.as_ref(),
                        decoders: None,
                        organization_scope: None,
                    },
                    std::time::Duration::from_secs(30),
                ),
                &cancel,
            )
            .unwrap()
    });
    for answer in [&historical, &indexed] {
        assert!(!answer.reasons.contains(&EventQueryLimit::TimeLimit));
    }
    assert!(historical.rows.len() > 1);
    assert_eq!(indexed.rows_pruned_by_index, 0);
    assert!(indexed.rows_inspected >= historical.rows_inspected);
    let ordinals = indexed.rows.iter().map(|row| row.record_index);
    assert!(ordinals.eq((2..8192).step_by(3).take(20)));
}

fn scattered_classification_fixture() -> Vec<u8> {
    serde_json::to_vec(
        &(0..8192)
            .map(|ordinal| {
                serde_json::json!({
                    "eventTime": "2026-01-03T02:05:00Z",
                    "eventVersion": "1.11",
                    "eventName": if ordinal % 3 == 2 { "ConsoleLogin" } else { "ListExample" },
                    "eventSource": "signin.amazonaws.com",
                    "responseElements": {"ConsoleLogin":"Success"},
                    "requestParameters": {"detail": format!("{ordinal:04}-{}", "synthetic detail ".repeat(110))}
                })
            })
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

#[test]
fn guarded_native_event_keys_keep_protected_and_missing_rows_in_the_scan() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, catalog) = fixture(root.path());
    let case = super::direct::create_native_key_case(&store, &engine);
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    fs::write(root.path().join("native.json"), br#"[
      {"eventTime":"2026-01-03T02:00:00Z","eventSource":"example.amazonaws.com","eventName":"ListExample"},
      {"eventTime":"2026-01-03T02:00:01Z","eventSource":"example.amazonaws.com","eventName":"ReadExample","userAgent":"https://example.invalid/fixture"},
      {"eventTime":"2026-01-03T02:00:02Z","eventSource":"example.amazonaws.com","eventName":"https://example.invalid/redacted"},
      {"eventTime":"2026-01-03T02:00:03Z","eventSource":"example.amazonaws.com"}
    ]"#).unwrap();
    let cancel = CancellationToken::new();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    large
        .ingest_local_batch(
            &case.id,
            root.path(),
            &["native.json".into()],
            false,
            &cancel,
        )
        .unwrap();
    let query = EventQuery::parse(&BTreeMap::from([
        ("from".into(), "2026-01-03T00:00:00Z".into()),
        ("to".into(), "2026-01-04T00:00:00Z".into()),
        ("parser".into(), "parser-json".into()),
        (
            "predicates".into(),
            r#"[{"field":"source.eventName","op":"eq","value":"ListExample"}]"#.into(),
        ),
    ]))
    .unwrap();
    let mut catalog = store.query_catalog(&case.id).unwrap();
    assert!(catalog.native_keys_admitted);
    let run = |inventory: &crate::graph_port::QueryCatalog| {
        store
            .parquet
            .event_query(
                &case.id,
                inventory,
                &query,
                &irmind_domain::CaseScope::LocalOnly,
                EventReadContext {
                    guard: engine.guard.as_ref(),
                    decoders: None,
                    organization_scope: None,
                },
                &cancel,
            )
            .unwrap()
    };
    let indexed = run(&catalog);
    catalog.native_keys_admitted = false;
    let complete = run(&catalog);
    assert_eq!(indexed.rows_pruned_by_index, 1);
    assert_eq!(indexed.rows_inspected + 1, complete.rows_inspected);
    assert_eq!(indexed.reasons, complete.reasons);
    assert!(indexed.reasons.contains(&EventQueryLimit::FieldUnavailable));
    assert_eq!(
        serde_json::to_value(&indexed.rows).unwrap(),
        serde_json::to_value(&complete.rows).unwrap()
    );
    assert_eq!(indexed.rows.len(), 1);
    assert_eq!(
        large
            .verify_sources(
                &case.id,
                root.path(),
                irmind_app::SourceCheckMode::Full,
                &cancel
            )
            .unwrap()
            .checked,
        1
    );
}

#[test]
#[ignore = "large synthetic evidence is exercised during qualification"]
fn native_key_scan_completes_rare_matches_in_large_cloud_and_journal_sources() {
    for (parser, field) in [
        ("parser-json", "source.eventName"),
        ("parser-linux", "source._SYSTEMD_UNIT"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let catalog = Arc::new(
            MappingCatalog::freeze(
                vec![
                    Arc::new(JsonSourceDecoder),
                    Arc::new(irmind_mod_parser_linux::LinuxSourceDecoder),
                ],
                vec![
                    Arc::new(JsonCompatibilityMapping::new().unwrap()),
                    Arc::new(
                        irmind_mod_mapping_journald_compat::JournaldCompatibilityMapping::new()
                            .unwrap(),
                    ),
                ],
            )
            .unwrap(),
        );
        let (store, engine, catalog) = fixture_catalog(root.path(), catalog);
        let case = super::direct::create_native_key_case(&store, &engine);
        let name = write_large_native_fixture(root.path(), parser);
        let parser_version = if parser == "parser-linux" {
            "linux-source-v1"
        } else {
            "json-source-v1"
        };
        let selection = catalog.decoder_selection(parser, parser_version).unwrap();
        let large = LargeCaseUseCases {
            engine: &engine,
            store: store.as_ref(),
            parser: &selection,
        };
        let cancel = CancellationToken::new();
        large
            .ingest_local_batch(&case.id, root.path(), &[name.into()], false, &cancel)
            .unwrap();
        for (ordinal, key) in [(0, "first"), (60_000, "middle"), (119_999, "last")] {
            let query = EventQuery::parse(&BTreeMap::from([
                ("from".into(), "2026-01-03T02:00:00Z".into()),
                ("to".into(), "2026-01-03T02:00:01Z".into()),
                ("parser".into(), parser.into()),
                (
                    "predicates".into(),
                    serde_json::json!([{"field":field,"op":"eq","value":key}]).to_string(),
                ),
            ]))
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
            assert!(
                answer.reasons.is_empty(),
                "{parser}: {:?}; {} inspected, {} pruned",
                answer.reasons,
                answer.rows_inspected,
                answer.rows_pruned_by_index
            );
            assert_eq!(
                answer
                    .rows
                    .iter()
                    .map(|row| row.record_index)
                    .collect::<Vec<_>>(),
                [ordinal]
            );
            assert!(answer.rows_pruned_by_index > 100_000);
        }
    }
}

fn write_large_native_fixture(root: &Path, parser: &str) -> &'static str {
    use std::io::{BufWriter, Write};
    let linux = parser == "parser-linux";
    let name = if linux { "journal.jsonl" } else { "cloud.json" };
    let mut output = BufWriter::new(fs::File::create(root.join(name)).unwrap());
    if !linux {
        write!(output, "[").unwrap();
    }
    for ordinal in 0..120_000 {
        let key = match ordinal {
            0 => "first",
            60_000 => "middle",
            119_999 => "last",
            _ => "ordinary",
        };
        if linux {
            writeln!(output, r#"{{"__REALTIME_TIMESTAMP":"1767405600000000","_SYSTEMD_UNIT":"{key}","MESSAGE":"Synthetic message"}}"#).unwrap();
        } else {
            if ordinal != 0 {
                writeln!(output, ",").unwrap();
            }
            write!(output, r#"{{"eventTime":"2026-01-03T02:00:00Z","eventSource":"example.amazonaws.com","eventName":"{key}"}}"#).unwrap();
        }
    }
    if !linux {
        writeln!(output, "]").unwrap();
    }
    output.flush().unwrap();
    name
}

#[test]
fn cloudtrail_transfer_reduces_guarded_citable_rows_with_or_without_the_index() {
    use irmind_app::event_query::{CloudTrailTransferPlan, TransferGrain, TransferGroup};
    use irmind_domain::EvidenceHash;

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
    let case = super::direct::create_native_key_case(&store, &engine);
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let name = "transfers.json";
    let raw = br#"{"Records":[
        {"eventVersion":"1.09","eventTime":"2026-03-05T00:00:00Z","eventName":"GetObject","eventSource":"s3.amazonaws.com","recipientAccountId":"123456789012","awsRegion":"eu-west-1","requestParameters":{"bucketName":"archive","key":"logs/first"},"additionalEventData":{"bytesTransferredOut":31,"bytesTransferredIn":0}},
        {"eventVersion":"1.09","eventTime":"2026-03-05T00:00:01Z","eventName":"GetObject","eventSource":"s3.amazonaws.com","recipientAccountId":"123456789012","awsRegion":"eu-west-1","requestParameters":{"bucketName":"archive","key":"logs/second"},"additionalEventData":{"bytesTransferredOut":21}},
        {"eventVersion":"1.09","eventTime":"2026-03-05T00:00:02Z","eventName":"GetObject","eventSource":"s3.amazonaws.com","recipientAccountId":"123456789012","awsRegion":"eu-west-1","requestParameters":{"bucketName":"archive","key":"data/other"},"additionalEventData":{"bytesTransferredOut":99}},
        {"eventVersion":"1.09","eventTime":"2026-03-05T00:00:03Z","eventName":"ListObjects","eventSource":"s3.amazonaws.com","recipientAccountId":"123456789012","awsRegion":"eu-west-1","requestParameters":{"bucketName":"archive","key":"logs/not-matching"},"additionalEventData":{"bytesTransferredOut":80}}
    ]}"#;
    fs::write(root.path().join(name), raw).unwrap();
    let cancel = CancellationToken::new();
    LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    }
    .ingest_local_batch(&case.id, root.path(), &[name.into()], false, &cancel)
    .unwrap();

    let mut query = EventQuery::parse(&BTreeMap::from([
        ("from".into(), "2026-03-05T00:00:00Z".into()),
        ("to".into(), "2026-03-06T00:00:00Z".into()),
        ("parser".into(), "parser-json".into()),
        (
            "predicates".into(),
            r#"[{"field":"source.eventName","op":"eq","value":"GetObject"}]"#.into(),
        ),
    ]))
    .unwrap();
    let source = EvidenceHash::from_bytes(sha256(raw));
    query.cloudtrail_transfer = Some(CloudTrailTransferPlan {
        sources: [source.clone()].into_iter().collect(),
        group: TransferGroup::Bucket,
        grain: Some(TransferGrain::Day),
        prefix: Some("logs/".into()),
    });
    let mut inventory = store.query_catalog(&case.id).unwrap();
    let read = |inventory: &crate::graph_port::QueryCatalog| {
        store
            .parquet
            .event_query(
                &case.id,
                inventory,
                &query,
                &irmind_domain::CaseScope::LocalOnly,
                EventReadContext {
                    guard: engine.guard.as_ref(),
                    decoders: None,
                    organization_scope: None,
                },
                &cancel,
            )
            .unwrap()
    };
    let indexed = read(&inventory);
    assert!(indexed.reasons.is_empty(), "{:?}", indexed.reasons);
    assert_eq!(indexed.rows_pruned_by_index, 1);
    let indexed = indexed.cloudtrail_transfer.unwrap();
    assert_cloudtrail_transfer_totals(&indexed, &source);

    inventory.native_keys_admitted = false;
    let full = read(&inventory);
    assert!(full.reasons.is_empty(), "{:?}", full.reasons);
    assert_eq!(
        serde_json::to_value(indexed).unwrap(),
        serde_json::to_value(full.cloudtrail_transfer.unwrap()).unwrap()
    );
}

fn assert_cloudtrail_transfer_totals(
    indexed: &irmind_app::event_query::TransferAnswer,
    source: &irmind_domain::EvidenceHash,
) {
    assert_eq!(indexed.totals.incoming.recorded, 1);
    assert_eq!(indexed.totals.incoming.missing, 1);
    assert_eq!(indexed.totals.incoming.bytes, 0);
    assert_eq!(indexed.totals.outgoing.bytes, 52);
    assert_eq!(indexed.totals.outgoing.recorded, 2);
    assert_eq!(indexed.rows[0].group.as_deref(), Some("archive"));
    assert_eq!(indexed.rows[0].bucket.as_deref(), Some("2026-03-05"));
    assert_eq!(
        indexed.totals.reported_citations,
        [
            format!("[{}#0]", source.as_str()),
            format!("[{}#1]", source.as_str())
        ]
    );
}
