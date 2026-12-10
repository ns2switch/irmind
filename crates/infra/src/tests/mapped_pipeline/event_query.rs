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
        let result = store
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
        let match_row = result
            .rows
            .iter()
            .find(|row| row.record_index == 0)
            .unwrap();
        assert_eq!(match_row.source_sha256, source);
        assert_eq!(match_row.fields[field], value);
    }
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
