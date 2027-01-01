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
    ingest(&large, &case.id, root.path(), &cancel, |_| {});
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

fn ingest(
    large: &LargeCaseUseCases<'_, '_>,
    id: &CaseId,
    root: &Path,
    cancel: &CancellationToken,
    amend: impl Fn(&mut serde_json::Value),
) {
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
        amend(&mut record);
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

    const USER: &str = "synthetic-principal";
    const KEY: &str = "ASIA0000000000000000";
    const PRINCIPAL: &str = "arn:aws:iam::111122223333:user/example";

    struct Capture {
        requests: AtomicUsize,
        alias: String,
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
            let mut answer = String::new();
            if round == 0 {
                assert!(
                    request.messages[0]
                        .content
                        .contains("Cite both when a sentence makes both claims.")
                );
                assert!(request.tools.iter().any(|tool| tool.name == name));
                let activity = |pivot, value| {
                    serde_json::json!({
                        "operation": "activity", "pivot": pivot, "value": value,
                    })
                };
                for (id, query) in [
                    ("ip", activity("source.address", "203.0.113.77")),
                    (
                        "principal",
                        activity("aws.cloudtrail.user_identity.arn", PRINCIPAL),
                    ),
                    (
                        "key",
                        activity(
                            "aws.cloudtrail.user_identity.access_key_id",
                            self.alias.as_str(),
                        ),
                    ),
                    (
                        "combined",
                        serde_json::json!({
                            "operation": "count",
                            "filter_field": "event.action", "filter_value": "ConsoleLogin",
                            "filter_field_2": "aws.cloudtrail.user_identity.access_key_id", "filter_value_2": self.alias,
                            "filter_field_3": "error.code", "filter_value_3": "AccessDenied",
                            "filter_field_4": "user.id", "filter_value_4": USER,
                        }),
                    ),
                    (
                        "combined-absence",
                        serde_json::json!({
                            "operation": "count",
                            "filter_field": "event.action", "filter_value": "ConsoleLogin",
                            "filter_field_2": "source.address", "filter_value_2": "203.0.113.77",
                            "filter_field_3": "error.code", "filter_value_3": "UnauthorizedOperation",
                        }),
                    ),
                    (
                        "tuple",
                        serde_json::json!({
                            "operation": "rank", "group_by": "user.id", "group_by_2": "aws.cloudtrail.user_identity.arn",
                            "distinct_by": "source.address"
                        }),
                    ),
                    (
                        "denied",
                        serde_json::json!({"operation":"denials","grain":"hour"}),
                    ),
                    (
                        "absence",
                        serde_json::json!({
                            "operation": "count", "filter_field": "event.action", "filter_value": "NotAnEvent",
                        }),
                    ),
                ] {
                    let mut args: BTreeMap<String, String> = serde_json::from_value(query).unwrap();
                    if id != "combined" {
                        args.extend([
                            ("from".into(), "2026-11-01T00:00:00Z".into()),
                            ("to".into(), "2026-11-01T01:00:00Z".into()),
                        ]);
                    }
                    calls.push(ModelToolCall::from_proposal(
                        id,
                        irmind_domain::ProposedCall {
                            tool: irmind_domain::Tool::CloudTrailAggregate,
                            args,
                        },
                    )?);
                }
            } else {
                for id in [
                    "ip",
                    "principal",
                    "key",
                    "denied",
                    "tuple",
                    "absence",
                    "combined",
                    "combined-absence",
                ] {
                    let result = request
                        .messages
                        .iter()
                        .find(|message| message.tool_call_id.as_deref() == Some(id))
                        .unwrap();
                    assert!(result.content.contains("<UNTRUSTED_"), "{}", result.content);
                    assert!(
                        result
                            .content
                            .contains(r#""acquired_coverage":"complete_acquired_sources""#),
                        "{id}: {}",
                        result.content
                    );
                    assert!(
                        result
                            .content
                            .contains(r#""account_coverage":"unattested""#)
                    );
                    assert!(result.content.contains(r#""records":3"#));
                    assert!(!result.content.contains(KEY));
                    let payload = result
                        .content
                        .lines()
                        .find(|line| line.starts_with('{'))
                        .unwrap();
                    let value: serde_json::Value = serde_json::from_str(payload).unwrap();
                    for timestamp in [
                        "/observed/first",
                        "/observed/last",
                        "/interval/from_inclusive",
                        "/interval/to_exclusive",
                        "/outside_observed/before_first",
                        "/outside_observed/after_last",
                    ] {
                        if let Some(value) = value.pointer(timestamp).filter(|time| !time.is_null())
                        {
                            assert!(
                                value
                                    .as_str()
                                    .and_then(|time| irmind_domain::IndexedTime::from_rfc3339(
                                        time, false
                                    )
                                    .ok())
                                    .is_some(),
                                "{timestamp}"
                            );
                        }
                    }
                    for key in ["rows", "tuple_rows"] {
                        for row in value[key].as_array().unwrap() {
                            for (name, time) in
                                row.as_object().unwrap().iter().filter(|(name, _)| {
                                    matches!(name.as_str(), "first" | "last" | "bucket")
                                })
                            {
                                assert!(
                                    time.as_str()
                                        .and_then(|time| irmind_domain::IndexedTime::from_rfc3339(
                                            time, false
                                        )
                                        .ok())
                                        .is_some(),
                                    "{name}"
                                );
                            }
                            assert!(row.get("hour_utc").is_none());
                            assert!(row.get("first_seconds_utc").is_none());
                        }
                    }

                    let citation = value["citations"][0].as_str().unwrap();
                    assert!(citation.starts_with("[cloudtrail-aggregate:"));
                    let has_count = |field, name, count| {
                        value[field]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|row| row["value"] == name && row["count"] == count)
                    };
                    match id {
                        "denied" => {
                            assert!(has_count("rows", "selected denial codes", 3));
                            assert_eq!(value["matches_in_acquired_sources"], 3);
                            assert!(result.content.contains("AccessDenied"));
                            assert!(result.content.contains(
                                "2026-11-01T00:00:00Z: 3 denials. Total: 3 matching events"
                            ));
                        }
                        "tuple" => {
                            assert_eq!(value["group_count_in_acquired_sources"], 1);
                            assert!(
                                value["tuple_rows"].as_array().unwrap().iter().any(|row| {
                                    row["count"] == 1 && row["maximum_possible"] == 1
                                })
                            );
                        }
                        "combined" => {
                            assert_eq!(value["matches_in_acquired_sources"], 3);
                            assert!(!result.content.contains("parquet_sha256"));
                        }
                        "absence" | "combined-absence" => {
                            assert!(value["rows"].as_array().unwrap().is_empty());
                            assert_eq!(value["matches_in_acquired_sources"], 0);
                            assert!(
                                result
                                    .content
                                    .contains("does not establish absence in the account")
                            );
                            if id == "absence" {
                                answer = format!(
                                    "Zero matches in the acquired records {citation}. An unrelated claim [cloudtrail-aggregate:{}].",
                                    "a".repeat(64)
                                );
                            }
                        }
                        _ => {
                            assert!(has_count("rows", "ConsoleLogin", 3));
                            assert!(!result.content.contains("parquet_sha256"));
                        }
                    }
                }
            }
            Ok(irmind_app::single_completion_stream(
                ModelResponse {
                    raw: String::new(),
                    text: answer,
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
    let (store, mut engine, catalog) = fixture_catalog(root.path(), catalog);
    let keystore = Arc::new(irmind_testkit::MemorySecrets::default());
    engine.guard = Arc::new(
        MandatoryGuard::new()
            .unwrap()
            .with_email_keystore(keystore.clone()),
    );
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
    ingest(&large, &case.id, root.path(), &cancel, |record| {
        record["userIdentity"]["arn"] = PRINCIPAL.into();
        record["userIdentity"]["principalId"] = USER.into();
        record["userIdentity"]["accessKeyId"] = KEY.into();
        record["errorCode"] = "AccessDenied".into();
    });
    let pseudonyms =
        irmind_app::case_aws_key::CaseAwsKeyPseudonyms::from_keystore(keystore.as_ref(), &case.id)
            .unwrap();
    let alias = pseudonyms.marker(KEY).unwrap();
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
        alias,
    };
    let answer = engine
        .investigate(
            &case.id,
            "Review the acquired CloudTrail interval.",
            &capture,
        )
        .unwrap();
    assert!(answer.contains("registered and shown"), "{answer}");
    assert!(
        answer.contains("unsupported aggregate citation"),
        "{answer}"
    );
    assert_eq!(capture.requests.load(Ordering::SeqCst), 2);
    let audit = store.entries(&case.id).unwrap();
    assert!(audit.iter().all(|entry| !entry.payload.contains(KEY)));
    assert_eq!(
        audit
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::ToolResult
                && entry.payload.contains("cloudtrail_aggregate"))
            .count(),
        8
    );
    engine.verify(&case.id).unwrap();
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "exercise acquisition, report and export, then alteration on the same signed case"
)]
fn signed_new_case_cloudtrail_derivative_is_recalculated_before_sealing() {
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
        irmind_app::case_format::NATIVE_KEY_CASE_VERSION
    );
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    let first_operation = engine.cloudtrail_ingest_cleanup(&case.id);
    ingest(&large, &case.id, root.path(), &cancel, |_| {});
    assert_eq!(
        engine
            .finish_cloudtrail_ingest(&case.id, 0, &cancel)
            .unwrap(),
        None
    );
    drop(first_operation);
    let entries = store.entries(&case.id).unwrap();
    let mut descriptors = irmind_app::cloudtrail_aggregate::current_descriptors(&entries).unwrap();
    assert_eq!(descriptors.len(), 1);
    let descriptor = descriptors.pop().unwrap();
    let interval = irmind_app::cloudtrail_aggregate::Interval::ALL_ACQUIRED;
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
    let second_operation = engine.cloudtrail_ingest_cleanup(&case.id);
    let mut additional: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../testkit/fixtures/common/cloudtrail-console-login.jsonl"
    ))
    .unwrap();
    additional["eventTime"] = "2026-11-02T00:00:00Z".into();
    let additional = serde_json::to_vec(&additional).unwrap();
    fs::write(root.path().join("additional.json"), &additional).unwrap();
    let before = store.entries(&case.id).unwrap().last().unwrap().seq;
    let selection = ParserSelection {
        parser_id: "parser-json".into(),
        parser_version: "json-source-v1".into(),
        confidence: 90,
        mode: ParserSelectionMode::Automatic,
        timestamp_context: None,
        cluster_context: None,
        format_sample_sha256: sha256(&additional),
    };
    large
        .ingest_local_batch_selected(
            &case.id,
            root.path(),
            &["additional.json".into()],
            false,
            &BTreeMap::from([("additional.json".into(), selection)]),
            &cancel,
        )
        .unwrap();
    assert_eq!(
        engine
            .finish_cloudtrail_ingest(&case.id, before, &cancel)
            .unwrap(),
        None
    );
    drop(second_operation);
    let entries = store.entries(&case.id).unwrap();
    let current = irmind_app::cloudtrail_aggregate::current_descriptors(&entries).unwrap();
    assert_eq!(current.len(), 1);
    assert_ne!(current[0].content_sha256, descriptor.content_sha256);
    assert_eq!(current[0].observed.records, descriptor.observed.records + 1);
    assert_eq!(
        engine
            .materialize_cloudtrail_aggregate(&case.id, interval, &cancel)
            .unwrap(),
        current[0],
        "incremental writer result must equal independent replay",
    );
    engine.open_case_workspace(&case.id, &cancel).unwrap();
    engine.verify(&case.id).unwrap();

    let content = store
        .parquet
        .owned_case_path(&case.id)
        .join("cloudtrail-combinations-v2")
        .join(format!("{}.parquet", descriptor.content_sha256));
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
    let engine = engine.with_large_case_pipeline(store.clone(), Arc::new(json_source_parser()));
    let (report, _) = engine
        .plan_and_publish_cited_report(&case.id, &cancel, |entries, _| {
            let checkpoint = entries.last().ok_or(AppError::InvalidChain(0))?;
            Ok(irmind_app::ReportPublicationPlan {
                checkpoint: irmind_app::v10_proofs::CaseCheckpointV1 {
                    case_id: case.id.clone(),
                    sequence: checkpoint.seq,
                    entry_hash: checkpoint.hash,
                },
                citations: irmind_app::v10_proofs::ReportCitationsV1(vec![]),
                analyst: None,
                language: irmind_app::ReportDocumentLanguage::English,
                format: irmind_app::ReportDocumentFormat::Markdown,
            })
        })
        .unwrap();
    let rendered = store
        .read_addressed_report_proof(&case.id, 3, report.rendered_sha256, &cancel)
        .unwrap();
    assert!(
        String::from_utf8(rendered)
            .unwrap()
            .contains("verifiable only in the local case")
    );
    engine.seal(&case.id).unwrap();
    let export = root.path().join("aggregate-case.irmind");
    let key = irmind_app::export_case(&engine, store.as_ref(), &case.id, &export, &cancel).unwrap();
    let verified = LocalExportVerifier
        .verify_export_details(&export, Some(&key))
        .unwrap();
    assert_eq!(verified.format_version, 12);
    assert!(verified.cloudtrail_aggregates_local_only);
}

#[test]
fn cloudtrail_transfer_tool_binds_the_signed_source_inventory() {
    use irmind_app::{CompletionRequest, LlmPort, ModelResponse, ModelStream, ModelToolCall};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CaptureTransfer(AtomicUsize);

    #[irmind_app::async_trait]
    impl LlmPort for CaptureTransfer {
        async fn complete(
            &self,
            request: CompletionRequest,
            _: &CancellationToken,
        ) -> Result<ModelStream, AppError> {
            let first = self.0.fetch_add(1, Ordering::SeqCst) == 0;
            let name = "cloudtrail_aggregate";
            let (calls, text) = if first {
                assert!(request.tools.iter().any(|tool| tool.name == name));
                let call = ModelToolCall::from_proposal(
                    "transfer",
                    irmind_domain::ProposedCall {
                        tool: irmind_domain::Tool::CloudTrailAggregate,
                        args: BTreeMap::from([("operation".into(), "transfer".into())]),
                    },
                )?;
                (vec![call], String::new())
            } else {
                assert_cloudtrail_transfer_reply(&request);
                (Vec::new(), "Reported outbound bytes were recorded.".into())
            };
            Ok(irmind_app::single_completion_stream(
                ModelResponse {
                    raw: String::new(),
                    text,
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
    let case = engine
        .create_case("Synthetic transfer totals", "local only")
        .unwrap();
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let cancel = CancellationToken::new();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    ingest(&large, &case.id, root.path(), &cancel, |record| {
        record["additionalEventData"] = serde_json::json!({"bytesTransferredOut":19});
    });
    let interval = irmind_app::cloudtrail_aggregate::Interval::from_utc(
        "2026-11-01T00:00:00Z",
        "2026-11-01T01:00:00Z",
    )
    .unwrap();
    engine
        .materialize_cloudtrail_aggregate(&case.id, interval, &cancel)
        .unwrap();
    let capture = CaptureTransfer(AtomicUsize::new(0));
    engine
        .investigate(&case.id, "Summarize reported bytes", &capture)
        .unwrap();
    assert_eq!(capture.0.load(Ordering::SeqCst), 2);
}

fn assert_cloudtrail_transfer_reply(request: &irmind_app::CompletionRequest) {
    let output = request
        .messages
        .iter()
        .find(|message| message.tool_call_id.as_deref() == Some("transfer"))
        .unwrap();
    assert!(
        output.content.contains(r#""reported_bytes":"57""#),
        "{}",
        output.content
    );
    assert!(output.content.contains(r#""events_with_value":3"#));
    assert!(output.content.contains(r#""events_without_value":3"#));
    assert!(output.content.contains(r#""first_citation":"["#));
    assert!(output.content.contains(r#""last_citation":"["#));
    assert!(output.content.contains(r#""content_sha256":null"#));
    assert!(!output.content.contains("[cloudtrail-aggregate:"));
}

#[cfg(feature = "sigma")]
#[test]
fn cloudtrail_rebuild_keeps_ingest_flush_boundaries_when_capturing_aggregates() {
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
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    let cancel = CancellationToken::new();
    for (count, compressed, capture) in [
        (3, false, true),
        (1000, false, true),
        (1000, true, true),
        (1000, false, false),
    ] {
        let paths = (0..2)
            .map(|part| write_cloudtrail_rebuild_source(root.path(), part, count, compressed))
            .collect::<Vec<_>>();
        let case = engine
            .create_case("Synthetic replay", "local only")
            .unwrap();
        let operation = capture.then(|| engine.cloudtrail_ingest_cleanup(&case.id));
        large
            .ingest_local_batch(&case.id, root.path(), &paths, false, &cancel)
            .unwrap();
        if capture {
            assert_eq!(
                engine
                    .finish_cloudtrail_ingest(&case.id, 0, &cancel)
                    .unwrap(),
                None
            );
        }
        drop(operation);
        assert_eq!(
            large
                .verify_parquet_rebuild(&case.id, root.path(), &cancel)
                .unwrap(),
            2,
            "source rows={count}, compressed={compressed}, capture={capture}"
        );
    }
}

#[cfg(feature = "sigma")]
fn write_cloudtrail_rebuild_source(dir: &Path, part: u8, count: usize, compressed: bool) -> String {
    use std::io::Write as _;
    let base: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../../testkit/fixtures/common/cloudtrail-console-login.jsonl"
    ))
    .unwrap();
    let records = (0..count)
        .map(|index| {
            let mut record = base.clone();
            record["eventName"] = serde_json::json!("DescribeExample");
            record["eventTime"] = serde_json::json!(format!(
                "2026-01-03T02:{:02}:{:02}Z",
                index / 60,
                index % 60
            ));
            record["eventID"] = serde_json::json!(format!("synthetic-{part}-{index}"));
            record["userIdentity"]["arn"] =
                serde_json::json!("arn:aws:iam::111122223333:user/example");
            record["userIdentity"]["principalId"] = serde_json::json!("synthetic");
            record["requestParameters"] = serde_json::json!({"comment": "x".repeat(1400)});
            record
        })
        .collect::<Vec<_>>();
    let bytes = serde_json::to_vec(&serde_json::json!({"Records": records})).unwrap();
    let name = format!(
        "source-{part}-{count}.json{}",
        if compressed { ".gz" } else { "" }
    );
    let file = fs::File::create(dir.join(&name)).unwrap();
    if compressed {
        let mut writer = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
        writer.write_all(&bytes).unwrap();
        writer.finish().unwrap();
    } else {
        (&file).write_all(&bytes).unwrap();
    }
    name
}

#[test]
#[allow(clippy::too_many_lines)]
fn copied_cloudtrail_arn_is_a_named_query_with_separate_account_witnesses() {
    use irmind_domain::Tool;
    use serde_json::{Value, json};
    use std::cell::Cell;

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
        .create_case("Synthetic account separation", "local only")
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
    let next = Cell::new(0);
    ingest(&large, &case.id, root.path(), &cancel, |record| {
        let index = next.replace(next.get() + 1);
        let account = if index < 2 {
            "123456789012"
        } else {
            "123456789013"
        };
        record["userIdentity"]["arn"] =
            json!(format!("arn:aws:iam::{account}:user/synthetic/Reviewer"));
        record["sourceIPAddress"] = json!(format!("192.0.2.{}", 10 + index));
        record["eventName"] = json!(if index == 1 {
            "GetObject"
        } else {
            "ListBuckets"
        });
        record["errorCode"] = json!("AccessDenied");
        record["additionalEventData"] = json!({"bytesTransferredOut":index + 2});
    });
    let from = "2026-11-01T00:00:00Z";
    let to = "2026-11-01T01:00:00Z";
    engine
        .materialize_cloudtrail_aggregate(
            &case.id,
            irmind_app::cloudtrail_aggregate::Interval::from_utc(from, to).unwrap(),
            &cancel,
        )
        .unwrap();
    let arn = "arn:aws:iam::<PHONE_01234567>:user/synthetic/Reviewer";
    let run = |tool, args| {
        engine
            .request_tool_as_analyst(
                &case.id,
                irmind_domain::ProposedCall { tool, args },
                &cancel,
            )
            .unwrap()
    };
    for operation in ["count", "activity", "rank", "denials", "transfer"] {
        let mut args: BTreeMap<String, String> =
            [("operation", operation), ("from", from), ("to", to)]
                .into_iter()
                .map(|(key, value)| (key.into(), value.into()))
                .collect();
        if operation == "activity" {
            args.insert("pivot".into(), "aws.cloudtrail.user_identity.arn".into());
            args.insert("value".into(), arn.into());
        } else {
            args.insert(
                "filter_field".into(),
                "aws.cloudtrail.user_identity.arn".into(),
            );
            args.insert("filter_value".into(), arn.into());
        }
        let output = run(Tool::CloudTrailAggregate, args);
        assert!(
            !output.contains("123456789012") && !output.contains("123456789013"),
            "{output}"
        );
        let json: Value = serde_json::from_str(output.split_once('\n').unwrap().1).unwrap();
        let matches = &json["named_identity"];
        assert_eq!(
            matches["applied_selector"], "name:user/Reviewer",
            "{operation}: {json}"
        );
        assert_eq!(matches["distinct_accounts"], 2, "{operation}: {json}");
        let accounts = matches["rows"].as_array().unwrap();
        assert_eq!(accounts.len(), 2);
        for account in accounts {
            assert!(account["first_citation"].as_str().unwrap().starts_with('['));
        }
        if operation == "activity" {
            assert_eq!(accounts[0]["confirmed_events"], 2);
            assert_eq!(accounts[1]["confirmed_events"], 1);
            assert!(accounts[0]["first_confirmed"].is_string());
            assert!(accounts[1]["last_confirmed"].is_string());
            assert_eq!(json["tuple_rows"].as_array().unwrap().len(), 3);
            assert!(json["tuple_rows"][0]["account_match"].is_number());
        } else if operation == "transfer" {
            assert!(json["transfer"].is_null());
        } else {
            assert!(json["matches_in_acquired_sources"].is_null());
        }
    }
    let body = run(
        Tool::EventQuery,
        BTreeMap::from([
            ("from".into(), from.into()),
            ("to".into(), to.into()),
            ("parser".into(), "parser-json".into()),
            (
                "predicates".into(),
                json!([{"field":"source.userIdentity.arn","op":"eq","value":arn}]).to_string(),
            ),
        ]),
    );
    assert!(
        body.contains("Applied ARN selector name:user/Reviewer"),
        "{body}"
    );
    assert!(body.contains("2 distinct accounts matched"), "{body}");
    assert!(
        body.contains("account_match=1") && body.contains("account_match=2"),
        "{body}"
    );
    assert!(body.contains("3 hits returned"), "{body}");
    assert!(!body.contains("123456789012") && !body.contains("123456789013"));
}
