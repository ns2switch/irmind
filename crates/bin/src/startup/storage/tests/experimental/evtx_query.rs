use super::*;

const VECTORS: &str =
    include_str!("../../../../../../../docs/development/security-query-vectors/vectors.json");
const FIXTURES: [(&str, &[u8]); 5] = [
    (
        "firewall.evtx",
        include_bytes!("../../../../../../testkit/fixtures/evtx-query/firewall.evtx"),
    ),
    (
        "different-provider.evtx",
        include_bytes!("../../../../../../testkit/fixtures/evtx-query/different-provider.evtx"),
    ),
    (
        "task.evtx",
        include_bytes!("../../../../../../testkit/fixtures/evtx-query/task.evtx"),
    ),
    (
        "powershell.evtx",
        include_bytes!("../../../../../../testkit/fixtures/evtx-query/powershell.evtx"),
    ),
    (
        "interval-end.evtx",
        include_bytes!("../../../../../../testkit/fixtures/evtx-query/interval-end.evtx"),
    ),
];

fn query_args() -> [BTreeMap<String, String>; 2] {
    let vectors: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
    [0, 1].map(|index| {
        vectors["evtx_queries"][index]["args"]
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
    })
}

struct EvtxQueryModel {
    firewall: irmind_domain::EvidenceHash,
    task: irmind_domain::EvidenceHash,
    security: irmind_domain::EvidenceHash,
    requests: AtomicUsize,
}

impl EvtxQueryModel {
    fn assert_query_results(&self, messages: &[irmind_app::CompletionMessage]) {
        for (id, hash, fields) in [
            (
                "firewall",
                &self.firewall,
                ["fixture-a", "RuleName", "Direction"],
            ),
            (
                "task",
                &self.task,
                ["TaskContent", "notepad.exe", "synthetic.txt"],
            ),
        ] {
            let result = messages
                .iter()
                .find(|msg| msg.tool_call_id.as_deref() == Some(id))
                .unwrap();
            assert!(result.content.contains("<UNTRUSTED_"), "{}", result.content);
            assert!(
                result.content.contains("1 hits returned"),
                "{}",
                result.content
            );
            assert!(result.content.contains("complete;"), "{}", result.content);
            assert!(
                result
                    .content
                    .contains(&format!("source={}#0", hash.as_str())),
                "{}",
                result.content
            );
            for field in fields {
                assert!(
                    result.content.contains(field),
                    "missing {field}: {}",
                    result.content
                );
            }
            assert!(!result.content.contains("fixture-b"));
            assert!(!result.content.contains("fixture-end"));
        }
    }
}

#[irmind_app::async_trait]
impl LlmPort for EvtxQueryModel {
    async fn complete(
        &self,
        request: CompletionRequest,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        let first = self.requests.fetch_add(1, Ordering::SeqCst) == 0;
        let calls = if first {
            assert!(request.tools.iter().any(|tool| tool.name == "evtx_query"));
            let guidance = &request.messages[0].content;
            assert!(guidance.contains("use a Windows-specific query when offered"));
            assert!(guidance.contains("Use only tools advertised for this turn"));
            ["firewall", "task"]
                .into_iter()
                .zip(query_args())
                .map(|(id, args)| {
                    ModelToolCall::from_proposal(
                        id,
                        ProposedCall {
                            tool: Tool::EvtxQuery,
                            args,
                        },
                    )
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            self.assert_query_results(&request.messages);
            Vec::new()
        };
        let text = if first {
            String::new()
        } else {
            format!(
                "Account alice was created at 2026-11-01T12:00:00Z. [{security}#7]\nAccount alice was created at 2026-11-01T12:00:00Z. [{security}#0]\nThe indexed task contains inert XML. [{}#0]",
                self.task.as_str(),
                security = self.security.as_str(),
            )
        };
        Ok(irmind_app::single_completion_stream(
            ModelResponse {
                raw: "synthetic EVTX query model".into(),
                text,
                calls,
                truncated: false,
            },
            None,
        ))
    }
}

#[test]
fn event_query_reads_signed_evtx_event_id_and_inert_task_xml() {
    use irmind_app::event_query::{EventQuery, EventReadContext};

    let data = tempfile::tempdir().unwrap();
    let sources = tempfile::tempdir().unwrap();
    let registry = match evtx_registry(data.path()) {
        Ok(registry) => registry,
        Err(reason) => {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "EVTX helper unavailable: {reason}"
            );
            return;
        }
    };
    let (_, engine) = setup(data.path(), false);
    let store =
        crate::startup::storage::experimental(data.path(), &PersistentConfig::default(), &registry)
            .unwrap()
            .unwrap();
    let case = engine
        .create_case("Synthetic scheduled task", "local")
        .unwrap();
    let (name, bytes) = FIXTURES[2];
    std::fs::write(sources.path().join(name), bytes).unwrap();
    let hash = ingest_selected(&engine, &store, &registry, sources.path(), &case.id, name);
    let query = EventQuery::parse(&BTreeMap::from([
        ("from".into(), "2026-01-02T00:00:00Z".into()),
        ("to".into(), "2026-01-03T00:00:00Z".into()),
        ("parser".into(), "parser-evtx".into()),
        ("predicates".into(), r#"[{"field":"source.Event.System.EventID","op":"eq","value":4698},{"field":"source.Event.EventData.TaskName","op":"contains","value":"demonstration"}]"#.into()),
        ("fields".into(), r#"["source.Event.EventData.TaskName","source.Event.EventData.TaskContent"]"#.into()),
    ])).unwrap();
    let result = store
        .query_indexed_events(
            &case.id,
            &query,
            EventReadContext {
                guard: &MandatoryGuard::new().unwrap(),
                decoders: None,
                organization_scope: None,
            },
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(result.reasons.is_empty(), "{:?}", result.reasons);
    assert_eq!(result.rows.len(), 1);
    let row = &result.rows[0];
    assert_eq!(row.source_sha256, hash.as_str());
    assert_eq!(row.record_index, 0);
    let xml = row.fields["source.Event.EventData.TaskContent"]
        .as_str()
        .unwrap();
    assert!(xml.contains("notepad.exe") && xml.contains("synthetic.txt"));
}

#[test]
fn structured_evtx_query_uses_authenticated_rows_and_inert_task_xml() {
    let data = tempfile::tempdir().unwrap();
    let sources = tempfile::tempdir().unwrap();
    let registry = match evtx_registry(data.path()) {
        Ok(registry) => registry,
        Err(reason) => {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "EVTX helper unavailable: {reason}"
            );
            return;
        }
    };
    let (_, engine) = setup(data.path(), false);
    let store =
        crate::startup::storage::experimental(data.path(), &PersistentConfig::default(), &registry)
            .unwrap()
            .unwrap();
    let case = engine.create_case("Synthetic EVTX query", "local").unwrap();
    for (name, bytes) in FIXTURES {
        std::fs::write(sources.path().join(name), bytes).unwrap();
        ingest_selected(&engine, &store, &registry, sources.path(), &case.id, name);
    }
    let security =
        include_bytes!("../../../../../../testkit/fixtures/mapping-evtx/source/security.evtx");
    std::fs::write(sources.path().join("security.evtx"), security).unwrap();
    let security = ingest_selected(
        &engine,
        &store,
        &registry,
        sources.path(),
        &case.id,
        "security.evtx",
    );
    let model = EvtxQueryModel {
        firewall: irmind_domain::EvidenceHash::from_bytes(irmind_app::sha256(FIXTURES[0].1)),
        task: irmind_domain::EvidenceHash::from_bytes(irmind_app::sha256(FIXTURES[2].1)),
        security,
        requests: AtomicUsize::new(0),
    };
    let response = engine
        .investigate(
            &case.id,
            "Identify the synthetic firewall rule and scheduled task.",
            &model,
        )
        .unwrap();
    assert!(response.contains(&format!("[{}#0]", model.task.as_str())));
    assert!(response.contains("Line 1: supported"), "{response}");
    assert!(response.contains("Line 2: unsupported"), "{response}");
    let entries = store.entries(&case.id).unwrap();
    let journal_answer = entries
        .iter()
        .rev()
        .find(|row| row.kind == irmind_domain::AuditEventKind::FinalAnswer)
        .unwrap();
    assert_eq!(journal_answer.payload, response);
    assert_eq!(model.requests.load(Ordering::SeqCst), 2);
    let mut args = query_args()[0].clone();
    args.remove("provider");
    args.insert("order".into(), "desc".into());
    args.insert("limit".into(), "1".into());
    let query = irmind_domain::EvtxQuery::parse(&args).unwrap();
    let result = store
        .query_indexed_evtx(&case.id, &query, &CancellationToken::new())
        .unwrap();
    assert_eq!(result.status, irmind_app::EvtxQueryStatus::RowLimit);
    assert_eq!(result.rows.len(), 1);
    let bound = serde_json::to_value(&result.rows[0]).unwrap();
    let other = irmind_domain::EvidenceHash::from_bytes(irmind_app::sha256(FIXTURES[1].1));
    assert_eq!(bound["source_sha256"], model.firewall.max(other).as_str());
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        store.query_indexed_evtx(&case.id, &query, &cancelled),
        Err(AppError::Cancelled)
    ));
    engine.verify(&case.id).unwrap();
}
