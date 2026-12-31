use super::*;
use irmind_app::{ModelProgress, TurnToolOutcome};
use irmind_domain::AuditEventKind;

#[derive(Default)]
struct BatchModel {
    calls: Vec<ProposedCall>,
    requests: Mutex<Vec<CompletionRequest>>,
}

#[async_trait]
impl LlmPort for BatchModel {
    async fn complete(
        &self,
        request: CompletionRequest,
        _cancel: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        request.validate()?;
        let mut requests = self.requests.lock().map_err(storage)?;
        let calls = if requests.is_empty() {
            model_calls(self.calls.clone())
        } else {
            Vec::new()
        };
        requests.push(request);
        Ok(irmind_app::single_completion_stream(
            ModelResponse {
                text: if calls.is_empty() {
                    "The turn reached its final answer.".into()
                } else {
                    String::new()
                },
                calls,
                raw: "synthetic provider frame".into(),
                truncated: false,
            },
            None,
        ))
    }
}

fn call(tool: Tool, args: &[(&str, &str)]) -> ProposedCall {
    ProposedCall {
        tool,
        args: args
            .iter()
            .map(|(key, value)| ((*key).into(), (*value).into()))
            .collect(),
    }
}

fn proposals(progress: &[ModelProgress]) -> Vec<[u8; 16]> {
    progress
        .iter()
        .filter_map(|event| match event {
            ModelProgress::ToolProposed { id, .. } => Some(*id),
            _ => None,
        })
        .collect()
}

fn outcomes(progress: &[ModelProgress]) -> Vec<([u8; 16], TurnToolOutcome)> {
    progress
        .iter()
        .filter_map(|event| match event {
            ModelProgress::ToolFinished { id, outcome } => Some((*id, outcome.clone())),
            _ => None,
        })
        .collect()
}

fn ingest(
    engine: &Engine<'_>,
    store: &LocalStore,
    case: &CaseId,
    root: &Path,
    copy: bool,
) -> String {
    let source = "synthetic-host.ndjson";
    fs::write(
        root.join(source),
        br#"{"eventTime":"2026-12-01T10:00:00Z","eventName":"SyntheticLogon","host":"synthetic"}"#,
    )
    .unwrap();
    irmind_app::LargeCaseUseCases {
        engine,
        store,
        parser: &json_source_parser(),
    }
    .ingest_local(case, root, source, copy, &CancellationToken::new())
    .unwrap()
    .as_str()
    .into()
}

#[test]
fn the_last_round_is_tool_free_and_audited() {
    let (_root, store, engine, case) = engine_fixture();
    let engine = engine
        .with_policy(
            irmind_domain::PolicyRules {
                max_model_rounds_per_turn: 2,
                ..Default::default()
            },
            "b".repeat(64),
        )
        .unwrap();
    let model = BatchModel {
        calls: vec![call(Tool::GraphSummary, &[])],
        ..Default::default()
    };
    let answer = engine
        .investigate(&case, "Inspect synthetic evidence", &model)
        .unwrap();
    assert!(answer.contains("The turn reached its final answer."));
    let requests = model.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(!requests[0].tools.is_empty());
    assert!(requests[0].messages.iter().any(|message| {
        message
            .content
            .contains("Model requests remaining after this one: 1.")
    }));
    assert!(requests[1].tools.is_empty());
    assert_eq!(
        store
            .entries(&case)
            .unwrap()
            .iter()
            .filter(|entry| { entry.kind == AuditEventKind::ModelRequest })
            .count(),
        2
    );
}

#[test]
fn uncopied_evidence_read_is_signed_as_error_and_the_batch_continues() {
    let (root, store, engine, case) = engine_fixture();
    let hash = ingest(&engine, &store, &case, root.path(), false);
    let model = BatchModel {
        calls: vec![
            call(Tool::GraphSummary, &[]),
            call(Tool::EvidenceRead, &[("hash", &hash)]),
            call(Tool::RawRecords, &[("hash", &hash), ("index", "0")]),
        ],
        ..Default::default()
    };
    let progress = Mutex::new(Vec::new());
    let reply = engine
        .investigate_with_progress(
            &case,
            "Show me the case evidence",
            &model,
            &CancellationToken::new(),
            &|event| progress.lock().unwrap().push(event),
        )
        .unwrap();
    assert!(reply.contains("final answer"));
    let requests = model.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|request| {
        !request
            .tools
            .iter()
            .any(|tool| tool.name == "evidence_read")
    }));
    let tools: Vec<_> = requests[1]
        .messages
        .iter()
        .filter(|message| message.role == irmind_app::MessageRole::Tool)
        .collect();
    assert_eq!(tools.len(), 3);
    assert!(
        tools[1]
            .content
            .contains("ingested without copying the original")
    );
    assert!(
        tools[1]
            .content
            .contains("raw_records, text_search or entity_timeline")
    );
    assert!(!tools[1].content.contains(&hash));
    assert!(!tools[1].content.contains("synthetic-host.ndjson"));
    assert!(tools[2].content.contains(&format!("{hash}#0")));
    let entries = store.entries(&case).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == AuditEventKind::ToolError
                && e.payload == "evidence_read"
                && e.evidence.is_none())
            .count(),
        1
    );
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == AuditEventKind::ToolResult)
            .count(),
        2
    );
    assert_eq!(engine.verify(&case).unwrap(), entries.len());
    let progress = progress.into_inner().unwrap();
    let proposed = proposals(&progress);
    let closed = outcomes(&progress);
    assert_eq!(
        proposed,
        closed.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    );
    assert!(matches!(closed[1].1, TurnToolOutcome::Failed(_)));
}

#[test]
fn a_custody_failure_stops_the_turn_and_closes_undispatched_calls() {
    let (root, store, engine, case) = engine_fixture();
    let hash = ingest(&engine, &store, &case, root.path(), true);
    let copy = store
        .parquet
        .case_dir(&case)
        .unwrap()
        .join("originals")
        .join(&hash);
    let original = fs::read(&copy).unwrap();
    let model = BatchModel {
        calls: vec![
            call(Tool::EvidenceRead, &[("hash", &hash)]),
            call(Tool::GraphSummary, &[]),
        ],
        ..Default::default()
    };
    let progress = Mutex::new(Vec::new());
    let result = engine.investigate_with_progress(
        &case,
        "Find events",
        &model,
        &CancellationToken::new(),
        &|event| {
            if matches!(
                event,
                ModelProgress::ToolProposed {
                    tool: "graph_summary",
                    ..
                }
            ) {
                fs::write(&copy, b"synthetic mismatching content").unwrap();
            }
            progress.lock().unwrap().push(event);
        },
    );
    assert!(matches!(result, Err(AppError::EvidenceMismatch(_))));
    assert_eq!(model.requests.lock().unwrap().len(), 1);
    fs::write(&copy, original).unwrap();
    let entries = store.entries(&case).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == AuditEventKind::ToolResult)
            .count(),
        0
    );
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == AuditEventKind::Proposal)
            .count(),
        1
    );
    assert!(entries.iter().any(|e| e.kind == AuditEventKind::Cancelled
        && e.payload == "graph_summary: turn interrupted before dispatch"));
    assert_eq!(engine.verify(&case).unwrap(), entries.len());
    let progress = progress.into_inner().unwrap();
    assert!(
        progress
            .iter()
            .any(|e| matches!(e, ModelProgress::TurnInterrupted { .. }))
    );
    assert!(matches!(
        outcomes(&progress)[1].1,
        TurnToolOutcome::NotExecuted(_)
    ));
}

#[test]
fn cancellation_after_batch_is_presented_never_dispatches_its_calls() {
    let (_root, store, engine, case) = engine_fixture();
    let model = BatchModel {
        calls: vec![
            call(Tool::GraphSummary, &[]),
            call(Tool::TextSearch, &[("query", "test")]),
        ],
        ..Default::default()
    };
    let cancel = CancellationToken::new();
    let progress = Mutex::new(Vec::new());
    let result =
        engine.investigate_with_progress(&case, "Find events", &model, &cancel, &|event| {
            if matches!(event, ModelProgress::ToolProposed { .. }) {
                cancel.cancel();
            }
            progress.lock().unwrap().push(event);
        });
    assert!(matches!(result, Err(AppError::Cancelled)));
    let entries = store.entries(&case).unwrap();
    assert!(!entries.iter().any(|e| matches!(
        e.kind,
        AuditEventKind::Proposal | AuditEventKind::Allowed | AuditEventKind::ToolResult
    )));
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == AuditEventKind::Cancelled)
            .count(),
        2
    );
    assert_eq!(engine.verify(&case).unwrap(), entries.len());
    let progress = progress.into_inner().unwrap();
    let closed = outcomes(&progress);
    assert_eq!(
        proposals(&progress),
        closed.iter().map(|(id, _)| *id).collect::<Vec<_>>()
    );
    assert!(
        closed
            .iter()
            .all(|(_, outcome)| matches!(outcome, TurnToolOutcome::Cancelled))
    );
}

#[test]
fn per_case_call_limit_closes_remaining_calls_without_admitting_them() {
    let (_root, store, engine, case) = engine_fixture();
    let engine = engine
        .with_policy(
            PolicyRules {
                max_tool_calls_per_case: 1,
                ..PolicyRules::default()
            },
            "a".repeat(64),
        )
        .unwrap();
    let model = BatchModel {
        calls: vec![
            call(Tool::GraphSummary, &[]),
            call(Tool::TextSearch, &[("query", "test")]),
        ],
        ..Default::default()
    };
    let progress = Mutex::new(Vec::new());
    engine
        .investigate_with_progress(
            &case,
            "Find events",
            &model,
            &CancellationToken::new(),
            &|event| progress.lock().unwrap().push(event),
        )
        .unwrap();
    let entries = store.entries(&case).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == AuditEventKind::Proposal)
            .count(),
        1
    );
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == AuditEventKind::ToolResult)
            .count(),
        1
    );
    assert!(entries.iter().any(|e| e.kind == AuditEventKind::Cancelled
        && e.payload == "text_search: case or turn limit reached before dispatch"));
    assert_eq!(engine.verify(&case).unwrap(), entries.len());
    let progress = progress.into_inner().unwrap();
    assert!(matches!(
        outcomes(&progress)[1].1,
        TurnToolOutcome::NotExecuted(_)
    ));
}
