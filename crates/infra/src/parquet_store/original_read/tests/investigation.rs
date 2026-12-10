//! Offline model flow against signed, queryable synthetic evidence.
use super::{Authority, Fixture};
use irmind_app::{
    AppError, AuditLog as _, CancellationToken, CompletionRequest, LlmPort, MessageRole,
    ModelProgress, ModelResponse, ModelStream, ModelToolCall, TurnToolOutcome,
};
use irmind_domain::{AuditEventKind, ProposedCall, Tool};
use std::{
    collections::BTreeMap,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

struct CitingModel {
    hash: String,
    requests: AtomicUsize,
    filtered_view: Option<&'static str>,
}

#[irmind_app::async_trait]
impl LlmPort for CitingModel {
    async fn complete(
        &self,
        request: CompletionRequest,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        request.validate()?;
        let system = &request.messages[0].content;
        assert!(system.contains("[source-sha256#record-index]"));
        assert!(system.contains("say that the claim could not be verified"));
        assert!(system.contains("Sigma runs: 0. Pending Sigma findings: 0."));
        assert!(system.contains("ContentGuard alerts:"));
        assert!(!system.contains("UNTRUSTED_"));
        assert!(
            request
                .tools
                .iter()
                .all(|spec| spec.name != "evidence_read")
        );
        let citation = format!("{}#0", self.hash);
        let (text, calls) = if self.requests.fetch_add(1, Ordering::SeqCst) == 0 {
            let proposal = ProposedCall {
                tool: Tool::RawRecords,
                args: BTreeMap::from([
                    ("hash".into(), self.hash.clone()),
                    ("index".into(), "0".into()),
                    ("view".into(), "original".into()),
                ]),
            };
            (
                String::new(),
                vec![ModelToolCall::from_proposal("original", proposal)?],
            )
        } else {
            let result = request
                .messages
                .iter()
                .find(|message| message.role == MessageRole::Tool)
                .unwrap();
            assert!(result.content.contains("UNTRUSTED_"));
            assert!(result.content.contains(&citation));
            if let Some(view) = self.filtered_view {
                assert!(result.content.contains(view));
                assert!(result.content.contains("[UNTRUSTED_FIELD_REMOVED]"));
                assert!(result.content.contains("ConsoleLogin"));
                assert!(result.content.contains("requestParameters.reference"));
                assert!(!result.content.contains("https://example.invalid"));
            } else {
                assert!(
                    result
                        .content
                        .contains("view=indexed (original not authorized")
                );
                assert!(result.content.contains("eventName"));
            }
            (
                format!(
                    "El índice contiene un registro sintético [{citation}]. Los datos disponibles no permiten verificar más."
                ),
                Vec::new(),
            )
        };
        Ok(irmind_app::single_completion_stream(
            ModelResponse {
                text,
                calls,
                raw: "synthetic provider frame".into(),
                truncated: false,
            },
            None,
        ))
    }
}

#[test]
fn five_baseline_questions_can_cite_the_index_without_original_authority() {
    let fixture = Fixture::new(false);
    // Ingestion authorizes its own verified roots for that session. Match a
    // later investigation session by clearing the test reader's authority.
    *fixture.reader.authority.lock().unwrap() = Authority::default();
    for question in [
        "Resume el incidente.",
        "Muéstrame las evidencias encontradas.",
        "¿Hubo inicios de sesión 4624 o 4625 anómalos? Cita fuente e índice.",
        "¿Qué procesos se lanzaron con línea de comandos sospechosa?",
        "¿Qué detecciones hay en el caso y qué significan?",
    ] {
        let model = CitingModel {
            hash: fixture.hash.as_str().into(),
            requests: AtomicUsize::new(0),
            filtered_view: None,
        };
        let progress = Mutex::new(Vec::new());
        let answer = fixture
            .engine
            .investigate_with_progress(
                &fixture.case,
                question,
                &model,
                &CancellationToken::new(),
                &|event| progress.lock().unwrap().push(event),
            )
            .unwrap();
        assert!(answer.contains(&format!("[{}#0]", fixture.hash.as_str())));
        let progress = progress.into_inner().unwrap();
        let ids = progress
            .iter()
            .filter_map(|event| match event {
                ModelProgress::ToolProposed { id, .. } => Some(*id),
                _ => None,
            })
            .collect::<Vec<_>>();
        let results = progress
            .iter()
            .filter_map(|event| match event {
                ModelProgress::ToolFinished { id, outcome } => {
                    assert!(matches!(outcome, TurnToolOutcome::Completed(_)));
                    Some(*id)
                }
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(ids.len(), 1);
        assert_eq!(ids, results);
        assert_eq!(model.requests.load(Ordering::SeqCst), 2);
    }
    let entries = fixture.store.entries(&fixture.case).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == AuditEventKind::FinalAnswer)
            .count(),
        5
    );
    assert_eq!(fixture.engine.verify(&fixture.case).unwrap(), entries.len());
}

#[test]
fn a_filtered_cloudtrail_record_keeps_its_citation_in_either_view() {
    let bytes = br#"{"eventTime":"2026-11-01T00:00:00Z","eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com","requestParameters":{"reference":"https://example.invalid/cloudtrail"}}"#;
    for (authorized, view) in [
        (false, "view=indexed (original not authorized"),
        (true, "view=original verified"),
    ] {
        let fixture = Fixture::with_decoder(
            false,
            bytes,
            std::sync::Arc::new(irmind_mod_parser_json::JsonSourceDecoder),
        );
        if !authorized {
            *fixture.reader.authority.lock().unwrap() = Authority::default();
        }
        let model = CitingModel {
            hash: fixture.hash.as_str().into(),
            requests: AtomicUsize::new(0),
            filtered_view: Some(view),
        };
        let answer = fixture
            .engine
            .investigate(&fixture.case, "Cite the synthetic record.", &model)
            .unwrap();
        assert!(answer.contains(&format!("[{}#0]", fixture.hash.as_str())));
        let entries = fixture.store.entries(&fixture.case).unwrap();
        assert!(entries.iter().any(|entry| {
            entry.kind == AuditEventKind::InjectionDetected
                && entry.payload.contains("rule=instruction-in-evidence")
        }));
        assert_eq!(fixture.engine.verify(&fixture.case).unwrap(), entries.len());
    }
}

#[test]
fn guarded_cli_read_redacts_a_namespace_and_preserves_a_4688_command_line() {
    let bytes = br##"{"eventTime":"2026-11-01T00:00:00Z","eventName":"SyntheticProcessCreation","Event":{"#attributes":{"xmlns":"https://docs.example/event"},"System":{"EventID":4688},"EventData":{"CommandLine":"example.exe --version"}}}"##;
    let fixture = Fixture::with_decoder(
        false,
        bytes,
        std::sync::Arc::new(irmind_mod_parser_json::JsonSourceDecoder),
    );
    fixture.engine.seal(&fixture.case).unwrap();
    let count = fixture.store.entries(&fixture.case).unwrap().len();
    let display = fixture
        .engine
        .guarded_indexed_record(&fixture.case, fixture.hash.as_str(), 0)
        .unwrap();
    let opening = display
        .strip_prefix(&format!("source={}#0 <UNTRUSTED_", fixture.hash.as_str()))
        .unwrap();
    let (nonce, body) = opening.split_once(">\n").unwrap();
    assert_eq!(nonce.len(), 36);
    assert!(
        nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    );
    assert!(body.ends_with(&format!("\n</UNTRUSTED_{nonce}>")));
    assert!(body.contains("[UNTRUSTED_FIELD_REMOVED]"));
    assert!(body.contains("4688"));
    assert!(body.contains("example.exe --version"));
    assert!(!body.contains("https://docs.example/event"));
    assert_eq!(fixture.engine.verify(&fixture.case).unwrap(), count);

    let db = fixture.store.conn().unwrap();
    db.execute_batch("DROP TRIGGER audit_no_update").unwrap();
    let changed = db
        .execute(
            "UPDATE audit SET payload = ?1 WHERE case_id = ?2 AND kind = ?3",
            (
                "changed source metadata",
                fixture.case.as_str(),
                irmind_app::AuditEventKind::SourceManifestV2.as_str(),
            ),
        )
        .unwrap();
    assert_eq!(changed, 1);
    drop(db);
    assert!(matches!(
        fixture
            .engine
            .guarded_indexed_record(&fixture.case, fixture.hash.as_str(), 0),
        Err(irmind_app::AppError::InvalidChain(_))
    ));
}

#[test]
fn an_authorized_but_changed_original_still_stops_the_turn() {
    let fixture = Fixture::new(false);
    fixture
        .reader
        .authorize(
            &fixture.case,
            &fixture.root,
            std::slice::from_ref(&fixture.hash),
        )
        .unwrap();
    std::fs::write(fixture.root.join("events.ndjson"), b"changed").unwrap();
    let model = CitingModel {
        hash: fixture.hash.as_str().into(),
        requests: AtomicUsize::new(0),
        filtered_view: None,
    };
    assert!(matches!(
        fixture
            .engine
            .investigate(&fixture.case, "Read a case record", &model),
        Err(AppError::EvidenceMismatch(_))
    ));
    assert_eq!(model.requests.load(Ordering::SeqCst), 1);
}
