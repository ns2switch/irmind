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
            assert!(
                result
                    .content
                    .contains("view=indexed (original not authorized")
            );
            assert!(result.content.contains("UNTRUSTED_"));
            assert!(result.content.contains(&citation));
            assert!(result.content.contains("eventName"));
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
    };
    assert!(matches!(
        fixture
            .engine
            .investigate(&fixture.case, "Read a case record", &model),
        Err(AppError::EvidenceMismatch(_))
    ));
    assert_eq!(model.requests.load(Ordering::SeqCst), 1);
}
