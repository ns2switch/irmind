mod cancellation;
mod partial;
use super::*;
use irmind_app::subagents::{
    SubagentStatus, TaskEvidenceQueries, TaskEvidenceQuery, TaskEvidenceResult,
    VerifiedTaskQueryView,
};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Queries(AtomicUsize);
impl TaskEvidenceQueries for Queries {
    fn execute(
        &self,
        view: &VerifiedTaskQueryView,
        query: TaskEvidenceQuery,
        _: &CancellationToken,
    ) -> Result<TaskEvidenceResult, AppError> {
        query.validate(view)?;
        assert!(view.sources().is_empty());
        assert!(view.generation_seq() > 0);
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(TaskEvidenceResult::Text(
            "Synthetic restricted summary: 0 records.".into(),
        ))
    }
}
pub(super) struct ToolModel {
    pub(super) requests: std::sync::Mutex<Vec<CompletionRequest>>,
    pub(super) repeat: bool,
    pub(super) tool: Tool,
}
#[async_trait]
impl LlmPort for ToolModel {
    fn output_profile(&self) -> irmind_app::ModelOutputProfile {
        irmind_app::ModelOutputProfile::known(2048, false).unwrap()
    }
    async fn complete(
        &self,
        request: CompletionRequest,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        request.validate()?;
        let mut requests = self.requests.lock().unwrap();
        let number = requests.len() + 1;
        requests.push(request);
        let calls = if number == 1 || self.repeat {
            vec![
                ModelToolCall::from_proposal(
                    &format!("query_{number}"),
                    ProposedCall {
                        tool: self.tool.clone(),
                        args: BTreeMap::new(),
                    },
                )
                .unwrap(),
            ]
        } else {
            vec![]
        };
        Ok(irmind_app::single_completion_stream(
            ModelResponse {
                text: if calls.is_empty() {
                    "Completed synthetic review."
                } else {
                    "Read the restricted summary."
                }
                .into(),
                calls,
                raw: "synthetic".into(),
                truncated: false,
            },
            Some(ModelUsage {
                cache: None,
                input_tokens: 5,
                output_tokens: 2,
            }),
        ))
    }
}
pub(super) fn start(
    engine: &Engine<'_>,
    history: &History,
) -> irmind_app::subagents::StartedSubagentPlan {
    let prepared = engine
        .prepare_subagent_plan(
            &history.case,
            "00000000-0000-0000-0000-000000000009".parse().unwrap(),
            vec![proposal(100_000)],
            SubagentResources::default(),
            &CancellationToken::new(),
        )
        .unwrap();
    let choice = prepared.preview().automatic_start().unwrap();
    engine
        .admit_subagent_plan(&prepared, &choice, &CancellationToken::new())
        .unwrap()
        .unwrap()
}
pub(super) fn verify_and_export(
    store: &LocalStore,
    engine: &Engine<'_>,
    history: &History,
    root: &std::path::Path,
) {
    engine.verify(&history.case).unwrap();
    engine.seal(&history.case).unwrap();
    let export = root.join("tool-child.irmind");
    CaseExporter::export_case(store, &history.case, &export, &CancellationToken::new()).unwrap();
    verify_export_expected(&export, Some(&hex(&sha256(&history.analyst.public_key())))).unwrap();
}
#[test]
fn subagent_multiple_rounds_return_tool_call_ids_untrusted_results_and_verified_restricted_effects()
{
    let history = History::new();
    let root = tempfile::tempdir().unwrap();
    let queries = Arc::new(Queries(AtomicUsize::new(0)));
    let (store, engine) =
        stored_history_engine_with_queries(root.path(), &history, &[], queries.clone());
    let started = start(&engine, &history);
    let model = ToolModel {
        requests: std::sync::Mutex::new(vec![]),
        repeat: false,
        tool: Tool::GraphSummary,
    };
    let result = engine
        .run_subagent_task(
            &started,
            started.plan().tasks[0].task_id,
            &model,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(result.status, SubagentStatus::Completed);
    assert_eq!(result.usage.calls, 1);
    assert_eq!(result.usage.tokens, 14);
    assert_eq!(result.usage.rounds, 2);
    assert_eq!(queries.0.load(Ordering::SeqCst), 1);
    let requests = model.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    let messages = &requests[1].messages;
    assert_eq!(messages[2].role, irmind_app::MessageRole::Assistant);
    assert_eq!(messages[2].tool_calls[0].id(), "query_1");
    assert_eq!(messages[3].tool_call_id.as_deref(), Some("query_1"));
    assert!(messages[3].content.starts_with("<UNTRUSTED_"));
    assert!(messages[3].content.contains("Synthetic restricted summary"));
    assert!(
        messages[0]
            .content
            .find("Synthetic restricted summary")
            .is_none()
    );
    drop(requests);
    engine.finish_subagent_plan(&started).unwrap();
    verify_and_export(store.as_ref(), &engine, &history, root.path());
}
#[test]
fn subagent_tool_round_limit_preserves_work_and_disallowed_tools_never_reach_queries() {
    for (tool, expected_calls) in [(Tool::GraphSummary, 2), (Tool::ThreatIntelExternal, 0)] {
        let history = History::new();
        let root = tempfile::tempdir().unwrap();
        let queries = Arc::new(Queries(AtomicUsize::new(0)));
        let (store, engine) =
            stored_history_engine_with_queries(root.path(), &history, &[], queries.clone());
        let started = start(&engine, &history);
        let model = ToolModel {
            requests: std::sync::Mutex::new(vec![]),
            repeat: true,
            tool,
        };
        let result = engine
            .run_subagent_task(
                &started,
                started.plan().tasks[0].task_id,
                &model,
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(result.status, SubagentStatus::Partial);
        assert_eq!(result.usage.calls, expected_calls);
        assert_eq!(
            queries.0.load(Ordering::SeqCst),
            usize::try_from(expected_calls).unwrap()
        );
        assert!(!result.coverage.is_empty());
        engine.finish_subagent_plan(&started).unwrap();
        verify_and_export(store.as_ref(), &engine, &history, root.path());
    }
}

struct RepeatedProtocolId;
#[async_trait]
impl LlmPort for RepeatedProtocolId {
    fn output_profile(&self) -> irmind_app::ModelOutputProfile {
        irmind_app::ModelOutputProfile::known(2048, false).unwrap()
    }
    async fn complete(
        &self,
        request: CompletionRequest,
        _: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        request.validate()?;
        Ok(irmind_app::single_completion_stream(
            ModelResponse {
                text: "Synthetic repeated provider identifier".into(),
                calls: vec![
                    ModelToolCall::from_proposal(
                        "same_call",
                        ProposedCall {
                            tool: Tool::GraphSummary,
                            args: BTreeMap::new(),
                        },
                    )
                    .unwrap(),
                ],
                raw: "synthetic".into(),
                truncated: false,
            },
            Some(ModelUsage {
                cache: None,
                input_tokens: 5,
                output_tokens: 2,
            }),
        ))
    }
}
#[test]
fn repeated_provider_call_identifier_preserves_a_partial_verifiable_task_without_reexecuting() {
    let history = History::new();
    let root = tempfile::tempdir().unwrap();
    let queries = Arc::new(Queries(AtomicUsize::new(0)));
    let (store, engine) =
        stored_history_engine_with_queries(root.path(), &history, &[], queries.clone());
    let started = start(&engine, &history);
    let result = engine
        .run_subagent_task(
            &started,
            started.plan().tasks[0].task_id,
            &RepeatedProtocolId,
            &CancellationToken::new(),
        )
        .unwrap();
    engine.finish_subagent_plan(&started).unwrap();
    verify_and_export(store.as_ref(), &engine, &history, root.path());
    assert_eq!(queries.0.load(Ordering::SeqCst), 1);
    assert_eq!(result.status, SubagentStatus::Partial);
    assert!(
        result
            .coverage
            .iter()
            .any(|text| text.contains("identifier"))
    );
}

struct RequiredHook(u8);

#[async_trait]
impl irmind_app::hooks::ConstrainedLocalRunner for RequiredHook {
    fn verify_profile(
        &self,
        _: &irmind_app::hooks::HookAdmission,
    ) -> Result<(), irmind_app::hooks::HookFailure> {
        Ok(())
    }

    async fn run(
        &self,
        _: &irmind_app::hooks::HookAdmission,
        request: &[u8],
        _: &CancellationToken,
    ) -> Result<Vec<u8>, irmind_app::hooks::HookFailure> {
        let request: serde_json::Value = serde_json::from_slice(request).unwrap();
        assert_eq!(request["tool"], "graph_summary");
        assert_eq!(request["fields"], serde_json::json!({}));
        Ok(serde_json::to_vec(&serde_json::json!({
            "decision": self.0,
            "invocation": request["invocation"],
            "text": "",
            "version": 1,
        }))
        .unwrap())
    }
}

#[test]
fn delegated_required_hook_signs_before_dispatch_or_vetoes_without_using_a_call() {
    use irmind_app::hooks::{HookAdmission, HookInvocation, HookRuntime};

    for decision in [0, 2] {
        let history = History::new();
        let root = tempfile::tempdir().unwrap();
        let queries = Arc::new(Queries(AtomicUsize::new(0)));
        let (store, engine) =
            stored_history_engine_with_queries(root.path(), &history, &[], queries.clone());
        let agent = Arc::new(LocalSigner {
            key: history.agent.key.clone(),
            actor: history.agent.actor(),
        });
        let engine = engine
            .with_hook_runtime(HookRuntime::new(Arc::new(RequiredHook(decision)), agent).unwrap())
            .unwrap();
        let admission = engine
            .admit_hook(&HookAdmission {
                version: 1,
                id: "00000000-0000-4000-8000-000000000085".into(),
                program: "1".repeat(64),
                runtime: "2".repeat(64),
                configuration: HookAdmission::configuration_digest(0).unwrap(),
                policy: engine.hook_policy_digest(),
                mode: 0,
                tools: vec!["graph_summary".into()],
                max_input_bytes: 4096,
                max_output_bytes: 4096,
                timeout_ms: 1000,
            })
            .unwrap();
        let started = start(&engine, &history);
        let result = engine
            .run_subagent_task(
                &started,
                started.plan().tasks[0].task_id,
                &ToolModel {
                    requests: std::sync::Mutex::new(vec![]),
                    repeat: false,
                    tool: Tool::GraphSummary,
                },
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(result.usage.calls, u64::from(decision == 0));
        assert_eq!(queries.0.load(Ordering::SeqCst), usize::from(decision == 0));
        let entries = store.entries(&history.case).unwrap();
        let signed = entries
            .iter()
            .find(|entry| entry.kind == AuditEventKind::HookInvocationV1)
            .unwrap();
        assert_eq!(signed.actor, history.agent.actor());
        let receipt = HookInvocation::from_payload(&signed.payload).unwrap();
        assert_eq!(receipt.outcome, decision);
        assert_eq!(receipt.admission, hex(&admission.hash));
        let dispatch = entries.iter().find(|entry| {
            entry.kind == AuditEventKind::Allowed && entry.payload.contains("graph_summary")
        });
        if decision == 0 {
            let dispatch = dispatch.unwrap();
            assert!(signed.seq < dispatch.seq);
            let attribution: irmind_app::subagents::TaskDispatchAttribution =
                serde_json::from_str(&dispatch.payload).unwrap();
            assert_eq!(
                receipt.tool_action,
                hex(attribution.proposal_sha256.as_bytes())
            );
        } else {
            assert!(dispatch.is_none());
            assert!(
                result
                    .coverage
                    .iter()
                    .any(|message| message.contains("hook blocked"))
            );
        }
        engine.finish_subagent_plan(&started).unwrap();
        verify_and_export(store.as_ref(), &engine, &history, root.path());
    }
}
