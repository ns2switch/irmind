use super::*;
use irmind_app::hooks::{
    ConstrainedLocalRunner, HookAdmission, HookFailure, HookInvocation, HookRuntime,
};
use irmind_domain::{AgentId, AuditEventKind};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

struct Veto;

#[async_trait]
impl ConstrainedLocalRunner for Veto {
    fn verify_profile(&self, _: &HookAdmission) -> Result<(), HookFailure> {
        Ok(())
    }

    async fn run(
        &self,
        _: &HookAdmission,
        request: &[u8],
        _: &CancellationToken,
    ) -> Result<Vec<u8>, HookFailure> {
        let request: serde_json::Value = serde_json::from_slice(request).unwrap();
        assert_eq!(request["tool"], "graph_summary");
        assert_eq!(request["fields"], json!({}));
        serde_json::to_vec(&json!({
            "decision": 2,
            "invocation": request["invocation"],
            "text": "synthetic analyst veto",
            "version": 1,
        }))
        .map_err(|_| HookFailure::InvalidResponse)
    }
}

#[test]
fn required_veto_prevents_dispatch_and_its_admission_survives_sealed_export() {
    run_veto_case(0);
}

#[test]
fn advice_only_veto_is_invalid_without_changing_the_tool_result() {
    run_veto_case(1);
}

fn run_veto_case(mode: u8) {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, analyst, agent) = hook_case_engine(root.path());
    let engine = engine
        .with_hook_runtime(HookRuntime::new(Arc::new(Veto), agent.clone()).unwrap())
        .unwrap();
    let case = engine
        .create_case("Synthetic local hook", "local only")
        .unwrap();
    let signed = engine
        .admit_hook(&admission(&engine, mode, vec!["graph_summary".into()]))
        .unwrap();
    let cancel = CancellationToken::new();
    let result = engine.request_tool_as_analyst(
        &case.id,
        ProposedCall {
            tool: Tool::GraphSummary,
            args: BTreeMap::new(),
        },
        &cancel,
    );
    if mode == 0 {
        assert!(matches!(
            result,
            Err(AppError::Hook(irmind_app::hooks::HookError::Blocked))
        ));
    } else {
        let reply = result.unwrap();
        assert!(reply.contains("[Local hook]"));
        assert!(!reply.contains("synthetic analyst veto"));
    }
    let entries = store.entries(&case.id).unwrap();
    let dispatches = entries
        .iter()
        .filter(|entry| {
            matches!(
                entry.kind,
                AuditEventKind::Allowed | AuditEventKind::ToolDispatch
            )
        })
        .count();
    assert_eq!(dispatches, usize::from(mode == 1));
    let receipt = entries
        .iter()
        .find(|entry| entry.kind == AuditEventKind::HookInvocationV1)
        .unwrap();
    assert_eq!(receipt.actor, agent.actor());
    let body = HookInvocation::from_payload(&receipt.payload).unwrap();
    assert_eq!(body.outcome, if mode == 0 { 2 } else { 5 });
    assert_eq!(body.admission, hex(&signed.hash));

    engine
        .retire_hook(signed.hash, "end of exercise".into())
        .unwrap();
    engine.verify(&case.id).unwrap();
    engine.seal(&case.id).unwrap();
    let archive = root.path().join("hook.irmind");
    irmind_app::export_case(&engine, store.as_ref(), &case.id, &archive, &cancel).unwrap();
    let key = hex(&sha256(&analyst.public_key()));
    let verified =
        irmind_app::verify_export_details(&LocalExportVerifier, &archive, Some(&key)).unwrap();
    assert_eq!(verified.format_version, 12);
    assert!(
        std::fs::read(archive)
            .unwrap()
            .ends_with(&serde_json::to_vec(&signed).unwrap())
    );
}

fn hook_case_engine(
    root: &std::path::Path,
) -> (
    Arc<LocalStore>,
    Engine<'static>,
    Arc<LocalSigner>,
    Arc<LocalSigner>,
) {
    let store = Arc::new(open_source_store(root).unwrap());
    let analyst = Arc::new(LocalSigner {
        key: SigningKey::from_bytes(&[65; 32]),
        actor: Actor::Analyst,
    });
    let agent = Arc::new(LocalSigner {
        key: SigningKey::from_bytes(&[66; 32]),
        actor: Actor::Agent(AgentId::parse("main").unwrap()),
    });
    let verifier = LocalVerifier::from_signer(analyst.as_ref())
        .with_trusted_key(&agent.actor(), &agent.public_key())
        .unwrap();
    let engine = Engine::new(
        EnginePorts::new(
            store.clone(),
            store.clone(),
            store.clone(),
            store.clone(),
            CryptoPorts::new(analyst.clone(), Arc::new(verifier)),
            Arc::new(MandatoryGuard::new().unwrap()),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
    .unwrap()
    .with_large_case_pipeline(store.clone(), Arc::new(json_source_parser()));

    (store, engine, analyst, agent)
}

fn admission(engine: &Engine<'_>, mode: u8, tools: Vec<String>) -> HookAdmission {
    HookAdmission {
        version: 1,
        id: "00000000-0000-4000-8000-000000000081".into(),
        program: "1".repeat(64),
        runtime: "2".repeat(64),
        configuration: HookAdmission::configuration_digest(mode).unwrap(),
        policy: engine.hook_policy_digest(),
        mode,
        tools,
        max_input_bytes: 4096,
        max_output_bytes: 1024,
        timeout_ms: 1000,
    }
}

fn graph_summary() -> ProposedCall {
    ProposedCall {
        tool: Tool::GraphSummary,
        args: BTreeMap::new(),
    }
}

struct PassingHook {
    decision: u8,
    calls: AtomicUsize,
}

#[async_trait]
impl ConstrainedLocalRunner for PassingHook {
    fn verify_profile(&self, _: &HookAdmission) -> Result<(), HookFailure> {
        Ok(())
    }

    async fn run(
        &self,
        _: &HookAdmission,
        request: &[u8],
        _: &CancellationToken,
    ) -> Result<Vec<u8>, HookFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        response(request, self.decision)
    }
}

fn response(request: &[u8], decision: u8) -> Result<Vec<u8>, HookFailure> {
    let request: serde_json::Value = serde_json::from_slice(request).unwrap();
    serde_json::to_vec(&json!({
        "decision": decision,
        "invocation": request["invocation"],
        "text": "synthetic hook advice",
        "version": 1,
    }))
    .map_err(|_| HookFailure::InvalidResponse)
}

#[test]
fn after_hook_receipt_failure_leaves_a_case_local_warning_and_withholds_output() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, _, agent) = hook_case_engine(root.path());
    let runner = Arc::new(PassingHook {
        decision: 1,
        calls: AtomicUsize::new(0),
    });
    let engine = engine
        .with_hook_runtime(HookRuntime::new(runner.clone(), agent).unwrap())
        .unwrap();
    let case = engine
        .create_case("After hook receipt failure", "local")
        .unwrap();
    let other = engine.create_case("Other case", "local").unwrap();
    engine
        .admit_hook(&admission(&engine, 2, vec!["graph_summary".into()]))
        .unwrap();
    store
        .conn()
        .unwrap()
        .execute_batch(&format!(
            "CREATE TRIGGER reject_hook_for_test BEFORE INSERT ON audit WHEN NEW.kind = '{}'
         BEGIN SELECT RAISE(ABORT, 'synthetic hook receipt failure'); END;",
            AuditEventKind::HookInvocationV1.as_str(),
        ))
        .unwrap();

    let reply = engine
        .request_tool_as_analyst(&case.id, graph_summary(), &CancellationToken::new())
        .unwrap();
    assert_eq!(runner.calls.load(Ordering::Relaxed), 1);
    assert!(!reply.contains("synthetic hook advice"));
    let warning = engine.hook_receipt_warning(&case.id);
    assert!(warning.is_some());
    assert_eq!(engine.hook_receipt_warning(&other.id), None);
    let entries = store.entries(&case.id).unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == AuditEventKind::ToolResult)
    );
    assert!(
        entries
            .iter()
            .all(|entry| entry.kind != AuditEventKind::HookInvocationV1)
    );
    engine.verify(&case.id).unwrap();

    store
        .conn()
        .unwrap()
        .execute_batch("DROP TRIGGER reject_hook_for_test;")
        .unwrap();
    let reply = engine
        .request_tool_as_analyst(&case.id, graph_summary(), &CancellationToken::new())
        .unwrap();
    assert!(reply.contains("synthetic hook advice"));
    assert_eq!(engine.hook_receipt_warning(&case.id), warning);
    let entries = store.entries(&case.id).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::HookInvocationV1)
            .count(),
        1
    );
    engine.verify(&case.id).unwrap();
}

struct HeldHooks {
    entered: std::sync::mpsc::Sender<()>,
    release: (std::sync::Mutex<bool>, std::sync::Condvar),
}

#[async_trait]
impl ConstrainedLocalRunner for HeldHooks {
    fn verify_profile(&self, _: &HookAdmission) -> Result<(), HookFailure> {
        Ok(())
    }

    async fn run(
        &self,
        _: &HookAdmission,
        request: &[u8],
        _: &CancellationToken,
    ) -> Result<Vec<u8>, HookFailure> {
        self.entered.send(()).map_err(|_| HookFailure::Cancelled)?;
        // Each test call runs in its own thread; this barrier holds its slot.
        let (released, changed) = &self.release;
        let (released, _) = changed
            .wait_timeout_while(
                released.lock().unwrap(),
                Duration::from_secs(12),
                |released| !*released,
            )
            .unwrap();
        if !*released {
            return Err(HookFailure::TimedOut);
        }
        response(request, 0)
    }
}

#[test]
fn required_hook_fails_closed_when_four_other_cases_occupy_the_runtime() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, _, agent) = hook_case_engine(root.path());
    let (entered, observed) = std::sync::mpsc::channel();
    let runner = Arc::new(HeldHooks {
        entered,
        release: Default::default(),
    });
    let engine = engine
        .with_hook_runtime(HookRuntime::new(runner.clone(), agent).unwrap())
        .unwrap();
    let cases = (0..5)
        .map(|index| {
            engine
                .create_case(&format!("Hook test case {index}"), "local")
                .unwrap()
        })
        .collect::<Vec<_>>();
    engine
        .admit_hook(&admission(&engine, 0, vec!["graph_summary".into()]))
        .unwrap();
    std::thread::scope(|scope| {
        let workers = cases[..4]
            .iter()
            .map(|case| {
                let engine = &engine;
                scope.spawn(move || {
                    engine.request_tool_as_analyst(
                        &case.id,
                        graph_summary(),
                        &CancellationToken::new(),
                    )
                })
            })
            .collect::<Vec<_>>();
        for _ in 0..4 {
            observed.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        let result = engine.request_tool_as_analyst(
            &cases[4].id,
            graph_summary(),
            &CancellationToken::new(),
        );
        *runner.release.0.lock().unwrap() = true;
        runner.release.1.notify_all();
        assert!(matches!(
            result,
            Err(AppError::Hook(irmind_app::hooks::HookError::Blocked))
        ));
        assert!(observed.try_recv().is_err());
        for worker in workers {
            worker.join().unwrap().unwrap();
        }
    });
    let entries = store.entries(&cases[4].id).unwrap();
    let attempts = entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::HookInvocationV1)
        .collect::<Vec<_>>();
    assert_eq!(attempts.len(), 1);
    let receipt = HookInvocation::from_payload(&attempts[0].payload).unwrap();
    assert_eq!(receipt.outcome, 4);
    assert!(receipt.result.is_none());
    assert!(entries.iter().all(|entry| !matches!(
        entry.kind,
        AuditEventKind::Allowed | AuditEventKind::ToolDispatch | AuditEventKind::ToolResult
    )));
    engine.verify(&cases[4].id).unwrap();
}

#[test]
fn passing_and_advisory_required_hooks_do_not_override_policy_or_analyst_approval() {
    for decision in [0, 1] {
        let root = tempfile::tempdir().unwrap();
        let (store, engine, _, agent) = hook_case_engine(root.path());
        let runner = Arc::new(PassingHook {
            decision,
            calls: AtomicUsize::new(0),
        });
        let intel = FakeExternalIntel {
            calls: std::sync::Mutex::new(0),
        };
        let engine = engine
            .with_policy(
                PolicyRules {
                    denied_tools: vec![Tool::GraphSummary],
                    ..PolicyRules::default()
                },
                "2".repeat(64),
            )
            .unwrap()
            .with_hook_runtime(HookRuntime::new(runner.clone(), agent).unwrap())
            .unwrap()
            .with_threat_intel(&intel);
        let case = engine
            .create_case("Hook authorization test", "local")
            .unwrap();
        engine
            .admit_hook(&admission(
                &engine,
                0,
                vec!["graph_summary".into(), "ti_lookup_external".into()],
            ))
            .unwrap();
        let cancel = CancellationToken::new();
        assert!(
            engine
                .request_tool_as_analyst(&case.id, graph_summary(), &cancel)
                .unwrap()
                .contains("denied by policy")
        );
        let enrichment = ProposedCall {
            tool: Tool::ThreatIntelExternal,
            args: BTreeMap::from([("ioc".into(), "example.com".into())]),
        };
        assert!(
            engine
                .request_tool_as_analyst(&case.id, enrichment, &cancel)
                .unwrap()
                .contains("approval pending")
        );
        assert_eq!(runner.calls.load(Ordering::Relaxed), 0);
        assert_eq!(*intel.calls.lock().unwrap(), 0);
        let pending = engine.pending_approvals(&case.id).unwrap();
        assert_eq!(pending.len(), 1);
        engine.approve(&case.id, &pending[0].id).unwrap();
        assert_eq!(runner.calls.load(Ordering::Relaxed), 1);
        assert_eq!(*intel.calls.lock().unwrap(), 1);
        let entries = store.entries(&case.id).unwrap();
        let receipt = entries
            .iter()
            .find(|entry| entry.kind == AuditEventKind::HookInvocationV1)
            .unwrap();
        assert_eq!(
            HookInvocation::from_payload(&receipt.payload)
                .unwrap()
                .outcome,
            decision
        );
        assert!(
            entries
                .iter()
                .any(|entry| entry.kind == AuditEventKind::ToolDispatch && entry.seq > receipt.seq)
        );
        engine.verify(&case.id).unwrap();
    }
}

#[test]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "windows")),
    ignore = "requires a native macOS or Windows runtime"
)]
fn native_unsupported_platform_refuses_hook_admission_before_signing_or_execution() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, _, _) = hook_case_engine(root.path());
    let admission = admission(&engine, 0, vec!["graph_summary".into()]);
    let Err(error) = engine.admit_hook(&admission) else {
        panic!("this platform unexpectedly admitted a hook");
    };
    assert!(
        error
            .to_string()
            .contains("only on Linux x86-64/arm64 in v0.8")
    );
    assert!(store.global_operations().unwrap().is_empty());
    let case = engine
        .create_case("Unsupported hook runtime", "local")
        .unwrap();
    engine
        .request_tool_as_analyst(&case.id, graph_summary(), &CancellationToken::new())
        .unwrap();
    assert!(
        store
            .entries(&case.id)
            .unwrap()
            .iter()
            .all(|entry| entry.kind != AuditEventKind::HookInvocationV1)
    );
}
