use super::*;
use irmind_app::hooks::{
    ConstrainedLocalRunner, HookAdmission, HookFailure, HookInvocation, HookRuntime,
};
use irmind_domain::{AgentId, AuditEventKind};
use serde_json::json;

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
    let store = Arc::new(open_source_store(root.path()).unwrap());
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
    .with_hook_runtime(HookRuntime::new(Arc::new(Veto), agent.clone()).unwrap())
    .unwrap()
    .with_large_case_pipeline(store.clone(), Arc::new(json_source_parser()));

    let case = engine
        .create_case("Synthetic local hook", "local only")
        .unwrap();
    let signed = engine
        .admit_hook(&HookAdmission {
            version: 1,
            id: "00000000-0000-4000-8000-000000000081".into(),
            program: "1".repeat(64),
            runtime: "2".repeat(64),
            configuration: HookAdmission::configuration_digest(mode).unwrap(),
            policy: engine.hook_policy_digest(),
            mode,
            tools: vec!["graph_summary".into()],
            max_input_bytes: 4096,
            max_output_bytes: 1024,
            timeout_ms: 1000,
        })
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
