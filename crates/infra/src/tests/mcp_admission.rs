use super::*;
use irmind_app::mcp::{McpAdmission, McpAdmissionStore, McpRetirement};

#[test]
fn mcp_runtime_admission_retires_by_exact_hash_and_fails_closed_on_tampering() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(open_source_store(root.path()).unwrap());
    let signer = Arc::new(TestSigner {
        key: SigningKey::from_bytes(&[27; 32]),
        actor: Actor::Analyst,
    });
    let verifier = Arc::new(LocalVerifier::from_signer(signer.as_ref()));
    let engine = Engine::new(
        EnginePorts::new(
            store.clone(),
            store.clone(),
            store.clone(),
            store.clone(),
            CryptoPorts::new(signer.clone(), verifier.clone()),
            Arc::new(MandatoryGuard::new().unwrap()),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
    .unwrap();
    let vector: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../docs/development/v08-implementation-vectors/wire.json"
    ))
    .unwrap();
    let payload = vector["mcp"]["admission"]["payload"].as_str().unwrap();
    let append = |payload: String| {
        let previous = store.global_operations().unwrap().pop();
        let mut operation = SignedOperation {
            case_id: GLOBAL_OPERATION_SCOPE.into(),
            seq: previous.as_ref().map_or(1, |op| op.seq + 1),
            at: 1_800_000_000,
            actor: Actor::Analyst,
            operation: payload,
            prev: previous.map_or([0; 32], |op| op.hash),
            hash: [0; 32],
            sig: Vec::new(),
            public_key: signer.public_key(),
        };
        operation.hash = sha256(&operation.canonical());
        operation.sig = signer.sign(&operation.hash).unwrap();
        store.append_global_operation(&operation).unwrap();
        operation
    };
    let original = append(payload.into());
    let make_retirement = |admission| {
        McpRetirement {
            version: 1,
            admission,
            reason: "synthetic retirement".into(),
        }
        .payload()
        .unwrap()
    };
    assert!(engine.active_admission([10; 32]).is_err());
    assert_eq!(
        engine.active_admission(original.hash).unwrap().hash(),
        original.hash
    );

    let replacement = append(payload.into());
    append(make_retirement(hex(&original.hash)));
    assert!(engine.active_admission(original.hash).is_err());
    assert!(engine.active_admission(replacement.hash).is_ok());
    assert!(McpAdmission::authenticate(&original, verifier.as_ref(), &signer.public_key()).is_ok());

    let db = store.conn().unwrap();
    db.execute_batch("DROP TRIGGER global_operational_audit_no_update")
        .unwrap();
    db.execute(
        "UPDATE global_operational_audit SET operation = ?1 WHERE seq = 3",
        [make_retirement(hex(&replacement.hash))],
    )
    .unwrap();
    drop(db);
    assert!(matches!(
        engine.active_admission(replacement.hash),
        Err(AppError::InvalidChain(3))
    ));
}
