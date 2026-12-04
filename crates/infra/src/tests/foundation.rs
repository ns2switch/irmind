use super::*;

#[test]
fn mapped_store_creates_a_missing_private_data_directory_before_resolving_it() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("new-data").join("case-store");
    assert!(!data.exists());
    let catalog =
        Arc::new(irmind_app::source_mapping::MappingCatalog::freeze(vec![], vec![]).unwrap());
    let store = LocalStore::open_mapped(&data, catalog).unwrap();
    assert!(data.join("irmind.db").is_file());
    assert!(data.join("parquet").is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            fs::metadata(&data).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    drop(store);
}

#[test]
fn local_errors_do_not_echo_external_values() {
    assert!(
        !storage("SECRET evidence path")
            .to_string()
            .contains("SECRET")
    );
    assert_eq!(
        storage_reason("evidence file exceeds 50 MB").to_string(),
        "storage: evidence file exceeds 50 MB"
    );
}
#[test]
fn refuses_oversized_evidence_file_before_loading_it() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("oversized");
    fs::File::create(&path)
        .unwrap()
        .set_len(50_000_001)
        .unwrap();
    assert!(read_evidence_file(&path).is_err());
}

#[test]
fn concurrent_cases_share_only_complete_evidence_blobs() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine) = source_fixture(root.path(), 179);
    let cases: Vec<_> = (0..8)
        .map(|index| {
            engine
                .create_case(&format!("Synthetic evidence writer {index}"), "local")
                .unwrap()
                .id
        })
        .collect();
    let bytes = vec![b'x'; 2 * 1024 * 1024];
    let hash = hex(&sha256(&bytes));
    let starting = std::sync::Barrier::new(cases.len());
    std::thread::scope(|scope| {
        let workers: Vec<_> = cases
            .iter()
            .map(|case| {
                let (store, hash, bytes, starting) = (&store, &hash, &bytes, &starting);
                scope.spawn(move || {
                    starting.wait();
                    store.put_evidence(case, hash, bytes)
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap().unwrap();
        }
    });
    for case in cases {
        assert_eq!(store.get_evidence(&case, &hash).unwrap(), bytes);
    }
    let directory = root.path().join("evidence");
    let published = directory.join(&hash);
    assert_eq!(fs::read(&published).unwrap(), bytes);
    assert_eq!(directory.read_dir().unwrap().count(), 1);

    fs::write(&published, b"different synthetic bytes").unwrap();
    let rejected_case = engine
        .create_case("Synthetic blob mismatch", "local")
        .unwrap();
    assert!(matches!(
        store.put_evidence(&rejected_case.id, &hash, &bytes),
        Err(AppError::Storage(message)) if message == "existing evidence differs"
    ));
    assert!(store.evidence_hashes(&rejected_case.id).unwrap().is_empty());
    assert_eq!(fs::read(&published).unwrap(), b"different synthetic bytes");
}

pub(super) struct ObedientModel {
    pub(super) seen: Mutex<Vec<String>>,
}

pub(super) struct QuietModel;

pub(super) struct WaitingModel(std::sync::mpsc::Sender<()>);

#[async_trait]
impl LlmPort for WaitingModel {
    async fn complete(
        &self,
        _request: CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<ModelStream, AppError> {
        self.0
            .send(())
            .map_err(|error| AppError::Model(error.to_string()))?;
        cancel.cancelled().await;
        Err(AppError::Cancelled)
    }
}

#[test]
fn cancelling_model_request_is_audited_without_a_result() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(open_source_store(root.path()).unwrap());
    let signer = Arc::new(LocalSigner {
        key: SigningKey::from_bytes(&[91u8; 32]),
        actor: Actor::Analyst,
    });
    let guard = Arc::new(MandatoryGuard::new().unwrap());

    let engine = Engine::new(
        EnginePorts::new(
            store.clone(),
            store.clone(),
            store.clone(),
            store.clone(),
            CryptoPorts::new(
                signer.clone(),
                Arc::new(LocalVerifier::from_signer(signer.as_ref())),
            ),
            guard.clone(),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
    .unwrap();
    let case = engine.create_case("Cancel", "test scope").unwrap();
    let (started, received) = std::sync::mpsc::channel();
    let model = WaitingModel(started);
    let cancel = CancellationToken::new();
    std::thread::scope(|scope| {
        let worker_cancel = cancel.clone();
        let engine_ref = &engine;
        let model_ref = &model;
        let case_id = &case.id;
        let worker = scope.spawn(move || {
            engine_ref.investigate_with_cancel(case_id, "investigate", model_ref, &worker_cancel)
        });
        received.recv().unwrap();
        cancel.cancel();
        assert!(matches!(worker.join().unwrap(), Err(AppError::Cancelled)));
    });
    let entries = store.entries(&case.id).unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == irmind_domain::AuditEventKind::Cancelled)
    );
    assert!(!entries.iter().any(
        |entry| entry.kind == irmind_domain::AuditEventKind::ModelReply
            || entry.kind == irmind_domain::AuditEventKind::ToolResult
    ));
    assert_eq!(engine.verify(&case.id).unwrap(), entries.len());
}

pub(super) struct MissingReadModel;

streaming_test_model!(MissingReadModel);

impl LegacyModel for MissingReadModel {
    fn complete(&self, _context: &str) -> Result<ModelResponse, AppError> {
        Ok(ModelResponse {
            truncated: false,
            text: String::new(),
            raw: "missing evidence read".into(),
            calls: model_calls(vec![ProposedCall {
                tool: Tool::EvidenceRead,
                args: BTreeMap::from([("hash".into(), "a".repeat(64))]),
            }]),
        })
    }
}

pub(super) struct RepeatingReadModel {
    pub(super) turns: Mutex<usize>,
}

pub(super) struct FindingModel {
    pub(super) hash: String,
    pub(super) turns: Mutex<usize>,
}

streaming_test_model!(FindingModel);

impl LegacyModel for FindingModel {
    fn complete(&self, _context: &str) -> Result<ModelResponse, AppError> {
        let mut turns = self.turns.lock().map_err(storage)?;
        *turns += 1;
        Ok(if *turns == 1 {
            ModelResponse {
                truncated: false,
                text: String::new(),
                raw: "proposed finding".into(),
                calls: model_calls(vec![ProposedCall {
                    tool: Tool::CaseAddFinding,
                    args: BTreeMap::from([
                        ("kind".into(), "ioc".into()),
                        ("value".into(), "198.51.100.9".into()),
                        ("evidence_hash".into(), self.hash.clone()),
                        ("ioc_type".into(), "ip".into()),
                        ("first_seen".into(), "2026-10-23T12:00:00Z".into()),
                        ("last_seen".into(), "2026-10-23T12:00:00Z".into()),
                        ("verdict".into(), "unknown".into()),
                    ]),
                }]),
            }
        } else {
            ModelResponse {
                truncated: false,
                text: "done".into(),
                raw: "done".into(),
                calls: Vec::new(),
            }
        })
    }
}

pub(super) struct FakeExternalIntel {
    pub(super) calls: Mutex<usize>,
}

pub(super) struct WaitingIntel(std::sync::mpsc::Sender<()>);

#[irmind_app::async_trait]
impl ThreatIntelPort for WaitingIntel {
    async fn execute(
        &self,
        _call: &irmind_domain::AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        self.0
            .send(())
            .map_err(|error| AppError::Storage(error.to_string()))?;
        cancel.cancelled().await;
        Err(AppError::Cancelled)
    }
}

#[test]
fn cancelling_approved_external_call_is_audited_without_evidence() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(open_source_store(root.path()).unwrap());
    let signer = Arc::new(LocalSigner {
        key: SigningKey::from_bytes(&[92u8; 32]),
        actor: Actor::Analyst,
    });
    let guard = Arc::new(MandatoryGuard::new().unwrap());

    let (started, received) = std::sync::mpsc::channel();
    let intel = WaitingIntel(started);
    let engine = Engine::new(
        EnginePorts::new(
            store.clone(),
            store.clone(),
            store.clone(),
            store.clone(),
            CryptoPorts::new(
                signer.clone(),
                Arc::new(LocalVerifier::from_signer(signer.as_ref())),
            ),
            guard.clone(),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
    .unwrap()
    .with_threat_intel(&intel);
    let case = engine
        .create_case("Approval cancellation", "local")
        .unwrap();
    let model = ObedientModel {
        seen: Mutex::new(Vec::new()),
    };
    engine.investigate(&case.id, "lookup", &model).unwrap();
    let request = engine.pending_approvals(&case.id).unwrap().remove(0);
    let cancel = CancellationToken::new();
    std::thread::scope(|scope| {
        let worker_cancel = cancel.clone();
        let engine_ref = &engine;
        let case_id = &case.id;
        let request_id = &request.id;
        let worker = scope
            .spawn(move || engine_ref.approve_with_cancel(case_id, request_id, &worker_cancel));
        received.recv().unwrap();
        cancel.cancel();
        assert!(matches!(worker.join().unwrap(), Err(AppError::Cancelled)));
    });
    let entries = store.entries(&case.id).unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == irmind_domain::AuditEventKind::ApprovalGranted)
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == irmind_domain::AuditEventKind::Cancelled)
    );
    assert!(
        !entries
            .iter()
            .any(|entry| entry.kind == irmind_domain::AuditEventKind::ToolResult)
    );
    assert_eq!(engine.verify(&case.id).unwrap(), entries.len());
}
