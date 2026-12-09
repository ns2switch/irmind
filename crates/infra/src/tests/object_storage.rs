use super::*;
use futures_util::{StreamExt as _, stream};
use irmind_app::modules::{ModuleConfig, ModuleRegistry};
use irmind_app::{LargeCaseStore, ObjectEntry, ObjectSource, ObjectSourceOutput, async_trait};
use std::sync::atomic::{AtomicUsize, Ordering};

const FROM: &str = "2026-10-23T00:00:00Z";
const TO: &str = "2026-10-23T23:59:59Z";
const URI: &str = "s3://synthetic-audit/AWSLogs/123/a.json";

struct FakeObjectSource {
    uri: &'static str,
    bytes: Vec<u8>,
    reads: AtomicUsize,
    stream_mode: AtomicUsize,
    spool_probe: std::sync::Mutex<Option<std::path::PathBuf>>,
}

impl FakeObjectSource {
    fn entry(&self) -> ObjectEntry {
        ObjectEntry {
            uri: self.uri.into(),
            key: self
                .uri
                .strip_prefix("s3://synthetic-audit/")
                .unwrap()
                .into(),
            size: self.bytes.len() as u64,
            modified_unix_seconds: Some(1_792_756_800),
            version: Some("v1".into()),
            provider_checksum: Some("etag:synthetic".into()),
        }
    }
}

#[async_trait]
impl ObjectSource for FakeObjectSource {
    fn source_id(&self) -> &'static str {
        "storage"
    }

    async fn execute(
        &self,
        call: &irmind_domain::AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<ObjectSourceOutput, AppError> {
        let entry = self.entry();
        if call.tool() == &Tool::ObjectList {
            return Ok(ObjectSourceOutput::Listing {
                total_bytes: entry.size,
                objects: vec![entry],
                truncated: false,
            });
        }
        if call.tool() != &Tool::ObjectRead {
            return Err(AppError::RemoteTool);
        }
        self.reads.fetch_add(1, Ordering::SeqCst);
        let mode = self.stream_mode.load(Ordering::SeqCst);
        let chunks = if mode == 0 {
            vec![Ok(self.bytes.clone())]
        } else {
            vec![Ok(self.bytes[..1].to_vec()), Err(AppError::RemoteTool)]
        };
        let probe = self.spool_probe.lock().unwrap().clone();
        let cancel = cancel.clone();
        let chunks = stream::iter(chunks).enumerate().map(move |(index, chunk)| {
            if let Some(dir) = &probe {
                let files = std::fs::read_dir(dir).unwrap().count();
                assert_eq!(files, 1, "object bytes must spool inside the case");
                assert!(
                    !std::fs::read_dir(std::env::temp_dir())
                        .unwrap()
                        .any(|entry| {
                            entry
                                .unwrap()
                                .file_name()
                                .to_string_lossy()
                                .starts_with("irmind-object-")
                        }),
                    "object bytes must not spool at the system temporary root"
                );
            }
            if mode == 2 && index == 0 {
                cancel.cancel();
            }
            chunk
        });
        Ok(ObjectSourceOutput::Object {
            metadata: entry,
            chunks: Box::pin(chunks),
        })
    }
}

fn object_proposal(tool: Tool, max_bytes: &str) -> ProposedCall {
    let mut args = BTreeMap::from([
        ("source".into(), "storage".into()),
        ("scheme".into(), "s3".into()),
        ("container".into(), "synthetic-audit".into()),
        ("from".into(), FROM.into()),
        ("to".into(), TO.into()),
    ]);
    if tool == Tool::ObjectRead {
        args.insert("key".into(), "AWSLogs/123/a.json".into());
        args.insert("version".into(), "v1".into());
        args.insert("max_bytes".into(), max_bytes.into());
    } else {
        args.insert("prefix".into(), "AWSLogs/123/".into());
        args.insert("limit".into(), "20".into());
    }
    ProposedCall { tool, args }
}

#[test]
fn scoped_object_uses_signed_approval_streams_once_and_verifies_parquet() {
    assert_scoped_object_custody(br#"{"Records":[{"eventTime":"2026-10-23T12:00:00Z","eventName":"AssumeRole","recipientAccountId":"123","awsRegion":"eu-west-1","sourceIPAddress":"203.0.113.8"}]}"#);
}

#[test]
fn scoped_gzip_cloudtrail_object_keeps_and_verifies_the_compressed_original() {
    assert_scoped_object_custody(include_bytes!(
        "../../../testkit/fixtures/common/cloudtrail-delivery.json.gz"
    ));
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::cognitive_complexity)]
fn assert_scoped_object_custody(bytes: &[u8]) {
    let root = tempfile::tempdir().unwrap();
    let (store, parser_registry) = current_object_pipeline(root.path());
    let signer = Arc::new(LocalSigner {
        key: SigningKey::from_bytes(&[93; 32]),
        actor: Actor::Analyst,
    });
    let parser = Arc::new(JsonParser);
    let source = FakeObjectSource {
        uri: URI,
        bytes: bytes.to_vec(),
        reads: AtomicUsize::new(0),
        stream_mode: AtomicUsize::new(0),
        spool_probe: std::sync::Mutex::new(None),
    };
    let rules = PolicyRules {
        max_object_read_bytes: 1_024,
        max_object_bytes_per_case: 2_048,
        object_transfer_approval_bytes: 128,
        ..PolicyRules::default()
    };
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
            Arc::new(MandatoryGuard::new().unwrap()),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
    .unwrap()
    .with_large_case_pipeline(store.clone(), parser)
    .with_parser_catalog(current_object_parsers(&parser_registry))
    .with_object_source(&source)
    .unwrap()
    .with_policy(rules, "f".repeat(64))
    .unwrap();
    let scope = format!(
        "v3;sources=storage;accounts=;projects=;hosts=;objects=s3://synthetic-audit/AWSLogs/123/;from={FROM};to={TO}"
    );
    let case = engine.create_case("Remote object", &scope).unwrap();
    let spool_dir = root
        .path()
        .join("parquet")
        .join(case.id.as_str())
        .join("spool");
    let orphan = store.create_object_spool(&case.id, 1).unwrap();
    let (orphan_file, orphan_path) = orphan.keep().unwrap();
    drop(orphan_file);
    engine
        .open_case_verified(&case.id, &CancellationToken::new())
        .unwrap();
    assert!(!orphan_path.exists());
    *source.spool_probe.lock().unwrap() = Some(spool_dir.clone());
    let listed = engine
        .request_tool_as_analyst(
            &case.id,
            object_proposal(Tool::ObjectList, "0"),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(listed.contains(URI));
    let pending = engine
        .request_tool_as_analyst(
            &case.id,
            object_proposal(Tool::ObjectRead, "1024"),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(pending.starts_with("approval pending:"));
    assert_eq!(source.reads.load(Ordering::SeqCst), 0);
    let approvals = engine.pending_approvals(&case.id).unwrap();
    assert_eq!(approvals.len(), 1);
    let executed = engine.approve(&case.id, &approvals[0].id).unwrap();
    assert!(executed.starts_with("approval executed; evidence "));
    assert_eq!(source.reads.load(Ordering::SeqCst), 1);
    assert_eq!(std::fs::read_dir(&spool_dir).unwrap().count(), 0);
    let progress = engine.object_transfer_progress(&case.id).unwrap().unwrap();
    assert_eq!(
        progress,
        (source.bytes.len() as u64, source.bytes.len() as u64)
    );
    let second = engine
        .request_tool_as_analyst(
            &case.id,
            object_proposal(Tool::ObjectRead, "1024"),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(second.starts_with("approval pending:"));
    let approval = engine.pending_approvals(&case.id).unwrap();
    engine.approve(&case.id, &approval[0].id).unwrap();
    assert_eq!(source.reads.load(Ordering::SeqCst), 2);
    let third = engine
        .request_tool_as_analyst(
            &case.id,
            object_proposal(Tool::ObjectRead, "1024"),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(third.starts_with("approval pending:"));
    let approval = engine.pending_approvals(&case.id).unwrap();
    assert!(engine.approve(&case.id, &approval[0].id).is_err());
    assert_eq!(source.reads.load(Ordering::SeqCst), 2);
    assert!(store.entries(&case.id).unwrap().iter().any(|entry| {
        entry.kind == irmind_domain::AuditEventKind::Denied
            && entry.payload == "object read blocked before transfer"
    }));
    assert!(engine.verify(&case.id).is_ok());
    let large = irmind_app::LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &json_source_parser(),
    };
    assert!(
        large
            .verify_parquet(&case.id, &CancellationToken::new())
            .is_ok()
    );
    let entries = store.entries(&case.id).unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == irmind_domain::AuditEventKind::SourceManifestV2)
    );
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.kind == irmind_domain::AuditEventKind::SourceManifestV2)
            .count(),
        1
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == irmind_domain::AuditEventKind::ParquetArtifactV3)
    );

    let copied_case = engine.create_case("Copied cloud original", &scope).unwrap();
    let copied_spool = root
        .path()
        .join("parquet")
        .join(copied_case.id.as_str())
        .join("spool");
    *source.spool_probe.lock().unwrap() = Some(copied_spool.clone());
    engine
        .request_tool_as_analyst(
            &copied_case.id,
            object_proposal(Tool::ObjectList, "0"),
            &CancellationToken::new(),
        )
        .unwrap();
    let mut copied_call = object_proposal(Tool::ObjectRead, "1024");
    copied_call
        .args
        .insert("copy_original".into(), "true".into());
    let pending = engine
        .request_tool_as_analyst(&copied_case.id, copied_call, &CancellationToken::new())
        .unwrap();
    assert!(pending.starts_with("approval pending:"));
    let approvals = engine.pending_approvals(&copied_case.id).unwrap();
    engine.approve(&copied_case.id, &approvals[0].id).unwrap();
    assert_eq!(std::fs::read_dir(&copied_spool).unwrap().count(), 0);
    let copied_entry = store
        .entries(&copied_case.id)
        .unwrap()
        .into_iter()
        .find(|entry| entry.kind == irmind_domain::AuditEventKind::SourceManifestV2)
        .unwrap();
    let manifest = irmind_domain::SourceManifestV2::decode(&copied_entry.payload)
        .unwrap()
        .source;
    assert!(manifest.copied);
    assert_eq!(
        manifest.sha256.as_str(),
        irmind_app::hex(&irmind_app::sha256(bytes))
    );
    assert_eq!(manifest.size, bytes.len() as u64);
    store
        .verify_copied_source(&copied_case.id, &manifest, &CancellationToken::new())
        .unwrap();
    assert!(engine.verify(&copied_case.id).is_ok());
    let reads = source.reads.load(Ordering::SeqCst);
    assert_eq!(
        large
            .verify_parquet_rebuild(&copied_case.id, root.path(), &CancellationToken::new())
            .unwrap(),
        1
    );
    assert_eq!(source.reads.load(Ordering::SeqCst), reads);
    engine.seal(&copied_case.id).unwrap();
    let package = root.path().join("copied-cloud.irmind");
    irmind_app::export_case_with_originals(
        &engine,
        store.as_ref(),
        &copied_case.id,
        &package,
        None,
        true,
        &CancellationToken::new(),
    )
    .unwrap();
    let report = irmind_app::verify_export_details(&LocalExportVerifier, &package, None).unwrap();
    assert_eq!(report.source_bytes_verified, 1);

    for mode in [1, 2] {
        source.stream_mode.store(mode, Ordering::SeqCst);
        let failed_case = engine
            .create_case("Interrupted cloud read", &scope)
            .unwrap();
        let failed_spool = root
            .path()
            .join("parquet")
            .join(failed_case.id.as_str())
            .join("spool");
        *source.spool_probe.lock().unwrap() = Some(failed_spool.clone());
        engine
            .request_tool_as_analyst(
                &failed_case.id,
                object_proposal(Tool::ObjectList, "0"),
                &CancellationToken::new(),
            )
            .unwrap();
        engine
            .request_tool_as_analyst(
                &failed_case.id,
                object_proposal(Tool::ObjectRead, "1024"),
                &CancellationToken::new(),
            )
            .unwrap();
        let approval = engine.pending_approvals(&failed_case.id).unwrap();
        assert!(engine.approve(&failed_case.id, &approval[0].id).is_err());
        assert_eq!(std::fs::read_dir(&failed_spool).unwrap().count(), 0);
    }
}

#[test]
fn cloud_object_without_a_unique_high_confidence_parser_is_not_converted() {
    let (error, _) = rejected_cloud_object(br#"{"unrecognized":"format"}"#);
    assert!(matches!(
        error,
        AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
            irmind_app::AdapterPolicyError::ToolSourceNeedsAnalystConfirmation
        ))
    ));
}

#[test]
fn cloudtrail_digest_object_is_reported_without_publishing_an_event_source() {
    let (error, entries) = rejected_cloud_object(
        br#"{
        "digestStartTime":"2026-10-23T12:00:00Z",
        "digestEndTime":"2026-10-23T13:00:00Z",
        "digestS3Bucket":"synthetic-audit",
        "digestS3Object":"AWSLogs/123/CloudTrail-Digest/synthetic.json.gz",
        "digestPublicKeyFingerprint":"00000000000000000000000000000000",
        "digestSignatureAlgorithm":"SHA256withRSA",
        "logFiles":[]
    }"#,
    );
    assert!(matches!(
        error,
        AppError::NonEventSource {
            kind: irmind_app::modules::NonEventSource::CloudTrailDigest
        }
    ));
    assert!(entries.iter().any(|entry| {
        entry.kind == irmind_domain::AuditEventKind::ToolError
            && entry.payload.contains("CloudTrail integrity digest")
    }));
}

fn rejected_cloud_object(bytes: &[u8]) -> (AppError, Vec<irmind_app::SignedEntry>) {
    let root = tempfile::tempdir().unwrap();
    let (store, parser_registry) = current_object_pipeline(root.path());
    let signer = Arc::new(LocalSigner {
        key: SigningKey::from_bytes(&[94; 32]),
        actor: Actor::Analyst,
    });
    let parser = Arc::new(JsonParser);
    let source = FakeObjectSource {
        uri: URI,
        bytes: bytes.to_vec(),
        reads: AtomicUsize::new(0),
        stream_mode: AtomicUsize::new(0),
        spool_probe: std::sync::Mutex::new(None),
    };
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
            Arc::new(MandatoryGuard::new().unwrap()),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
    .unwrap()
    .with_large_case_pipeline(store.clone(), parser)
    .with_parser_catalog(current_object_parsers(&parser_registry))
    .with_object_source(&source)
    .unwrap();
    let scope = format!(
        "v3;sources=storage;accounts=;projects=;hosts=;objects=s3://synthetic-audit/AWSLogs/123/;from={FROM};to={TO}"
    );
    let case = engine.create_case("Unknown cloud format", &scope).unwrap();
    engine
        .request_tool_as_analyst(
            &case.id,
            object_proposal(Tool::ObjectList, "0"),
            &CancellationToken::new(),
        )
        .unwrap();
    let result = engine
        .request_tool_as_analyst(
            &case.id,
            object_proposal(Tool::ObjectRead, "1024"),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(source.reads.load(Ordering::SeqCst), 1);
    let entries = store.entries(&case.id).unwrap();
    assert!(!entries.iter().any(|entry| matches!(
        entry.kind,
        irmind_domain::AuditEventKind::SourceManifestV2
            | irmind_domain::AuditEventKind::ParquetArtifactV3
    )));
    (result, entries)
}

mod completeness;

fn current_object_pipeline(root: &std::path::Path) -> (Arc<LocalStore>, ModuleRegistry) {
    let mut registry = ModuleRegistry::new();
    registry
        .register(Box::new(JsonParser), &ModuleConfig::new())
        .unwrap();
    registry
        .register(
            Box::new(irmind_mod_mapping_json_compat::JsonCompatibilityMapping::new().unwrap()),
            &ModuleConfig::new(),
        )
        .unwrap();
    let store =
        LocalStore::open_mapped(root, Arc::new(registry.mapping_catalog().unwrap())).unwrap();
    (Arc::new(store), registry)
}
fn current_object_parsers(registry: &ModuleRegistry) -> irmind_app::modules::ParserCatalog {
    registry
        .parser_catalog()
        .with_source_parser(irmind_mod_parser_json::source_log_parser())
        .unwrap()
}
