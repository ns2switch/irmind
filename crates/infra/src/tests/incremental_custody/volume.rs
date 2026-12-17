//! Child-process qualification using a disposable synthetic case and public fixtures.
use super::*;
use irmind_app::{CaseExporter, Clock, ExportVerifier, Repository, v10_proofs::CaseCheckpointV1};
use irmind_domain::AuditEventKind as Kind;
use std::path::Path;
use std::time::Instant;

fn benchmark_engine(
    root: &Path,
    witness: Option<bool>,
) -> (Arc<LocalStore>, Engine<'static>, Arc<LocalSigner>) {
    let mut store = open_source_store(root).unwrap();
    if let Some(wal) = witness {
        let backend = Arc::new(irmind_testkit::MemorySecrets::default());
        if wal {
            store.bind_case_head_witness_wal(backend).unwrap();
        } else {
            store.bind_case_head_witness(backend).unwrap();
        }
    }
    let store = Arc::new(store);
    let signer = Arc::new(LocalSigner {
        key: SigningKey::from_bytes(&[65; 32]),
        actor: Actor::Analyst,
    });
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
    .with_large_case_pipeline(store.clone(), Arc::new(json_source_parser()));
    (store, engine, signer)
}

fn publish_report(engine: &Engine<'_>, id: &CaseId) {
    use irmind_app::{ReportDocumentFormat, ReportDocumentLanguage, ReportPublicationPlan};
    let cancel = CancellationToken::new();
    engine
        .plan_and_publish_cited_report(id, &cancel, |entries, _| {
            let last = entries.last().ok_or(AppError::InvalidChain(0))?;
            Ok(ReportPublicationPlan {
                checkpoint: CaseCheckpointV1 {
                    case_id: id.clone(),
                    sequence: last.seq,
                    entry_hash: last.hash,
                },
                citations: irmind_app::v10_proofs::ReportCitationsV1(vec![]),
                analyst: None,
                language: ReportDocumentLanguage::English,
                format: ReportDocumentFormat::Markdown,
            })
        })
        .unwrap();
}

#[test]
fn shared_report_replay_verifies_each_checkpoint_and_older_proof() {
    use irmind_app::ingest_outcome::{FileIdentity, FileReason, IngestFileOutcome};

    let root = tempfile::tempdir().unwrap();
    let (store, engine, _) = benchmark_engine(root.path(), None);
    let case = engine
        .create_case("Synthetic report history", "local")
        .unwrap()
        .id;
    let cancel = CancellationToken::new();

    publish_report(&engine, &case);
    let first = store.last_entry(&case).unwrap().unwrap();
    let receipt = irmind_app::report_publication(&first).unwrap();
    // Place the next checkpoint beyond the export audit reader's buffer.
    let outcomes: Vec<_> = (0..400)
        .map(|index| IngestFileOutcome::Disposition {
            path: format!("unavailable-{}-{index}.json", "a".repeat(220)),
            identity: FileIdentity::Unavailable,
            reason: FileReason::Unavailable,
        })
        .collect();
    engine
        .record_ingest_outcomes(&case, &outcomes, &cancel)
        .unwrap();
    publish_report(&engine, &case);
    publish_report(&engine, &case);
    assert!(engine.refresh_case_workspace(&case, &cancel).is_ok());

    engine.seal(&case).unwrap();
    let package = root.path().join("report-history.v12");
    CaseExporter::export_case(store.as_ref(), &case, &package, &cancel).unwrap();
    assert!(
        crate::LocalExportVerifier
            .verify_export_details(&package, None)
            .is_ok()
    );

    let altered = store
        .parquet
        .owned_case_path(&case)
        .join("report-proofs")
        .join(format!(
            "3-{}.proof",
            irmind_app::hex(&receipt.rendered_sha256)
        ));
    let mut body = fs::read(&altered).unwrap();
    body[0] ^= 1;
    fs::write(altered, body).unwrap();
    assert!(engine.refresh_case_workspace(&case, &cancel).is_err());
}

fn clone_artifacts(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for child in fs::read_dir(from).unwrap() {
        let child = child.unwrap();
        let kind = child.file_type().unwrap();
        let output = to.join(child.file_name());
        if kind.is_dir() {
            clone_artifacts(&child.path(), &output);
        } else {
            assert!(kind.is_file());
            fs::hard_link(child.path(), output).unwrap();
        }
    }
}

fn seed_fixture(
    store: &LocalStore,
    engine: &Engine<'_>,
    signer: &LocalSigner,
    report: bool,
) -> CaseId {
    let fixture =
        std::path::PathBuf::from(std::env::var_os("IRMIND_BENCH_CUSTODY_FIXTURE").unwrap());
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.join("case.json")).unwrap()).unwrap();
    let source_case = CaseId::parse(meta["case"].as_str().unwrap()).unwrap();
    let source = LocalStore::open(&fixture.join("home")).unwrap();
    let case = engine
        .create_case(
            "Synthetic workspace qualification",
            "local synthetic evidence",
        )
        .unwrap()
        .id;
    if report {
        publish_report(engine, &case);
    }
    let mut previous = store.last_entry(&case).unwrap().unwrap();
    let mut batch = Vec::new();
    let mut sources = 0;
    source
        .for_each_audit_entry(&source_case, |mut entry| {
            match entry.kind {
                Kind::CaseCreated | Kind::CaseSealed => return Ok(()),
                Kind::SourceManifestV2 => sources += 1,
                Kind::SourceRecordSetV1
                | Kind::ParquetArtifactV3
                | Kind::MappingProfileV1
                | Kind::MappingRunV1 => {}
                _ => return Err(AppError::InvalidChain(entry.seq)),
            }
            entry.case_id = case.as_str().into();
            entry.prev = previous.hash;
            entry.seq = previous.seq + 1;
            entry.public_key = signer.public_key();
            entry.hash = sha256(&entry.canonical());
            entry.sig = signer.sign(&entry.hash)?;
            previous = entry.clone();
            batch.push(entry);
            if batch.len() == 1024 {
                store.append_batch(&batch)?;
                batch.clear();
            }
            Ok(())
        })
        .unwrap();
    store.append_batch(&batch).unwrap();
    assert_eq!(sources, 80_000);
    clone_artifacts(
        &fixture.join("home/parquet").join(source_case.as_str()),
        &store.parquet.case_dir(&case).unwrap(),
    );
    case
}

fn stage_pending(store: &LocalStore, signer: &LocalSigner, case: &CaseId) -> String {
    let mut entry = store.last_entry(case).unwrap().unwrap();
    entry.seq += 1;
    entry.prev = entry.hash;
    entry.at = SystemClock.now().unwrap();
    let call = ProposedCall {
        tool: Tool::ThreatIntelExternal,
        args: BTreeMap::from([("ioc".into(), "example.com".into())]),
    };
    let Decision::NeedsApproval(pending) = evaluate(
        &store.get_case(case).unwrap(),
        call,
        entry.seq,
        ExecutionMode::Attended,
        entry.at,
    ) else {
        panic!("expected synthetic approval");
    };
    let challenge = pending.challenge();
    let id = irmind_app::hex(&sha256(&challenge));
    entry.payload = serde_json::json!({
        "version": 1,
        "id": id,
        "mode": "attended",
        "decision_seq": entry.seq,
        "tool": pending.proposal().tool.as_str(),
        "args": pending.proposal().args,
        "challenge": irmind_app::hex(&challenge),
    })
    .to_string();
    entry.kind = Kind::NeedsApproval;
    entry.origin = "policy".into();
    entry.evidence = None;
    entry.hash = sha256(&entry.canonical());
    entry.sig = signer.sign(&entry.hash).unwrap();
    store.append(&entry).unwrap();
    id
}

#[test]
fn approval_batch_survives_witness_interruption_without_dispatch() {
    for wal in [false, true] {
        let home = tempfile::tempdir().unwrap();
        let (store, engine, signer) = benchmark_engine(home.path(), Some(wal));
        let port = FakeExternalIntel {
            calls: Mutex::new(0),
        };
        let engine = engine.with_threat_intel(&port);
        let case = engine
            .create_case("Synthetic witnessed approval interruption", "local")
            .unwrap();
        let request = stage_pending(&store, &signer, &case.id);
        store.interrupt_case_head_after_commit().unwrap();
        assert!(matches!(
            engine.approve(&case.id, &request),
            Err(AppError::CaseHeadCommitPending)
        ));
        assert_eq!(*port.calls.lock().unwrap(), 0);
        assert_eq!(engine.verify(&case.id).unwrap(), 4);
        let entries = store.entries(&case.id).unwrap();
        assert_eq!(entries[2].kind, Kind::PolicyActivated);
        assert_eq!(entries[3].kind, Kind::ApprovalGranted);
        assert!(engine.pending_approvals(&case.id).unwrap().is_empty());
        assert!(engine.approve(&case.id, &request).is_err());
        assert_eq!(*port.calls.lock().unwrap(), 0);
    }
}

#[test]
fn published_window_survives_witness_interruption_without_reingesting_groups() {
    use flate2::{Compression, write::GzEncoder};
    use irmind_app::{LargeCaseUseCases, mapped_ingest::MAPPED_GROUP_SOURCES};
    use std::{io::Write as _, num::NonZeroU16};

    if std::thread::available_parallelism().is_ok_and(|cpus| cpus.get() < 2) {
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let original = tempfile::tempdir().unwrap();
    let paths = (0..=MAPPED_GROUP_SOURCES)
        .map(|index| {
            let path = format!("{index:04}.json.gz");
            let mut gzip = GzEncoder::new(fs::File::create(original.path().join(&path)).unwrap(), Compression::fast());
            write!(gzip, r#"{{"Records":[{{"eventTime":"2026-01-01T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","eventID":"00000000-0000-4000-8000-{index:012}","recipientAccountId":"111122223333","awsRegion":"us-east-1","sourceIPAddress":"192.0.2.1"}}]}}"#).unwrap();
            gzip.finish().unwrap();
            path
        })
        .collect::<Vec<_>>();
    for wal in [false, true] {
        let destination = home.path().join(if wal { "wal" } else { "files" });
        let (store, engine, _) = benchmark_engine(&destination, Some(wal));
        store.set_parallel_worker_limit(NonZeroU16::new(2));
        let case = engine
            .create_case("Synthetic witnessed source window", "local")
            .unwrap();
        let parser = json_source_parser();
        let ingest = LargeCaseUseCases {
            engine: &engine,
            store: store.as_ref(),
            parser: &parser,
        };
        let cancel = CancellationToken::new();
        store.interrupt_case_head_after_commit().unwrap();
        assert!(matches!(
            ingest.ingest_local_batch(&case.id, original.path(), &paths, false, &cancel),
            Err(AppError::CaseHeadCommitPending)
        ));
        let before = engine.verify(&case.id).unwrap();
        assert!(ingest.verify_parquet(&case.id, &cancel).unwrap() > 0);
        let stored = store.entries(&case.id).unwrap();
        assert_eq!(
            stored
                .iter()
                .filter(|entry| entry.kind == Kind::SourceManifestV2)
                .count(),
            paths.len()
        );
        assert_eq!(
            ingest
                .ingest_local_batch(&case.id, original.path(), &paths, false, &cancel)
                .unwrap()
                .len(),
            paths.len()
        );
        assert_eq!(engine.verify(&case.id).unwrap(), before);
    }
}

#[test]
#[ignore = "manual release-only synthetic approval throughput"]
fn approval_throughput_with_case_head_witness() {
    const APPROVALS: usize = 100;
    use crate::sqlite::witness_metrics;
    let order = [
        None,
        Some(false),
        Some(true),
        Some(true),
        None,
        Some(false),
        Some(false),
        Some(true),
        None,
    ];
    for transport in order {
        let home = tempfile::tempdir().unwrap();
        let (store, engine, signer) = benchmark_engine(home.path(), transport);
        let label = transport.map_or("none", |wal| if wal { "wal" } else { "files" });
        let port = FakeExternalIntel {
            calls: Mutex::new(0),
        };
        let engine = engine.with_threat_intel(&port);
        let case = engine
            .create_case("Synthetic local approval timing", "local")
            .unwrap();
        let start = Instant::now();
        let mut approvals = Vec::with_capacity(APPROVALS);
        let mut request_metrics = witness_metrics::WitnessMetrics::default();
        let mut approval_metrics = witness_metrics::WitnessMetrics::default();
        for _ in 0..APPROVALS {
            witness_metrics::start();
            let request = stage_pending(&store, &signer, &case.id);
            request_metrics.merge(&witness_metrics::finish());
            witness_metrics::start();
            let approval = Instant::now();
            engine.approve(&case.id, &request).unwrap();
            approvals.push(approval.elapsed());
            approval_metrics.merge(&witness_metrics::finish());
        }
        let elapsed = start.elapsed().as_secs_f64();
        request_metrics.report(&format!("transport={label} operation=request"));
        approval_metrics.report(&format!("transport={label} operation=approve"));
        approvals.sort_unstable();
        let median = (approvals[APPROVALS / 2 - 1] + approvals[APPROVALS / 2]) / 2;
        let approval_time: std::time::Duration = approvals.iter().sum();
        assert_eq!(*port.calls.lock().unwrap(), APPROVALS);
        assert!(engine.pending_approvals(&case.id).unwrap().is_empty());
        assert!(engine.verify(&case.id).unwrap() > 3 * APPROVALS);
        println!(
            "CASE_HEAD_APPROVAL_BENCH transport={label} decisions={APPROVALS} wall_s={elapsed:.6} approval_only_s={:.6} median_ms={:.3} p95_ms={:.3}",
            approval_time.as_secs_f64(),
            median.as_secs_f64() * 1_000.0,
            approvals[APPROVALS * 95 / 100 - 1].as_secs_f64() * 1_000.0
        );
    }
}

#[test]
#[ignore = "manual release-only synthetic workspace benchmark"]
#[expect(
    clippy::too_many_lines,
    reason = "exercise the complete operations with one exact synthetic fixture"
)]
fn workspace_volume() {
    let mode = std::env::var("IRMIND_BENCH_CUSTODY_MODE").unwrap();
    let root = std::path::PathBuf::from(std::env::var_os("IRMIND_BENCH_CUSTODY_HOME").unwrap());
    let package = root.join("synthetic.v12");
    let (store, engine, signer) = benchmark_engine(&root, None);
    store.set_parallel_worker_limit(std::num::NonZeroU16::new(4));
    let fingerprint = irmind_app::hex(&sha256(&signer.public_key()));
    let cancel = CancellationToken::new();
    if mode.starts_with("seed") {
        let case = seed_fixture(&store, &engine, signer.as_ref(), mode == "seed-report");
        assert_eq!(store.list_cases().unwrap().len(), 1);
        fs::write(root.join("case-id"), case.as_str()).unwrap();
        return;
    }
    let case = CaseId::parse(&fs::read_to_string(root.join("case-id")).unwrap()).unwrap();
    let started = Instant::now();
    match mode.as_str() {
        "open" => {
            engine.open_case_workspace(&case, &cancel).unwrap();
        }
        "refresh" => {
            engine.refresh_case_workspace(&case, &cancel).unwrap();
        }
        "verify" => {
            assert!(
                engine
                    .verify_with_mapping_and_query_notices(&case, &cancel)
                    .unwrap()
                    .count
                    > 160_000
            );
        }
        "pending-refresh" => {
            stage_pending(&store, signer.as_ref(), &case);
            let snapshot = engine.refresh_case_workspace(&case, &cancel).unwrap();
            assert_eq!(snapshot.approvals.len(), 1);
            let sources = engine.approval_sources(&case, &snapshot.approvals).unwrap();
            assert_eq!(sources.len(), 1);
            assert!(!snapshot.audit.is_empty());
        }
        "add-finding" => {
            let mut first = None;
            store
                .for_each_audit_entry(&case, |entry| {
                    if first.is_none() && entry.kind == Kind::SourceManifestV2 {
                        first = irmind_domain::SourceManifestV2::decode(&entry.payload).ok();
                    }
                    Ok(())
                })
                .unwrap();
            let source = first.unwrap();
            let finding = engine
                .add_finding(
                    &case,
                    FindingKind::Impact,
                    "Synthetic observed impact",
                    source.source.sha256.as_str(),
                )
                .unwrap();
            engine.confirm_finding(&case, &finding).unwrap();
        }
        "publish" => publish_report(&engine, &case),
        "deny" => {
            let id = stage_pending(&store, signer.as_ref(), &case);
            assert!(
                engine
                    .deny(&case, &id, "Synthetic analyst decision")
                    .is_ok()
            );
        }
        "seal" => {
            engine.seal(&case).unwrap();
        }
        "export" => {
            CaseExporter::export_case(store.as_ref(), &case, &package, &cancel).unwrap();
        }
        "verify-export" => {
            assert!(
                crate::LocalExportVerifier
                    .verify_export_details(&package, Some(&fingerprint))
                    .unwrap()
                    .entries
                    > 160_000
            );
        }
        _ => panic!("unknown synthetic benchmark mode"),
    }
    println!(
        "WORKSPACE_VOLUME mode={mode} operation_seconds={:.6}",
        started.elapsed().as_secs_f64()
    );
}
