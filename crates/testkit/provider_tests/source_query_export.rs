//! Shared test source included by the three provider crates. The fixture uses
//! each real adapter and the production `SQLite`, mapping and export adapters.
use ed25519_dalek::{Signer as _, SigningKey};
use irmind_app::{
    AppError, AuditLog as _, CancellationToken, Clock as _, CryptoPorts, Engine, EnginePorts,
    EntityDetails, EvidenceGraph as _, Finding, FindingKind, SignedEntry, Signer, SkillServices,
    modules::ModuleRegistry,
    source_mapping::{SourceInput, SourceMapper, SourceMetadata},
    source_queries::{
        ResolvedQuerySourceV1, SourceQueryAllocationV1, SourceQueryExecutor, SourceQueryLimits,
        SourceQueryPageDecoder, SourceQueryPlanV1, SourceQueryPorts, SourceQueryResultV1,
        canonical_query_json,
    },
};
use irmind_domain::{
    Actor, AgentId, AuditEventKind, CaseScope, ExecutionMode, IndexedTime, PolicyRules,
    ProposedCall, Tool,
};
use irmind_infra::{
    FileSkillPackageStore, LocalExportVerifier, LocalStore, LocalVerifier, SystemClock,
    TomlSkillCompiler,
};
use irmind_security::MandatoryGuard;
use serde_json::{Value, json};
use std::{
    fs,
    io::{Cursor, Read as _},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

pub(super) const AT: &str = "2026-11-16T12:00:00Z";
pub(super) const FIRST: &str = "unreferenced-capture-row";
pub(super) const CITED: &str = "cited-capture-row";

#[derive(Default)]
pub(super) struct ObservedClock(AtomicU64);

impl irmind_app::Clock for ObservedClock {
    fn now(&self) -> Result<u64, AppError> {
        let seconds = SystemClock.now()?;
        self.0.store(seconds, Ordering::SeqCst);
        Ok(seconds)
    }
}

struct FixtureSigner(Actor, SigningKey);
impl Signer for FixtureSigner {
    fn actor(&self) -> Actor {
        self.0.clone()
    }
    fn public_key(&self) -> Vec<u8> {
        self.1.verifying_key().to_bytes().to_vec()
    }
    fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>, AppError> {
        Ok(self.1.sign(bytes).to_bytes().to_vec())
    }
}

pub(super) struct Fixture {
    pub(super) source: ResolvedQuerySourceV1,
    pub(super) limits: SourceQueryLimits,
    pub(super) query: Value,
    pub(super) billed_bytes: u64,
    pub(super) citation_field: &'static str,
}

pub(super) fn acquire_and_export<D: SourceQueryPageDecoder + 'static>(
    fixture: &Fixture,
    executor: impl SourceQueryExecutor + 'static,
    decoder: D,
    mapping: impl SourceMapper + 'static,
    preflight_clock: &ObservedClock,
) -> Vec<u8> {
    let root = tempfile::tempdir().unwrap();
    let source = &fixture.source;
    let analytics = source.module() == "query-azure-log-analytics";
    let bigquery = source.module() == "query-bigquery";
    let account = if bigquery { "" } else { source.owner() };
    let project = if bigquery { source.owner() } else { "" };
    let scope = format!(
        "v2;sources={};accounts={account};projects={project};hosts=;from=2026-11-01T00:00:00Z;to=2026-12-01T00:00:00Z",
        source.id()
    );
    let allocation = SourceQueryAllocationV1 {
        enabled: true,
        analytics_allowed: analytics,
        scan_bytes: fixture.limits.scan_bytes,
        retained_rows: fixture.limits.rows,
        retained_bytes: fixture.limits.retained_bytes,
    };
    let decoder = Arc::new(decoder);
    let (engine, store, expected_key) = build_engine(
        root.path(),
        fixture,
        executor,
        decoder.clone(),
        mapping,
        allocation,
        &scope,
    );
    let cancel = CancellationToken::new();
    let case = engine
        .create_case("Synthetic provider capture", &scope)
        .unwrap();
    engine
        .adopt_source_query_configuration(&adoption(fixture, analytics, bigquery))
        .unwrap();
    assert!(
        engine
            .change_source_query_budget(&case.id, allocation, "Synthetic allocation", &cancel)
            .unwrap()
    );
    let result = run_query(&engine, &store, &case.id, fixture, &cancel, preflight_clock);
    seal_and_export(
        &ExportFixture {
            engine: &engine,
            store: &store,
            case: &case.id,
            root: root.path(),
            expected_key: &expected_key,
            decoder: decoder.as_ref(),
            citation_field: fixture.citation_field,
            cancel: &cancel,
        },
        &result,
    )
}

struct ExportFixture<'a> {
    engine: &'a Engine<'a>,
    store: &'a LocalStore,
    case: &'a irmind_domain::CaseId,
    root: &'a Path,
    expected_key: &'a str,
    decoder: &'a dyn SourceQueryPageDecoder,
    citation_field: &'static str,
    cancel: &'a CancellationToken,
}

fn seal_and_export(fixture: &ExportFixture<'_>, result: &SourceQueryResultV1) -> Vec<u8> {
    let ExportFixture {
        engine,
        store,
        case,
        root,
        expected_key,
        decoder,
        citation_field,
        cancel,
    } = *fixture;
    let (hash, _) = result.capture_identity();
    let finding_id = engine
        .add_entity(
            case,
            FindingKind::Timeline,
            "Second captured event",
            hash,
            EntityDetails::Timeline {
                at: AT.into(),
                source: result.capture_path(),
                record_index: Some(1),
            },
        )
        .unwrap();
    engine.confirm_finding(case, &finding_id).unwrap();
    engine.seal(case).unwrap();
    assert!(
        engine
            .report(case)
            .unwrap()
            .contains(&format!("[evidence: {hash}#1]"))
    );
    assert!(store.raw_record(case, hash, 1).unwrap().contains(CITED));
    let export = root.join("provider.irmind");
    irmind_app::export_case(engine, store, case, &export, cancel).unwrap();
    let verified =
        irmind_app::verify_export_details(&LocalExportVerifier, &export, Some(expected_key))
            .unwrap();
    assert_eq!(verified.format_version, 12);
    assert_eq!(verified.source_bytes_verified, 1);
    let bytes = fs::read(export).unwrap();
    assert_exported_citation(&bytes, &finding_id, result, decoder, citation_field, cancel);
    bytes
}

#[allow(clippy::too_many_lines)]
pub(super) fn acquire_delegated_and_export<D: SourceQueryPageDecoder + 'static>(
    fixture: &Fixture,
    executor: impl SourceQueryExecutor + 'static,
    decoder: D,
    mapping: impl SourceMapper + 'static,
    approve: bool,
    workers: usize,
) -> Option<Vec<u8>> {
    use irmind_app::source_queries::SourceQueryResources;
    use irmind_app::subagents::{SubagentResources, SubagentTaskProposal};

    let root = tempfile::tempdir().unwrap();
    let source = &fixture.source;
    let analytics = source.module() == "query-azure-log-analytics";
    let bigquery = source.module() == "query-bigquery";
    let account = if bigquery { "" } else { source.owner() };
    let project = if bigquery { source.owner() } else { "" };
    let scope = format!(
        "v2;sources={};accounts={account};projects={project};hosts=;from=2026-11-01T00:00:00Z;to=2026-12-01T00:00:00Z",
        source.id()
    );
    let factor = 4 * workers as u64;
    let allocation = SourceQueryAllocationV1 {
        enabled: true,
        analytics_allowed: analytics,
        scan_bytes: fixture.limits.scan_bytes.map(|bytes| bytes * factor),
        retained_rows: fixture.limits.rows * factor,
        retained_bytes: fixture.limits.retained_bytes * factor,
    };
    let decoder = Arc::new(decoder);
    let (engine, store, expected_key) = build_engine(
        root.path(),
        fixture,
        executor,
        decoder.clone(),
        mapping,
        allocation,
        &scope,
    );
    let cancel = CancellationToken::new();
    let case = engine
        .create_case("Synthetic delegated provider capture", &scope)
        .unwrap();
    let mut rule: Value = serde_json::from_slice(&adoption(fixture, analytics, bigquery)).unwrap();
    if !analytics {
        rule["policy"]["scan_approval_threshold"] = json!(0);
    }
    engine
        .adopt_source_query_configuration(&canonical_query_json(&rule).unwrap())
        .unwrap();
    engine
        .change_source_query_budget(&case.id, allocation, "Synthetic allocation", &cancel)
        .unwrap();
    let prepared = engine
        .prepare_subagent_plan(
            &case.id,
            "00000000-0000-0000-0000-000000000009".parse().unwrap(),
            (0..workers)
                .map(|_| SubagentTaskProposal {
                    type_id: "cloud".into(),
                    objective: "Review synthetic cloud records".into(),
                    sources: vec![],
                    remote_scope: Some(CaseScope::parse(&scope).unwrap()),
                    skill: None,
                    budget: SubagentResources {
                        calls: 2,
                        tokens: 25_000,
                        rounds: 3,
                        cloud_bytes: 0,
                    },
                    query_budget: Some(SourceQueryResources {
                        scan_bytes: fixture.limits.scan_bytes.unwrap_or(0),
                        retained_rows: fixture.limits.rows,
                        retained_bytes: fixture.limits.retained_bytes,
                    }),
                })
                .collect(),
            SubagentResources::default(),
            &cancel,
        )
        .unwrap();
    assert!(!prepared.preview().confirmation_required());
    let started = engine
        .admit_subagent_plan(
            &prepared,
            &prepared.preview().automatic_start().unwrap(),
            &cancel,
        )
        .unwrap()
        .unwrap();
    let task = started.plan().tasks[0].task_id;
    let model = QueryModel(&fixture.query);
    let run_with_review = || {
        std::thread::scope(|threads| {
            let worker =
                threads.spawn(|| engine.run_subagent_plan(&started, &model, workers, &cancel));
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(45);
            let plan_id = loop {
                let frames = store.entries(&case.id).unwrap();
                if frames
                    .iter()
                    .filter(|entry| entry.kind == AuditEventKind::ChildSourceQueryV1)
                    .count()
                    == workers
                {
                    let plans = engine
                        .pending_child_source_queries(&case.id, &cancel)
                        .unwrap();
                    assert_eq!(plans.len(), workers);
                    break plans.last().unwrap().clone();
                }
                assert!(
                    !worker.is_finished(),
                    "delegated query ended before Analyst review"
                );
                let expired = std::time::Instant::now() >= deadline;
                if expired {
                    cancel.cancel();
                }
                assert!(!expired, "delegated query never became reviewable");
                std::thread::sleep(std::time::Duration::from_millis(20));
            };
            let entries = store.entries(&case.id).unwrap();
            let plan_at = entries
                .iter()
                .position(|entry| entry.kind == AuditEventKind::SourceQueryPlanV1)
                .unwrap();
            assert_eq!(
                entries[plan_at + 1].kind,
                AuditEventKind::ChildSourceQueryV1
            );
            assert_eq!(entries[plan_at + 1].prev, entries[plan_at].hash);
            assert!(
                !entries
                    .iter()
                    .any(|entry| entry.kind == AuditEventKind::SourceQueryReservationV1)
            );
            assert!(
                engine
                    .run_source_query_plan_blocking(
                        &case.id,
                        &plan_id,
                        "Root cannot execute child",
                        &cancel
                    )
                    .is_err()
            );
            if !approve {
                assert!(engine.cancel_live_subagent_task(&case.id, task).unwrap());
                assert!(
                    engine
                        .approve_child_source_query(
                            &case.id,
                            &plan_id,
                            "Do not resume an expired task",
                            &cancel
                        )
                        .is_err()
                );
                return worker.join().unwrap().unwrap();
            }
            check_child_binding_replay(&store, &entries, plan_at, &cancel);
            for task in &started.plan().tasks[1..] {
                assert!(
                    engine
                        .cancel_live_subagent_task(&case.id, task.task_id)
                        .unwrap()
                );
            }
            assert!(!store.entries(&case.id).unwrap().iter().any(|entry| {
                matches!(
                    entry.kind,
                    AuditEventKind::SourceQueryApprovalV1
                        | AuditEventKind::SourceQueryReservationV1
                )
            }));
            assert!(
                engine
                    .approve_child_source_query(
                        &case.id,
                        &plan_id,
                        "Analyst observed bound plan",
                        &cancel
                    )
                    .unwrap()
            );
            assert!(
                engine
                    .run_source_query_plan_blocking(
                        &case.id,
                        &plan_id,
                        "Root cannot execute approved child",
                        &cancel
                    )
                    .is_err()
            );
            worker.join().unwrap().unwrap()
        })
    };
    if analytics {
        assert!(approve);
        engine
            .run_subagent_plan(&started, &model, workers, &cancel)
            .unwrap();
        let entries = store.entries(&case.id).unwrap();
        let plan_at = entries
            .iter()
            .position(|entry| entry.kind == AuditEventKind::SourceQueryPlanV1)
            .unwrap();
        assert_eq!(
            entries[plan_at + 1].kind,
            AuditEventKind::ChildSourceQueryV1
        );
        assert_eq!(entries[plan_at + 1].prev, entries[plan_at].hash);
        assert!(
            !entries
                .iter()
                .any(|entry| entry.kind == AuditEventKind::SourceQueryApprovalV1)
        );
        check_child_binding_replay(&store, &entries, plan_at, &cancel);
    } else {
        run_with_review();
    }
    engine.finish_subagent_plan(&started).unwrap();
    let used = engine.source_query_budget(&case.id, &cancel).unwrap();
    if !approve {
        assert_eq!(used.used, SourceQueryResources::default());
        assert_eq!(used.held, SourceQueryResources::default());
        let stored = store.entries(&case.id).unwrap();
        assert!(!stored.iter().any(|entry| matches!(
            entry.kind,
            AuditEventKind::SourceQueryApprovalV1 | AuditEventKind::SourceQueryReservationV1
        )));
        engine.verify(&case.id).unwrap();
        return None;
    }
    assert_eq!(
        used.used.scan_bytes,
        fixture.billed_bytes,
        "{:?}",
        store
            .entries(&case.id)
            .unwrap()
            .into_iter()
            .map(|entry| entry.kind)
            .collect::<Vec<_>>()
    );

    assert_eq!(used.used.retained_rows, 2);
    assert_eq!(used.held, SourceQueryResources::default());
    let entries = store.entries(&case.id).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.kind == AuditEventKind::Allowed)
            .count(),
        workers
    );
    assert!(
        entries
            .iter()
            .any(|entry| entry.kind == AuditEventKind::ToolResult
                && entry.evidence.is_some()
                && entry.payload.contains("source_query"))
    );
    engine.verify(&case.id).unwrap();
    let result = entries
        .iter()
        .find(|entry| entry.kind == AuditEventKind::SourceQueryResultV1)
        .unwrap();
    let result = SourceQueryResultV1::decode(result.payload.as_bytes()).unwrap();
    let bytes = seal_and_export(
        &ExportFixture {
            engine: &engine,
            store: &store,
            case: &case.id,
            root: root.path(),
            expected_key: &expected_key,
            decoder: decoder.as_ref(),
            citation_field: fixture.citation_field,
            cancel: &cancel,
        },
        &result,
    );
    LocalStore::open(root.path()).unwrap();
    Some(bytes)
}

fn check_child_binding_replay(
    store: &LocalStore,
    entries: &[SignedEntry],
    plan_at: usize,
    cancel: &CancellationToken,
) {
    use irmind_app::subagents::{
        ChildSourceQueryV1, SubagentDigest, SubagentRecord as _, decode_subagent_record,
    };

    let verifiable = |entries: &[SignedEntry]| {
        let analyst = FixtureSigner(Actor::Analyst, SigningKey::from_bytes(&[61; 32]));
        let agent = FixtureSigner(
            Actor::Agent(AgentId::parse("main").unwrap()),
            SigningKey::from_bytes(&[62; 32]),
        );
        let verifier = LocalVerifier::from_signer(&analyst)
            .with_trusted_key(&agent.actor(), &agent.public_key())
            .unwrap();
        let operations = store.global_operations().unwrap();
        irmind_app::source_queries::SourceQueryJournal::replay(
            entries,
            &operations,
            &verifier,
            cancel,
        )
        .map(|_| ())
    };
    assert!(verifiable(&entries[..=plan_at]).is_err());
    assert!(verifiable(entries).is_ok());
    let mut swapped = entries[..plan_at + 2].to_vec();
    let frame = &mut swapped[plan_at + 1];
    let mut changed: ChildSourceQueryV1 = decode_subagent_record(frame).unwrap();
    changed.checkpoint = SubagentDigest::from_bytes([17; 32]);
    frame.payload = changed.audit_payload().unwrap();
    frame.hash = irmind_app::sha256(&frame.canonical());
    frame.sig = SigningKey::from_bytes(&[62; 32])
        .sign(&frame.hash)
        .to_bytes()
        .into();
    assert!(verifiable(&swapped).is_err());
}
struct QueryModel<'a>(&'a Value);
#[irmind_app::async_trait]
impl irmind_app::LlmPort for QueryModel<'_> {
    fn output_profile(&self) -> irmind_app::ModelOutputProfile {
        irmind_app::ModelOutputProfile::known(2048, false).unwrap()
    }
    async fn complete(
        &self,
        request: irmind_app::CompletionRequest,
        _: &CancellationToken,
    ) -> Result<irmind_app::ModelStream, AppError> {
        let calls = if request
            .messages
            .iter()
            .any(|message| message.tool_call_id.as_deref() == Some("source-query"))
        {
            Vec::new()
        } else {
            let args = self
                .0
                .as_object()
                .unwrap()
                .iter()
                .map(|(name, value)| {
                    (
                        name.clone(),
                        value
                            .as_str()
                            .map_or_else(|| value.to_string(), str::to_owned),
                    )
                })
                .collect();
            vec![
                irmind_app::ModelToolCall::from_proposal(
                    "source-query",
                    ProposedCall {
                        tool: Tool::SourceQuery,
                        args,
                    },
                )
                .unwrap(),
            ]
        };
        Ok(irmind_app::single_completion_stream(
            irmind_app::ModelResponse {
                text: "Synthetic query review".into(),
                calls,
                raw: "synthetic".into(),
                truncated: false,
            },
            Some(irmind_app::ModelUsage {
                cache: None,
                input_tokens: 20,
                output_tokens: 15,
            }),
        ))
    }
}

fn adoption(fixture: &Fixture, analytics: bool, bigquery: bool) -> Vec<u8> {
    let source = &fixture.source;
    let limits = &fixture.limits;
    let owner = [source.owner()];
    let (accounts, projects, workspaces) = match (analytics, bigquery) {
        (true, _) => (&[][..], &[][..], &owner[..]),
        (_, true) => (&[][..], &owner[..], &[][..]),
        _ => (&owner[..], &[][..], &[][..]),
    };
    canonical_query_json(&json!({"version":1,"source":source,"policy":{
        "accounts":accounts,"projects":projects,"workspaces":workspaces,
        "regions":[source.location()],"sources":[source.id()],
        "interval_seconds":limits.interval_seconds,"query_retained_bytes":limits.retained_bytes,
        "query_rows":limits.rows,"query_scan_bytes":limits.scan_bytes,"scan_approval_threshold":null
    }}))
    .unwrap()
}

fn run_query(
    engine: &Engine<'_>,
    store: &LocalStore,
    case: &irmind_domain::CaseId,
    fixture: &Fixture,
    cancel: &CancellationToken,
    preflight_clock: &ObservedClock,
) -> SourceQueryResultV1 {
    let args = fixture
        .query
        .as_object()
        .unwrap()
        .iter()
        .map(|(field, value)| {
            (
                field.clone(),
                value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned),
            )
        })
        .collect();
    let before = i64::try_from(SystemClock.now().unwrap()).unwrap();
    let feedback = engine
        .request_tool_as_analyst(
            case,
            ProposedCall {
                tool: Tool::SourceQuery,
                args,
            },
            cancel,
        )
        .unwrap();
    let after = i64::try_from(SystemClock.now().unwrap()).unwrap();
    let entries = store.entries(case).unwrap();
    let plan = entries
        .iter()
        .find(|entry| entry.kind == AuditEventKind::SourceQueryPlanV1)
        .unwrap();
    let wire: Value = serde_json::from_str(&plan.payload).unwrap();
    let observed = wire["preflight"]["observed_at"].as_str().unwrap();
    let time = IndexedTime::from_rfc3339(observed, false)
        .unwrap()
        .instant()
        .unix_micros();
    assert!(observed.ends_with(".000000000Z"));
    let observed_seconds = time.div_euclid(1_000_000);
    assert!((before..=after).contains(&observed_seconds));
    assert_eq!(
        u64::try_from(observed_seconds).unwrap(),
        preflight_clock.0.load(Ordering::SeqCst),
        "the preflight must read the injected clock"
    );
    if feedback.contains("requires analyst approval") {
        let plan = SourceQueryPlanV1::decode(plan.payload.as_bytes()).unwrap();
        engine
            .run_source_query_plan_blocking(
                case,
                &plan.content_id().unwrap(),
                "Synthetic confirmed plan",
                cancel,
            )
            .unwrap();
    } else {
        assert!(feedback.contains("Source query capture"), "{feedback}");
    }
    assert_eq!(
        engine
            .source_query_budget(case, cancel)
            .unwrap()
            .used
            .scan_bytes,
        fixture.billed_bytes
    );
    let entries = store.entries(case).unwrap();
    let result = entries
        .iter()
        .find(|entry| entry.kind == AuditEventKind::SourceQueryResultV1)
        .unwrap();
    let result = SourceQueryResultV1::decode(result.payload.as_bytes()).unwrap();
    assert!(result.matches_rows(2, 0));
    result
}

fn assert_exported_citation(
    bytes: &[u8],
    finding_id: &str,
    receipt: &SourceQueryResultV1,
    decoder: &dyn SourceQueryPageDecoder,
    citation_field: &'static str,
    cancel: &CancellationToken,
) {
    let mut export = Cursor::new(bytes.strip_prefix(b"IRMIND-EXPORT-V12\0").unwrap());
    frame(&mut export);
    let count = length(&mut export);
    let mut entries =
        (0..count).map(|_| serde_json::from_slice::<SignedEntry>(&frame(&mut export)).unwrap());
    let finding = entries
        .by_ref()
        .find_map(|entry| {
            if entry.kind != AuditEventKind::FindingProposed {
                return None;
            }
            let finding: Finding = serde_json::from_str(&entry.payload).unwrap();
            (finding.id == finding_id).then_some(finding)
        })
        .unwrap();
    assert!(entries.any(|entry| {
        entry.kind == AuditEventKind::FindingConfirmed && entry.payload == finding_id
    }));
    let (source, index) = finding
        .details
        .and_then(|details| match details {
            EntityDetails::Timeline {
                source,
                record_index: Some(index),
                ..
            } => Some((source, index)),
            _ => None,
        })
        .unwrap();
    let (hash, size) = receipt.capture_identity();
    assert_eq!(finding.evidence_hash, hash);
    assert_eq!(source, receipt.capture_path());
    assert_eq!(index, 1);
    // This fixture has one capture chunk and empty Sigma, report and runtime
    // proof sections. The package verifier authenticated the section framing.
    assert!((1..=512 * 1024).contains(&size));
    let package = bytes.strip_suffix(&[0; 24]).unwrap();
    let start = package.len() - usize::try_from(size).unwrap();
    assert_eq!(bytes[start - 8..start], size.to_be_bytes());
    let capture = &package[start..];
    let digest = irmind_app::sha256(capture);
    assert_eq!(irmind_app::hex(&digest), hash);
    let mut rows = Vec::new();
    let report = decoder
        .decode_reader(
            SourceInput {
                metadata: SourceMetadata {
                    source: &receipt.source_reference().unwrap(),
                    evidence_hash: digest,
                    time_context: None,
                    cluster_context: None,
                    cancel,
                },
                reader: &mut &*capture,
            },
            &mut |row| {
                row.inspect(|source| {
                    let field = source
                        .fields()
                        .field(citation_field)
                        .and_then(irmind_domain::SourceValue::as_text)
                        .unwrap()
                        .to_owned();
                    assert_eq!(
                        row.provenance().record_index(),
                        Some(source.origin().record())
                    );
                    rows.push((source.origin().record(), field));
                });
                Ok(())
            },
        )
        .unwrap();
    assert_eq!((report.accepted, report.rejected), (2, 0));
    assert_eq!(rows[index].0, u64::try_from(index).unwrap());
    assert_eq!(rows[0].1, FIRST);
    assert_eq!(rows[index].1, CITED);
}

fn length(input: &mut impl std::io::Read) -> u64 {
    let mut raw = [0; 8];
    input.read_exact(&mut raw).unwrap();
    u64::from_be_bytes(raw)
}

fn frame(input: &mut Cursor<&[u8]>) -> Vec<u8> {
    let size = length(input);
    assert!((1..=1024 * 1024).contains(&size));
    let mut raw = vec![0; usize::try_from(size).unwrap()];
    input.read_exact(&mut raw).unwrap();
    raw
}

fn build_engine<D: SourceQueryPageDecoder + 'static>(
    root: &Path,
    fixture: &Fixture,
    executor: impl SourceQueryExecutor + 'static,
    decoder: Arc<D>,
    mapping: impl SourceMapper + 'static,
    allocation: SourceQueryAllocationV1,
    scope: &str,
) -> (Engine<'static>, Arc<LocalStore>, String) {
    let mut registry = ModuleRegistry::new();
    let identity = decoder.identity();
    registry.add_source_decoder(decoder.clone()).unwrap();
    registry.add_source_mapper(Arc::new(mapping)).unwrap();
    let catalog = Arc::new(registry.mapping_catalog().unwrap());
    let parser = Arc::new(
        catalog
            .decoder_selection(identity.name, identity.version)
            .unwrap(),
    );
    let store = Arc::new(LocalStore::open_mapped(root, catalog.clone()).unwrap());
    let analyst = Arc::new(FixtureSigner(
        Actor::Analyst,
        SigningKey::from_bytes(&[61; 32]),
    ));
    let agent = Arc::new(FixtureSigner(
        Actor::Agent(AgentId::parse("main").unwrap()),
        SigningKey::from_bytes(&[62; 32]),
    ));
    let expected_key = irmind_app::hex(&irmind_app::sha256(&analyst.public_key()));
    let verifier = LocalVerifier::from_signer(analyst.as_ref())
        .with_trusted_key(&agent.actor(), &agent.public_key())
        .unwrap();
    let mut queries = SourceQueryPorts::new()
        .with_organization_ceiling(allocation)
        .unwrap();
    queries
        .register_configured_source(
            fixture.source.clone(),
            fixture.limits.clone(),
            catalog.manifests().next().unwrap().identity().clone(),
            Arc::new(executor),
            decoder,
        )
        .unwrap();
    let ports = EnginePorts::new(
        store.clone(),
        store.clone(),
        store.clone(),
        store.clone(),
        CryptoPorts::new(analyst, Arc::new(verifier)),
        Arc::new(MandatoryGuard::new().unwrap()),
    )
    .with_source_queries(queries)
    .with_subagents(irmind_app::subagents::SubagentPorts {
        branches: Arc::new(irmind_infra::ParquetStore::open(root).unwrap()),
        queries: store.task_evidence_queries(store.source_evidence_reader()),
        analyst: Arc::new(irmind_app::subagents::AnalystPlanMailbox::default()),
    });
    let engine = Engine::new(ports, ExecutionMode::Attended, Arc::new(SystemClock))
        .unwrap()
        .with_policy(
            PolicyRules {
                scope: Some(CaseScope::parse(scope).unwrap()),
                ..PolicyRules::default()
            },
            "a".repeat(64),
        )
        .unwrap()
        .with_large_case_pipeline(store.clone(), parser)
        .with_skills(
            SkillServices::new(
                Arc::new(FileSkillPackageStore::new(root)),
                Arc::new(TomlSkillCompiler),
                agent,
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
    (engine, store, expected_key)
}
