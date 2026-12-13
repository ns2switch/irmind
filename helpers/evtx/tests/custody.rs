#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::too_many_lines)]
#[path = "../../../crates/testkit/src/v074_signer_vectors.rs"]
mod signer_vectors;
mod support;
use ed25519_dalek::{Signer as _, SigningKey};
use irmind_app::modules::{ModuleConfig, ModuleRegistry, ParserChoice};
use irmind_app::{
    AuditLog, CancellationToken, CryptoPorts, Engine, EnginePorts, LargeCaseUseCases,
    ParserSelection, Signer, SourceCheckMode, Verifier as _, sha256,
};
use irmind_app::{SourceDecoder as _, source_mapping::SourceDecoderSelection};
use irmind_domain::{Actor, ExecutionMode};
use irmind_infra::{LocalExportVerifier, LocalStore, LocalVerifier, SystemClock};
use irmind_mod_parser_evtx::EvtxParser;
use irmind_security::MandatoryGuard;
use std::{path::Path, sync::Arc};
struct SyntheticSigner(SigningKey);
impl Signer for SyntheticSigner {
    fn actor(&self) -> Actor {
        Actor::Analyst
    }
    fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, irmind_app::AppError> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }
}

struct SyntheticClock;
impl irmind_app::Clock for SyntheticClock {
    fn now(&self) -> Result<u64, irmind_app::AppError> {
        Ok(1_793_491_200)
    }
}

fn setup(root: &Path) -> (Engine<'_>, Arc<LocalStore>, Arc<EvtxParser>) {
    setup_with_clock(root, Arc::new(SystemClock))
}

fn setup_with_clock(
    root: &Path,
    clock: Arc<dyn irmind_app::Clock>,
) -> (Engine<'_>, Arc<LocalStore>, Arc<EvtxParser>) {
    std::fs::create_dir_all(root).unwrap();
    let parser = Arc::new(EvtxParser::new(&support::helper_path(), root));
    assert!(
        parser.unavailable_reason().is_none(),
        "{:?}",
        parser.unavailable_reason()
    );
    let catalog =
        irmind_app::source_mapping::MappingCatalog::freeze(vec![parser.clone()], mapping_modules())
            .unwrap();
    let store = Arc::new(LocalStore::open_mapped(root, Arc::new(catalog)).unwrap());
    let signer = Arc::new(SyntheticSigner(SigningKey::from_bytes(&[19; 32])));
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
        clock,
    )
    .unwrap();
    (engine, store, parser)
}

fn mapping_modules() -> Vec<Arc<dyn irmind_app::SourceMapper>> {
    use irmind_mod_mapping_evtx::{
        PowerShellMapping, SecurityMapping, SysmonMapping, SystemMapping,
    };
    let mut mappings: Vec<Arc<dyn irmind_app::SourceMapper>> = SecurityMapping::EVENT_IDS
        .iter()
        .map(|&id| Arc::new(SecurityMapping::new(id).unwrap()) as Arc<dyn irmind_app::SourceMapper>)
        .collect();
    mappings.push(Arc::new(SystemMapping::new().unwrap()));
    mappings.push(Arc::new(PowerShellMapping::new().unwrap()));
    mappings.push(Arc::new(SysmonMapping::new().unwrap()));
    mappings
}

#[test]
fn empty_evtx_is_signed_without_fabricated_rows_and_exports_in_v12() {
    use irmind_app::ExportVerifier as _;
    let root = tempfile::tempdir().unwrap();
    let inputs = root.path().join("inputs");
    std::fs::create_dir(&inputs).unwrap();
    for (name, fixture) in [
        (
            "empty-unallocated.evtx",
            &include_bytes!("../fuzz/seeds/recovery/empty-unallocated.evtx")[..],
        ),
        (
            "empty-allocated.evtx",
            &include_bytes!("../fuzz/seeds/recovery/empty-allocated.evtx")[..],
        ),
    ] {
        std::fs::write(inputs.join(name), fixture).unwrap();
    }
    let (engine, store, parser) = setup(root.path());
    let case = engine
        .create_case("Synthetic empty EVTX", "no records")
        .unwrap();
    let selected = SourceDecoderSelection::new(parser.clone());
    let use_cases = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &selected,
    };
    let accepted = use_cases
        .ingest_local_batch(
            &case.id,
            &inputs,
            &[
                "empty-unallocated.evtx".into(),
                "empty-allocated.evtx".into(),
            ],
            false,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(accepted.len(), 2);
    let entries = store.entries(&case.id).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == irmind_app::AuditEventKind::EvtxIngestSummaryV1)
            .count(),
        2
    );
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == irmind_app::AuditEventKind::SourceRecordSetV1)
            .count(),
        0
    );
    assert_eq!(irmind_app::artifact_catalog(&entries).unwrap().all.len(), 0);
    engine.verify(&case.id).unwrap();
    let status = engine
        .case_evidence_status(&case.id, &CancellationToken::new())
        .unwrap();
    assert!(status.contains("records 0 accepted / 0 rejected"));
    assert!(status.contains("0 valid / 1 unallocated / 0 rejected"));
    assert!(status.contains("1 valid / 0 unallocated / 0 rejected"));
    assert_eq!(
        engine
            .verify_with_mapping_and_query_notices(&case.id, &CancellationToken::new())
            .unwrap()
            .evtx
            .len(),
        2
    );
    let checked = use_cases
        .verify_sources(
            &case.id,
            &inputs,
            SourceCheckMode::Full,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!((checked.checked, checked.missing_or_changed.len()), (2, 0));
    assert_eq!(
        use_cases
            .verify_parquet_rebuild(&case.id, &inputs, &CancellationToken::new())
            .unwrap(),
        0
    );
    engine.seal(&case.id).unwrap();
    let package = root.path().join("empty.irmind");
    let expected = irmind_app::export_case_with_originals(
        &engine,
        store.as_ref(),
        &case.id,
        &package,
        None,
        false,
        &CancellationToken::new(),
    )
    .unwrap();
    let details = LocalExportVerifier
        .verify_export_details(&package, Some(&expected))
        .unwrap();
    assert_eq!(details.format_version, 12);
    assert_eq!(details.source_manifests, 2);
}

#[test]
fn mixed_empty_and_nonempty_evtx_rebuilds_without_empty_rowset() {
    let root = tempfile::tempdir().unwrap();
    let inputs = root.path().join("inputs");
    std::fs::create_dir(&inputs).unwrap();
    std::fs::write(
        inputs.join("a-empty.evtx"),
        include_bytes!("../fuzz/seeds/recovery/empty-unallocated.evtx"),
    )
    .unwrap();
    std::fs::write(
        inputs.join("b-security.evtx"),
        include_bytes!("../../../crates/testkit/fixtures/parser-evtx/source/Security.evtx"),
    )
    .unwrap();
    let (engine, store, parser) = setup(root.path());
    let case = engine
        .create_case("Synthetic mixed EVTX", "no real records")
        .unwrap();
    let selected = SourceDecoderSelection::new(parser.clone());
    let use_cases = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &selected,
    };
    let accepted = use_cases
        .ingest_local_batch(
            &case.id,
            &inputs,
            &["a-empty.evtx".into(), "b-security.evtx".into()],
            false,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(accepted.len(), 2);
    let entries = store.entries(&case.id).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == irmind_app::AuditEventKind::EvtxIngestSummaryV1)
            .count(),
        2
    );
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.kind == irmind_app::AuditEventKind::SourceRecordSetV1)
            .count(),
        1
    );
    assert_eq!(
        use_cases
            .verify_parquet_rebuild(&case.id, &inputs, &CancellationToken::new())
            .unwrap(),
        1
    );
    let engine = engine.with_large_case_pipeline(store.clone(), Arc::new(selected));
    verify_evtx_report_export(&engine, &store, &case.id, root.path());
}

fn verify_evtx_report_export(
    engine: &Engine<'_>,
    store: &LocalStore,
    case: &irmind_app::CaseId,
    output_root: &Path,
) {
    use irmind_app::{ExportVerifier as _, ReportDocumentFormat, ReportDocumentLanguage};
    let cancel = CancellationToken::new();
    for format in [ReportDocumentFormat::Markdown, ReportDocumentFormat::Pdf] {
        let plan = store
            .plan_cited_report(
                engine,
                case,
                ReportDocumentLanguage::English,
                format,
                &cancel,
            )
            .unwrap();
        engine.publish_cited_report(case, plan, &cancel).unwrap();
    }
    engine.verify(case).unwrap();
    engine.seal(case).unwrap();
    let package = output_root.join("mixed-evtx-reports.irmind");
    let expected =
        irmind_app::export_case_with_originals(engine, store, case, &package, None, false, &cancel)
            .unwrap();
    let details = LocalExportVerifier
        .verify_export_details(&package, Some(&expected))
        .unwrap();
    assert_eq!(details.format_version, 12);
    assert_eq!(details.source_manifests, 2);
}

#[test]
fn standalone_workspace_reproduces_the_ed25519_signer_vectors() {
    for (_, seed, public, signature) in signer_vectors::vectors() {
        let signer = SyntheticSigner(SigningKey::from_bytes(&seed));
        let message = b"synthetic case";
        let key = signer.public_key();
        let actual = signer.sign(message).unwrap();
        assert_eq!(irmind_app::hex(&key), public);
        assert_eq!(irmind_app::hex(&actual), signature);
        irmind_infra::LocalVerifier::from_signer(&signer)
            .verify(&key, message, &actual)
            .unwrap();
    }
}

#[test]
fn detected_evtx_signs_mapped_sources_and_rebuilds_without_ingesting_private_answers() {
    let root = tempfile::tempdir().unwrap();
    let inputs = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/testkit/fixtures/mapping-evtx/source");
    let (engine, store, parser) = setup(root.path());
    let case = engine
        .create_case("Synthetic Windows events", "local evidence only")
        .unwrap();
    let selected = SourceDecoderSelection::new(parser.clone());
    let use_cases = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &selected,
    };
    let mut registry = ModuleRegistry::new();
    let detector = EvtxParser::new(&support::helper_path(), root.path());
    registry
        .register(Box::new(detector), &ModuleConfig::new())
        .unwrap();
    let names = [
        "security.evtx".to_owned(),
        "system.evtx".to_owned(),
        "powershell.evtx".to_owned(),
        "sysmon.evtx".to_owned(),
    ];
    let selections = names
        .iter()
        .map(|name| {
            let bytes = std::fs::read(inputs.join(name)).unwrap();
            let sample = &bytes[..bytes.len().min(65536)];
            assert!(matches!(
                registry.detect_parser(name, sample),
                ParserChoice::Auto(_)
            ));
            (
                name.clone(),
                ParserSelection {
                    parser_id: "parser-evtx".into(),
                    parser_version: parser.identity().version.into(),
                    confidence: 95,
                    mode: irmind_app::ParserSelectionMode::Automatic,
                    timestamp_context: None,
                    cluster_context: None,
                    format_sample_sha256: sha256(sample),
                },
            )
        })
        .collect();
    assert_eq!(
        use_cases
            .ingest_local_batch_selected(
                &case.id,
                &inputs,
                &names,
                false,
                &selections,
                &CancellationToken::new()
            )
            .unwrap()
            .len(),
        4
    );
    engine.verify(&case.id).unwrap();
    assert_episode_queries(store.as_ref(), &case.id);

    assert!(
        use_cases
            .verify_parquet(&case.id, &CancellationToken::new())
            .unwrap()
            > 0
    );
    assert!(
        use_cases
            .verify_parquet_rebuild(&case.id, &inputs, &CancellationToken::new())
            .unwrap()
            > 0
    );
    let entries = store.entries(&case.id).unwrap();
    let sources = entries
        .iter()
        .filter(|entry| entry.kind == irmind_app::AuditEventKind::SourceManifestV2)
        .collect::<Vec<_>>();
    assert_eq!(sources.len(), 4);
    for entry in sources {
        let manifest = irmind_app::SourceManifestV2::decode(&entry.payload).unwrap();
        assert_eq!(
            manifest.parser_version,
            irmind_mod_parser_evtx::SOURCE_VERSION
        );
        assert!(
            Path::new(&manifest.source.source)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("evtx"))
        );
    }
    assert!(!entries.iter().any(|entry| {
        entry.payload.contains("ground-truth")
            || entry
                .payload
                .contains("IRMind-EVTX-synthetic-evaluator-only")
    }));
}

fn assert_episode_queries(parquet: &LocalStore, case: &irmind_app::CaseId) {
    use irmind_app::EvidenceGraph as _;
    let timeline = parquet.timeline(case, 100).unwrap();
    assert_eq!(timeline.len(), 25);
    assert!(timeline.iter().all(|event| event.at.starts_with("2026-")));
    for (kind, value) in [
        ("ip", "203.0.113.77"),
        ("host", "synthetic-endpoint"),
        ("user", "alice"),
    ] {
        let result = parquet.entity_lookup(case, kind, value).unwrap();
        assert!(result.contains(value));
        assert!(
            result.contains("observations=") && !result.contains("observations=0;"),
            "episode entity was lost: {result}"
        );
    }
    assert!(
        parquet
            .text_search(case, "203.0.113.77", 20)
            .unwrap()
            .contains("source=")
    );
    let failure = irmind_domain::GraphQueryFilter::from_args(&std::collections::BTreeMap::from([
        ("event_category".into(), "authentication".into()),
        ("event_outcome".into(), "failure".into()),
    ]))
    .unwrap();
    let failed = parquet.timeline_filtered(case, &failure, 100).unwrap();
    assert!(failed.iter().any(|event| event.record_index == 1));
    assert!(failed.iter().all(|event| event.at.starts_with("2026-")));
    for source in [
        "security.evtx",
        "system.evtx",
        "powershell.evtx",
        "sysmon.evtx",
    ] {
        assert!(store_source_has_records(parquet, case, source));
    }

    assert!(
        parquet
            .neighbors(case, "ip", "203.0.113.77", 20)
            .unwrap()
            .contains("synthetic-endpoint")
    );
    assert!(
        parquet
            .graph_path(case, ("ip", "203.0.113.77"), ("host", "synthetic-endpoint"))
            .unwrap()
            .contains("synthetic-endpoint")
    );
}

#[test]
fn inactive_slots_are_signed_without_carving_and_verify_in_a_v12_export() {
    use irmind_app::{ExportVerifier as _, evtx_inactive::EvtxInactiveBatch};
    let root = tempfile::tempdir().unwrap();
    let inputs = root.path().join("inputs");
    std::fs::create_dir(&inputs).unwrap();
    let fixture =
        include_bytes!("../../../crates/testkit/fixtures/parser-evtx/source/Security.evtx");
    let mut bytes = fixture.to_vec();
    bytes.extend_from_slice(&fixture[4096..]);
    bytes.resize(bytes.len() + 65_536, 0);
    bytes.resize(bytes.len() + 65_536, 0x5a);
    std::fs::write(inputs.join("partial.evtx"), &bytes).unwrap();

    let (engine, store, parser) = setup(root.path());
    let case = engine
        .create_case("Synthetic partial EVTX", "Read active slots")
        .unwrap();
    let selected = SourceDecoderSelection::new(parser);
    let use_cases = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &selected,
    };
    let cancel = CancellationToken::new();
    let admitted = use_cases
        .ingest_local_batch(&case.id, &inputs, &["partial.evtx".into()], false, &cancel)
        .unwrap();
    assert_eq!(admitted.len(), 1);
    let entries = store.entries(&case.id).unwrap();
    let partial = entries
        .iter()
        .find(|entry| EvtxInactiveBatch::is_extension(&entry.payload))
        .unwrap();
    let signed = EvtxInactiveBatch::decode(&partial.payload, partial.seq).unwrap();
    assert_eq!(signed.ranges.len(), 2);
    assert_eq!(signed.ranges[0].start, 1);
    assert_eq!(signed.ranges[0].end, 2);
    assert_eq!(signed.ranges[0].sha256, sha256(&fixture[4096..]));
    assert_eq!(signed.ranges[1].start, 3);
    assert_eq!(signed.ranges[1].end, 4);
    assert_eq!(
        signed.ranges[1].sha256,
        sha256(&bytes[bytes.len() - 65_536..])
    );
    assert!(
        engine
            .case_evidence_status(&case.id, &cancel)
            .unwrap()
            .contains("PARTIAL: 2 nonzero slots")
    );
    engine.verify(&case.id).unwrap();
    let rebuilt = use_cases
        .verify_parquet_rebuild(&case.id, &inputs, &cancel)
        .unwrap();
    assert!(rebuilt > 0);
    engine.seal(&case.id).unwrap();
    let package = root.path().join("partial.irmind");
    let expected = irmind_app::export_case_with_originals(
        &engine,
        store.as_ref(),
        &case.id,
        &package,
        None,
        false,
        &cancel,
    )
    .unwrap();
    let result = LocalExportVerifier
        .verify_export_details(&package, Some(&expected))
        .unwrap();
    assert_eq!(result.format_version, 12);
    assert_eq!(result.source_manifests, 1);
}

#[test]
fn invalid_later_chunk_rolls_back_every_partial_row_and_manifest() {
    let root = tempfile::tempdir().unwrap();
    let (engine, store, parser) = setup(root.path());
    store.set_parallel_worker_limit(std::num::NonZeroU16::new(3));
    let case = engine
        .create_case("Synthetic corrupt second chunk", "local evidence only")
        .unwrap();
    let fixture =
        include_bytes!("../../../crates/testkit/fixtures/parser-evtx/source/Security.evtx");
    let mut bytes = fixture.to_vec();
    bytes[16..24].copy_from_slice(&1u64.to_le_bytes());
    bytes[42..44].copy_from_slice(&2u16.to_le_bytes());
    let crc = evtx::checksum_ieee(&bytes[..120]);
    bytes[124..128].copy_from_slice(&crc.to_le_bytes());
    bytes.extend_from_slice(&fixture[4096..]);
    bytes[4096 + 65536 + 6000] ^= 1;
    std::fs::write(root.path().join("synthetic-corrupt.evtx"), &bytes).unwrap();
    let selection = ParserSelection {
        parser_id: "parser-evtx".into(),
        parser_version: parser.identity().version.into(),
        confidence: 95,
        mode: irmind_app::ParserSelectionMode::Automatic,
        timestamp_context: None,
        cluster_context: None,
        format_sample_sha256: sha256(&bytes[..65536]),
    };
    let selected = SourceDecoderSelection::new(parser.clone());
    let use_cases = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &selected,
    };
    let ingested = use_cases
        .ingest_local_batch_selected(
            &case.id,
            root.path(),
            &["synthetic-corrupt.evtx".into()],
            false,
            &std::collections::BTreeMap::from([("synthetic-corrupt.evtx".into(), selection)]),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(ingested.is_empty());
    let entries = store.entries(&case.id).unwrap();
    let rejected = entries
        .iter()
        .find_map(|entry| irmind_app::RejectedSource::from_audit(entry).unwrap())
        .unwrap();
    assert_eq!(
        rejected.display_reason(),
        "invalid EVTX chunk in a clean file"
    );
    assert_eq!(rejected.samples(), &["evtx:invalid-chunk"]);
    assert!(
        !store
            .entries(&case.id)
            .unwrap()
            .iter()
            .any(|entry| matches!(
                entry.kind,
                irmind_app::AuditEventKind::SourceManifestV2
                    | irmind_app::AuditEventKind::ParquetArtifactV3
            ))
    );
    assert_eq!(
        use_cases
            .verify_parquet(&case.id, &CancellationToken::new())
            .unwrap(),
        0
    );
    engine.verify(&case.id).unwrap();
}

#[test]
fn corrupt_clean_member_does_not_discard_verified_dirty_members_of_the_batch() {
    use irmind_app::EvidenceGraph as _;

    let root = tempfile::tempdir().unwrap();
    let (engine, store, parser) = setup(root.path());
    let case = engine
        .create_case("Synthetic mixed EVTX", "local evidence only")
        .unwrap();
    let stale = include_bytes!("../fuzz/seeds/recovery/dirty-stale-header.evtx");
    let partial = include_bytes!("../fuzz/seeds/recovery/dirty-truncated-record.evtx");
    let mut invalid = partial.to_vec();
    invalid[24] ^= 1;
    invalid[120] = 0;
    let mut selections = std::collections::BTreeMap::new();
    for (name, bytes) in [
        ("bad-header.evtx", invalid.as_slice()),
        ("dirty-partial.evtx", partial.as_slice()),
        ("dirty-stale.evtx", stale.as_slice()),
    ] {
        std::fs::write(root.path().join(name), bytes).unwrap();
        selections.insert(
            name.to_owned(),
            ParserSelection {
                parser_id: "parser-evtx".into(),
                parser_version: parser.identity().version.into(),
                confidence: 95,
                mode: irmind_app::ParserSelectionMode::Automatic,
                timestamp_context: None,
                cluster_context: None,
                format_sample_sha256: sha256(&bytes[..65536]),
            },
        );
    }
    let selected = SourceDecoderSelection::new(parser);
    let use_cases = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &selected,
    };
    let cancel = CancellationToken::new();
    let sources = use_cases
        .ingest_local_batch_selected(
            &case.id,
            root.path(),
            &selections.keys().cloned().collect::<Vec<_>>(),
            false,
            &selections,
            &cancel,
        )
        .unwrap();
    assert_eq!(sources.len(), 2);
    let summary = engine.case_evidence_status(&case.id, &cancel).unwrap();
    assert!(summary.contains("Rejected source attempts: 1"));
    assert!(summary.contains("Rejected records in accepted sources: 1"));
    assert!(summary.contains("Failed bad-header.evtx · invalid EVTX file header"));
    assert!(summary.contains("Folder outcomes (folder imports only): 0 skipped · 0 failed"));
    assert!(summary.contains("Records committed by source decoders: 5"));
    let graph = store.graph_summary(&case.id).unwrap();
    assert!(graph.starts_with("Parquet records=5;"), "{graph}");
}

fn store_source_has_records(store: &LocalStore, case: &irmind_app::CaseId, name: &str) -> bool {
    use irmind_app::EvidenceGraph as _;
    let manifest = store
        .entries(case)
        .unwrap()
        .into_iter()
        .find_map(|entry| {
            if entry.kind != irmind_app::AuditEventKind::SourceManifestV2 {
                return None;
            }
            let manifest = irmind_app::SourceManifestV2::decode(&entry.payload).unwrap();
            (manifest.source.source == name).then_some(manifest)
        })
        .unwrap();
    store
        .raw_record(case, manifest.source.sha256.as_str(), 0)
        .unwrap()
        .contains("Event")
}

#[test]
fn helper_workers_preserve_parquet_commitments_and_every_signed_entry() {
    let root = tempfile::tempdir().unwrap();
    let inputs = root.path().join("inputs");
    std::fs::create_dir(&inputs).unwrap();
    let fixture =
        include_bytes!("../../../crates/testkit/fixtures/parser-evtx/source/Security.evtx");
    let mut bytes = fixture[..4096].to_vec();
    bytes[16..24].copy_from_slice(&7u64.to_le_bytes());
    bytes[42..44].copy_from_slice(&8u16.to_le_bytes());
    let crc = evtx::checksum_ieee(&bytes[..120]);
    bytes[124..128].copy_from_slice(&crc.to_le_bytes());
    for _ in 0..8 {
        bytes.extend_from_slice(&fixture[4096..]);
    }
    std::fs::write(inputs.join("collection.evtx"), bytes).unwrap();
    let seed = root.path().join("seed");
    let (engine, store, parser) = setup_with_clock(&seed, Arc::new(SyntheticClock));
    let case = engine
        .create_case("Synthetic worker equivalence", "local only")
        .unwrap();
    drop((engine, store, parser));
    let mut expected = None;
    for workers in [1, 2, 4, 256] {
        let run = root.path().join(format!("workers-{workers}"));
        std::fs::create_dir(&run).unwrap();
        std::fs::copy(seed.join("irmind.db"), run.join("irmind.db")).unwrap();
        let (engine, store, parser) = setup_with_clock(&run, Arc::new(SyntheticClock));
        store.set_parallel_worker_limit(std::num::NonZeroU16::new(workers));
        let selected = SourceDecoderSelection::new(parser);
        let use_cases = LargeCaseUseCases {
            engine: &engine,
            store: store.as_ref(),
            parser: &selected,
        };
        use_cases
            .ingest_local_batch(
                &case.id,
                &inputs,
                &["collection.evtx".into()],
                false,
                &CancellationToken::new(),
            )
            .unwrap();
        engine.verify(&case.id).unwrap();
        assert_eq!(
            use_cases
                .verify_parquet_rebuild(&case.id, &inputs, &CancellationToken::new())
                .unwrap(),
            1
        );
        let entries = store.entries(&case.id).unwrap();
        let inventory = irmind_app::artifact_catalog(&entries).unwrap().active;
        let actual = (
            entries.iter().map(|entry| entry.hash).collect::<Vec<_>>(),
            inventory,
        );
        assert!(!actual.1.is_empty());
        if let Some(expected) = &expected {
            assert_eq!(&actual, expected, "worker cap {workers}");
        } else {
            expected = Some(actual);
        }
    }
}
