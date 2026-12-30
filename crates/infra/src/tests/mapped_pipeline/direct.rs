use super::*;
use irmind_app::RejectedSource;

#[test]
fn direct_physical_recipe_is_a_portable_golden_with_current_build_bindings() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, catalog) = fixture(root.path());
    let case = case_with_format(
        &store,
        &engine,
        irmind_app::case_format::COMMON_EVENT_V2_CASE_VERSION,
    );
    let path = root.path().join("source.json");
    fs::write(&path, br#"{"eventTime":"2026-11-01T00:00:00.123456789Z","eventName":"Login","sourceIPAddress":"203.0.113.77"}"#).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_hours(482_136))
        .unwrap();
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    large
        .ingest_local_batch(
            &case.id,
            root.path(),
            &["source.json".into()],
            false,
            &CancellationToken::new(),
        )
        .unwrap();
    let outputs = irmind_app::artifact_catalog(&store.entries(&case.id).unwrap())
        .unwrap()
        .active;
    let actual = outputs
        .iter()
        .map(|output| {
            let ParquetArtifact::V3(mapped) = output;
            assert_eq!(
                mapped.core().builder_version,
                irmind_domain::COMMON_EVENT_DIRECT_BUILDER
            );
            assert_eq!(
                irmind_domain::ParquetArtifactV3::decode(&mapped.encode().unwrap()).unwrap(),
                *mapped
            );
            serde_json::json!({
                "schema": output.schema_version(),
                "physical_sha256": output.sha256().as_str(),
            })
        })
        .collect::<Vec<_>>();
    let expected: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("direct-golden.json")).unwrap();
    assert_eq!(
        actual,
        expected,
        "DIRECT_PHYSICAL_GOLDEN {}",
        serde_json::to_string(&actual).unwrap()
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn corrupt_sources_refill_groups_without_changing_clean_derived_bytes() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, catalog) = fixture(root.path());
    let inputs = root.path().join("inputs");
    fs::create_dir(&inputs).unwrap();
    let all = (0..300).map(|index| {
        let name = format!("source-{index:03}.json");
        let json = format!(r#"{{"Records":[{{"eventTime":"2026-11-01T00:00:00.123456789Z","eventName":"Event{index}","sourceIPAddress":"203.0.113.77"}}]}}"#);
        let bytes = if [1,150,299].contains(&index) { json.trim_end_matches('}').to_owned() } else { json };
        fs::write(inputs.join(&name), bytes).unwrap(); name
    }).collect::<Vec<_>>();
    let clean = all
        .iter()
        .enumerate()
        .filter(|(index, _)| ![1, 150, 299].contains(index))
        .map(|(_, name)| name.clone())
        .collect::<Vec<_>>();
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let use_cases = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    let mixed = engine
        .create_case("Mixed collection", "local only")
        .unwrap();
    let healthy = engine
        .create_case("Clean collection", "local only")
        .unwrap();
    let accepted = use_cases
        .ingest_local_batch(&mixed.id, &inputs, &all, false, &CancellationToken::new())
        .unwrap();
    assert_eq!(accepted.len(), 297);
    use_cases
        .ingest_local_batch(
            &healthy.id,
            &inputs,
            &clean,
            false,
            &CancellationToken::new(),
        )
        .unwrap();
    let left = store.entries(&mixed.id).unwrap();
    let right = store.entries(&healthy.id).unwrap();
    let rejected = left
        .iter()
        .filter_map(|entry| RejectedSource::from_audit(entry).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(rejected.len(), 3);
    assert_eq!(
        rejected
            .iter()
            .map(RejectedSource::source)
            .collect::<Vec<_>>(),
        ["source-001.json", "source-150.json", "source-299.json"]
    );
    let catalog_left = irmind_app::artifact_catalog(&left).unwrap();
    let catalog_right = irmind_app::artifact_catalog(&right).unwrap();
    assert_eq!(catalog_left.all, catalog_left.active);
    assert_eq!(catalog_left.all, catalog_right.all);
    assert!(
        catalog_left
            .all
            .iter()
            .all(|a| a.precise_metadata().unwrap().builder_version
                == irmind_domain::COMMON_EVENT_DIRECT_BUILDER)
    );
    for kind in [
        AuditEventKind::SourceRecordSetV1,
        AuditEventKind::MappingProfileV1,
        AuditEventKind::MappingRunV1,
    ] {
        assert_eq!(
            left.iter()
                .filter(|e| e.kind == kind)
                .map(|e| &e.payload)
                .collect::<Vec<_>>(),
            right
                .iter()
                .filter(|e| e.kind == kind)
                .map(|e| &e.payload)
                .collect::<Vec<_>>()
        );
    }
    engine.verify(&mixed.id).unwrap();
    engine.verify(&healthy.id).unwrap();
    assert_eq!(
        use_cases
            .verify_parquet_rebuild(&mixed.id, &inputs, &CancellationToken::new())
            .unwrap(),
        297
    );
    engine.seal(&mixed.id).unwrap();
    let export = root.path().join("direct.irmind");
    let key = irmind_app::export_case(
        &engine,
        store.as_ref(),
        &mixed.id,
        &export,
        &CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(
        LocalExportVerifier
            .verify_export_details(&export, Some(&key))
            .unwrap()
            .format_version,
        12
    );
    assert_eq!(
        fs::read_dir(store.parquet.case_dir(&mixed.id).unwrap().join("spool"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn copied_direct_sources_reconstruct_without_the_external_originals() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, catalog) = fixture(root.path());
    let case = engine
        .create_case("Copied direct reconstruction", "local only")
        .unwrap();
    let sources = root.path().join("sources");
    fs::create_dir(&sources).unwrap();
    let paths = ["first.json", "second.json"].map(String::from);
    for (index, path) in paths.iter().enumerate() {
        fs::write(
            sources.join(path),
            format!(r#"{{"eventTime":"2026-11-01T00:00:0{index}.123456789Z","eventName":"Event{index}","sourceIPAddress":"203.0.113.77"}}"#),
        )
        .unwrap();
    }
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    large
        .ingest_local_batch(&case.id, &sources, &paths, true, &CancellationToken::new())
        .unwrap();
    for path in &paths {
        fs::remove_file(sources.join(path)).unwrap();
    }
    let before = store.last_entry(&case.id).unwrap().unwrap();
    assert_eq!(
        large
            .verify_parquet_rebuild(&case.id, &sources, &CancellationToken::new())
            .unwrap(),
        2
    );
    let after = store.last_entry(&case.id).unwrap().unwrap();
    assert_eq!((after.seq, after.hash), (before.seq, before.hash));
    engine.verify(&case.id).unwrap();
    assert_eq!(
        fs::read_dir(store.parquet.case_dir(&case.id).unwrap().join("spool"))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn native_key_case_rebuilds_compacted_parquet_and_verifies_a_v12_export() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, catalog) = fixture(root.path());
    let case = create_native_key_case(&store, &engine);
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    let cancel = CancellationToken::new();
    for (name, action) in [("a.json", "ListExample"), ("b.json", "ReadExample")] {
        fs::write(
            root.path().join(name),
            serde_json::json!({
                "eventTime": "2026-01-15T00:01:00Z",
                "eventName": action,
                "eventSource": "example.amazonaws.com"
            })
            .to_string(),
        )
        .unwrap();
        large
            .ingest_local_batch(&case.id, root.path(), &[name.into()], false, &cancel)
            .unwrap();
    }
    large
        .compact_case_with_threshold(&case.id, 2, &cancel)
        .unwrap();
    let report = large
        .verify_sources(
            &case.id,
            root.path(),
            irmind_app::SourceCheckMode::Full,
            &cancel,
        )
        .unwrap();
    assert_eq!(report.checked, 2);
    assert!(report.missing_or_changed.is_empty());
    assert_eq!(
        report.native_index,
        Some(irmind_app::NativeIndexCheck::Recalculated)
    );
    verify_with_unavailable_decoder(root.path(), &case, &engine, &parser, &cancel);
    engine.seal(&case.id).unwrap();
    let archive = root.path().join("native-key-case.irmind");
    let key =
        irmind_app::export_case(&engine, store.as_ref(), &case.id, &archive, &cancel).unwrap();
    let verified = LocalExportVerifier
        .verify_export_details(&archive, Some(&key))
        .unwrap();
    assert_eq!(
        verified.format_version,
        irmind_app::case_format::EXPORT_VERSION
    );
}

fn verify_with_unavailable_decoder(
    root: &std::path::Path,
    case: &Case,
    engine: &Engine<'_>,
    parser: &dyn irmind_app::StreamingEventParser,
    cancel: &CancellationToken,
) {
    let foreign = LocalStore::open_mapped(root, Arc::new(MappingCatalog::default())).unwrap();
    let verification = LargeCaseUseCases {
        engine,
        store: &foreign,
        parser,
    };
    let check = || {
        verification
            .verify_sources(&case.id, root, irmind_app::SourceCheckMode::Full, cancel)
            .unwrap()
    };
    assert_eq!(
        check().native_index,
        Some(irmind_app::NativeIndexCheck::SignedHashOnly)
    );
    let path = root.join("a.json");
    let original = fs::read(&path).unwrap();
    fs::write(&path, b"changed").unwrap();
    let changed = check();
    assert_eq!(changed.missing_or_changed.len(), 1);
    assert_eq!(changed.native_index, None);
    fs::write(path, original).unwrap();
}

pub(super) fn create_native_key_case(store: &LocalStore, engine: &Engine<'_>) -> Case {
    case_with_format(
        store,
        engine,
        irmind_app::case_format::NATIVE_KEY_CASE_VERSION,
    )
}

pub(super) fn case_with_format(store: &LocalStore, engine: &Engine<'_>, version: u32) -> Case {
    let reference = engine
        .create_case("Physical layout fixture", "local only")
        .unwrap();
    let mut entry = store.entries(&reference.id).unwrap().remove(0);
    let mut fields: serde_json::Value = serde_json::from_str(&entry.payload).unwrap();
    fields["version"] = serde_json::json!(version);
    let id = CaseId::parse("81c8ddf1-5b74-4b3b-ad68-1199bb6aeba6").unwrap();
    let case = Case { id, ..reference };
    entry.case_id = case.id.as_str().into();
    entry.payload = fields.to_string();
    entry.hash = sha256(&entry.canonical());
    let signer = LocalSigner {
        key: SigningKey::from_bytes(&[88; 32]),
        actor: Actor::Analyst,
    };
    entry.sig = signer.sign(&entry.hash).unwrap();
    store
        .transact(&entry, irmind_app::CaseMutation::Create(case.clone()))
        .unwrap();
    case
}

#[test]
fn native_key_replay_rejects_resigned_changes_to_keys_and_protection() {
    use irmind_app::LargeCaseStore;
    use irmind_domain::{ArtifactSchemaV2, EvidenceHash};
    let root = tempfile::tempdir().unwrap();
    let (store, engine, catalog) = fixture(root.path());
    let case = create_native_key_case(&store, &engine);
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    let cancel = CancellationToken::new();
    fs::write(root.path().join("source.json"), br#"{"eventTime":"2026-01-03T02:00:00Z","eventSource":"example.amazonaws.com","eventName":"ListExample"}"#).unwrap();
    large
        .ingest_local_batch(
            &case.id,
            root.path(),
            &["source.json".into()],
            false,
            &cancel,
        )
        .unwrap();
    let originals = store.entries(&case.id).unwrap();
    let inventory = irmind_app::artifact_catalog(&originals).unwrap();
    let ParquetArtifact::V3(events) = inventory
        .active
        .iter()
        .find(|artifact| {
            artifact.precise_metadata().unwrap().schema == ArtifactSchemaV2::CommonEvents
        })
        .unwrap();
    let path = store
        .parquet
        .case_dir(&case.id)
        .unwrap()
        .join(&events.core().path);
    let clean = fs::read(&path).unwrap();
    for substitute in [17, u64::MAX] {
        let dirty = replace_event_key(&clean, substitute);
        fs::write(&path, &dirty).unwrap();
        let mut core = events.core().clone();
        core.sha256 = EvidenceHash::from_bytes(sha256(&dirty));
        core.size = dirty.len() as u64;
        let replacement =
            irmind_domain::ParquetArtifactV3::try_new(core, events.pipeline().clone()).unwrap();
        let revised = resign_native_artifact(&originals, events, &replacement);
        assert_eq!(
            irmind_app::artifact_catalog(&revised).unwrap().active.len(),
            inventory.active.len()
        );
        store
            .verify_artifact(&case.id, &ParquetArtifact::V3(replacement), &cancel)
            .unwrap();
        assert!(
            store
                .parquet
                .rebuild_mapped_history(
                    &case.id,
                    root.path(),
                    &revised,
                    engine.guard.as_ref(),
                    &cancel
                )
                .is_err()
        );
    }
}

fn replace_event_key(clean: &[u8], substitute: u64) -> Vec<u8> {
    use arrow_array::{RecordBatch, UInt64Array};
    use parquet::arrow::{ArrowWriter, arrow_reader::ParquetRecordBatchReaderBuilder};
    use std::io::{Seek, Write};
    let mut intermediate = tempfile::tempfile().unwrap();
    intermediate.write_all(clean).unwrap();
    intermediate.rewind().unwrap();
    let builder = ParquetRecordBatchReaderBuilder::try_new(intermediate).unwrap();
    let schema = builder.schema().clone();
    let index = schema.index_of("native_action").unwrap();
    assert!(schema.metadata().contains_key("irmind.native.guard"));
    let mut bytes = Vec::new();
    let mut writer = ArrowWriter::try_new(&mut bytes, schema.clone(), None).unwrap();
    for batch in builder.build().unwrap() {
        let batch = batch.unwrap();
        let mut columns = batch.columns().to_vec();
        columns[index] = Arc::new(UInt64Array::from(vec![substitute; batch.num_rows()]));
        writer
            .write(&RecordBatch::try_new(schema.clone(), columns).unwrap())
            .unwrap();
    }
    writer.close().unwrap();
    bytes
}

fn resign_native_artifact(
    originals: &[SignedEntry],
    events: &irmind_domain::ParquetArtifactV3,
    replacement: &irmind_domain::ParquetArtifactV3,
) -> Vec<SignedEntry> {
    use irmind_domain::{MappingProfileRecordV1, MappingRunV1, ParquetArtifactV3};
    let updated = originals
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::ParquetArtifactV3)
        .map(|entry| {
            let artifact = ParquetArtifactV3::decode(&entry.payload).unwrap();
            if artifact == *events {
                replacement.clone()
            } else {
                artifact
            }
        })
        .collect::<Vec<_>>();
    let profile = originals
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::MappingProfileV1)
        .find_map(
            |entry| match MappingProfileRecordV1::decode(&entry.payload).unwrap() {
                MappingProfileRecordV1::Profile(profile) => Some(profile),
                MappingProfileRecordV1::Snapshot(_) => None,
            },
        )
        .unwrap();
    let signer = LocalSigner {
        key: SigningKey::from_bytes(&[88; 32]),
        actor: Actor::Analyst,
    };
    let verify = LocalVerifier::from_signer(&signer);
    let mut previous = [0; 32];
    originals
        .iter()
        .cloned()
        .map(|mut entry| {
            if entry.kind == AuditEventKind::ParquetArtifactV3
                && ParquetArtifactV3::decode(&entry.payload).unwrap() == *events
            {
                entry.payload = replacement.encode().unwrap();
            } else if entry.kind == AuditEventKind::MappingRunV1 {
                let run = MappingRunV1::decode(&entry.payload).unwrap();
                entry.payload = MappingRunV1::between(&profile, run.routes().to_vec(), &updated)
                    .unwrap()
                    .encode()
                    .unwrap();
            }
            entry.prev = previous;
            entry.hash = sha256(&entry.canonical());
            entry.sig = signer.sign(&entry.hash).unwrap();
            verify
                .verify(&entry.public_key, &entry.hash, &entry.sig)
                .unwrap();
            previous = entry.hash;
            entry
        })
        .collect()
}

#[cfg(feature = "capture-totals")]
mod packet_totals;
