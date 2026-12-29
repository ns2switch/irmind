#![allow(clippy::unwrap_used)]
use super::*;
use irmind_app::mapped_ingest::CommittedArtifacts;

#[test]
fn cloudtrail_capture_preserves_group_headroom_and_exact_physical_length() {
    let root = tempfile::tempdir().unwrap();
    let store = crate::parquet_store::fixtures::store(root.path());
    let name = "cloudtrail.gz";
    let gz = include_bytes!("../../../../../testkit/fixtures/common/cloudtrail-delivery.json.gz");
    std::fs::write(root.path().join(name), gz).unwrap();
    let case = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let request = MappedIngestRequest {
        case_id: &case,
        source_root: root.path(),
        relative_paths: &[name.into()],
        copy_original: true,
        parser: &irmind_mod_parser_json::JsonParser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    let required = 5 * 64 * 1024 * 1024;
    let cancel = CancellationToken::new();
    assert!(matches!(
        store.preflight_direct_group_with_space(&request, 1, &cancel, || Ok(required - 1)),
        Err(AppError::Fixed(irmind_app::FixedAppError::StorageCaseStagingCapacity { required: reported, available }))
            if reported == required && available == required - 1
    ));
    assert_eq!(
        std::fs::read_dir(store.spool_dir(&case).unwrap())
            .unwrap()
            .count(),
        0
    );
    let reservations = store
        .preflight_direct_group_with_space(&request, 1, &cancel, || Ok(required))
        .unwrap();
    let capture = reservations[name].captured().unwrap().reopen().unwrap();
    assert_eq!(capture.metadata().unwrap().len(), gz.len() as u64);
    assert_eq!(
        reservations[name].decoded_byte_ceiling,
        Some(irmind_app::source_mapping::NormalizedSourceBudget::MAX_DECODED_BYTES)
    );
}

#[test]
fn cloudtrail_gzip_admission_cannot_be_reused_after_file_replacement() {
    let root = tempfile::tempdir().unwrap();
    let store = crate::parquet_store::fixtures::store(root.path());
    let name = "cloudtrail.gz";
    let path = root.path().join(name);
    let gz = include_bytes!("../../../../../testkit/fixtures/common/cloudtrail-delivery.json.gz");
    std::fs::write(&path, gz).unwrap();
    let case = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let request = MappedIngestRequest {
        case_id: &case,
        source_root: root.path(),
        relative_paths: &[name.into()],
        copy_original: false,
        parser: &irmind_mod_parser_json::JsonParser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    let cancel = CancellationToken::new();
    let reservations = store
        .preflight_direct_group_with_space(&request, 1, &cancel, || Ok(u64::MAX))
        .unwrap();
    let prior = std::fs::metadata(&path).unwrap().modified().unwrap();
    std::fs::rename(&path, root.path().join("before.gz")).unwrap();
    std::fs::write(&path, gz).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(prior))
        .unwrap();
    let mut inputs = store
        .staging_inputs_reserved(
            &case,
            root.path(),
            request.relative_paths,
            Some(&reservations),
            &cancel,
        )
        .unwrap();
    assert!(matches!(
        inputs[0].initial_hash(&cancel, None),
        Err(AppError::SourceFailure(_))
    ));
    drop(inputs);
    drop(reservations);
    assert_eq!(
        std::fs::read_dir(store.spool_dir(&case).unwrap())
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn azure_sort_space_is_checked_before_creating_normalized_files() {
    use irmind_app::{FixedAppError, source_mapping::MappingCatalog};
    use irmind_mod_parser_azure_flow::AzureFlowSourceDecoder;
    use std::{fs, sync::Arc};

    let root = tempfile::tempdir().unwrap();
    let blob =
        include_bytes!("../../../../../testkit/fixtures/parser-azure-flow/source/vnet.ndjson");
    let name = "flows.ndjson";
    fs::write(root.path().join(name), blob).unwrap();
    let catalog =
        Arc::new(MappingCatalog::freeze(vec![Arc::new(AzureFlowSourceDecoder)], vec![]).unwrap());
    let parser = catalog
        .decoder_selection("parser-azure-flow", "azure-flow-source-v1")
        .unwrap();
    let store = ParquetStore::open_mapped(&root.path().join("case-data"), catalog).unwrap();
    let case = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let paths = [name.into()];
    let request = MappedIngestRequest {
        case_id: &case,
        source_root: root.path(),
        relative_paths: &paths,
        copy_original: true,
        parser: &parser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    let cancel = CancellationToken::new();
    let raw = blob.len() as u64;
    let normalized = super::super::staging::standard_allowance(raw).unwrap();
    let required = 3 * normalized + 16 * raw + raw + 5 * 64 * 1024 * 1024;
    let spool = store.spool_dir(&case).unwrap();
    assert!(matches!(
        store.preflight_direct_group_with_space(&request, 4, &cancel, || Ok(required - 1)),
        Err(AppError::Fixed(FixedAppError::StorageCaseStagingCapacity {
            required: reported, available
        })) if reported == required && available == required - 1
    ));
    assert_eq!(fs::read_dir(spool).unwrap().count(), 0);
    assert!(
        store
            .preflight_direct_group_with_space(&request, 4, &cancel, || Ok(required))
            .is_ok()
    );

    let paths = [
        "a.ndjson".into(),
        "b.ndjson".into(),
        "c.ndjson".into(),
        name.into(),
    ];
    for path in &paths[..3] {
        fs::write(root.path().join(path), blob).unwrap();
    }
    let group = MappedIngestRequest {
        relative_paths: &paths,
        ..request
    };
    let required = 8 * normalized + 4 * (16 * raw + raw) + 5 * 64 * 1024 * 1024;
    assert!(matches!(
        store.preflight_direct_group_with_space(&group, 4, &cancel, || Ok(required - 1)),
        Err(AppError::Fixed(FixedAppError::StorageCaseStagingCapacity {
            required: reported, available
        })) if reported == required && available == required - 1
    ));
    assert!(
        store
            .preflight_direct_group_with_space(&group, 4, &cancel, || Ok(required))
            .is_ok()
    );
}

#[test]
fn metadata_planning_bounds_raw_bytes_but_accepts_one_large_source() {
    let root = tempfile::tempdir().unwrap();
    for (name, size) in [
        ("a.json", RAW_GROUP_TARGET / 2),
        ("b.json", RAW_GROUP_TARGET / 2),
        ("c.json", 1),
    ] {
        std::fs::File::create(root.path().join(name))
            .unwrap()
            .set_len(size)
            .unwrap();
    }
    let paths = ["a.json".into(), "b.json".into(), "c.json".into()];
    let case = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let request = MappedIngestRequest {
        case_id: &case,
        source_root: root.path(),
        relative_paths: &paths,
        copy_original: false,
        parser: &irmind_mod_parser_json::JsonParser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    assert_eq!(
        ParquetStore::direct_group_paths(&request, &CancellationToken::new()).unwrap(),
        paths[..2]
    );
    std::fs::File::options()
        .write(true)
        .open(root.path().join("a.json"))
        .unwrap()
        .set_len(RAW_GROUP_TARGET + 1)
        .unwrap();
    assert_eq!(
        ParquetStore::direct_group_paths(&request, &CancellationToken::new()).unwrap(),
        paths[..1]
    );
    let token = CancellationToken::new();
    token.cancel();
    assert!(matches!(
        ParquetStore::direct_group_paths(&request, &token),
        Err(AppError::Cancelled)
    ));
}

#[test]
fn mixed_order_group_only_creates_row_spools_for_disordered_sources() {
    use irmind_app::source_mapping::MappingCatalog;
    use irmind_mod_mapping_json_compat::JsonCompatibilityMapping;
    use irmind_mod_parser_json::JsonSourceDecoder;
    use std::sync::Arc;

    let root = tempfile::tempdir().unwrap();
    let paths: Vec<_> = (0..4)
        .map(|index| {
            let name = format!("source-{index}.ndjson");
            let time = if index % 2 == 0 {
                ["00", "01"]
            } else {
                ["01", "00"]
            };
            let rows = time.map(|second| {
                format!(
                    r#"{{"eventTime":"2026-11-01T00:00:{second}Z","eventName":"Synthetic{index}"}}"#
                )
            });
            std::fs::write(root.path().join(&name), rows.join("\n")).unwrap();
            name
        })
        .collect();
    let catalog = Arc::new(
        MappingCatalog::freeze(
            vec![Arc::new(JsonSourceDecoder)],
            vec![Arc::new(JsonCompatibilityMapping::new().unwrap())],
        )
        .unwrap(),
    );
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let mut store = ParquetStore::open_mapped(root.path(), catalog).unwrap();
    let profile = Arc::new(crate::parquet_store::ParquetProfile::default());
    store.attach_profile(profile.clone());
    let id = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let request = MappedIngestRequest {
        case_id: &id,
        source_root: root.path(),
        relative_paths: &paths,
        copy_original: false,
        parser: &parser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    let prepared = store
        .prepare_direct(&request, &CancellationToken::new())
        .unwrap()
        .unwrap();
    assert_eq!(prepared.metadata().sources.len(), 4);
    assert_eq!(profile.staged_sources(), 2);
    drop(prepared);
    let spool = store.case_dir(&id).unwrap().join("spool");
    assert_eq!(std::fs::read_dir(spool).unwrap().count(), 0);
}

#[test]
fn json_crc_admission_hash_is_rechecked_when_decoding() {
    check_capture_replacement(|_| 4);
}

#[test]
fn json_capture_digest_mismatch_takes_precedence_over_a_corrupt_crc() {
    check_capture_replacement(|size| size - 8);
}

fn check_capture_replacement(mutation: impl FnOnce(usize) -> usize) {
    use irmind_app::{SourceFailureReason, source_mapping::MappingCatalog};
    use irmind_mod_parser_json::JsonSourceDecoder;
    use std::{fs, sync::Arc};

    let root = tempfile::tempdir().unwrap();
    let case = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111112").unwrap();
    let cancel = CancellationToken::new();
    let name = "source.json.gz";
    let paths = [name.into()];
    let mut gzip =
        include_bytes!("../../../../../testkit/fixtures/common/cloudtrail-delivery.json.gz")
            .to_vec();
    let source = root.path().join(name);
    fs::write(&source, &gzip).unwrap();
    let catalog = Arc::new(
        MappingCatalog::freeze(
            vec![Arc::new(JsonSourceDecoder)],
            vec![Arc::new(
                irmind_mod_mapping_cloudtrail::CloudTrailMapping::new().unwrap(),
            )],
        )
        .unwrap(),
    );
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let store = ParquetStore::open_mapped(&root.path().join("case-data"), catalog.clone()).unwrap();
    let request = MappedIngestRequest {
        case_id: &case,
        source_root: root.path(),
        relative_paths: &paths,
        copy_original: false,
        parser: &parser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    let reservations = store
        .preflight_direct_group(&request, 4, &cancel, None)
        .unwrap();
    let mut inputs = store
        .direct_inputs(&request, &paths, 4, &reservations, &cancel)
        .unwrap();
    assert_eq!(
        inputs[0].initial_hash(&cancel, None).unwrap().1,
        irmind_app::sha256(&gzip)
    );
    assert_eq!(inputs[0].source_sample().unwrap().as_ref(), gzip.as_slice());

    // A gzip timestamp can change with no CRC change. A trailer mutation
    // additionally makes the decoder fail. Both change the acquired bytes.
    let position = mutation(gzip.len());
    gzip[position] ^= 1;
    let snapshot = reservations[name].captured().unwrap().path();
    fs::write(snapshot, gzip).unwrap();
    let identity = request.parser.identity_for_source(name).unwrap();
    let routes = crate::parquet_store::mapped::projection_routes_for_direct(&catalog)
        .unwrap()
        .into_iter()
        .map(|(mapping, route)| (route, mapping))
        .collect();
    let mut writer = DirectWriting::new(group_identity(&request, identity), identity, routes, None);
    let mut allocator = super::super::Allocator::from_signed(&[], request.limits).unwrap();
    let failure = store
        .stream_direct_chunk(&request, inputs, &mut writer, &mut allocator, &cancel)
        .err()
        .unwrap();
    assert!(
        matches!(failure, AppError::SourceFailure(rejected) if rejected.source() == name && rejected.reason() == SourceFailureReason::Hash)
    );
    drop(writer);
    drop(reservations);
    assert_eq!(
        fs::read_dir(store.spool_dir(&case).unwrap())
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn fdr_direct_group_aborts_when_the_gzip_grows_after_admission() {
    use irmind_app::{SourceFailureReason, source_mapping::MappingCatalog};
    use irmind_mod_parser_fdr::FdrSourceDecoder;
    use std::{fs, io::Write as _, sync::Arc};

    let root = tempfile::tempdir().unwrap();
    let case = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let cancel = CancellationToken::new();
    let name = "source.gz";
    let paths = [name.into()];
    let source = root.path().join(name);
    let gzip = include_bytes!("../../../../../../fuzz/seeds/parser_fdr/synthetic.ndjson.gz");
    fs::write(&source, gzip).unwrap();
    let catalog =
        Arc::new(MappingCatalog::freeze(vec![Arc::new(FdrSourceDecoder)], vec![]).unwrap());
    let parser = catalog
        .decoder_selection("parser-fdr", "fdr-source-v1")
        .unwrap();
    let store = ParquetStore::open_mapped(&root.path().join("case-data"), catalog.clone()).unwrap();
    let request = MappedIngestRequest {
        case_id: &case,
        source_root: root.path(),
        relative_paths: &paths,
        copy_original: false,
        parser: &parser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    let reservations = store
        .preflight_direct_group(&request, 4, &cancel, None)
        .unwrap();

    // Expand the valid original after preflight and before hashing/normalizing.
    let mut mutated = fs::OpenOptions::new().append(true).open(&source).unwrap();
    mutated.write_all(gzip).unwrap();
    drop(mutated);

    let inputs = store
        .direct_inputs(&request, &paths, 4, &reservations, &cancel)
        .unwrap();
    let identity = request.parser.identity_for_source(name).unwrap();
    let routes = crate::parquet_store::mapped::projection_routes_for_direct(&catalog)
        .unwrap()
        .into_iter()
        .map(|(mapping, route)| (route, mapping))
        .collect();
    let mut writer = DirectWriting::new(group_identity(&request, identity), identity, routes, None);
    let mut allocator = super::super::Allocator::from_signed(&[], request.limits).unwrap();
    let failure = store
        .stream_direct_chunk(&request, inputs, &mut writer, &mut allocator, &cancel)
        .err()
        .unwrap();
    assert!(
        matches!(&failure, AppError::SourceFailure(rejected)
            if rejected.source() == name && rejected.reason() == SourceFailureReason::Limit),
        "{failure:?}"
    );
    drop(writer);
    assert_eq!(
        fs::read_dir(store.spool_dir(&case).unwrap())
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn cloudtrail_gzip_replacement_after_preparation_does_not_publish() {
    let root = tempfile::tempdir().unwrap();
    let store = crate::parquet_store::fixtures::store(root.path());
    let name = "cloudtrail.gz";
    let path = root.path().join(name);
    let stamp =
        include_bytes!("../../../../../testkit/fixtures/common/cloudtrail-delivery.json.gz");
    std::fs::write(&path, stamp).unwrap();
    let case = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let request = MappedIngestRequest {
        case_id: &case,
        source_root: root.path(),
        relative_paths: &[name.into()],
        copy_original: false,
        parser: &irmind_mod_parser_json::JsonParser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    let cancel = CancellationToken::new();
    let mut prepared = store.prepare_direct(&request, &cancel).unwrap().unwrap();
    let artifacts = prepared
        .metadata()
        .projections
        .iter()
        .map(|projection| {
            store
                .case_dir(&case)
                .unwrap()
                .join(&projection.physical().path)
        })
        .collect::<Vec<_>>();
    assert!(!artifacts.is_empty());
    let prior = std::fs::metadata(&path).unwrap().modified().unwrap();
    std::fs::rename(&path, root.path().join("before.gz")).unwrap();
    std::fs::write(&path, stamp).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(prior))
        .unwrap();
    assert!(matches!(
        prepared.publish(&cancel),
        Err(AppError::SourceFailure(source))
            if source.reason() == irmind_app::SourceFailureReason::Hash
    ));
    drop(prepared);
    assert!(artifacts.iter().all(|artifact| !artifact.exists()));
}

#[test]
fn cloudtrail_gzip_late_crc_failure_leaves_the_group_unpublished() {
    let root = tempfile::tempdir().unwrap();
    let store = crate::parquet_store::fixtures::store(root.path());
    let name = "cloudtrail.gz";
    let mut compressed =
        include_bytes!("../../../../../testkit/fixtures/common/cloudtrail-delivery.json.gz")
            .to_vec();
    let trailer_crc = compressed.len() - 8;
    compressed[trailer_crc] ^= 1;
    std::fs::write(root.path().join(name), compressed).unwrap();
    let case = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let request = MappedIngestRequest {
        case_id: &case,
        source_root: root.path(),
        relative_paths: &[name.into()],
        copy_original: true,
        parser: &irmind_mod_parser_json::JsonParser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    assert!(matches!(
        store.prepare_direct(&request, &CancellationToken::new()),
        Err(AppError::SourceFailure(source))
            if source.reason() == irmind_app::SourceFailureReason::Format
    ));
    assert_eq!(
        std::fs::read_dir(store.spool_dir(&case).unwrap())
            .unwrap()
            .count(),
        0
    );
    let case_dir = store.case_dir(&case).unwrap();
    assert!(!case_dir.join("originals").exists());
    let spool = store.spool_dir(&case).unwrap();
    assert!(
        std::fs::read_dir(case_dir)
            .unwrap()
            .all(|entry| entry.unwrap().path() == spool)
    );
}

#[test]
fn cloudtrail_gzip_uses_the_captured_digest_for_uncopied_sources() {
    use irmind_app::source_mapping::MappingCatalog;
    use irmind_mod_mapping_cloudtrail::CloudTrailMapping;
    use irmind_mod_parser_json::JsonSourceDecoder;
    use std::{sync::Arc, time::Duration};

    let root = tempfile::tempdir().unwrap();
    let name = "delivery.json.gz";
    let paths = [name.into()];
    // Gzip of a synthetic CloudTrail ConsoleLogin with an eventVersion.
    let original = [
        31, 139, 8, 0, 0, 0, 0, 0, 2, 3, 85, 142, 77, 11, 194, 48, 16, 68, 255, 203, 158, 109, 72,
        226, 199, 33, 87, 241, 38, 61, 216, 226, 65, 241, 16, 226, 82, 2, 205, 174, 100, 173, 130,
        165, 255, 221, 168, 244, 224, 117, 222, 155, 97, 70, 56, 96, 224, 124, 21, 112, 231, 17,
        240, 129, 116, 63, 98, 150, 200, 4, 14, 140, 50, 6, 22, 191, 180, 141, 9, 75, 100, 181,
        221, 84, 218, 84, 218, 182, 122, 233, 244, 202, 233, 245, 105, 86, 106, 255, 85, 182, 76,
        194, 61, 238, 185, 139, 52, 163, 134, 135, 28, 62, 80, 98, 71, 145, 148, 79, 254, 197, 228,
        159, 162, 2, 167, 34, 101, 148, 91, 169, 225, 174, 199, 84, 244, 242, 102, 252, 223, 113,
        208, 12, 33, 160, 8, 76, 211, 101, 122, 3, 213, 236, 94, 45, 182, 0, 0, 0,
    ];
    std::fs::write(root.path().join(name), original).unwrap();
    let catalog = Arc::new(
        MappingCatalog::freeze(
            vec![Arc::new(JsonSourceDecoder)],
            vec![Arc::new(CloudTrailMapping::new().unwrap())],
        )
        .unwrap(),
    );
    let parser = catalog
        .decoder_selection("parser-json", "json-source-v1")
        .unwrap();
    let mut store = ParquetStore::open_mapped(&root.path().join("case-data"), catalog).unwrap();
    let profile = Arc::new(crate::parquet_store::ParquetProfile::default());
    store.attach_profile(Arc::clone(&profile));
    let case = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let request = MappedIngestRequest {
        case_id: &case,
        source_root: root.path(),
        relative_paths: &paths,
        copy_original: false,
        parser: &parser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    let cancel = CancellationToken::new();
    let mut group = store.prepare_direct(&request, &cancel).unwrap().unwrap();
    let acquired = &group.metadata().sources[0];
    assert_eq!(
        acquired.manifest.sha256,
        irmind_domain::EvidenceHash::from_bytes(irmind_app::sha256(&original))
    );
    assert_eq!(
        profile.partition_snapshot()[crate::parquet_store::PartitionPhase::SourceVerify as usize],
        Duration::ZERO
    );
    group.publish(&cancel).unwrap();
    drop(group);

    let copying = MappedIngestRequest {
        copy_original: true,
        ..request
    };
    let mut group = store.prepare_direct(&copying, &cancel).unwrap().unwrap();
    assert_eq!(
        profile.partition_snapshot()[crate::parquet_store::PartitionPhase::SourceVerify as usize],
        Duration::ZERO
    );
    let output = assert_preserved_capture(&store, &case, &mut *group, &cancel, &original);
    drop(group);
    assert!(output.exists());
}

fn assert_preserved_capture(
    store: &ParquetStore,
    case: &irmind_domain::CaseId,
    group: &mut dyn PreparedMappedIngest,
    cancel: &CancellationToken,
    original: &[u8],
) -> std::path::PathBuf {
    let copied = &group.metadata().sources[0].manifest;
    assert!(copied.copied);
    let output = store
        .case_dir(case)
        .unwrap()
        .join("originals")
        .join(copied.sha256.as_str());
    let capture = std::fs::read_dir(store.spool_dir(case).unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("irmind-object-cloudtrail-")
        })
        .unwrap();
    let identity = std::fs::File::open(&capture).unwrap();
    group.publish(cancel).unwrap();
    assert_eq!(std::fs::read(&output).unwrap(), original);
    assert!(!capture.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(
            identity.metadata().unwrap().ino(),
            std::fs::metadata(&output).unwrap().ino()
        );
    }
    drop(identity);
    group.retain_committed();
    output
}

#[cfg(feature = "sigma")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "Compare both signed inventories and every physical file under an exhausted account cap"
)]
fn parallel_cloudtrail_reassigns_overflow_and_keeps_canonical_artifacts() {
    use flate2::{Compression, write::GzEncoder};
    use irmind_app::{MappedIngestRequest, PartitionLimits, mapped_ingest::MAPPED_GROUP_SOURCES};
    use irmind_domain::{ParserSelectionMode, SourceManifestV2};
    use std::{io::Write as _, num::NonZeroU16};

    let root = tempfile::tempdir().unwrap();
    let store = crate::parquet_store::fixtures::store(&root.path().join("store"));
    let parser = crate::parquet_store::fixtures::parser();
    let paths = (0..=MAPPED_GROUP_SOURCES)
        .map(|index| {
            let account = if index < MAPPED_GROUP_SOURCES {
                "111122223333"
            } else {
                "444455556666"
            };
            let name = format!("{index:04}.json.gz");
            let payload = serde_json::json!({"Records": [{
                "eventTime": "2026-01-01T00:00:00Z",
                "eventSource": "s3.amazonaws.com",
                "eventName": "GetObject",
                "eventID": format!("00000000-0000-4000-8000-{index:012}"),
                "recipientAccountId": account,
                "awsRegion": "us-east-1",
                "sourceIPAddress": "192.0.2.1",
                "userIdentity": {"accountId": account}
            }]});
            let mut gzip = GzEncoder::new(
                std::fs::File::create(root.path().join(&name)).unwrap(),
                Compression::fast(),
            );
            gzip.write_all(payload.to_string().as_bytes()).unwrap();
            gzip.finish().unwrap();
            name
        })
        .collect::<Vec<_>>();
    let cancel = CancellationToken::new();
    let serial = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let parallel = irmind_domain::CaseId::parse("22222222-2222-2222-2222-222222222222").unwrap();
    let request = MappedIngestRequest {
        case_id: &serial,
        source_root: root.path(),
        relative_paths: &paths,
        copy_original: false,
        parser: &parser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: PartitionLimits {
            account: 1,
            ..PartitionLimits::default()
        },
    };

    let bind = |prepared: &dyn PreparedMappedIngest| {
        let manifests = prepared
            .metadata()
            .sources
            .iter()
            .map(|source| SourceManifestV2 {
                source: source.manifest.clone(),
                parser_id: "parser-json".into(),
                parser_version: "json-source-v1".into(),
                confidence: 0,
                selection: ParserSelectionMode::Analyst,
                timestamp_context: None,
                cluster_context: None,
                rejected_records: source.report.rejected,
                rejected_sample: source.report.samples.clone(),
            })
            .collect::<Vec<_>>();
        prepared
            .metadata()
            .bind(&manifests)
            .unwrap()
            .artifacts
            .into_iter()
            .map(irmind_domain::ParquetArtifact::V3)
            .collect::<Vec<_>>()
    };
    store.workers.set_limit(NonZeroU16::new(1));
    let mut previous = Vec::new();
    for group in paths.chunks(MAPPED_GROUP_SOURCES) {
        let mut prepared = store
            .prepare_direct(
                &MappedIngestRequest {
                    relative_paths: group,
                    committed_artifacts: CommittedArtifacts::Slice(&previous),
                    ..request
                },
                &cancel,
            )
            .unwrap()
            .unwrap();
        previous.extend(bind(prepared.as_ref()));
        prepared.publish(&cancel).unwrap();
        prepared.retain_committed();
    }

    store.workers.set_limit(NonZeroU16::new(2));
    if store.workers.window_count() < 2 {
        return;
    }
    let prepared = store
        .prepare_direct_window(
            &MappedIngestRequest {
                case_id: &parallel,
                ..request
            },
            &cancel,
        )
        .unwrap();
    assert_eq!(prepared.len(), 2);
    let mut actual = Vec::new();
    for group in prepared {
        let mut group = group.unwrap();
        actual.extend(bind(group.as_ref()));
        group.publish(&cancel).unwrap();
        group.retain_committed();
    }
    assert_eq!(actual, previous);
    assert!(matches!(
        actual
            .last()
            .unwrap()
            .precise_metadata()
            .unwrap()
            .partition
            .scopes[0]
            .value,
        irmind_domain::ScopePartitionValue::Overflow(
            irmind_domain::PartitionOverflowReason::Cardinality
        )
    ));
    for manifest in actual {
        let relative = manifest.path();
        assert_eq!(
            std::fs::read(store.case_dir(&serial).unwrap().join(relative)).unwrap(),
            std::fs::read(store.case_dir(&parallel).unwrap().join(relative)).unwrap()
        );
    }
}

#[test]
fn capture_preflight_counts_the_capture_rows_and_pending_parquet() {
    let compressed = 1024;
    assert_eq!(
        super::estimate_capture_bytes(compressed).ok(),
        Some(compressed + 2 * compressed * 16),
    );
    assert!(super::estimate_capture_bytes(u64::MAX).is_err());
}

#[test]
fn too_little_space_refuses_a_gzip_group_before_capture_and_allows_retry() {
    let root = tempfile::tempdir().unwrap();
    let store = crate::parquet_store::fixtures::store(root.path());
    let name = "cloudtrail.json.gz";
    let bytes =
        include_bytes!("../../../../../testkit/fixtures/common/cloudtrail-delivery.json.gz");
    std::fs::write(root.path().join(name), bytes).unwrap();
    let case = irmind_domain::CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
    let request = MappedIngestRequest {
        case_id: &case,
        source_root: root.path(),
        relative_paths: &[name.into()],
        copy_original: false,
        parser: &irmind_mod_parser_json::JsonParser,
        cloudtrail_guard: None,
        native_guard: None,
        committed_artifacts: CommittedArtifacts::Slice(&[]),
        limits: irmind_app::PartitionLimits::default(),
    };
    let cancel = CancellationToken::new();
    let required = 64 * 1024 * 1024 + super::estimate_capture_bytes(bytes.len() as u64).unwrap();
    for available in [required - 1, required] {
        let result = ParquetStore::check_capture_preflight_with_space(
            &request,
            request.relative_paths.iter(),
            &cancel,
            || Ok(available),
        );
        if available < required {
            assert!(matches!(
                result,
                Err(AppError::Fixed(irmind_app::FixedAppError::StorageCaseStagingCapacity {
                    required: reported,
                    available: checked,
                })) if reported == required && checked == available
            ));
        } else {
            result.unwrap();
        }
        assert_eq!(
            std::fs::read_dir(store.spool_dir(&case).unwrap())
                .unwrap()
                .count(),
            0
        );
    }
    assert_eq!(std::fs::read(root.path().join(name)).unwrap(), bytes);
}
