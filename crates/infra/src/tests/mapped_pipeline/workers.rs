use super::*;
use irmind_testkit::FixedClock;
use std::num::NonZeroU16;

#[test]
fn worker_caps_preserve_parquet_and_the_complete_signed_chain() {
    let root = tempfile::tempdir().unwrap();
    let inputs = root.path().join("sources");
    fs::create_dir(&inputs).unwrap();
    let paths = write_sources(&inputs);
    compare_worker_counts(root.path(), &inputs, &paths, paths.len());
}

#[test]
fn cloudtrail_capture_workers_preserve_signed_bytes_with_mixed_row_order() {
    let root = tempfile::tempdir().unwrap();
    let inputs = root.path().join("sources");
    fs::create_dir(&inputs).unwrap();
    let ordered = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testkit/fixtures/common/cloudtrail-delivery.json.gz"
    ));
    let disordered = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testkit/fixtures/common/cloudtrail-out-of-order.json.gz"
    ));
    let paths = (0..12u8)
        .map(|index| {
            let gz = format!("source-{index:02}.json.gz");
            let mut bytes = if index % 4 == 2 {
                disordered.to_vec()
            } else {
                ordered.to_vec()
            };
            // Vary the gzip mtime so each file has a distinct source identity.
            // These fixtures have no optional header CRC.
            assert_eq!(bytes[3] & 2, 0);
            bytes[4] = index;
            fs::write(inputs.join(&gz), bytes).unwrap();
            gz
        })
        .collect::<Vec<_>>();
    compare_worker_counts(root.path(), &inputs, &paths, paths.len());
}

#[test]
fn one_ndjson_source_preserves_signed_bytes_with_parallel_record_decoding() {
    use std::io::Write as _;
    let root = tempfile::tempdir().unwrap();
    let inputs = root.path().join("sources");
    fs::create_dir(&inputs).unwrap();
    let name = "synthetic.ndjson";
    let mut out = std::io::BufWriter::new(fs::File::create(inputs.join(name)).unwrap());
    for index in 0..800 {
        if index == 223 {
            // A valid JSON frame that fails the existing timestamp contract.
            out.write_all(b"{\"eventTime\":\"invalid\"}\r\n").unwrap();
        }
        writeln!(out, r#"{{"eventTime":"2026-11-01T00:00:01.123456789Z","eventName":"Synthetic{index}","sourceIPAddress":"203.0.113.77"}}"#).unwrap();
    }
    out.flush().unwrap();
    drop(out);
    compare_worker_counts(root.path(), &inputs, &[name.into()], 1);
}

#[test]
fn mixed_order_and_rejected_sources_keep_the_same_chain_at_each_worker_cap() {
    let root = tempfile::tempdir().unwrap();
    let inputs = root.path().join("sources");
    fs::create_dir(&inputs).unwrap();
    let paths = write_sources(&inputs);
    for index in [3, 10] {
        fs::write(inputs.join(&paths[index]), b"{invalid synthetic source").unwrap();
    }
    compare_worker_counts(root.path(), &inputs, &paths, paths.len() - 2);
}

#[expect(
    clippy::too_many_lines,
    reason = "keep all byte-level comparisons against a single shared baseline"
)]
fn compare_worker_counts(root: &Path, inputs: &Path, paths: &[String], accepted: usize) {
    let seed = root.join("seed");
    let is_cloudtrail = paths.iter().all(|path| path.ends_with(".json.gz"));
    let (_, engine, catalog) = if is_cloudtrail {
        fixture_catalog(
            &seed,
            Arc::new(
                MappingCatalog::freeze(
                    vec![Arc::new(JsonSourceDecoder)],
                    vec![Arc::new(
                        irmind_mod_mapping_cloudtrail::CloudTrailMapping::new().unwrap(),
                    )],
                )
                .unwrap(),
            ),
        )
    } else {
        fixture(&seed)
    };
    let case = engine
        .create_case("Synthetic concurrency", "local only")
        .unwrap();
    drop(engine);
    let clock = Arc::new(FixedClock::new(1_793_491_200));
    let mut expected = None;
    for cap in [Some(1u16), None, Some(2), Some(4), Some(256)] {
        let run = root.join(format!(
            "workers-{}",
            cap.map_or_else(|| "default".into(), |cap| cap.to_string())
        ));
        fs::create_dir(&run).unwrap();
        fs::copy(seed.join("irmind.db"), run.join("irmind.db")).unwrap();
        let (store, engine, catalog) = fixture_with_clock(&run, catalog.clone(), clock.clone());
        store.set_parallel_worker_limit(cap.and_then(NonZeroU16::new));
        let parser = catalog
            .decoder_selection("parser-json", "json-source-v1")
            .unwrap();
        let ingest = LargeCaseUseCases {
            engine: &engine,
            store: store.as_ref(),
            parser: &parser,
        };
        let _cloudtrail = engine.cloudtrail_ingest_cleanup(&case.id);
        let cancel = CancellationToken::new();
        assert_eq!(
            ingest
                .ingest_local_batch(&case.id, inputs, paths, false, &cancel)
                .unwrap()
                .len(),
            accepted
        );
        assert_eq!(
            engine
                .finish_cloudtrail_ingest(&case.id, 0, &cancel)
                .unwrap(),
            None
        );
        engine.verify(&case.id).unwrap();
        assert_eq!(
            ingest
                .verify_parquet_rebuild(&case.id, inputs, &cancel)
                .unwrap(),
            accepted
        );
        let entries = store.entries(&case.id).unwrap();
        let hashes = entries.iter().map(|entry| entry.hash).collect::<Vec<_>>();
        let inventory = irmind_app::artifact_catalog(&entries).unwrap().active;
        assert!(!inventory.is_empty());
        assert!(
            inventory
                .iter()
                .all(|artifact| matches!(artifact, ParquetArtifact::V3(_)))
        );
        let derivative = irmind_app::cloudtrail_aggregate::current_descriptors(&entries)
            .unwrap()
            .first()
            .map(|descriptor| {
                fs::read(
                    store
                        .parquet
                        .owned_case_path(&case.id)
                        .join("cloudtrail-combinations-v2")
                        .join(format!("{}.parquet", descriptor.content_sha256)),
                )
                .unwrap()
            });
        if is_cloudtrail {
            assert!(derivative.is_some());
        }
        let result = (hashes, inventory, derivative);
        if let Some(expected) = &expected {
            assert_eq!(&result, expected);
        } else {
            expected = Some(result);
        }
    }
}

fn write_sources(root: &Path) -> Vec<String> {
    (0..12).map(|source| {
        let path = format!("source-{source:02}.json");
        // Include a disorder fallback as well as different partitions and ties.
        let first = if source == 5 { "02" } else { "00" };
        let event = |time| format!(r#"{{"eventTime":"2026-11-01T00:00:{time}.123456789Z","eventName":"Synthetic{source}","recipientAccountId":"1234567890{source:02}","awsRegion":"eu-west-1","sourceIPAddress":"203.0.113.77"}}"#);
        let raw = format!(r#"{{"Records":[{},{}]}}"#, event(first), event("01"));
        fs::write(root.join(&path), raw).unwrap();
        path
    }).collect()
}

mod benchmark;
