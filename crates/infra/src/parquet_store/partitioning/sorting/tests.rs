#![allow(clippy::unwrap_used)]
use super::*;
use irmind_app::{GraphRecord, IndexedGraphRecord, IndexedTime};
use irmind_domain::EvidenceHash;
use std::fmt::Write as _;

fn case() -> CaseId {
    CaseId::parse("00000000-0000-0000-0000-000000000020").unwrap()
}
fn row(n: usize) -> RecordRow {
    row_with_text(n, "{}".into())
}
fn row_with_text(n: usize, text: String) -> RecordRow {
    let record = GraphRecord {
        index: n,
        at: format!("2026-11-01T00:00:0{n}Z"),
        event: "read".into(),
        text,
        entities: vec![],
        relations: vec![],
    };
    let time = Some(IndexedTime::from_rfc3339(&record.at, false).unwrap());
    RecordRow::from_partitioned(
        &IndexedGraphRecord {
            record,
            time,
            source_offset: None,
        },
        &EvidenceHash::parse(&"a".repeat(64)).unwrap(),
    )
    .unwrap()
}
#[test]
fn wide_merge_levels_keep_global_order_and_clean_every_run() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::parquet_store::fixtures::store(dir.path());
    let cancel = CancellationToken::new();
    let mut levels = Vec::new();
    for n in [9, 4, 8, 1, 2, 0, 7] {
        add_run(
            &store,
            &case(),
            &mut levels,
            sorted_run(&store, &case(), vec![row(n)], None, &cancel).unwrap(),
            &cancel,
        )
        .unwrap();
    }
    let run = finish_runs(&store, &case(), levels, &cancel).unwrap();
    let mut reader = run.reader().unwrap();
    let mut order = Vec::new();
    while let Some(row) = reader.next(&cancel).unwrap() {
        order.push(row.sort_key().record_index);
    }
    assert_eq!(order, [0, 1, 2, 4, 7, 8, 9]);
    drop(reader);
    drop(run);
    assert_eq!(
        std::fs::read_dir(store.spool_dir(&case()).unwrap())
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn wide_merge_carry_preserves_ties_across_multiple_levels() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::parquet_store::fixtures::store(dir.path());
    let cancel = CancellationToken::new();
    let mut levels = Vec::new();
    let mut expected = Vec::new();
    for i in 0..MAX_SORT_FAN_IN * 2 + 5 {
        let input = row_with_text(1, format!(r#"{{"row":{i}}}"#));
        let encoded = serde_json::to_vec(&input).unwrap();
        expected.push([encoded.as_slice(), b"\n"].concat());
        add_run(
            &store,
            &case(),
            &mut levels,
            sorted_run(&store, &case(), vec![input], None, &cancel).unwrap(),
            &cancel,
        )
        .unwrap();
    }
    let merged = finish_runs(&store, &case(), levels, &cancel).unwrap();
    assert_eq!(merged.depth, 2);
    let mut reader = merged.reader().unwrap();
    for frame in expected {
        assert_eq!(reader.next_encoded(&cancel).unwrap().unwrap().1, frame);
    }
    assert!(reader.next_encoded(&cancel).unwrap().is_none());
}
#[test]
fn merge_retains_original_frames_in_stable_key_order() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::parquet_store::fixtures::store(dir.path());
    let cancel = CancellationToken::new();
    // Give the same logical key two distinguishable encodings. The left run
    // must come first for ties and neither frame should be reserialized.
    let frames = [(0, " "), (2, " "), (1, "\t"), (2, "\t")].map(|(index, suffix)| {
        let mut bytes = serde_json::to_vec(&row(index)).unwrap();
        bytes.extend_from_slice(suffix.as_bytes());
        bytes.push(b'\n');
        bytes
    });
    let [left, right] = [&frames[..2], &frames[2..]].map(|frames| {
        let mut writer = RunWriter::new(&store, &case(), None).unwrap();
        for frame in frames {
            writer.push_encoded(frame).unwrap();
        }
        writer.finish().unwrap()
    });
    let merged = heap_merge::merge(&store, &case(), &[left, right], &cancel).unwrap();
    let mut reader = merged.reader().unwrap();
    for index in [0, 2, 1, 3] {
        assert_eq!(
            reader.next_encoded(&cancel).unwrap().unwrap().1,
            frames[index]
        );
    }
    assert!(reader.next_encoded(&cancel).unwrap().is_none());
}

#[test]
fn run_key_reader_rejects_mutations_outside_the_sort_key() {
    use std::io::{Seek as _, Write as _};

    let dir = tempfile::tempdir().unwrap();
    let expected = b"{\"index\":1,\"time\":null,\"source_offset\":null,\"text\":\"original\"}\n";
    let changed = b"{\"index\":1,\"time\":null,\"source_offset\":null,\"text\":\"modified\"}\n";
    assert_eq!(expected.len(), changed.len());
    let mut file = tempfile::tempfile_in(dir.path()).unwrap();
    file.write_all(changed).unwrap();
    file.rewind().unwrap();
    let hash = irmind_app::sha256(expected);
    let mut reader = RunReader::new(file, hash, expected.len() as u64, 1);
    let cancel = CancellationToken::new();
    let (key, _) = reader.next_key(Vec::new(), &cancel).unwrap().unwrap();
    assert_eq!(key.record_index, 1);
    assert!(reader.next_key(Vec::new(), &cancel).is_err());
}

#[test]
fn cancellation_during_merge_drops_private_runs() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::parquet_store::fixtures::store(dir.path());
    let cancel = CancellationToken::new();
    let a = sorted_run(&store, &case(), vec![row(1)], None, &cancel).unwrap();
    let b = sorted_run(&store, &case(), vec![row(0)], None, &cancel).unwrap();
    cancel.cancel();
    assert!(matches!(
        heap_merge::merge(&store, &case(), &[a, b], &cancel),
        Err(AppError::Cancelled)
    ));
    assert_eq!(
        std::fs::read_dir(store.spool_dir(&case()).unwrap())
            .unwrap()
            .count(),
        0
    );
}
#[test]
fn natural_runs_and_external_sort_produce_identical_normalized_bytes() {
    for runs in [15, 33] {
        let inputs = tempfile::tempdir().unwrap();
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let mut bytes = String::new();
        for i in 0..runs * 10 {
            let record = serde_json::json!({
                "eventTime": format!("2026-11-01T00:00:0{}Z", i % 10),
                "host": format!("host-{}", i % 20),
                "eventName": format!("event-{i} \\ path \"quoted\" café"),
            });
            writeln!(bytes, "{record}").unwrap();
        }
        std::fs::write(inputs.path().join("events.json"), bytes).unwrap();
        let store = crate::parquet_store::fixtures::store(a.path());
        let reference = crate::parquet_store::fixtures::store(b.path());
        let paths = ["events.json".into()];
        let cancel = CancellationToken::new();
        let mut source = stage_for_sort(&store, inputs.path(), &paths, &cancel);
        let mut expected = stage_for_sort(&reference, inputs.path(), &paths, &cancel);
        let natural = natural::try_sort(&store, &case(), &mut source, &cancel).unwrap();
        assert_eq!(natural.is_some(), runs <= 32);
        let actual = natural
            .unwrap_or_else(|| external_sort(&store, &case(), &mut source, &cancel).unwrap());
        let external = external_sort(&reference, &case(), &mut expected, &cancel).unwrap();
        let hash = run::copy_final(
            &actual,
            source.spool.as_file_mut(),
            &mut source.disk,
            None,
            &cancel,
        )
        .unwrap();
        let expected_hash = run::copy_final(
            &external,
            expected.spool.as_file_mut(),
            &mut expected.disk,
            None,
            &cancel,
        )
        .unwrap();
        assert_eq!(hash, expected_hash);
        assert_eq!(
            std::fs::read(source.spool.path()).unwrap(),
            std::fs::read(expected.spool.path()).unwrap()
        );
        drop((actual, external, source, expected));
        for store in [&store, &reference] {
            assert_eq!(
                std::fs::read_dir(store.spool_dir(&case()).unwrap())
                    .unwrap()
                    .count(),
                0
            );
        }
    }
}

fn stage_for_sort(
    store: &ParquetStore,
    root: &std::path::Path,
    paths: &[String],
    cancel: &CancellationToken,
) -> StagedSource {
    let mut inputs = store.staging_inputs(&case(), root, paths).unwrap();
    store
        .stage_source(
            &case(),
            inputs.remove(0),
            &crate::parquet_store::fixtures::parser(),
            false,
            cancel,
        )
        .unwrap()
}

#[test]
fn natural_run_integrity_errors_and_cancellation_fail_closed_and_clean_up() {
    let inputs = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        inputs.path().join("events.json"),
        b"{\"eventTime\":\"2026-11-01T00:00:02Z\"}\n{\"eventTime\":\"2026-11-01T00:00:01Z\"}\n",
    )
    .unwrap();
    let store = crate::parquet_store::fixtures::store(root.path());
    let paths = ["events.json".into()];
    let cancel = CancellationToken::new();
    let mut source = stage_for_sort(&store, inputs.path(), &paths, &cancel);
    cancel.cancel();
    assert!(matches!(
        natural::try_sort(&store, &case(), &mut source, &cancel),
        Err(AppError::Cancelled)
    ));
    let cancel = CancellationToken::new();
    source.spool.as_file().set_len(0).unwrap();
    assert!(natural::try_sort(&store, &case(), &mut source, &cancel).is_err());
    drop(source);
    assert_eq!(
        std::fs::read_dir(store.spool_dir(&case()).unwrap())
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn independent_source_sorts_keep_identical_bytes_and_clean_runs_across_worker_caps() {
    let input = tempfile::tempdir().unwrap();
    let mut bytes = String::new();
    for n in 0..90 {
        writeln!(
            bytes,
            "{{\"eventTime\":\"2026-11-01T00:00:0{}Z\",\"eventName\":\"row-{n}\"}}",
            n % 10
        )
        .unwrap();
    }
    std::fs::write(input.path().join("events.json"), bytes).unwrap();
    let cancel = CancellationToken::new();
    let mut reference = None;
    for workers in [1, 2, 4] {
        let root = tempfile::tempdir().unwrap();
        let catalog = crate::parquet_store::fixtures::store(root.path())
            .mapping_catalog
            .unwrap();
        let store = crate::LocalStore::open_mapped(root.path(), catalog).unwrap();
        store.set_parallel_worker_limit(std::num::NonZeroU16::new(workers));
        let paths = ["events.json".into()];
        let mut sources = (0..4)
            .map(|_| stage_for_sort(&store.parquet, input.path(), &paths, &cancel))
            .collect::<Vec<_>>();
        store
            .parquet
            .sort_staged_sources(&case(), &mut sources, &cancel)
            .unwrap();
        let actual = sources
            .iter()
            .map(|source| {
                (
                    source.normalized_hash,
                    std::fs::read(source.spool.path()).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        if let Some(expected) = &reference {
            assert_eq!(&actual, expected);
        } else {
            reference = Some(actual);
        }
        assert!(sources.iter().all(|source| !source.needs_sort));
        drop(sources);
        assert_eq!(
            std::fs::read_dir(store.parquet.spool_dir(&case()).unwrap())
                .unwrap()
                .count(),
            0
        );
    }
}
