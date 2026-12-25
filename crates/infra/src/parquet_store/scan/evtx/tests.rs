#![allow(clippy::unwrap_used)]
use super::*;
use crate::parquet_store::fixtures;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

fn time_at(second: u32) -> String {
    format!("2026-01-02T03:04:{second:02}Z")
}

fn query(descending: bool, limit: u32) -> EvtxQuery {
    EvtxQuery::parse(&BTreeMap::from([
        ("from".into(), time_at(0)),
        ("to".into(), time_at(50)),
        ("event_id".into(), "8".into()),
        (
            "order".into(),
            if descending { "desc" } else { "asc" }.into(),
        ),
        ("limit".into(), limit.to_string()),
    ]))
    .unwrap()
}

fn keys(answer: &EvtxQueryAnswer) -> Vec<(String, String, u64)> {
    answer
        .rows
        .iter()
        .map(|row| {
            let wire = serde_json::to_value(row).unwrap();
            (
                wire["timestamp"].as_str().unwrap().into(),
                wire["source_sha256"].as_str().unwrap().into(),
                wire["record_index"].as_u64().unwrap(),
            )
        })
        .collect()
}

fn fixture_files(
    output: &Path,
    source: &Path,
    id: &CaseId,
    undated: bool,
) -> (ParquetStore, QueryCatalog, Vec<(String, String, u64)>) {
    let store = fixtures::store(output);
    let cancel = CancellationToken::new();
    let mut keys = Vec::new();
    let mut artifacts = Vec::new();
    let mut limits = BTreeMap::new();
    for (name, times) in [
        ("one.json", [Some(10), Some(20), Some(30), None]),
        ("two.json", [Some(15), Some(20), Some(20), Some(45)]),
        ("three.json", [Some(3), Some(4), Some(46), Some(47)]),
    ] {
        let payload = times
            .into_iter()
            .filter(|value| undated || value.is_some())
            .map(|value| {
                let time = value.map(time_at);
                json!({"eventTime": time, "Event":{"System":{"EventID":"8","Channel":"Synthetic"}}})
            })
            .collect::<Vec<_>>();
        let path = source.join(name);
        std::fs::write(&path, serde_json::to_vec(&payload).unwrap()).unwrap();
        let item = fixtures::one_source(&store, id, source, name, false, &cancel).unwrap();
        limits.insert(item.manifest.sha256.clone(), item.records as u64);
        keys.extend(times.into_iter().enumerate().filter_map(|(i, value)| {
            Some((
                time_at(value?),
                item.manifest.sha256.as_str().into(),
                i as u64,
            ))
        }));
        artifacts.extend(item.artifacts);
    }
    (store, QueryCatalog::for_evtx_test(artifacts, limits), keys)
}

#[test]
fn overlapping_artifacts_return_the_same_top_rows_in_both_directions() {
    for undated in [false, true] {
        assert_scan_orders(undated);
    }
}

fn assert_scan_orders(undated: bool) {
    let source = tempfile::tempdir().unwrap();
    let output = tempfile::tempdir().unwrap();
    let id = CaseId::parse("00000000-0000-0000-0000-000000000075").unwrap();
    let (store, mut catalog, mut expected) =
        fixture_files(output.path(), source.path(), &id, undated);
    let scope = CaseScope::parse("local").unwrap();
    let cancel = CancellationToken::new();
    for descending in [false, true] {
        expected.sort_unstable_by(|a, b| {
            let order = a.cmp(b);
            if descending { order.reverse() } else { order }
        });
        for (limit, expected_status) in [
            (6, EvtxQueryStatus::RowLimit),
            (50, EvtxQueryStatus::Complete),
        ] {
            for _ in 0..3 {
                let answer = store
                    .evtx_query(
                        &id,
                        &catalog,
                        &query(descending, limit),
                        &scope,
                        Instant::now() + Duration::from_secs(30),
                        &cancel,
                    )
                    .unwrap();
                assert_eq!(
                    keys(&answer),
                    expected[..expected.len().min(limit as usize)]
                );
                assert_eq!(answer.unavailable_rows, usize::from(undated));
                if undated {
                    assert_eq!(answer.status, EvtxQueryStatus::Unavailable);
                    assert!(answer.coverage_boundary.is_none());
                } else {
                    assert_eq!(answer.status, expected_status);
                    assert_eq!(answer.coverage_boundary.is_some(), limit == 6);
                }
                catalog.artifacts.rotate_left(1);
            }
        }
    }
    let expired = store
        .evtx_query(
            &id,
            &catalog,
            &query(true, 5),
            &scope,
            Instant::now(),
            &cancel,
        )
        .unwrap();
    assert_eq!(expired.status, EvtxQueryStatus::Deadline);
    assert!(expired.rows.is_empty() && expired.coverage_boundary.is_none());
}

#[test]
fn bounded_frontiers_are_exclusive_and_never_cross_unknown_groups() {
    let instant = |second| {
        IndexedTime::from_rfc3339(&time_at(second), false)
            .unwrap()
            .instant()
    };
    let covered = |hole, cutoff, newest| {
        coverage_boundary(hole, cutoff, cutoff, (instant(0), instant(49)), newest)
    };
    let at = |second| TimeBound::Known(Some(instant(second)));
    assert_eq!(covered(Some(at(25)), None, false), Some(instant(25)));
    assert_eq!(
        covered(Some(at(25)), Some(instant(20)), false),
        Some(instant(20))
    );
    assert_eq!(
        covered(Some(at(25)), Some(instant(30)), true),
        Some(instant(30))
    );
    assert_eq!(covered(Some(at(49)), None, true), None);
    assert_eq!(
        covered(Some(TimeBound::Unbounded), Some(instant(20)), false),
        None
    );
    assert_eq!(covered(Some(TimeBound::Known(None)), None, true), None);
}
