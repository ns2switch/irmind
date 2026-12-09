use super::*;
use irmind_app::{AdapterPolicyError, AnalystToolOutcome, FixedAppError};
use irmind_domain::EvidenceHash;
use std::{io::Write as _, time::Instant};

#[path = "../../../../../../../helpers/evtx/examples/large_support/corpus_source.rs"]
mod corpus_source;

#[test]
fn json_raw_ordinals_are_bounded_by_the_authenticated_source() {
    let source = tempfile::tempdir().unwrap();
    let mut output =
        std::io::BufWriter::new(std::fs::File::create(source.path().join("events.json")).unwrap());
    output.write_all(br#"{"Records":["#).unwrap();
    let records = 100_002;
    for ordinal in 0..records {
        if ordinal != 0 {
            output.write_all(b",").unwrap();
        }
        write!(
            &mut output,
            r#"{{"eventVersion":"1.08","eventTime":"2026-11-01T00:00:00Z","eventName":"Synthetic","ordinal":{ordinal}}}"#
        )
        .unwrap();
    }
    output.write_all(b"]}").unwrap();
    output.flush().unwrap();
    drop(output);
    assert_source(&registry(), source.path(), "events.json", records);
}

#[test]
fn evtx_raw_ordinals_are_bounded_by_the_authenticated_source() {
    let source = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let registry = match evtx_registry(data.path()) {
        Ok(registry) => registry,
        Err(reason) => {
            assert!(
                std::env::var_os("GITHUB_ACTIONS").is_none(),
                "EVTX integration requires verified isolation: {reason}"
            );
            eprintln!("EVTX native integration unavailable: {reason}");
            return;
        }
    };
    let chunks = 782;
    corpus_source::source(
        &source.path().join("events.evtx"),
        chunks,
        1,
        true,
        |bytes| {
            let mut crc = flate2::Crc::new();
            crc.update(bytes);
            crc.sum()
        },
    )
    .unwrap();
    assert_source(
        &registry,
        source.path(),
        "events.evtx",
        usize::from(chunks) * 128,
    );
}

fn assert_source(registry: &ModuleRegistry, source: &Path, name: &str, records: usize) {
    let data = tempfile::tempdir().unwrap();
    let store =
        crate::startup::storage::experimental(data.path(), &PersistentConfig::default(), registry)
            .unwrap()
            .unwrap();
    let store = Arc::new(store);
    let reader = store.source_evidence_reader();
    let engine = Engine::new(
        test_ports(data.path(), &store).with_source_evidence_reader(reader.clone()),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
    .unwrap();
    let case = engine
        .create_case("Synthetic record ordinals", "local")
        .unwrap();
    let hash = ingest_selected(&engine, &store, registry, source, &case.id, name);
    reader
        .authorize_local_root(&case.id, source, std::slice::from_ref(&hash))
        .unwrap();
    let indexed = |index| store.raw_record(&case.id, hash.as_str(), index);
    let original = |index| {
        reader.read_verified_record(&case.id, &hash, index as u64, &CancellationToken::new())
    };
    assert_tool_policy(&engine, &case.id, &hash, records);
    for index in [99_999, 100_000, records - 1] {
        assert!(
            indexed(index)
                .unwrap()
                .starts_with(&format!("source={}#{index} ", hash.as_str()))
        );
    }
    if Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("evtx"))
    {
        assert_structured_high_ordinal(&store, &case.id, &hash);
    }
    for result in [
        indexed(records).unwrap_err(),
        original(records).unwrap_err(),
    ] {
        assert!(matches!(
            result,
            AppError::Fixed(FixedAppError::AdapterPolicy(
                AdapterPolicyError::RecordPointerIsNotIndexedInThisCase
            ))
        ));
    }
    for index in [99_999, 100_000, records - 1] {
        let started = Instant::now();
        let result = original(index);
        eprintln!("{name} original #{index}: {:?}", started.elapsed());
        if matches!(
            result,
            Err(AppError::Fixed(FixedAppError::AdapterPolicy(
                AdapterPolicyError::OriginalRecordReadLimited,
            )))
        ) {
            // A slow runner may hit the real deadline. Indexed results
            // still resolve every index and the original stays unavailable.
            eprintln!("{name} original #{index}: production time limit");
            break;
        }
        assert_record(&result.unwrap(), &hash, index as u64);
    }
}

fn assert_structured_high_ordinal(
    store: &LocalStore,
    case: &irmind_app::CaseId,
    hash: &EvidenceHash,
) {
    use irmind_domain::{EvtxQuery, IndexedInstant, IndexedTime, TimePrecision};

    let cancel = CancellationToken::new();
    let ordinal = 100_000;
    let irmind_app::CitationEvidence::Evtx(row) = store
        .indexed_citation_record(
            case,
            hash,
            ordinal,
            Instant::now() + std::time::Duration::from_secs(10),
            &cancel,
        )
        .unwrap()
        .unwrap()
    else {
        unreachable!("the signed EVTX row must keep its decoder identity");
    };
    let time = row.time().unwrap().instant();
    let end = if time.submicro_nanos() == 999 {
        IndexedInstant::new(time.unix_micros() + 1, 0).unwrap()
    } else {
        IndexedInstant::new(time.unix_micros(), time.submicro_nanos() + 1).unwrap()
    };
    let format = |time| {
        IndexedTime::new(time, TimePrecision::Nanosecond, false)
            .unwrap()
            .to_rfc3339()
    };
    let query = EvtxQuery::parse(&BTreeMap::from([
        ("from".into(), format(time)),
        ("to".into(), format(end)),
        ("event_id".into(), row.event_id().unwrap().to_string()),
        ("system_field".into(), "EventRecordID".into()),
        ("system_op".into(), "eq".into()),
        ("system_value".into(), (ordinal + 1).to_string()),
    ]))
    .unwrap();
    let answer = store.query_indexed_evtx(case, &query, &cancel).unwrap();
    assert_eq!(answer.status, irmind_app::EvtxQueryStatus::Complete);
    assert_eq!(answer.rows.len(), 1);
    let resolved = serde_json::to_value(&answer.rows[0]).unwrap();
    assert_eq!(resolved["source_sha256"], hash.as_str());
    assert_eq!(resolved["record_index"], ordinal);
}

fn assert_tool_policy(
    engine: &Engine<'_>,
    case: &irmind_app::CaseId,
    hash: &EvidenceHash,
    count: usize,
) {
    let cancel = CancellationToken::new();
    let request = |index: &str, view: &str| {
        engine.request_tool_as_analyst_outcome(
            case,
            ProposedCall {
                tool: Tool::RawRecords,
                args: BTreeMap::from([
                    ("hash".into(), hash.as_str().into()),
                    ("index".into(), index.into()),
                    ("view".into(), view.into()),
                ]),
            },
            &cancel,
        )
    };
    let citation = format!("source={}#100000 ", hash.as_str());
    assert!(matches!(
        request("100000", "indexed").unwrap(),
        AnalystToolOutcome::Result(output) if output.contains(&citation)
    ));
    for view in ["indexed", "original"] {
        for index in [
            count.to_string(),
            (count + 1).to_string(),
            u64::MAX.to_string(),
        ] {
            assert!(matches!(
                request(&index, view),
                Err(AppError::Fixed(FixedAppError::AdapterPolicy(
                    AdapterPolicyError::RecordPointerIsNotIndexedInThisCase
                )))
            ));
        }
    }
    for index in [
        "-1",
        "-0",
        "+100000",
        "not-a-number",
        "1e5",
        "18446744073709551616",
    ] {
        assert!(matches!(
            request(index, "indexed").unwrap(),
            AnalystToolOutcome::PolicyNotice(text) if text == "denied: invalid tool arguments"
        ));
    }
}

fn assert_record(
    record: &irmind_domain::Tainted<irmind_domain::SourceRecordV1>,
    hash: &EvidenceHash,
    index: u64,
) {
    assert_eq!(
        irmind_app::hex(record.provenance().evidence_hash()),
        hash.as_str()
    );
    assert_eq!(record.provenance().record_index(), Some(index));
}
