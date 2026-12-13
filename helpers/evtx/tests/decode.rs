#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]
use std::io::Cursor;

#[test]
fn synthetic_records_keep_real_offsets_counts_and_100ns_timestamps() {
    for (name, count) in [
        ("Security", 14),
        ("System", 1),
        ("Microsoft-Windows-PowerShell", 2),
        ("Microsoft-Windows-Sysmon", 10),
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../crates/testkit/fixtures/parser-evtx/source/{name}.evtx"
        ));
        let bytes = std::fs::read(path).unwrap();
        let mut out = Vec::new();
        irmind_evtx::decode(Cursor::new(&bytes), &mut out).unwrap();
        let lines = out
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice::<serde_json::Value>(l).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(lines.len(), count + 3, "{name}: {lines:?}");
        assert_eq!(lines.last().unwrap()["accepted"], count);
        assert_eq!(lines.last().unwrap()["rejected"], 0);
        assert_eq!(lines[lines.len() - 2]["kind"], "source_diagnostic");
        for row in &lines[1..lines.len() - 2] {
            let offset = usize::try_from(row["offset"].as_u64().unwrap()).unwrap();
            assert_eq!(&bytes[offset..offset + 4], b"\x2a\x2a\0\0");
            assert_eq!(
                u64::from_le_bytes(bytes[offset + 8..offset + 16].try_into().unwrap()),
                row["record_id"].as_u64().unwrap()
            );
            assert!(row["timestamp"].as_str().unwrap().ends_with("7Z"));
        }
    }
}

#[test]
fn invalid_headers_chunks_and_partial_files_are_rejected() {
    for bytes in [vec![], vec![0; 4096], vec![0; 8192]] {
        assert!(irmind_evtx::decode(Cursor::new(bytes), &mut Vec::new()).is_err());
    }
    let mut bytes =
        include_bytes!("../../../crates/testkit/fixtures/parser-evtx/source/Security.evtx")
            .to_vec();
    bytes[6000] ^= 1;
    assert!(irmind_evtx::decode(Cursor::new(bytes), &mut Vec::new()).is_err());
}

#[test]
fn recovers_complete_dirty_chunks_without_trusting_file_header_counts() {
    for (bytes, accepted, bad_chunks, truncated, header_crc) in [
        (
            include_bytes!("../fuzz/seeds/recovery/dirty-stale-header.evtx").as_slice(),
            4,
            0,
            0,
            false,
        ),
        (
            include_bytes!("../fuzz/seeds/recovery/dirty-corrupt-chunk.evtx").as_slice(),
            2,
            1,
            0,
            true,
        ),
        (
            include_bytes!("../fuzz/seeds/recovery/dirty-truncated-tail.evtx").as_slice(),
            2,
            0,
            1,
            true,
        ),
    ] {
        let mut output = Vec::new();
        irmind_evtx::decode(Cursor::new(bytes), &mut output).unwrap();
        let rows = frames(&output);
        assert_eq!(rows.last().unwrap()["accepted"], accepted);
        assert_eq!(rows.last().unwrap()["rejected"], 0);
        let diagnostics = &rows[rows.len() - 2];
        assert_eq!(diagnostics["kind"], "source_diagnostic");
        assert_eq!(diagnostics["dirty"], true);
        assert_eq!(diagnostics["header_checksum_valid"], header_crc);
        assert_eq!(diagnostics["chunks_invalid"], bad_chunks);
        assert_eq!(diagnostics["chunks_truncated"], truncated);
        let mut parallel = Vec::new();
        irmind_evtx::decode_with_workers(Cursor::new(bytes), &mut parallel, 4).unwrap();
        assert_eq!(parallel, output);
    }
}

#[test]
fn clean_active_chunks_survive_nonzero_inactive_capacity_without_carving() {
    let source =
        include_bytes!("../../../crates/testkit/fixtures/parser-evtx/source/Security.evtx");
    assert_eq!(source.len(), 4096 + 65_536);
    let mut bytes = source.to_vec();
    // An ignored slot may even have a valid chunk header and valid CRCs.
    bytes.extend_from_slice(&source[4096..]);
    bytes.resize(bytes.len() + 65_536, 0);
    bytes.resize(bytes.len() + 65_536, 0x5a);

    let mut output = Vec::new();
    irmind_evtx::decode(Cursor::new(&bytes), &mut output).unwrap();
    let rows = frames(&output);
    assert_eq!(rows.last().unwrap()["accepted"], 14);
    let diagnostics = &rows[rows.len() - 2];
    assert_eq!(diagnostics["chunks_valid"], 1);
    assert_eq!(diagnostics["chunks_empty"], 3);
    assert_eq!(diagnostics["chunks_invalid"], 0);
    assert_eq!(
        diagnostics["inactive_nonzero_slots"],
        serde_json::json!([[1, 2], [3, 4]])
    );
    let mut parallel = Vec::new();
    irmind_evtx::decode_with_workers(Cursor::new(&bytes), &mut parallel, 4).unwrap();
    assert_eq!(parallel, output);
}

#[test]
fn historical_replay_keeps_the_rows_of_a_preexisting_physical_scan() {
    let source =
        include_bytes!("../../../crates/testkit/fixtures/parser-evtx/source/Security.evtx");
    let mut bytes = source.to_vec();
    bytes.extend_from_slice(&source[4096..]);
    let mut current = Vec::new();
    irmind_evtx::decode(Cursor::new(&bytes), &mut current).unwrap();
    let mut historical = Vec::new();
    irmind_evtx::decode_historical_protocol(Cursor::new(&bytes), &mut historical, 4).unwrap();

    let current = frames(&current);
    let history = frames(&historical);
    assert_eq!(current.last().unwrap()["accepted"], 14);
    assert_eq!(history.last().unwrap()["accepted"], 28);
    assert!(
        history[history.len() - 2]
            .get("inactive_nonzero_slots")
            .is_none()
    );
    assert_eq!(
        &current[1..current.len() - 2],
        &history[1..current.len() - 2]
    );
}

#[test]
fn empty_files_complete_and_source_errors_use_fixed_codes() {
    for bytes in [
        include_bytes!("../fuzz/seeds/recovery/empty-allocated.evtx"),
        include_bytes!("../fuzz/seeds/recovery/empty-unallocated.evtx"),
    ] {
        for dirty in [false, true] {
            let mut input = bytes.to_vec();
            if dirty {
                input[120] |= 1;
            }
            let mut output = Vec::new();
            irmind_evtx::decode(Cursor::new(input), &mut output).unwrap();
            let rows = frames(&output);
            assert_eq!(rows[rows.len() - 2]["dirty"], dirty);
            assert_eq!(
                rows.last().unwrap(),
                &serde_json::json!({"kind":"complete","accepted":0,"rejected":0})
            );
        }
    }
    let clean = include_bytes!("../../../crates/testkit/fixtures/parser-evtx/source/Security.evtx");
    let mut invalid_header = clean.to_vec();
    invalid_header[124] ^= 1;
    let mut no_valid_chunks = clean.to_vec();
    no_valid_chunks[6000] ^= 1;
    let wrong_magic = [0; 128];
    for (bytes, code) in [
        (wrong_magic.as_slice(), "not-evtx"),
        (invalid_header.as_slice(), "invalid-header"),
        (no_valid_chunks.as_slice(), "no-valid-chunks"),
        (&clean[..1024], "truncated"),
    ] {
        let mut output = Vec::new();
        irmind_evtx::decode_protocol(Cursor::new(bytes), &mut output, 1).unwrap();
        assert_eq!(
            frames(&output).last().unwrap(),
            &serde_json::json!({"kind":"source_error","code":code})
        );
    }
}

#[test]
fn malformed_last_record_does_not_remove_an_earlier_authenticated_record() {
    let bytes = include_bytes!("../fuzz/seeds/recovery/dirty-truncated-record.evtx");
    let mut output = Vec::new();
    irmind_evtx::decode(Cursor::new(bytes), &mut output).unwrap();
    let rows = frames(&output);
    assert_eq!(rows[1]["record_id"], 1);
    assert_eq!(rows[2]["code"], "invalid-record");
    assert_eq!(rows.last().unwrap()["accepted"], 1);
    assert_eq!(rows.last().unwrap()["rejected"], 1);
}

fn frames(output: &[u8]) -> Vec<serde_json::Value> {
    output
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect()
}

fn many_chunks() -> Vec<u8> {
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
    bytes
}
#[test]
fn chunk_parallelism_keeps_every_protocol_byte_and_physical_offset_identical() {
    let bytes = many_chunks();
    let mut expected = Vec::new();
    irmind_evtx::decode(Cursor::new(&bytes), &mut expected).unwrap();
    for workers in [1, 2, 4, 8] {
        let mut output = Vec::new();
        irmind_evtx::decode_with_workers(Cursor::new(&bytes), &mut output, workers).unwrap();
        assert_eq!(output, expected, "worker count {workers}");
    }
}
#[test]
fn sink_failure_disconnects_all_bounded_producers_before_joining() {
    use std::{
        io::{self, Write},
        sync::mpsc,
        time::Duration,
    };
    struct Broken {
        remaining: usize,
    }
    impl Write for Broken {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.remaining {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.remaining -= bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = irmind_evtx::decode_with_workers(
            Cursor::new(many_chunks()),
            &mut Broken { remaining: 1024 },
            4,
        );
        send.send(result.map_err(|e| e.kind())).unwrap();
    });
    assert_eq!(
        receive.recv_timeout(Duration::from_secs(5)).unwrap(),
        Err(io::ErrorKind::BrokenPipe)
    );
}
