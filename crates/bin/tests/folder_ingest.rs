#![cfg(all(
    feature = "keystore-file",
    feature = "parser-json",
    feature = "mapping-cloudtrail"
))]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use irmind_app::ingest_outcome::{FileReason, IngestFileOutcome};
use irmind_app::{AuditLog, SignerBackend, hex, sha256};
use irmind_domain::{Actor, CaseId};
use irmind_infra::LocalStore;
use irmind_mod_keystore_file::FileKeystore;
use secrecy::SecretString;
use std::{
    fs,
    io::Write as _,
    path::Path,
    process::{Command, Output, Stdio},
};

#[cfg(unix)]
#[path = "support/demo_session.rs"]
mod demo_session;
#[cfg(unix)]
#[path = "support/terminal_screen.rs"]
mod terminal_screen;

#[cfg(unix)]
use std::time::Instant;

const PHRASE: &str = "synthetic folder ingestion test only";
const EVENT: &str = include_str!("../../testkit/fixtures/common/cloudtrail-console-login.jsonl");

fn run_cli(home: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_irmind"))
        .args(["--home", home.to_str().unwrap(), "--passphrase-fd", "0"])
        .args(args)
        .env_remove("IRMIND_POLICY")
        .env_remove("IRMIND_SSE_DIAGNOSTICS_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{PHRASE}").unwrap();
    child.wait_with_output().unwrap()
}

fn cli(home: &Path, args: &[&str]) -> String {
    let out = run_cli(home, args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn setup(home: &Path) -> String {
    fs::create_dir(home).unwrap();
    let key = FileKeystore::open(home, &SecretString::from(PHRASE.to_owned()), true)
        .unwrap()
        .create(Actor::Analyst)
        .unwrap()
        .public_key();
    let key = hex(&sha256(&key));
    fs::write(home.join("keystore.toml"),
        format!("[keystore]\nsigner = \"file\"\nsecrets = \"file\"\nanalyst_key_fingerprint = \"{key}\"\n")).unwrap();
    key
}

#[test]
fn raw_record_coordinate_survives_content_guard_on_cloudtrail_documentation_url() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    setup(&home);
    let case = cli(
        &home,
        &[
            "case",
            "new",
            "Synthetic raw record",
            "--scope",
            "local only",
        ],
    );
    let record_path = scratch.path().join("cloudtrail.jsonl");
    let mut event = serde_json::from_str::<serde_json::Value>(EVENT.trim()).unwrap();
    event["requestParameters"] = serde_json::json!({
        "documentation": "https://example.invalid/cloudtrail/reference"
    });
    let file = format!("{event}\n");
    fs::write(&record_path, &file).unwrap();
    cli(
        &home,
        &["ingest", case.trim(), record_path.to_str().unwrap()],
    );
    let hash = hex(&sha256(file.as_bytes()));
    let output = cli(&home, &["raw-records", case.trim(), &hash, "0"]);
    let output = output.trim();
    let (coordinate_and_opening, body) = output.split_once('\n').unwrap();
    let opening = coordinate_and_opening
        .strip_prefix(&format!("source={hash}#0 <"))
        .and_then(|opening| opening.strip_suffix('>'))
        .unwrap();
    assert!(opening.starts_with("UNTRUSTED_"));
    assert!(body.ends_with(&format!("</{opening}>")));
    assert!(body.contains(r#""eventName":"ConsoleLogin""#));
    assert!(body.contains(r#""documentation":"[REDACTED_r00]""#));
    assert!(body.contains("requestParameters.documentation"));
    assert!(!body.contains("https://example.invalid/cloudtrail/reference"));
}

#[test]
fn email_pseudonym_is_stable_across_processes_and_distinct_by_signed_case() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    setup(&home);
    let field = "requestParameters.Arguments";
    let mut event = serde_json::from_str::<serde_json::Value>(EVENT.trim()).unwrap();
    event["requestParameters"] =
        serde_json::json!({"Arguments":"--notify analyst@example.invalid"});
    let file = format!("{event}\n");
    let path = scratch.path().join("cloudtrail.jsonl");
    fs::write(&path, &file).unwrap();
    let hash = hex(&sha256(file.as_bytes()));
    let mut aliases = Vec::new();
    for name in ["Synthetic email case A", "Synthetic email case B"] {
        let case = cli(&home, &["case", "new", name, "--scope", "local only"]);
        let case = case.trim();
        cli(&home, &["ingest", case, path.to_str().unwrap()]);
        let keyfile = home.join("keystore.enc");
        let before = sha256(&fs::read(&keyfile).unwrap());
        let modified = fs::metadata(&keyfile).unwrap().modified().unwrap();
        let args = ["raw-records", case, &hash, "0"];
        let read = cli(&home, &args);
        assert!(read.contains(&format!("source={hash}#0 <UNTRUSTED_")));
        assert!(!read.contains("analyst@example.invalid"));
        let (_, prefix) = read.split_once("[EMAIL_V1_").unwrap();
        let (alias, _) = prefix.split_once(']').unwrap();
        assert!(
            alias.len() == 20
                && alias
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert!(cli(&home, &args).contains(&format!("[EMAIL_V1_{alias}]")));
        let local = cli(
            &home,
            &["raw-records", case, &hash, "0", "--analyst-field", field],
        );
        assert!(local.contains("--notify analyst@example.invalid"));
        assert_eq!(before, sha256(&fs::read(&keyfile).unwrap()));
        assert_eq!(
            modified,
            fs::metadata(&keyfile).unwrap().modified().unwrap()
        );
        aliases.push(alias.to_owned());
    }
    assert_ne!(aliases[0], aliases[1]);
}

#[cfg(all(feature = "parser-evtx", feature = "mapping-evtx"))]
#[test]
fn citation_resolver_authenticates_the_evtx_parser_and_exact_record() {
    use irmind_app::{CancellationToken, CitationEvidence, EvidenceGraph};
    use irmind_domain::EvidenceHash;
    use std::time::{Duration, Instant};

    let helper = Path::new(env!("CARGO_BIN_EXE_irmind")).with_file_name(if cfg!(windows) {
        "irmind-evtx.exe"
    } else {
        "irmind-evtx"
    });
    if !helper.is_file() {
        assert!(
            std::env::var_os("IRMIND_EVTX_HELPER_TEST").is_none(),
            "Native citation test requires the packaged EVTX helper"
        );
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    setup(&home);
    let case = cli(
        &home,
        &["case", "new", "Synthetic citation", "--scope", "local"],
    );
    let id = CaseId::parse(case.trim()).unwrap();
    let evtx = include_bytes!("../../testkit/fixtures/mapping-evtx/source/security.evtx");
    let evtx_path = scratch.path().join("Security.evtx");
    let json_path = scratch.path().join("cloudtrail.jsonl");
    fs::write(&evtx_path, evtx).unwrap();
    fs::write(&json_path, EVENT).unwrap();
    for path in [&evtx_path, &json_path] {
        cli(&home, &["ingest", id.as_str(), path.to_str().unwrap()]);
    }
    let store = LocalStore::open(&home).unwrap();
    let resolve = |digest: EvidenceHash, index| {
        store.indexed_citation_record(
            &id,
            &digest,
            index,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
    };
    let hash = EvidenceHash::from_bytes(sha256(evtx));
    let CitationEvidence::Evtx(creation) = resolve(hash.clone(), 7).unwrap().unwrap() else {
        unreachable!("the signed EVTX source must keep its identity");
    };
    assert_eq!(creation.event_id(), Some(4720));
    assert_eq!(creation.data_string("TargetUserName"), Some("alice"));
    assert!(
        matches!(resolve(hash.clone(), 0).unwrap(), Some(CitationEvidence::Evtx(fields)) if fields.event_id() == Some(4624))
    );
    assert!(resolve(hash, 17).unwrap().is_none());
    assert!(
        resolve(EvidenceHash::from_bytes(sha256(EVENT.as_bytes())), 0)
            .unwrap()
            .is_none()
    );
}

#[cfg(all(feature = "parser-linux", feature = "mapping-linux"))]
#[test]
fn citation_resolver_authenticates_the_linux_account_creation_row() {
    use irmind_app::{CancellationToken, CitationEvidence, EvidenceGraph};
    use irmind_domain::EvidenceHash;
    use std::time::{Duration, Instant};
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    setup(&home);
    let case = cli(
        &home,
        &[
            "case",
            "new",
            "Synthetic Linux citation",
            "--scope",
            "local",
        ],
    );
    let id = CaseId::parse(case.trim()).unwrap();
    let original = concat!(
        "2026-01-02T03:04:05.123456+02:00 sample-host useradd[42]: new user: name=sample-user, UID=1001, GID=1001\n",
        "2026-01-02T03:04:06.123456+02:00 sample-host usermod[42]: change user 'sample-user' shell\n",
        "2026-01-02T03:04:07.123456+02:00 sample-host sshd[42]: Accepted password for sample-user from 192.0.2.10 port 54321 ssh2\n"
    );
    let path = scratch.path().join("auth.log");
    fs::write(&path, original).unwrap();
    cli(
        &home,
        &[
            "ingest",
            id.as_str(),
            path.to_str().unwrap(),
            "--parser",
            "parser-linux",
        ],
    );
    let forged = concat!(
        r#"{"__REALTIME_TIMESTAMP":"1767315845123456","MESSAGE":"synthetic journal message","_HOSTNAME":"sample-host","attributes":{"syslog":{"appname":"useradd","timestamp":"2026-01-02T03:04:05.123456+02:00","msg":"new user: name=sample-user, UID=1001"}}}"#,
        "\n",
    );
    let journal = scratch.path().join("journal.jsonl");
    fs::write(&journal, forged).unwrap();
    cli(
        &home,
        &[
            "ingest",
            id.as_str(),
            journal.to_str().unwrap(),
            "--parser",
            "parser-linux",
        ],
    );
    let store = LocalStore::open(&home).unwrap();
    let hash = EvidenceHash::from_bytes(sha256(original.as_bytes()));
    let resolve = |source, index| {
        store
            .indexed_citation_record(
                &id,
                source,
                index,
                Instant::now() + Duration::from_secs(2),
                &CancellationToken::new(),
            )
            .unwrap()
    };
    assert!(
        matches!(resolve(&hash, 0), Some(CitationEvidence::LinuxUserAdd { account, timestamp, .. })
        if account == "sample-user" && timestamp.to_rfc3339() == "2026-01-02T01:04:05.123456Z")
    );
    assert!(resolve(&hash, 1).is_none());
    assert!(matches!(resolve(&hash, 2), Some(CitationEvidence::Ssh(_))));
    assert!(resolve(&hash, 3).is_none());
    assert!(resolve(&EvidenceHash::from_bytes(sha256(forged.as_bytes())), 0).is_none());
}

fn write_mixed_evidence(evidence: &Path) {
    let name = "collection/registro-ñ.json";
    fs::write(evidence.join(name), EVENT).unwrap();
    fs::write(evidence.join("same-bytes.json"), EVENT).unwrap();
    fs::write(
        evidence.join("matching.sha256"),
        format!("{} *{name}\n", hex(&sha256(EVENT.as_bytes()))),
    )
    .unwrap();
    fs::write(
        evidence.join("independent.json"),
        EVENT.replace("ConsoleLogin", "OtherEvent"),
    )
    .unwrap();
    fs::write(evidence.join("independent.json.sha256"), "0".repeat(64)).unwrap();
    fs::write(
        evidence.join("collector_ConsoleLog.txt"),
        "2026-11-26 00:00:00.0000 | I | KAPE version 1.3 Author: Eric Zimmerman\n2026-11-26 00:00:00.0001 | I | Command line: synthetic",
    )
    .unwrap();
    fs::write(evidence.join("collection/Collection-endpoint.log"), "[INFO] 2026-11-26T00:00:00Z Starting collection of Collector\n[INFO] 2026-11-26T00:00:00Z Will create container at Collection-endpoint.zip").unwrap();
    fs::write(evidence.join("generic.log"), "unknown synthetic format").unwrap();
    fs::write(evidence.join("opaque.bin"), b"\x01\x02opaque input").unwrap();
    fs::write(evidence.join("event.sig"), "synthetic signature sidecar").unwrap();
    fs::write(
        evidence.join("traversal.sha256"),
        format!(
            "{}  ../outside\n{} *C:/other\n{}  collection\\other\n",
            "a".repeat(64),
            "b".repeat(64),
            "c".repeat(64)
        ),
    )
    .unwrap();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(EVENT.as_bytes()).unwrap();
    gzip.write_all(&vec![b' '; 70_000]).unwrap();
    let mut corrupt = gzip.finish().unwrap();
    let crc = corrupt.len() - 8;
    corrupt[crc] ^= 1;
    fs::write(evidence.join("malformed.json.gz"), corrupt).unwrap();
}

#[test]
fn ingest_exit_codes_distinguish_unsupported_inputs_from_failures_and_arguments() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    setup(&home);
    let evidence = scratch.path().join("delivery");
    fs::create_dir(&evidence).unwrap();
    let case = cli(
        &home,
        &["case", "new", "Ingestion status", "--scope", "local only"],
    );
    let root = evidence.to_str().unwrap();
    let ingest = ["ingest", case.trim(), root];

    fs::write(evidence.join("event.json"), EVENT).unwrap();
    fs::write(evidence.join("event.sig"), "expected companion").unwrap();
    assert_eq!(run_cli(&home, &ingest).status.code(), Some(0));

    let unsupported = evidence.join("opaque.bin");
    fs::write(&unsupported, b"\0\x01unsupported artifact").unwrap();
    fs::write(evidence.join("test-hive.bin"), b"regf synthetic hive").unwrap();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(b"synthetic unrelated binary format")
        .unwrap();
    fs::write(
        evidence.join("no-event-container.bin"),
        gzip.finish().unwrap(),
    )
    .unwrap();
    let partial = run_cli(&home, &ingest);
    assert_eq!(partial.status.code(), Some(3));
    let summary = String::from_utf8_lossy(&partial.stdout);
    assert!(summary.contains("no supported input format"));
    assert!(summary.contains("Windows registry: 1 · export CSV with RECmd"));
    assert!(summary.contains("gzip without a recognized input format: 1"));
    assert_eq!(
        run_cli(
            &home,
            &["ingest", case.trim(), unsupported.to_str().unwrap()]
        )
        .status
        .code(),
        Some(3)
    );

    assert_eq!(
        run_cli(&home, &["ingest", "not-a-uuid", root])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        run_cli(&home, &["ingest", case.trim(), root, "--year", "2026"])
            .status
            .code(),
        Some(2)
    );
    fs::write(evidence.join("event.json.sha256"), "0".repeat(64)).unwrap();
    assert_eq!(run_cli(&home, &ingest).status.code(), Some(1));
    assert_eq!(
        Command::new(env!("CARGO_BIN_EXE_irmind"))
            .arg("ingest")
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn mixed_folder_custody_with_unicode_and_malicious_checksum_paths() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    let key = setup(&home);
    let evidence = scratch.path().join("delivery");
    fs::create_dir_all(evidence.join("collection")).unwrap();
    write_mixed_evidence(&evidence);
    #[cfg(unix)]
    {
        let outside = scratch.path().join("outside.json");
        fs::write(&outside, EVENT.replace("ConsoleLogin", "OutsideFolder")).unwrap();
        std::os::unix::fs::symlink(outside, evidence.join("bad\u{1b}[31m.json")).unwrap();
    }

    let case = cli(
        &home,
        &["case", "new", "Synthetic folder case", "--scope", "local"],
    );
    let case = case.trim();
    let root = evidence.to_str().unwrap();
    let output = run_cli(&home, &["ingest", case, root]);
    assert_eq!(output.status.code(), Some(1));
    let result = String::from_utf8(output.stdout).unwrap();
    assert!(result.contains("Ingested 2 files"), "{result}");
    assert!(
        result.contains("1 SHA-256 matches · 1 SHA-256 mismatches"),
        "{result}"
    );
    assert!(result.contains("WARNING: SHA-256 MISMATCH"), "{result}");
    let id = CaseId::parse(case).unwrap();
    let store = LocalStore::open(&home).unwrap();
    let outcomes = store
        .entries(&id)
        .unwrap()
        .iter()
        .filter_map(|entry| IngestFileOutcome::from_audit(entry).unwrap())
        .collect::<Vec<_>>();

    assert!(outcomes.iter().any(|outcome| matches!(outcome, IngestFileOutcome::Disposition { path, reason: FileReason::InvalidFormat, .. } if path == "malformed.json.gz")));
    assert!(outcomes.iter().any(|outcome| matches!(outcome, IngestFileOutcome::Disposition { path, reason: FileReason::NoParserSelected, .. } if path == "generic.log")));
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(
                outcome,
                IngestFileOutcome::Disposition {
                    reason: FileReason::CollectorLog,
                    ..
                }
            ))
            .count(),
        2
    );
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, IngestFileOutcome::Integrity { .. }))
            .count(),
        2
    );
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome, IngestFileOutcome::Disposition {
        path, reason: FileReason::PipelineUnavailable, ..
    } if path == "same-bytes.json"))
    );
    assert!(result.contains("already have a mapped generation"));
    #[cfg(unix)]
    assert_signed_link_rejection(&result, &outcomes);
    assert!(evidence.join("opaque.bin").is_file());
    assert!(
        cli(&home, &["verify", case, "--source-root", root]).contains("WARNING: SHA-256 MISMATCH")
    );
    cli(&home, &["seal", case]);
    let package = scratch.path().join("mixed.v10");
    cli(&home, &["export", case, package.to_str().unwrap()]);
    irmind_app::verify_export(&irmind_infra::LocalExportVerifier, &package, Some(&key)).unwrap();
}

#[cfg(feature = "parser-evtx")]
#[test]
fn large_evtx_folder_keeps_a_signed_result_for_every_member() {
    use std::path::PathBuf;

    let helper = PathBuf::from(env!("CARGO_BIN_EXE_irmind")).with_file_name(if cfg!(windows) {
        "irmind-evtx.exe"
    } else {
        "irmind-evtx"
    });
    if !helper.is_file() {
        assert!(
            std::env::var_os("IRMIND_EVTX_HELPER_TEST").is_none(),
            "Native folder custody test requires the packaged EVTX helper"
        );
        eprintln!("Build the EVTX helper beside the CLI to run native folder custody");
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    let fingerprint = setup(&home);
    let evidence = scratch.path().join("delivery");
    write_large_evtx_folder(&evidence);
    let case = cli(
        &home,
        &["case", "new", "Synthetic EVTX folder", "--scope", "local"],
    );
    let case = case.trim();
    let root = evidence.to_str().unwrap();
    let result = run_cli(&home, &["ingest", case, root]);
    assert_eq!(result.status.code(), Some(1));
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert!(
        stdout
            .lines()
            .any(|line| line.starts_with("Ingested 698 files · 0 skipped · 2 failed")),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(stdout.contains("already have a mapped generation"));
    assert!(stdout.contains("truncated EVTX file"));

    assert_evtx_folder_inventory(&home, case);
    cli(&home, &["verify", case, "--source-root", root]);
    cli(&home, &["seal", case]);
    let package = scratch.path().join("evtx-folder.irmind");
    cli(&home, &["export", case, package.to_str().unwrap()]);
    irmind_app::verify_export(
        &irmind_infra::LocalExportVerifier,
        &package,
        Some(&fingerprint),
    )
    .unwrap();

    let single = cli(
        &home,
        &["case", "new", "Rejected synthetic EVTX", "--scope", "local"],
    );
    let source = evidence.join("equipo-ñ-0699/Security.evtx");
    let result = run_cli(&home, &["ingest", single.trim(), source.to_str().unwrap()]);
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("truncated EVTX file"));
}

#[cfg(feature = "parser-evtx")]
fn write_large_evtx_folder(evidence: &Path) {
    const EMPTY: &[u8] =
        include_bytes!("../../../helpers/evtx/fuzz/seeds/recovery/empty-unallocated.evtx");
    const CIRCULAR: &[u8] =
        include_bytes!("../../../helpers/evtx/fuzz/seeds/recovery/dirty-circular.evtx");
    const ONE_CORRUPT_CHUNK: &[u8] =
        include_bytes!("../../../helpers/evtx/fuzz/seeds/recovery/dirty-corrupt-chunk.evtx");
    const PARTIAL_TAIL: &[u8] =
        include_bytes!("../../../helpers/evtx/fuzz/seeds/recovery/dirty-truncated-tail.evtx");
    const SECURITY: &[u8] =
        include_bytes!("../../testkit/fixtures/parser-evtx/source/Security.evtx");

    for i in 0..700 {
        let directory = evidence.join(format!("equipo-ñ-{i:04}"));
        fs::create_dir_all(&directory).unwrap();
        let data = match i {
            0 | 698 => SECURITY,
            1..=694 => EMPTY,
            695 => CIRCULAR,
            696 => ONE_CORRUPT_CHUNK,
            697 => PARTIAL_TAIL,
            699 => &CIRCULAR[..4100],
            _ => unreachable!(),
        };
        fs::write(directory.join("Security.evtx"), data).unwrap();
    }
}

#[cfg(feature = "parser-evtx")]
fn assert_evtx_folder_inventory(home: &Path, case: &str) {
    use irmind_domain::{AuditEventKind, EvtxIngestSummaryV1, SourceManifestV2};
    use std::collections::BTreeMap;

    let store = LocalStore::open(home).unwrap();
    let entries = store.entries(&CaseId::parse(case).unwrap()).unwrap();
    let mut resolved = BTreeMap::new();
    let mut receipts = BTreeMap::new();
    for entry in &entries {
        if entry.kind == AuditEventKind::SourceManifestV2 {
            let manifest = SourceManifestV2::decode(&entry.payload).unwrap();
            let id = manifest.identity().unwrap();
            assert!(resolved.insert(manifest.source.source, Some(id)).is_none());
        } else if entry.kind == AuditEventKind::EvtxIngestSummaryV1 {
            let receipt = EvtxIngestSummaryV1::decode(&entry.payload).unwrap();
            assert!(receipts.insert(receipt.manifest.clone(), receipt).is_none());
        } else if let Some(IngestFileOutcome::Disposition { path, reason, .. }) =
            IngestFileOutcome::from_audit(entry).unwrap()
        {
            assert_eq!(
                reason,
                if path.contains("0699") {
                    FileReason::InvalidFormat
                } else {
                    FileReason::PipelineUnavailable
                }
            );
            assert!(resolved.insert(path, None).is_none());
        }
    }
    assert_eq!(resolved.len(), 700);
    assert_eq!(receipts.len(), 698);
    assert_eq!(
        receipts
            .values()
            .filter(|receipt| receipt.retained_records == 0)
            .count(),
        694
    );
    for i in 0..700 {
        let id = &resolved[&format!("equipo-ñ-{i:04}/Security.evtx")];
        if i >= 698 {
            assert!(id.is_none());
        } else {
            assert!(receipts.contains_key(id.as_ref().unwrap()));
        }
    }
}

#[cfg(unix)]
fn assert_signed_link_rejection(result: &str, outcomes: &[IngestFileOutcome]) {
    assert!(!result.contains('\u{1b}'), "{result}");
    assert!(result.contains("\\u{1b}"), "{result}");
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome, IngestFileOutcome::Disposition {
        path, identity: irmind_app::ingest_outcome::FileIdentity::Unavailable,
        reason: FileReason::Unavailable,
    } if path == "bad\u{1b}[31m.json"))
    );
}

#[cfg(unix)]
#[test]
#[ignore = "release benchmark with 10,000 filesystem entries"]
fn folder_ingest_ten_thousand_files() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    setup(&home);
    let evidence = scratch.path().join("delivery");
    fs::create_dir(&evidence).unwrap();
    for i in 0..10_000 {
        let (extension, contents) = match i {
            0..100 => ("json", EVENT),
            100..8_100 => ("sig", "synthetic signature sidecar"),
            _ => ("bin", "unrecognized synthetic record"),
        };
        let name = evidence.join(format!("{i:05}.{extension}"));
        if extension == "json" {
            fs::write(
                name,
                EVENT.replace("ConsoleLogin", &format!("ConsoleLogin{i}")),
            )
            .unwrap();
        } else {
            fs::write(name, contents).unwrap();
        }
    }
    let case = cli(
        &home,
        &[
            "case",
            "new",
            "Synthetic folder benchmark",
            "--scope",
            "local",
        ],
    );
    let case = case.trim();
    let root = evidence.to_str().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_irmind"));
    command
        .args(["--home", home.to_str().unwrap(), "tui", case])
        .env_remove("IRMIND_POLICY")
        .env_remove("IRMIND_SSE_DIAGNOSTICS_FILE");
    let mut ui = demo_session::DemoSession::spawn_sized(&command, 100, 40).unwrap();
    ui.timeout = std::time::Duration::from_secs(90);
    ui.expect("Unlock the configured file keystore").unwrap();
    ui.send(format!("{PHRASE}\r")).unwrap();
    ui.expect("Analyst public-key fingerprint").unwrap();
    ui.send("\r").unwrap();
    ui.expect("Synthetic folder benchmark").unwrap();
    let start = Instant::now();
    ui.send(format!("/ingest {root}\r")).unwrap();
    ui.expect("Folder queue · 1900 unresolved").unwrap();
    let queued = start.elapsed();
    ui.send("\u{e}").unwrap();
    ui.expect("08102.bin").unwrap();
    let start = Instant::now();
    ui.send("\u{f}").unwrap();
    ui.expect("Ingested 100 files · 9900 skipped · 0 failed")
        .unwrap();
    let resolved = start.elapsed();
    drop(ui);
    let start = Instant::now();
    let checked = cli(&home, &["verify", case, "--source-root", root]);
    let verify = start.elapsed();
    assert!(checked.contains("9900 skipped · 0 failed"), "{checked}");
    println!(
        "FOLDER_BENCH files=10000 recognized=100 unresolved=1900 companions=8000 queue_ms={} skip_and_sign_ms={} verify_ms={}",
        queued.as_millis(),
        resolved.as_millis(),
        verify.as_millis()
    );
}

#[cfg(feature = "parser-pcap")]
fn write_test_capture(path: &Path) {
    // One Ethernet frame carrying an empty UDP datagram.
    let mut packet = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ];
    let frame = [
        2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0,
        2, 4, 203, 0, 113, 9, 0xb0, 0x17, 0x23, 0x28, 0, 8, 0, 0,
    ];
    if path.extension().is_some_and(|ext| ext == "pcapng") {
        let mut block = Vec::new();
        // Section header, Ethernet interface and one enhanced packet block.
        for value in [
            0x0a0d_0d0a,
            28,
            0x1a2b_3c4d,
            1,
            u32::MAX,
            u32::MAX,
            28,
            1,
            20,
            1,
            65_535,
            20,
            6,
            76,
            0,
        ] {
            block.extend(value.to_le_bytes());
        }
        let micros = 1_769_999_000_000_001_u64.to_le_bytes();
        block.extend(&micros[4..]);
        block.extend(&micros[..4]);
        for value in [42_u32, 42] {
            block.extend(value.to_le_bytes());
        }
        block.extend(frame);
        block.extend([0, 0]);
        block.extend(76_u32.to_le_bytes());
        fs::write(path, block).unwrap();
        return;
    }
    for field in [1_769_999_000, 0, 42, 42] {
        packet.extend(u32::to_le_bytes(field));
    }
    packet.extend(frame);
    fs::write(path, packet).unwrap();
}

#[cfg(feature = "parser-pcap")]
#[test]
fn standard_capture_import_warns_once_and_capture_case_does_not_warn() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    let delivery = scratch.path().join("delivery");
    fs::create_dir(&delivery).unwrap();
    setup(&home);
    let pcap = delivery.join("capture.pcap");
    write_test_capture(&pcap);
    write_test_capture(&delivery.join("another.pcapng"));
    fs::write(delivery.join("events.jsonl"), EVENT).unwrap();
    let case = cli(
        &home,
        &["case", "new", "Standard case", "--scope", "local only"],
    );
    let single = run_cli(&home, &["ingest", case.trim(), pcap.to_str().unwrap()]);
    assert!(
        single.status.success(),
        "{}",
        String::from_utf8_lossy(&single.stderr)
    );
    assert!(
        String::from_utf8_lossy(&single.stderr).contains("This case does not save capture totals.")
    );
    let folder = run_cli(
        &home,
        &["ingest", case.trim(), delivery.to_str().unwrap(), "--json"],
    );
    assert!(
        folder.status.success(),
        "{}",
        String::from_utf8_lossy(&folder.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&folder.stdout).unwrap();
    let warnings = report["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1);
    assert!(
        warnings[0]
            .as_str()
            .unwrap()
            .contains(r#"irmind case new --capture "Network capture" --scope "local only""#)
    );
    assert_eq!(report["sources"].as_array().unwrap().len(), 2);
    assert_eq!(
        String::from_utf8_lossy(&folder.stderr)
            .matches("This case does not save capture totals.")
            .count(),
        1
    );
    let capture = cli(
        &home,
        &[
            "case",
            "new",
            "Capture case",
            "--scope",
            "local only",
            "--capture",
        ],
    );
    let acquired = cli(
        &home,
        &["ingest", capture.trim(), pcap.to_str().unwrap(), "--json"],
    );
    let acquired: serde_json::Value = serde_json::from_str(&acquired).unwrap();
    assert!(acquired["warnings"].as_array().unwrap().is_empty());
    assert_eq!(acquired["sources"].as_array().unwrap().len(), 1);
}

#[cfg(feature = "parser-pcap")]
#[test]
fn remote_case_capture_import_explains_the_separate_local_case() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    setup(&home);
    let pcap = scratch.path().join("capture.pcap");
    write_test_capture(&pcap);
    let remote = cli(
        &home,
        &[
            "case",
            "new",
            "Remote scope",
            "--scope",
            "v1;sources=aws;accounts=123456789012;hosts=example.invalid;from=2026-01-01T00:00:00Z;to=2026-02-01T00:00:00Z",
        ],
    );
    let remote = run_cli(&home, &["ingest", remote.trim(), pcap.to_str().unwrap()]);
    assert!(
        remote.status.success(),
        "{}",
        String::from_utf8_lossy(&remote.stderr)
    );
    assert!(
        String::from_utf8_lossy(&remote.stderr).contains("Create a separate local capture case")
    );
}

#[cfg(all(unix, feature = "parser-pcap"))]
#[test]
fn capture_import_can_be_cancelled_before_writing_evidence() {
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    setup(&home);
    let case = cli(
        &home,
        &[
            "case",
            "new",
            "Standard capture warning",
            "--scope",
            "local only",
        ],
    );
    let case = case.trim();
    let pcap = scratch.path().join("capture.pcap");
    write_test_capture(&pcap);
    let mut command = Command::new(env!("CARGO_BIN_EXE_irmind"));
    command
        .args(["--home", home.to_str().unwrap(), "tui", case])
        .env_remove("IRMIND_POLICY");
    let mut ui = demo_session::DemoSession::spawn_sized(&command, 110, 40).unwrap();
    ui.timeout = std::time::Duration::from_secs(30);
    ui.expect("Unlock the configured file keystore").unwrap();
    ui.send(format!("{PHRASE}\r")).unwrap();
    ui.expect("Analyst public-key fingerprint").unwrap();
    ui.send("\r").unwrap();
    ui.expect("Standard capture warning").unwrap();
    ui.send(format!("/ingest {}\r", pcap.display())).unwrap();
    ui.expect("Esc cancels").unwrap();
    ui.send("\u{1b}").unwrap();
    ui.expect("Capture import cancelled").unwrap();
    let store = LocalStore::open(&home).unwrap();
    let entries = store.entries(&CaseId::parse(case).unwrap()).unwrap();
    assert!(
        entries
            .iter()
            .all(|entry| entry.kind != irmind_domain::AuditEventKind::SourceManifestV2)
    );

    ui.send(format!("/ingest {}\r", pcap.display())).unwrap();
    ui.expect("Esc cancels").unwrap();
    ui.send("\r").unwrap();
    ui.expect("Ingested 1 file").unwrap();
    assert!(
        store
            .entries(&CaseId::parse(case).unwrap())
            .unwrap()
            .iter()
            .any(|entry| entry.kind == irmind_domain::AuditEventKind::SourceManifestV2)
    );
}
