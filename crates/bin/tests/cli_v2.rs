#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]
#![cfg(all(feature = "keystore-file", feature = "parser-json"))]

use irmind_app::{AuditLog, EvidenceGraph as _, SignerBackend as _, artifact_catalog, hex, sha256};
use irmind_domain::{Actor, CaseId, ParquetArtifact};
use irmind_mod_keystore_file::FileKeystore;
use secrecy::SecretString;
use std::{
    io::Write as _,
    path::Path,
    process::{Command, Stdio},
};

const PASSPHRASE: &str = "Synthetic CLI precise-ingestion test passphrase";

fn configure(root: &Path) {
    let backend =
        FileKeystore::open(root, &SecretString::from(PASSPHRASE.to_owned()), true).unwrap();
    let signer = backend.create(Actor::Analyst).unwrap();
    let fingerprint = hex(&sha256(&signer.public_key()));
    let config = root.join("keystore.toml");
    std::fs::write(&config, format!("[keystore]\nsigner = \"file\"\nsecrets = \"file\"\nanalyst_key_fingerprint = \"{fingerprint}\"\n")).unwrap();
    irmind_fs::private_file(&config).unwrap();
}

fn run(root: &Path, args: &[&str]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_irmind"))
        .arg("--home")
        .arg(root)
        .args(["--passphrase-fd", "0"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PASSPHRASE}\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[cfg(unix)]
#[path = "support/demo_session.rs"]
mod demo_session;
#[cfg(unix)]
#[path = "support/terminal_screen.rs"]
mod terminal_screen;

#[cfg(unix)]
fn with_synthetic_descriptor(
    home: &Path,
    script: &str,
    action: impl FnOnce(&mut demo_session::DemoSession),
) {
    let path = home.join("keystore.toml");
    std::fs::File::open(&path)
        .unwrap()
        .set_times(
            std::fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_mins(1)),
        )
        .unwrap();
    let before = std::fs::read(&path).unwrap();
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    let mut command = Command::new("sh");
    command
        .args(["-c", script, "keystore-test", env!("CARGO_BIN_EXE_irmind")])
        .arg(home)
        .arg(PASSPHRASE)
        .env("TERM", "xterm-256color")
        .env("NO_COLOR", "1");
    let mut session = demo_session::DemoSession::spawn_sized(&command, 110, 40).unwrap();
    action(&mut session);
    session.expect_exit().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        modified
    );
}

#[cfg(unix)]
#[test]
fn tui_descriptor_unlocks_and_quits_without_prompt_or_configuration_write() {
    let home = tempfile::tempdir().unwrap();
    configure(home.path());
    with_synthetic_descriptor(
        home.path(),
        // Preserve the PTY's original stdin and give the executable its own
        // descriptor. A shell pipeline can change the terminal lifecycle on Darwin.
        concat!(
            r#"exec "$1" --home "$2" --passphrase-fd 3 2>"$2"/descriptor-pty.stderr 3<<EOF"#,
            "\n$3\r\nEOF\n",
        ),
        |session| {
            session.expect("Signing key: available").unwrap();
            assert!(!session.screen_text().contains("Unlock the configured"));
            session
                .send("\x1b")
                .map_err(|error| {
                    use std::io::Read as _;
                    let mut diagnostics = String::new();
                    if let Ok(file) = std::fs::File::open(home.path().join("descriptor-pty.stderr"))
                    {
                        let _ = file.take(2_048).read_to_string(&mut diagnostics);
                    }
                    format!("unlocked TUI stopped accepting input: {error}; stderr: {diagnostics}")
                })
                .unwrap();
            session.expect("Find cases or type").unwrap();
            session.send("/quit\r").unwrap();
            session.expect("Exit IRMind?").unwrap();
            session.send("\r").unwrap();
        },
    );
}

#[cfg(unix)]
#[test]
fn serve_descriptor_does_not_replace_terminal_admission_or_write_configuration() {
    let home = tempfile::tempdir().unwrap();
    configure(home.path());
    let case = run(
        home.path(),
        &["case", "new", "Synthetic RPC gate", "--scope", "local"],
    );
    let case = case.trim();
    let script = format!(
        r#"(
            printf 'IRMIND-RPC-V1\000' |
              "$1" --home "$2" --passphrase-fd 3 serve {case} > "$2"/protocol-test.out
        ) <<EOF 3<&0
$3
EOF"#
    );
    with_synthetic_descriptor(home.path(), &script, |session| {
        session
            .expect("IRMind local client requests access")
            .unwrap();
        assert_eq!(
            std::fs::metadata(home.path().join("protocol-test.out"))
                .unwrap()
                .len(),
            0
        );
        session.send(format!("{case}\r")).unwrap();
    });
    let wire = std::fs::read(home.path().join("protocol-test.out")).unwrap();
    assert_eq!(wire, b"IRMIND-RPC-V1\0");
}

#[test]
fn serve_cannot_take_a_keystore_passphrase_from_protocol_input() {
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_irmind"))
        .arg("--home")
        .arg(root.path())
        .args([
            "--passphrase-fd",
            "0",
            "serve",
            "10000000-0000-4000-8000-000000000001",
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(if cfg!(windows) {
        "reserves stdin"
    } else {
        "separate --passphrase-fd"
    }));
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[cfg(unix)]
#[test]
fn serve_rejects_a_separate_descriptor_that_aliases_its_protocol() {
    let root = tempfile::tempdir().unwrap();
    let output = Command::new("sh")
        .args([
            "-c",
            r#"exec "$1" --home "$2" --passphrase-fd 3 serve 10000000-0000-4000-8000-000000000001 3<&0"#,
            "keystore-test",
            env!("CARGO_BIN_EXE_irmind"),
        ])
        .arg(root.path())
        .stdin(Stdio::piped())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("aliases a standard stream"));
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
fn automation_ingests_mapped_artifacts_and_reopens_without_writing() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("data");
    std::fs::create_dir(&home).unwrap();
    configure(&home);
    let id = run(
        &home,
        &["case", "new", "Synthetic CLI case", "--scope", "local only"],
    );
    let id = CaseId::parse(id.trim()).unwrap();
    let input = root.path().join("events.json");
    std::fs::write(&input, br#"{"Records":[{"eventTime":"2026-11-01T00:00:00.000001900Z","eventName":"SyntheticLogin"}]}"#).unwrap();
    run(&home, &["ingest", id.as_str(), input.to_str().unwrap()]);
    let store = irmind_infra::LocalStore::open(&home).unwrap();
    let before = store.entries(&id).unwrap();
    let catalog = artifact_catalog(&before).unwrap();
    assert!(!catalog.active.is_empty());
    assert!(
        catalog
            .active
            .iter()
            .all(|a| matches!(a, ParquetArtifact::V3(_)))
    );
    assert_eq!(
        store.timeline(&id, 10).unwrap()[0].at,
        "2026-11-01T00:00:00.000001900Z"
    );
    drop(store);
    let config = home.join("keystore.toml");
    let bytes = std::fs::read(&config).unwrap();
    let modified = std::fs::metadata(&config).unwrap().modified().unwrap();
    run(&home, &["case", "show", id.as_str()]);
    assert_eq!(std::fs::read(&config).unwrap(), bytes);
    assert_eq!(
        std::fs::metadata(&config).unwrap().modified().unwrap(),
        modified
    );
    let store = irmind_infra::LocalStore::open(&home).unwrap();
    let after = store.entries(&id).unwrap();
    assert_eq!(
        before.iter().map(|e| e.hash).collect::<Vec<_>>(),
        after.iter().map(|e| e.hash).collect::<Vec<_>>()
    );
}

#[cfg(feature = "parser-pcap")]
#[test]
fn pcap_ingest_counts_application_packets_and_resolves_readable_citations() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("data");
    std::fs::create_dir(&home).unwrap();
    configure(&home);
    let id = run(
        &home,
        &[
            "case",
            "new",
            "Synthetic packet capture",
            "--scope",
            "local only",
        ],
    );
    let id = id.trim();

    // The test consumes the published synthetic vectors. The suffix is
    // deliberately unrelated to PCAP.
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/development/vectors/pcap-b0.json"
    ))
    .unwrap();
    let vectors = vectors["vectors"].as_array().unwrap();
    let names = [
        "dns-single-query",
        "tls-single-client-hello",
        "http-single-request",
    ];
    let mut capture = Vec::new();
    let mut offsets = Vec::new();
    for name in names {
        let vector = vectors
            .iter()
            .find(|vector| vector["name"] == name)
            .unwrap();
        let mut data = vector["bytes_hex"]
            .as_str()
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        if capture.is_empty() {
            capture.extend(&data[..24]);
        }
        data[24..28].copy_from_slice(&1_780_000_000_u32.to_le_bytes());
        offsets.push(capture.len());
        capture.extend(&data[24..]);
    }
    let source = root.path().join("packets.unrelated");
    std::fs::write(&source, &capture).unwrap();
    let outcome = run(&home, &["ingest", id, source.to_str().unwrap()]);
    assert!(outcome.contains("PCAP 3 packets"), "{outcome}");
    assert!(
        outcome.contains("DNS 1 · TLS ClientHello 1 · HTTP requests 1"),
        "{outcome}"
    );
    let hash = hex(&sha256(&capture));
    for (index, protocol) in ["dns", "tls-client-hello", "http"].into_iter().enumerate() {
        let raw = run(&home, &["raw-records", id, &hash, &index.to_string()]);
        let fields: serde_json::Value =
            serde_json::from_str(&raw[raw.find('{').unwrap()..]).unwrap();
        assert_eq!(fields["packet_index"], index);
        let offset = fields["decoded_offset"].as_str().unwrap().replace('_', "");
        assert_eq!(
            u64::from_str_radix(&offset[2..], 16).unwrap(),
            offsets[index] as u64
        );
        assert_eq!(fields["capture_clock"]["ticks"].as_str().unwrap().len(), 19);
        assert_eq!(fields["application"], protocol);
        assert!(fields.get("payload").is_none());
    }
    for (query, expected_index) in [
        ("@pcap:dns-names", 0),
        ("@pcap:tls-sni", 1),
        ("@pcap:http-hosts", 2),
    ] {
        let output = run(&home, &["text-search", id, query, "--limit", "1"]);
        let result: serde_json::Value =
            serde_json::from_str(&output[output.find('{').unwrap()..]).unwrap();
        assert_eq!(result["partial"], false);
        assert_eq!(result["rows"][0]["packets"], 1);
        assert_eq!(
            result["rows"][0]["first"],
            format!("{hash}#{expected_index}@0x{:x}", offsets[expected_index])
        );
    }
    let output = run(
        &home,
        &["text-search", id, "@pcap:tcp-bytes", "--limit", "2"],
    );
    let result: serde_json::Value =
        serde_json::from_str(&output[output.find('{').unwrap()..]).unwrap();
    assert_eq!(result["partial"], false);
    assert_eq!(result["evictions"], 0);
    assert_eq!(result["rows"][0]["protocol"], "tcp");
    assert_eq!(result["rows"][0]["forward"]["packets"], 1);
    let evidence = run(&home, &["case", "show", id]);
    assert!(evidence.contains("Synthetic packet capture"));
    let rebuilt = run(
        &home,
        &[
            "verify-graph",
            id,
            "--source-root",
            root.path().to_str().unwrap(),
        ],
    );
    assert!(rebuilt.contains("rebuilt and compared 1 Parquet sources"));
}

#[cfg(feature = "parser-pcap")]
#[test]
fn packet_capture_gzip_and_arp_survive_ingestion_and_replay() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("data");
    std::fs::create_dir(&home).unwrap();
    configure(&home);
    let id = run(
        &home,
        &["case", "new", "Synthetic captures", "--scope", "local only"],
    );
    let id = id.trim();
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../docs/development/vectors/pcap-b0.json"
    ))
    .unwrap();
    for (name, filename) in [
        ("gzip-two-members", "gzip.input"),
        ("pcap-arp-probe", "arp.input"),
    ] {
        let vector = vectors["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vector| vector["name"] == name)
            .unwrap();
        let data = vector["bytes_hex"]
            .as_str()
            .unwrap()
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect::<Vec<_>>();
        let source = root.path().join(filename);
        std::fs::write(&source, &data).unwrap();
        let outcome = run(&home, &["ingest", id, source.to_str().unwrap()]);
        assert!(
            outcome.contains("PCAP 1 packets · 0 undecoded"),
            "{outcome}"
        );
        let hash = hex(&sha256(&data));
        let raw = run(&home, &["raw-records", id, &hash, "0"]);
        let fields: serde_json::Value =
            serde_json::from_str(&raw[raw.find('{').unwrap()..]).unwrap();
        assert_eq!(fields["decoded_offset"], "0x00000000_00000018");
        if name == "pcap-arp-probe" {
            assert_eq!(fields["arp"]["operation"], "request");
            assert_eq!(fields["arp"]["probe"], true);
            assert_eq!(fields["arp"]["sender_ip"], "0.0.0.0");
            assert!(fields.get("source_ip").is_none());
            assert_eq!(fields["network_protocol"], "arp");
        }
        assert!(fields.get("payload").is_none());
    }
    let rebuilt = run(
        &home,
        &[
            "verify-graph",
            id,
            "--source-root",
            root.path().to_str().unwrap(),
        ],
    );
    assert!(
        rebuilt.contains("rebuilt and compared 2 Parquet sources"),
        "{rebuilt}"
    );
    let seal = run(&home, &["seal", id]);
    let expected_key = seal.split_whitespace().last().unwrap();
    let export = root.path().join("case.export");
    run(
        &home,
        &[
            "export",
            id,
            export.to_str().unwrap(),
            "--source-root",
            root.path().to_str().unwrap(),
        ],
    );
    let verified = run(
        &home,
        &[
            "verify-export",
            export.to_str().unwrap(),
            "--expected-key",
            expected_key,
        ],
    );
    assert!(
        verified.to_ascii_lowercase().contains("verified"),
        "{verified}"
    );
}
