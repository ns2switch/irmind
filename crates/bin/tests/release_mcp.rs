#![cfg(all(target_os = "linux", feature = "keystore-file"))]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use irmind_app::{
    SignerBackend, hex,
    mcp::{
        McpAdmission, McpAdmittedTool, McpToolDescriptor, PROTOCOL_REVISION,
        case_row_projection_digest,
    },
    sha256,
};
use irmind_domain::{Actor, CaseId};
use irmind_mod_keystore_file::FileKeystore;
use secrecy::SecretString;
use serde_json::json;
use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

#[path = "support/demo_session.rs"]
mod demo_session;
#[path = "support/terminal_screen.rs"]
mod terminal_screen;

const PASSPHRASE: &str = "synthetic release MCP test keystore";
const POLICY: &str = "version = 1\nmax_tool_calls_per_case = 20\nmax_model_result_bytes = 10000\nmax_model_tokens_per_case = 2000000\ndenied_tools = []\n";
const TOOL: &str = "observe_row";
const RESULT: &str = "Synthetic local MCP response";
const SERVER: &str = include_str!("fixtures/mcp-observe-row.py");

struct ReleaseCase {
    binary: PathBuf,
    home: PathBuf,
    policy: PathBuf,
}

impl ReleaseCase {
    fn command(&self) -> Command {
        let mut command = Command::new(&self.binary);
        command
            .arg("--home")
            .arg(&self.home)
            .arg("--policy")
            .arg(&self.policy);
        command.env_remove("IRMIND_LLM_MODULE").env("NO_COLOR", "1");
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut child = self
            .command()
            .args(["--passphrase-fd", "0"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{PASSPHRASE}").unwrap();
        child.wait_with_output().unwrap()
    }

    fn run_ok(&self, args: &[&str]) -> String {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }
}

#[test]
#[ignore = "requires the staged Linux distribution binary and system CPython"]
fn release_binary_mcp_v12() {
    let binary = PathBuf::from(std::env::var_os("IRMIND_RELEASE_BINARY").unwrap());
    let scratch = tempfile::tempdir().unwrap();
    let home = scratch.path().join("vault");
    fs::create_dir(&home).unwrap();
    let key = prepare_keystore(&home);
    let policy = scratch.path().join("policy.toml");
    fs::write(&policy, POLICY).unwrap();
    let case = ReleaseCase {
        binary,
        home,
        policy,
    };
    let runtime = prepare_runtime(&case);
    let program = hex(&sha256(SERVER.as_bytes()));
    store(&case.home.join("mcp/programs"), &program, SERVER.as_bytes());
    let receipt = admit(&case, &runtime, &program);

    let case_id = case.run_ok(&["case", "new", "Synthetic MCP release", "--scope", "local"]);
    let case_id = case_id.trim();
    CaseId::parse(case_id).unwrap();
    let source = scratch.path().join("record.json");
    let evidence = br#"{"eventTime":"2026-11-29T12:00:00Z","actor":"synthetic"}"#;
    fs::write(&source, evidence).unwrap();
    case.run_ok(&[
        "ingest",
        case_id,
        source.to_str().unwrap(),
        "--parser",
        "parser-json",
    ]);
    let evidence = hex(&sha256(evidence));
    let call = ["mcp", "call", case_id, &receipt, TOOL, &evidence, "0"];
    let no_runtime = case.run_ok(&call);
    assert!(!no_runtime.contains(RESULT));
    let enabled = ["--enable-local-mcp"]
        .into_iter()
        .chain(call)
        .collect::<Vec<_>>();
    assert!(
        case.run_ok(&enabled).contains(RESULT),
        "the exact admitted read must reach CPython"
    );

    let program_path = case.home.join("mcp/programs").join(&program);
    fs::write(program_path, b"print('tampered runtime content')").unwrap();
    assert!(!String::from_utf8_lossy(&case.run(&enabled).stdout).contains(RESULT));
    case.run_ok(&[
        "verify",
        case_id,
        "--source-root",
        scratch.path().to_str().unwrap(),
    ]);
    case.run_ok(&["seal", case_id]);
    verify_export(&case, case_id, scratch.path(), &key);
}

fn verify_export(case: &ReleaseCase, case_id: &str, scratch: &Path, key: &str) {
    let archive = scratch.join("mcp-v12.irmind");
    case.run_ok(&["export", case_id, archive.to_str().unwrap()]);
    let bytes = fs::read(&archive).unwrap();
    assert!(bytes.starts_with(b"IRMIND-EXPORT-V12\0"));
    for proof in [RESULT, "irmind-mcp-call-v1", "irmind-mcp-admission-v1:"] {
        assert!(
            bytes
                .windows(proof.len())
                .any(|window| window == proof.as_bytes())
        );
    }
    let verify = |path: &Path| {
        Command::new(&case.binary)
            .arg("--home")
            .arg(scratch.join("unused"))
            .args([
                "verify-export",
                path.to_str().unwrap(),
                "--expected-key",
                key,
            ])
            .output()
            .unwrap()
    };
    assert!(verify(&archive).status.success());
    let mut changed = bytes;
    *changed.last_mut().unwrap() ^= 1;
    let altered = scratch.join("changed.irmind");
    fs::write(&altered, changed).unwrap();
    assert!(!verify(&altered).status.success());
    assert!(!scratch.join("unused").exists());
}

fn prepare_keystore(home: &Path) -> String {
    let phrase = SecretString::from(PASSPHRASE.to_owned());
    let backend = FileKeystore::open(home, &phrase, true).unwrap();
    let analyst = backend.create(Actor::Analyst).unwrap();
    let fingerprint = hex(&sha256(&analyst.public_key()));
    fs::write(
        home.join("keystore.toml"),
        format!("[keystore]\nsigner = \"file\"\nsecrets = \"file\"\nanalyst_key_fingerprint = \"{fingerprint}\"\n"),
    ).unwrap();
    fingerprint
}

fn prepare_runtime(case: &ReleaseCase) -> String {
    let minor = if Path::new("/usr/bin/python3.12").exists() {
        "12"
    } else {
        "11"
    };
    let bytes = case.run_ok(&[
        "mcp",
        "profile",
        "--minor",
        minor,
        "--library",
        "libc.so.6",
        "--library",
        "libm.so.6",
        "--library",
        "libz.so.1",
        "--library",
        "libexpat.so.1",
        "--library",
        "libffi.so.8",
        "--library",
        "libgcc_s.so.1",
    ]);
    let digest = hex(&sha256(bytes.as_bytes()));
    store(&case.home.join("mcp/profiles"), &digest, bytes.as_bytes());
    digest
}

fn store(directory: &Path, digest: &str, bytes: &[u8]) {
    fs::create_dir_all(directory).unwrap();
    fs::write(directory.join(digest), bytes).unwrap();
}

fn admit(case: &ReleaseCase, runtime: &str, program: &str) -> String {
    let descriptor: McpToolDescriptor = serde_json::from_value(json!({
        "name": TOOL, "description": "Read one synthetic occurrence",
        "inputSchema": {"type":"object","properties":{
            "source":{"type":"string","minLength":64,"maxLength":64},
            "row":{"type":"integer","maximum":99999}},
            "required":["source","row"],"additionalProperties":false}
    }))
    .unwrap();
    let approved = McpAdmission {
        version: 1,
        id: "00000000-0000-4000-8000-000000000081".into(),
        program: program.into(),
        runtime: runtime.into(),
        protocol: PROTOCOL_REVISION.into(),
        policy: hex(&sha256(POLICY.as_bytes())),
        tools: vec![McpAdmittedTool {
            name: TOOL.into(),
            descriptor: hex(&descriptor.digest().unwrap()),
            projection: hex(&case_row_projection_digest()),
            risk: 0,
        }],
    };
    let path = case.home.join("reviewed.json");
    fs::write(&path, serde_json::to_vec(&approved).unwrap()).unwrap();
    let mut command = case.command();
    command.args(["--enable-local-mcp", "mcp", "admit", path.to_str().unwrap()]);
    let mut terminal = demo_session::DemoSession::spawn_sized(&command, 140, 50).unwrap();
    terminal
        .expect("Keystore passphrase (input hidden)")
        .unwrap();
    terminal.send(format!("{PASSPHRASE}\r")).unwrap();
    terminal
        .expect("to sign this exact local MCP admission")
        .unwrap();
    terminal
        .send(format!("{}\r", hex(&approved.identity().unwrap())))
        .unwrap();
    let screen = terminal
        .expect_screen_matching("the full signed MCP admission digest", |screen| {
            printed_admission_digest(screen).is_some()
        })
        .unwrap();
    terminal.expect_exit().unwrap();
    printed_admission_digest(&screen).unwrap().to_owned()
}

fn printed_admission_digest(screen: &str) -> Option<&str> {
    screen.lines().find_map(|line| {
        let (_, digest) = line.split_once("MCP admission SHA-256 ")?;
        let digest = digest.trim_end();
        (digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then_some(digest)
    })
}
