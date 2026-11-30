use anyhow::{Context as _, Result, anyhow, bail};
use irmind_app::{
    AppError, CancellationToken, Engine, Signer, async_trait, hex,
    mcp::{
        AdmittedLocalProgram, ConstrainedLocalRunner, LocalSession, MAX_FRAME_BYTES, McpAdmission,
        McpError, McpRuntime,
    },
    sha256,
};
use irmind_process_containment::seal_mcp_input;
use std::{
    fs::File,
    io::{self, BufRead as _, BufReader, Read as _, Write as _},
    num::NonZeroU64,
    path::{Path, PathBuf},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio},
    sync::Arc,
};

mod profile;
mod stdlib;

const BRIDGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/mcp-policy.so"));
const POLICY_ENTRY: Option<&str> = option_env!("IRMIND_MCP_EMBEDDED_ENTRY");
const INTERNAL: &str = "--irmind-mcp-worker-v1";
const READY: &[u8] = b"IRMIND-MCP-CONTAINED-v1\n";
const MAX_PROFILE: NonZeroU64 = NonZeroU64::new(16 << 10).unwrap();
const MAX_PROGRAM: NonZeroU64 = NonZeroU64::new(1 << 20).unwrap();
const MAX_ADMISSION: NonZeroU64 = NonZeroU64::new(256 << 10).unwrap();

pub(super) fn runtime(home: &Path, agent: Arc<dyn Signer>) -> Result<McpRuntime> {
    available_entry()?;
    let home = home.canonicalize()?;
    Ok(McpRuntime::new(Arc::new(Runner { home }), agent)?)
}

pub(super) fn capture_profile(minor: u8, libs: &[String]) -> Result<()> {
    available_entry()?;
    let profile = profile::Profile::capture(minor, libs, BRIDGE)?;
    let bytes = serde_json::to_vec(&profile)?;
    eprintln!("MCP runtime SHA-256 {}", hex(&sha256(&bytes)));
    io::stdout().write_all(&bytes)?;
    Ok(())
}

pub(super) fn admit(engine: &Engine<'_>, path: &Path, cancel: &CancellationToken) -> Result<()> {
    let file = absolute(path)?;
    let (_, bytes) = read_sealed(&file, MAX_ADMISSION)?;
    let admission: McpAdmission = serde_json::from_slice(&bytes)?;
    // Validate before echoing anything. Names and digests have closed formats.
    admission.payload()?;
    let identity = hex(&admission.identity()?);
    eprintln!("Local MCP server SHA-256 {}", admission.program);
    eprintln!("Local MCP runtime SHA-256 {}", admission.runtime);
    eprintln!("Policy SHA-256 {}", admission.policy);
    for tool in &admission.tools {
        eprintln!("Read tool {} · descriptor {}", tool.name, tool.descriptor);
    }
    let answer = rpassword::prompt_password(format!(
        "Type {identity} to sign this exact local MCP admission: "
    ))
    .context("confirm MCP admission on the local terminal")?;
    if answer != identity {
        bail!("Local MCP admission declined");
    }
    let entry = engine.admit_mcp(&admission, cancel)?;
    println!("MCP admission SHA-256 {}", hex(&entry.hash));
    Ok(())
}

pub(super) fn retire(engine: &Engine<'_>, hash: &str, reason: String) -> Result<()> {
    if !is_digest(hash) {
        bail!("Expected the exact MCP admission SHA-256");
    }
    let answer =
        rpassword::prompt_password(format!("Type {hash} to retire this local MCP admission: "))
            .context("confirm MCP retirement on the local terminal")?;
    if answer != hash {
        bail!("Local MCP retirement declined");
    }
    let mut bytes = [0; 32];
    for (index, value) in bytes.iter_mut().enumerate() {
        *value = u8::from_str_radix(&hash[2 * index..2 * index + 2], 16)?;
    }
    engine.retire_mcp(bytes, reason)?;
    Ok(())
}

pub(super) fn run_worker_if_requested() -> Result<bool> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(INTERNAL)) {
        return Ok(false);
    }
    let args: Vec<_> = args.collect();
    let [parent, home, runtime, program] = args.as_slice() else {
        bail!("Invalid local MCP launch");
    };
    let parent = parent
        .to_str()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| anyhow!("Invalid local MCP launcher"))?;
    let runtime = runtime
        .to_str()
        .filter(|value| is_digest(value))
        .ok_or_else(|| anyhow!("Invalid local MCP runtime hash"))?;
    let program = program
        .to_str()
        .filter(|value| is_digest(value))
        .ok_or_else(|| anyhow!("Invalid local MCP program hash"))?;
    let entry = available_entry()?;
    let home = Path::new(home);
    let data = home.join("mcp");
    let (_, profile_bytes) = read_sealed(&data.join("profiles").join(runtime), MAX_PROFILE)?;
    if hex(&sha256(&profile_bytes)) != runtime {
        bail!("Local MCP runtime changed");
    }
    let profile: profile::Profile = serde_json::from_slice(&profile_bytes)?;
    if serde_json::to_vec(&profile)? != profile_bytes {
        bail!("Local MCP runtime was not captured by IRMind");
    }
    let inputs = profile.authenticate(BRIDGE)?;
    let (program_file, program_bytes) =
        read_sealed(&data.join("programs").join(program), MAX_PROGRAM)?;
    if hex(&sha256(&program_bytes)) != program {
        bail!("Local MCP server changed");
    }
    drop(program_bytes);
    inputs.runtime(entry).exec(&program_file, parent)?;
    Ok(true)
}

fn read_sealed(path: &Path, limit: NonZeroU64) -> io::Result<(File, Vec<u8>)> {
    let mut file = seal_mcp_input(path, limit)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok((file, bytes))
}

fn absolute(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_owned())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn available_entry() -> Result<&'static str> {
    POLICY_ENTRY
        .filter(|_| !BRIDGE.is_empty())
        .ok_or_else(|| anyhow!("This build has no authenticated Linux MCP launcher"))
}

fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

struct Runner {
    home: PathBuf,
}

#[async_trait]
impl ConstrainedLocalRunner for Runner {
    async fn launch(
        &self,
        program: AdmittedLocalProgram<'_>,
        cancel: &CancellationToken,
    ) -> Result<Box<dyn LocalSession>, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let body = program.admission().body();
        let work = tempfile::Builder::new()
            .prefix("mcp-")
            .tempdir_in(&self.home)
            .map_err(|_| McpError::Unavailable)?;
        std::fs::write(
            work.path().join("irmind-containment-canary"),
            b"native containment check",
        )
        .map_err(|_| McpError::Unavailable)?;
        let child = Command::new("/proc/self/exe")
            .args([INTERNAL, &std::process::id().to_string()])
            .arg(&self.home)
            .args([&body.runtime, &body.program])
            .env_clear()
            .current_dir(work.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| McpError::Unavailable)?;
        let mut session = Session::new(child, work);
        let stderr = session.child.stderr.take().ok_or(McpError::Unavailable)?;
        if !tokio::task::spawn_blocking(move || witness(stderr))
            .await
            .unwrap_or(false)
        {
            return Err(McpError::Unavailable.into());
        }
        Ok(Box::new(session))
    }
}

fn witness(stderr: ChildStderr) -> bool {
    // The first diagnostic belongs to the trusted bootstrap. Keep the rest
    // out of the case and out of the model transcript.
    let mut ready = Vec::new();
    BufReader::new(stderr)
        .take(64)
        .read_until(b'\n', &mut ready)
        .is_ok()
        && ready == READY
}

struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<BufReader<ChildStdout>>,
    _work: tempfile::TempDir,
}

impl Session {
    fn new(mut child: Child, work: tempfile::TempDir) -> Self {
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().map(BufReader::new);
        Self {
            child,
            stdin,
            stdout,
            _work: work,
        }
    }
}

#[async_trait]
impl LocalSession for Session {
    async fn send(&mut self, frame: &[u8], cancel: &CancellationToken) -> Result<(), AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if frame.len() > MAX_FRAME_BYTES || !frame.ends_with(b"\n") {
            return Err(McpError::Frame.into());
        }
        let mut stdin = self.stdin.take().ok_or(McpError::Protocol)?;
        let frame = frame.to_vec();
        self.stdin = Some(
            tokio::task::spawn_blocking(move || stdin.write_all(&frame).map(|()| stdin))
                .await
                .map_err(|_| McpError::Protocol)?
                .map_err(|_| McpError::Protocol)?,
        );
        Ok(())
    }

    async fn receive(
        &mut self,
        max_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let mut stdout = self.stdout.take().ok_or(McpError::Protocol)?;
        let max = max_bytes.min(MAX_FRAME_BYTES);
        let (stdout, frame) = tokio::task::spawn_blocking(move || {
            let mut frame = Vec::new();
            (&mut stdout)
                .take(u64::try_from(max).unwrap_or(0) + 1)
                .read_until(b'\n', &mut frame)?;
            Ok::<_, io::Error>((stdout, frame))
        })
        .await
        .map_err(|_| McpError::Protocol)?
        .map_err(|_| McpError::Protocol)?;
        self.stdout = Some(stdout);
        if frame.len() > max || !frame.ends_with(b"\n") {
            return Err(McpError::Frame.into());
        }
        Ok(frame)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
