use super::{INPUT_BYTES, MODULE_BYTES, OUTPUT_BYTES, READY, WORKER};
use irmind_app::{
    CancellationToken, Signer, async_trait, hex,
    hooks::{ConstrainedLocalRunner, HookAdmission, HookFailure, HookRuntime},
    sha256, sha256_stream,
};
use std::io::{self, Read};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, Command};

pub(crate) fn runtime(home: &Path, agent: Arc<dyn Signer>) -> anyhow::Result<HookRuntime> {
    Ok(HookRuntime::new(
        Arc::new(Runner {
            home: home.canonicalize()?,
        }),
        agent,
    )?)
}

struct Runner {
    home: PathBuf,
}

impl Runner {
    fn program(&self, admission: &HookAdmission) -> Result<Vec<u8>, HookFailure> {
        admission.payload().map_err(|_| HookFailure::Unavailable)?;
        if Some(admission.runtime.as_str()) != profile() {
            return Err(HookFailure::Unavailable);
        }
        let source = self
            .home
            .join("hooks")
            .join("programs")
            .join(&admission.program);
        let limit = NonZeroU64::new(MODULE_BYTES as u64).ok_or(HookFailure::Unavailable)?;
        let mut file = irmind_process_containment::seal_mcp_input(&source, limit)
            .map_err(|_| HookFailure::Unavailable)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_| HookFailure::Unavailable)?;
        if hex(&sha256(&bytes)) != admission.program || bytes.is_empty() {
            return Err(HookFailure::Unavailable);
        }
        Ok(bytes)
    }
}

#[async_trait]
impl ConstrainedLocalRunner for Runner {
    fn profile_digest(&self) -> Option<&str> {
        profile()
    }

    fn verify_profile(&self, admission: &HookAdmission) -> Result<(), HookFailure> {
        let bytes = self.program(admission)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| HookFailure::Unavailable)?;
        runtime
            .block_on(self.invoke(admission, &bytes, None, &CancellationToken::new()))
            .map(drop)
    }

    async fn run(
        &self,
        admission: &HookAdmission,
        input: &[u8],
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, HookFailure> {
        if cancel.is_cancelled() {
            return Err(HookFailure::Cancelled);
        }
        if input.is_empty() || input.len() > (admission.max_input_bytes as usize).min(INPUT_BYTES) {
            return Err(HookFailure::Unavailable);
        }
        let bytes = self.program(admission)?;
        self.invoke(admission, &bytes, Some(input), cancel).await
    }
}

impl Runner {
    async fn invoke(
        &self,
        admission: &HookAdmission,
        module: &[u8],
        input: Option<&[u8]>,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, HookFailure> {
        let directory = tempfile::Builder::new()
            .prefix("hook-")
            .tempdir_in(&self.home)
            .map_err(|_| HookFailure::Unavailable)?;
        std::fs::write(
            directory.path().join("irmind-containment-canary"),
            b"local canary",
        )
        .map_err(|_| HookFailure::Unavailable)?;
        let mut command = Command::new("/proc/self/exe");
        command.args([WORKER, &std::process::id().to_string(), &admission.program]);
        if input.is_none() {
            command.arg("--validate");
        }
        let mut child = command
            .env_clear()
            .current_dir(directory.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| HookFailure::Unavailable)?;
        let wall_time = Duration::from_millis(u64::from(admission.timeout_ms));
        let result = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(HookFailure::Cancelled),
            result = tokio::time::timeout(wall_time, exchange(&mut child, module, input, admission)) => {
                result.unwrap_or(Err(HookFailure::TimedOut))
            }
        };
        if result.is_err() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        result
    }
}

async fn exchange(
    child: &mut Child,
    wasm: &[u8],
    input: Option<&[u8]>,
    admission: &HookAdmission,
) -> Result<Vec<u8>, HookFailure> {
    let stderr = child.stderr.as_mut().ok_or(HookFailure::Unavailable)?;
    let mut witness = [0; READY.len()];
    stderr
        .read_exact(&mut witness)
        .await
        .map_err(|_| HookFailure::Unavailable)?;
    if witness != READY {
        return Err(HookFailure::Unavailable);
    }
    let mut stdin = child.stdin.take().ok_or(HookFailure::Unavailable)?;
    write_frame(&mut stdin, wasm)
        .await
        .map_err(|_| HookFailure::Unavailable)?;
    if let Some(input) = input {
        write_frame(&mut stdin, input)
            .await
            .map_err(|_| HookFailure::Unavailable)?;
    }
    drop(stdin);
    let stdout = child.stdout.as_mut().ok_or(HookFailure::InvalidResponse)?;
    if input.is_none() {
        if stdout
            .read(&mut [0])
            .await
            .map_err(|_| HookFailure::InvalidResponse)?
            != 0
            || !child.wait().await.is_ok_and(|status| status.success())
        {
            return Err(HookFailure::InvalidResponse);
        }
        return Ok(Vec::new());
    }
    let len = stdout
        .read_u32()
        .await
        .map_err(|_| HookFailure::InvalidResponse)? as usize;
    if !(1..=(admission.max_output_bytes as usize).min(OUTPUT_BYTES)).contains(&len) {
        return Err(HookFailure::InvalidResponse);
    }
    let mut response = vec![0; len];
    stdout
        .read_exact(&mut response)
        .await
        .map_err(|_| HookFailure::InvalidResponse)?;
    if stdout
        .read(&mut [0])
        .await
        .map_err(|_| HookFailure::InvalidResponse)?
        != 0
        || !child.wait().await.is_ok_and(|status| status.success())
    {
        return Err(HookFailure::InvalidResponse);
    }
    Ok(response)
}

async fn write_frame(pipe: &mut tokio::process::ChildStdin, bytes: &[u8]) -> io::Result<()> {
    pipe.write_u32(u32::try_from(bytes.len()).map_err(io::Error::other)?)
        .await?;
    pipe.write_all(bytes).await
}

pub(crate) fn profile() -> Option<&'static str> {
    static PROFILE: OnceLock<Option<String>> = OnceLock::new();
    PROFILE
        .get_or_init(|| {
            let mut executable = std::fs::File::open("/proc/self/exe").ok()?;
            let mut success = true;
            let digest = sha256_stream(&mut |emit| {
                emit(b"irmind-linux-wasmi-hook-profile-v1\0");
                let mut buffer = vec![0; 64 * 1024];
                loop {
                    match executable.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(count) => emit(&buffer[..count]),
                        Err(_) => {
                            success = false;
                            break;
                        }
                    }
                }
            });
            success.then(|| hex(&digest))
        })
        .as_deref()
}
