#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic)]

use irmind_process_containment::{enter_hook, enter_mcp, seal_mcp_input};
use rustix::process::{Pid, PidfdFlags, getpid, pidfd_open};
use std::{
    env,
    fs::{self, File},
    io::{self, BufRead as _, BufReader, Read as _, Write as _},
    num::NonZeroU64,
    os::unix::{
        net::{UnixListener, UnixStream},
        process::ExitStatusExt as _,
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

const FIXTURE: &str = "synthetic MCP script contents";
const WITNESS: &str = "native MCP witness";
const WAIT: Duration = Duration::from_secs(5);

fn command(role: &str, directory: &Path) -> Command {
    let mut child = Command::new(env::current_exe().unwrap());
    child
        .args(["--exact", role, "--nocapture"])
        .current_dir(directory)
        .env_clear()
        .env("IRMIND_MCP_TEST_ROLE", role)
        .env("IRMIND_MCP_TEST_PARENT", getpid().as_raw_pid().to_string())
        .env(
            "IRMIND_TEST_LEGACY_WORKER_STDIN",
            env::var_os("IRMIND_TEST_LEGACY_WORKER_STDIN").unwrap_or_default(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    child
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_witness(process: &mut Child) -> String {
    let stdout = process.stdout.take().unwrap();
    let (send, receive) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut witnessed = false;
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if !witnessed && let Some((_, payload)) = line.split_once(WITNESS) {
                witnessed = true;
                let _ = send.send(payload.to_owned());
            }
        }
    });
    match receive.recv_timeout(WAIT) {
        Ok(witness) => witness,
        Err(error) => {
            let _ = process.kill();
            let exit = process.wait().unwrap();
            let mut diagnostic = String::new();
            if let Some(stderr) = process.stderr.take() {
                stderr.take(4096).read_to_string(&mut diagnostic).unwrap();
            }
            panic!("MCP witness {error}, exit {exit}: {diagnostic}");
        }
    }
}

fn ready() -> (tempfile::TempDir, UnixListener) {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("input"), FIXTURE).unwrap();
    fs::write(directory.path().join("unrelated"), b"not a program input").unwrap();
    fs::write(
        directory.path().join("irmind-containment-canary"),
        b"landlock",
    )
    .unwrap();
    let external = UnixListener::bind(directory.path().join("external")).unwrap();
    (directory, external)
}

#[test]
fn sealed_snapshot_rejects_links_and_excess_bytes() {
    let work = tempfile::tempdir().unwrap();
    let source = work.path().join("source");
    let limits = NonZeroU64::new(3).unwrap();
    fs::write(&source, b"1234").unwrap();
    assert_eq!(
        seal_mcp_input(&source, limits).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    fs::write(&source, b"abc").unwrap();
    let alias = work.path().join("alias");
    std::os::unix::fs::symlink(&source, &alias).unwrap();
    assert!(seal_mcp_input(&alias, limits).is_err());

    let mut snapshot = seal_mcp_input(&source, limits).unwrap();
    fs::rename(&source, work.path().join("replaced")).unwrap();
    fs::write(&source, b"bad").unwrap();
    assert_denied(snapshot.write_all(b"x"));
    let mut content = Vec::new();
    snapshot.read_to_end(&mut content).unwrap();
    assert_eq!(content, b"abc");
}

#[test]
fn sealed_input_is_the_only_program_file_and_cancel_reaps_the_child() {
    let (work, _external) = ready();
    let mut worker = KillOnDrop(command("mcp_test_worker", work.path()).spawn().unwrap());
    assert_eq!(wait_witness(&mut worker.0), "");
    assert!(worker.0.try_wait().unwrap().is_none());
    worker.0.kill().unwrap();
    assert!(!worker.0.wait().unwrap().success());
    assert_eq!(
        fs::read_to_string(work.path().join("input")).unwrap(),
        "changed input"
    );
    assert!(!work.path().join("unrelated-output").exists());
}

#[test]
fn sudden_launcher_exit_kills_the_contained_mcp_child() {
    check_launcher_exit("mcp_test_launcher");
}

#[test]
fn sudden_launcher_exit_kills_the_contained_hook_child() {
    check_launcher_exit("hook_test_launcher");
}

fn check_launcher_exit(role: &str) {
    let (work, _external) = ready();
    let mut launcher = KillOnDrop(command(role, work.path()).spawn().unwrap());
    // The test owns the write end even after the launcher dies. The worker
    // must stop while its stdin is still open, due to parent-death containment.
    let _worker_input = launcher.0.stdin.take().unwrap();
    let witness = wait_witness(&mut launcher.0);
    let pid = Pid::from_raw(witness.trim().parse().unwrap()).unwrap();
    if env::var("IRMIND_TEST_OBSERVE_EARLY_EXIT").as_deref() == Ok("1") {
        // Model the outer test being descheduled after it reads the PID.
        // Wait for this interleaving without a fixed sleep or changing stdin.
        let deadline = Instant::now() + WAIT;
        while launcher.0.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "launcher never collected the worker");
            std::thread::yield_now();
        }
    }
    let worker = pidfd_open(pid, PidfdFlags::empty()).unwrap_or_else(|error| {
        early_launcher_exit(&mut launcher.0, &format!("opening worker pidfd: {error}"))
    });
    if worker_exited(&worker) || launcher.0.try_wait().unwrap().is_some() {
        early_launcher_exit(&mut launcher.0, "checking worker and launcher liveness");
    }
    launcher.0.kill().unwrap();
    assert!(!launcher.0.wait().unwrap().success());

    // Retain the pidfd while examining termination so a reused PID cannot
    // make another process look like either the original worker or its exit.
    let deadline = Instant::now() + WAIT;
    while !worker_exited(&worker) {
        assert!(Instant::now() < deadline, "worker survived launcher exit");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn early_launcher_exit(launcher: &mut Child, phase: &str) -> ! {
    let deadline = Instant::now() + WAIT;
    let (exit, terminated) = loop {
        if let Some(exit) = launcher.try_wait().unwrap() {
            break (exit, false);
        }
        if Instant::now() >= deadline {
            let _ = launcher.kill();
            break (launcher.wait().unwrap(), true);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut diagnostic = String::new();
    if let Some(stderr) = launcher.stderr.take() {
        stderr.take(4096).read_to_string(&mut diagnostic).unwrap();
    }
    panic!(
        "premature worker exit while {phase}; launcher {exit}, stopped to collect diagnostics: {terminated}\n{diagnostic}"
    );
}

fn worker_exited(worker: &impl std::os::fd::AsFd) -> bool {
    // A pidfd exposes Linux process exit through poll. The existing rustix
    // process feature does not include poll, so inspect its fdinfo PID.
    use std::os::fd::AsRawFd as _;
    let fd = worker.as_fd().as_raw_fd();
    let stat = fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
    let pid: i32 = stat
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    if pid < 0 {
        return true;
    }
    // A zombie has exited even when the CI host's init has yet to reap it.
    fs::read_to_string(format!("/proc/{pid}/stat")).map_or_else(
        |error| error.kind() == io::ErrorKind::NotFound,
        |record| {
            record
                .rsplit_once(") ")
                .is_some_and(|(_, state)| state.starts_with('Z'))
        },
    )
}

#[test]
fn mcp_test_launcher() {
    launch_test_worker("mcp_test_launcher", "mcp_test_worker");
}

#[test]
fn hook_test_launcher() {
    launch_test_worker("hook_test_launcher", "hook_test_worker");
}

fn launch_test_worker(launcher: &str, worker: &str) {
    if env::var("IRMIND_MCP_TEST_ROLE").as_deref() != Ok(launcher) {
        return;
    }
    let mut worker_command = command(worker, Path::new("."));
    if env::var("IRMIND_TEST_LEGACY_WORKER_STDIN").as_deref() != Ok("1") {
        worker_command.stdin(Stdio::inherit());
    }
    worker_command.stderr(Stdio::inherit());
    let mut worker_process = KillOnDrop(worker_command.spawn().unwrap());
    assert_eq!(wait_witness(&mut worker_process.0), "");
    println!("{WITNESS} {}", worker_process.0.id());
    io::stdout().flush().unwrap();
    let status = worker_process.0.wait().unwrap();
    panic!(
        "IRMIND_WORKER_EXIT role={worker} code={:?} signal={:?}",
        status.code(),
        status.signal()
    );
}

#[test]
fn mcp_test_worker() {
    if env::var("IRMIND_MCP_TEST_ROLE").as_deref() != Ok("mcp_test_worker") {
        return;
    }
    let expected_parent =
        Pid::from_raw(env::var("IRMIND_MCP_TEST_PARENT").unwrap().parse().unwrap()).unwrap();
    let unrelated = File::open("unrelated").unwrap();
    let mut snapshot = seal_mcp_input(
        &env::current_dir().unwrap().join("input"),
        NonZeroU64::new(1024).unwrap(),
    )
    .unwrap();
    fs::write("input", "changed input").unwrap();
    assert!(enter_mcp(&unrelated, expected_parent).is_err());
    enter_mcp(&snapshot, expected_parent).unwrap();

    // First program instructions execute after verified native enforcement.
    let mut program = String::new();
    snapshot.read_to_string(&mut program).unwrap();
    assert_eq!(program, FIXTURE);
    assert_denied(fs::read("unrelated"));
    assert_denied((&unrelated).read(&mut [0; 32]));
    assert_denied(fs::write("unrelated-output", b"forbidden"));
    assert_denied(std::net::TcpListener::bind(("127.0.0.1", 0)));
    assert_denied(std::net::UdpSocket::bind(("::1", 0)));
    assert_denied(UnixStream::pair());
    assert_denied(UnixStream::connect("external"));
    assert_denied(Command::new("/proc/self/exe").spawn());
    assert_denied(std::thread::Builder::new().spawn(|| ()));
    println!("{WITNESS}");
    io::stdout().flush().unwrap();
    assert_eq!(io::stdin().read(&mut [0; 1]).unwrap(), 0);
}

#[test]
fn hook_pipe_worker_denies_external_access_and_can_be_reaped() {
    let (work, _external) = ready();
    let mut worker = KillOnDrop(command("hook_test_worker", work.path()).spawn().unwrap());
    assert_eq!(wait_witness(&mut worker.0), "");
    assert!(worker.0.try_wait().unwrap().is_none());
    worker.0.kill().unwrap();
    assert!(!worker.0.wait().unwrap().success());
    assert!(!work.path().join("unrelated-output").exists());
}

#[test]
fn hook_test_worker() {
    if env::var("IRMIND_MCP_TEST_ROLE").as_deref() != Ok("hook_test_worker") {
        return;
    }
    let parent = env::var("IRMIND_MCP_TEST_PARENT").unwrap().parse().unwrap();
    let unrelated = File::open("unrelated").unwrap();
    enter_hook(parent).unwrap();
    assert_denied((&unrelated).read(&mut [0; 32]));
    assert_denied(fs::read("unrelated"));
    assert_denied(fs::write("unrelated-output", b"forbidden"));
    assert_denied(std::net::TcpListener::bind(("127.0.0.1", 0)));
    assert_denied(std::net::UdpSocket::bind(("::1", 0)));
    assert_denied(UnixStream::pair());
    assert_denied(UnixStream::connect("external"));
    assert_denied(Command::new("/proc/self/exe").spawn());
    assert_denied(std::thread::Builder::new().spawn(|| ()));
    println!("{WITNESS}");
    io::stdout().flush().unwrap();
    assert_eq!(io::stdin().read(&mut [0; 1]).unwrap(), 0);
}

fn assert_denied<T>(result: io::Result<T>) {
    assert!(result.is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied));
}
