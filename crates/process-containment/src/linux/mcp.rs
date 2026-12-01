use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus,
};
use rustix::{
    fs::{
        CWD, MemfdFlags, Mode, OFlags, ResolveFlags, SealFlags, fcntl_add_seals, fcntl_get_seals,
        fcntl_getfl, memfd_create, openat2,
    },
    io::{FdFlags, fcntl_setfd},
    process::{
        DumpableBehavior, Pid, Resource, Rlimit, Signal, getppid, set_dumpable_behavior,
        set_parent_process_death_signal, setrlimit,
    },
    system::uname,
};
use seccompiler::{
    SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Seek as _},
    num::NonZeroU64,
    os::{
        fd::{AsFd as _, AsRawFd as _},
        unix::{fs::MetadataExt as _, process::CommandExt as _},
    },
    path::Path,
    process::Command,
};

const REQUIRED_SEALS: SealFlags = SealFlags::WRITE
    .union(SealFlags::GROW)
    .union(SealFlags::SHRINK)
    .union(SealFlags::SEAL);

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "MCP requires Linux 5.15+, fully enforced Landlock, seccomp and a sealed program",
    )
}

fn supported_release(release: &str) -> bool {
    let mut parts = release.split('.');
    matches!(
        (
            parts.next().and_then(|part| part.parse::<u32>().ok()),
            parts.next().and_then(|part| part.parse::<u32>().ok())
        ),
        (Some(5), Some(15..)) | (Some(6..), Some(_))
    )
}

/// Copy an exact regular file into a bounded, immutable descriptor. The
/// caller authenticates the returned bytes and uses this same descriptor for
/// launch. Never reopen the supplied path after hashing.
pub fn seal_input(path: &Path, limit: NonZeroU64) -> io::Result<File> {
    seal_file(path, limit, false)
}

/// Seal the exact opened file of an operating-system-managed runtime.
pub fn seal_system_input(path: &Path, limit: NonZeroU64) -> io::Result<File> {
    seal_file(path, limit, true)
}

/// Seal an embedded launcher asset without materializing it on disk.
pub fn seal_bytes(bytes: &[u8]) -> io::Result<File> {
    let limit = NonZeroU64::new(u64::try_from(bytes.len()).map_err(io::Error::other)?)
        .ok_or(io::ErrorKind::InvalidInput)?;
    seal_reader(bytes, limit)
}

fn seal_file(path: &Path, limit: NonZeroU64, system_owned: bool) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let source = File::from(openat2(
        CWD,
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?);
    let metadata = source.metadata()?;
    if !metadata.is_file()
        || metadata.len() > limit.get()
        || (system_owned && (metadata.uid() != 0 || metadata.mode() & 0o022 != 0))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    seal_reader(source, limit)
}

fn seal_reader(source: impl Read, limit: NonZeroU64) -> io::Result<File> {
    let mut snapshot = File::from(memfd_create(
        c"irmind-mcp-input",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    let probe_limit = limit
        .get()
        .checked_add(1)
        .ok_or(io::ErrorKind::InvalidInput)?;
    if io::copy(&mut source.take(probe_limit), &mut snapshot)? > limit.get() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    fcntl_add_seals(&snapshot, REQUIRED_SEALS)?;
    snapshot.rewind()?;
    Ok(snapshot)
}

/// Authenticated image and startup descriptors for the single glibc
/// `CPython` profile. Path-based resolution must finish before building this
/// set, including authentication of the exact build's policy bridge symbol.
pub struct CpythonRuntime<'a> {
    pub loader: &'a File,
    pub interpreter: &'a File,
    pub policy_bridge: &'a File,
    pub ctypes: &'a File,
    pub stdlib: &'a File,
    pub libraries: &'a [File],
    pub policy_entry: &'a str,
}

impl CpythonRuntime<'_> {
    /// Replace the trusted, single-threaded launcher with the exact reviewed
    /// interpreter. Startup reads only sealed images and kernel mapping
    /// metadata. The bootstrap installs the full syscall allowlist before
    /// reading the sealed server code.
    pub fn exec(&self, program: &File, parent: i32) -> io::Result<std::convert::Infallible> {
        let parent = Pid::from_raw(parent).ok_or_else(denied)?;
        let entry = self.policy_entry;
        if self.libraries.is_empty()
            || self.libraries.len() > 16
            || entry.len() > 128
            || !entry.starts_with("_R")
            || !entry.ends_with("IRMIND_MCP_POLICY_ENTRY_V1")
            || !entry
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(denied());
        }
        let mut tasks = fs::read_dir("/proc/self/task")?;
        if tasks.next().transpose()?.is_none() || tasks.next().transpose()?.is_some() {
            return Err(denied());
        }
        drop(tasks);

        let runtime = [
            self.loader,
            self.interpreter,
            self.policy_bridge,
            self.ctypes,
            self.stdlib,
            program,
        ];
        let mut fds = BTreeSet::new();
        for file in runtime.into_iter().chain(self.libraries) {
            if !sealed(file) || !fds.insert(file.as_raw_fd()) {
                return Err(denied());
            }
        }
        verify_pipes()?;
        set_limits(parent)?;

        let path = |file: &File| format!("/proc/self/fd/{}", file.as_raw_fd());
        let libraries = self
            .libraries
            .iter()
            .map(path)
            .collect::<Vec<_>>()
            .join(":");
        let stdlib = path(self.stdlib);
        let mut command = Command::new(path(self.loader));
        command
            .args([
                "--inhibit-cache",
                "--library-path",
                &stdlib,
                "--preload",
                &libraries,
            ])
            .arg(path(self.interpreter))
            .args([
                "-s",
                "-S",
                "-B",
                "-P",
                "-c",
                include_str!("mcp_bootstrap.py"),
            ])
            .arg(self.policy_bridge.as_raw_fd().to_string())
            .arg(program.as_raw_fd().to_string())
            .arg(parent.as_raw_pid().to_string())
            .arg(self.ctypes.as_raw_fd().to_string())
            .arg(entry)
            .args(
                [self.loader, self.interpreter]
                    .into_iter()
                    .chain(self.libraries)
                    .map(|file| file.as_raw_fd().to_string()),
            )
            .env_clear()
            .env("PYTHONHOME", &stdlib)
            .env("PYTHONPATH", &stdlib);

        restrict_startup()?;
        for file in runtime.into_iter().chain(self.libraries) {
            fcntl_setfd(file, FdFlags::empty()).map_err(|_| denied())?;
        }
        seccompiler::apply_filter(&startup_filter()?).map_err(|_| denied())?;
        Err(command.exec())
    }
}

/// Enter the MCP runtime boundary in the trusted, single-threaded launcher.
/// The program must be a sealed snapshot authenticated by its caller. Only
/// protocol stdio and reads of that snapshot are usable after this returns.
/// The caller must check success before starting the interpreter.
pub fn enter(input: &File, launcher: Pid) -> io::Result<()> {
    verify_pipes()?;
    let fd = input.as_raw_fd();
    if !sealed(input) {
        return Err(denied());
    }
    set_limits(launcher)?;

    restrict_program()?;
    seccompiler::apply_filter(&filter(Some(u64::try_from(fd).map_err(|_| denied())?))?)
        .map_err(|_| denied())?;
    crate::verify_entry().map_err(|_| denied())
}

/// Enter the sealed local runtime sandbox with protocol pipes as its only I/O.
/// The wrapper must call this before receiving or validating WebAssembly.
pub fn enter_hook(launcher: i32) -> io::Result<()> {
    let launcher = Pid::from_raw(launcher).ok_or_else(denied)?;
    verify_pipes()?;
    set_limits(launcher)?;
    restrict_program()?;
    seccompiler::apply_filter(&filter(None)?).map_err(|_| denied())?;
    crate::verify_entry().map_err(|_| denied())
}

fn restrict_program() -> io::Result<()> {
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V1))
        .map_err(|_| denied())?
        .create()
        .map_err(|_| denied())?
        .restrict_self()
        .map_err(|_| denied())?;
    enforce(&status)?;
    crate::verification::verify_files().map_err(|_| denied())
}

fn restrict_startup() -> io::Result<()> {
    // Linux does not apply path rules to anonymous memfds. Restrict
    // filesystem startup completely except for our mapping witness.
    // A failed ELF lookup cannot fall back to a shared library on disk.
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V1))
        .map_err(|_| denied())?
        .create()
        .map_err(|_| denied())?
        .add_rule(PathBeneath::new(
            PathFd::new("/proc/self/maps").map_err(|_| denied())?,
            AccessFs::ReadFile,
        ))
        .map_err(|_| denied())?
        .restrict_self()
        .map_err(|_| denied())?;
    enforce(&status)
}

fn enforce(status: &landlock::RestrictionStatus) -> io::Result<()> {
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(denied());
    }
    Ok(())
}

fn sealed(file: &File) -> bool {
    file.as_raw_fd() >= 3
        && file.metadata().is_ok_and(|metadata| metadata.is_file())
        && fcntl_get_seals(file).is_ok_and(|seals| seals.contains(REQUIRED_SEALS))
}

fn verify_pipes() -> io::Result<()> {
    let (stdin, stdout, stderr) = (io::stdin(), io::stdout(), io::stderr());
    for (descriptor, handle, write) in [
        (0, stdin.as_fd(), false),
        (1, stdout.as_fd(), true),
        (2, stderr.as_fd(), true),
    ] {
        if !protocol_pipe(descriptor, handle, write) {
            return Err(denied());
        }
    }
    Ok(())
}

fn set_limits(launcher: Pid) -> io::Result<()> {
    if !uname().release().to_str().is_ok_and(supported_release) {
        return Err(denied());
    }
    // Register first, then check that the expected parent did not exit in the
    // interval before registration. No interpreter code has run yet.
    set_parent_process_death_signal(Some(Signal::KILL)).map_err(|_| denied())?;
    if getppid() != Some(launcher) {
        return Err(denied());
    }
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| denied())?;
    for (resource, limit) in [(Resource::As, 256 * 1024 * 1024), (Resource::Cpu, 10)] {
        setrlimit(
            resource,
            Rlimit {
                current: Some(limit),
                maximum: Some(limit),
            },
        )
        .map_err(|_| denied())?;
    }

    Ok(())
}

fn protocol_pipe(descriptor: u8, handle: std::os::fd::BorrowedFd<'_>, write: bool) -> bool {
    let access = if write {
        OFlags::WRONLY
    } else {
        OFlags::RDONLY
    };
    fcntl_getfl(handle).is_ok_and(|flags| flags.intersection(OFlags::ACCMODE) == access)
        && std::fs::read_link(format!("/proc/self/fd/{descriptor}")).is_ok_and(|target| {
            let bytes = target.as_os_str().as_encoded_bytes();
            bytes.starts_with(b"pipe:[") && bytes.ends_with(b"]")
        })
}

fn non_executable_mapping(anonymous: bool) -> io::Result<SeccompRule> {
    let mut conditions = vec![
        SeccompCondition::new(
            2,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64),
            0,
        )
        .map_err(|_| denied())?,
    ];
    if anonymous {
        conditions.push(
            SeccompCondition::new(
                3,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(libc::MAP_ANONYMOUS as u64),
                libc::MAP_ANONYMOUS as u64,
            )
            .map_err(|_| denied())?,
        );
    }
    SeccompRule::new(conditions).map_err(|_| denied())
}

fn common_syscalls() -> BTreeMap<i64, Vec<SeccompRule>> {
    let mut rules = BTreeMap::new();
    for syscall in [
        libc::SYS_close,
        libc::SYS_brk,
        libc::SYS_munmap,
        libc::SYS_madvise,
        libc::SYS_rt_sigaction,
        libc::SYS_rt_sigprocmask,
        libc::SYS_rt_sigreturn,
        libc::SYS_sigaltstack,
        libc::SYS_futex,
        libc::SYS_getrandom,
        libc::SYS_clock_gettime,
        libc::SYS_getpid,
        libc::SYS_gettid,
        libc::SYS_sched_yield,
        libc::SYS_exit,
        libc::SYS_exit_group,
    ] {
        rules.insert(syscall, Vec::new());
    }
    rules
}

fn startup_filter() -> io::Result<seccompiler::BpfProgram> {
    let mut rules = common_syscalls();
    for syscall in [
        libc::SYS_read,
        libc::SYS_readv,
        libc::SYS_pread64,
        libc::SYS_lseek,
        libc::SYS_write,
        libc::SYS_writev,
        libc::SYS_execve,
        libc::SYS_openat,
        libc::SYS_newfstatat,
        libc::SYS_fstat,
        libc::SYS_statx,
        libc::SYS_readlinkat,
        libc::SYS_getcwd,
        libc::SYS_getdents64,
        libc::SYS_uname,
        libc::SYS_getppid,
        libc::SYS_getuid,
        libc::SYS_geteuid,
        libc::SYS_getgid,
        libc::SYS_getegid,
        libc::SYS_set_tid_address,
        libc::SYS_set_robust_list,
        libc::SYS_rseq,
        libc::SYS_prlimit64,
        libc::SYS_fcntl,
        libc::SYS_ioctl,
        libc::SYS_prctl,
        libc::SYS_landlock_create_ruleset,
        libc::SYS_landlock_restrict_self,
        libc::SYS_seccomp,
        libc::SYS_mprotect,
        libc::SYS_mmap,
    ] {
        rules.insert(syscall, Vec::new());
    }
    #[cfg(target_arch = "x86_64")]
    for syscall in [libc::SYS_arch_prctl, libc::SYS_access, libc::SYS_readlink] {
        rules.insert(syscall, Vec::new());
    }
    compile_filter(rules)
}

fn filter(input: Option<u64>) -> io::Result<seccompiler::BpfProgram> {
    let mut rules = common_syscalls();
    let mut read = vec![super::equals(0, 0)?];
    if let Some(fd) = input {
        read.push(super::equals(0, fd)?);
        for syscall in [libc::SYS_pread64, libc::SYS_lseek] {
            rules.insert(syscall, vec![super::equals(0, fd)?]);
        }
    }
    for syscall in [libc::SYS_read, libc::SYS_readv] {
        rules.insert(syscall, read.clone());
    }
    for syscall in [libc::SYS_write, libc::SYS_writev] {
        rules.insert(syscall, vec![super::equals(0, 1)?, super::equals(0, 2)?]);
    }
    rules.insert(libc::SYS_mmap, vec![non_executable_mapping(true)?]);
    rules.insert(libc::SYS_mprotect, vec![non_executable_mapping(false)?]);
    compile_filter(rules)
}

fn compile_filter(rules: BTreeMap<i64, Vec<SeccompRule>>) -> io::Result<seccompiler::BpfProgram> {
    SeccompFilter::new(
        rules,
        SeccompAction::Errno(libc::EPERM as u32),
        SeccompAction::Allow,
        std::env::consts::ARCH.try_into().map_err(|_| denied())?,
    )
    .map_err(|_| denied())?
    .try_into()
    .map_err(|_| denied())
}

#[cfg(test)]
mod tests {
    use super::supported_release;

    #[test]
    fn minimum_linux_version_is_fail_closed() {
        for release in ["5.15.0", "5.19.1-custom", "6.1.0-53-amd64", "7.0.0"] {
            assert!(supported_release(release));
        }
        for release in ["5.14.99", "4.99.99", "5.", "5.15bad", "Linux", "6.", ""] {
            assert!(!supported_release(release));
        }
    }
}
