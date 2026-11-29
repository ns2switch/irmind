use landlock::{
    ABI, Access, AccessFs, CompatLevel, Compatible, Ruleset, RulesetAttr, RulesetStatus,
};
use rustix::{
    fs::{
        CWD, MemfdFlags, Mode, OFlags, ResolveFlags, SealFlags, fcntl_add_seals, fcntl_get_seals,
        fcntl_getfl, memfd_create, openat2,
    },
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
    collections::BTreeMap,
    fs::File,
    io::{self, Read as _, Seek as _},
    num::NonZeroU64,
    os::fd::{AsFd as _, AsRawFd as _},
    path::Path,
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
    if !metadata.is_file() || metadata.len() > limit.get() {
        return Err(io::ErrorKind::InvalidData.into());
    }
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

/// Enter the MCP runtime boundary in the trusted, single-threaded launcher.
/// The program must be a sealed snapshot authenticated by its caller. Only
/// protocol stdio and reads of that snapshot are usable after this returns.
/// The caller must check success before starting the interpreter.
pub fn enter(input: &File, launcher: Pid) -> io::Result<()> {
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
    let fd = input.as_raw_fd();
    if fd < 3
        || !input.metadata()?.is_file()
        || !fcntl_get_seals(input).is_ok_and(|seals| seals.contains(REQUIRED_SEALS))
    {
        return Err(denied());
    }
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

    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V1))
        .map_err(|_| denied())?
        .create()
        .map_err(|_| denied())?
        .restrict_self()
        .map_err(|_| denied())?;
    if status.ruleset != RulesetStatus::FullyEnforced || !status.no_new_privs {
        return Err(denied());
    }
    crate::verification::verify_files().map_err(|_| denied())?;
    seccompiler::apply_filter(&filter(u64::try_from(fd).map_err(|_| denied())?)?)
        .map_err(|_| denied())?;
    crate::verify_entry().map_err(|_| denied())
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

fn filter(input: u64) -> io::Result<seccompiler::BpfProgram> {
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
    for syscall in [libc::SYS_read, libc::SYS_readv] {
        rules.insert(
            syscall,
            vec![super::equals(0, 0)?, super::equals(0, input)?],
        );
    }
    for syscall in [libc::SYS_pread64, libc::SYS_lseek] {
        rules.insert(syscall, vec![super::equals(0, input)?]);
    }
    for syscall in [libc::SYS_write, libc::SYS_writev] {
        rules.insert(syscall, vec![super::equals(0, 1)?, super::equals(0, 2)?]);
    }
    rules.insert(libc::SYS_mmap, vec![non_executable_mapping(true)?]);
    rules.insert(libc::SYS_mprotect, vec![non_executable_mapping(false)?]);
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
