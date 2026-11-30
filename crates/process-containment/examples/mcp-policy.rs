//! Linux `CPython` policy bridge. The loader authenticates this shared object
//! and resolves exactly this symbol from the approved build's ELF image.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::{fs::File, os::fd::IntoRawFd as _};

#[cfg(target_os = "linux")]
use rustix::process::Pid;

/// The boot code reads this symbol as a pointer to a C ABI function. No
/// pointers cross the call. A negative result means the process must exit
/// before parsing any server code. Success yields the guarded read-only fd.
#[cfg(target_os = "linux")]
pub static IRMIND_MCP_POLICY_ENTRY_V1: extern "C" fn(i32, i32) -> i32 = enter;

#[cfg(target_os = "linux")]
extern "C" fn enter(program: i32, launcher: i32) -> i32 {
    let Some(launcher) = Pid::from_raw(launcher) else {
        return -1;
    };
    if program < 3 {
        return -1;
    }
    let Ok(input) = File::open(format!("/proc/self/fd/{program}")) else {
        return -1;
    };
    if irmind_process_containment::enter_mcp(&input, launcher).is_err() {
        return -1;
    }
    input.into_raw_fd()
}
