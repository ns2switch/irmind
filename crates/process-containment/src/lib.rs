#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(windows, allow(unsafe_code))]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::filesystem;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::enter;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use linux::mcp::{
    CpythonRuntime, enter as enter_mcp, enter_hook, seal_bytes as seal_mcp_bytes,
    seal_input as seal_mcp_input, seal_system_input as seal_mcp_system_input,
};

#[cfg(feature = "launcher")]
mod launch;
#[cfg(feature = "launcher")]
pub use launch::{Child, Mode, Program, WitnessStats};
#[cfg(all(windows, feature = "launcher"))]
#[derive(Debug)]
pub(crate) struct EvtxWitnessAckTimeout;

#[cfg(all(windows, feature = "launcher"))]
impl std::fmt::Display for EvtxWitnessAckTimeout {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("The Windows EVTX isolation witness did not acknowledge in time. The source was not imported. Retry the import in the same case.")
    }
}

#[cfg(all(windows, feature = "launcher"))]
impl std::error::Error for EvtxWitnessAckTimeout {}

#[cfg(feature = "launcher")]
pub fn evtx_witness_ack_timed_out(error: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        error
            .get_ref()
            .is_some_and(|source| source.is::<EvtxWitnessAckTimeout>())
    }
    #[cfg(not(windows))]
    {
        let _ = error;
        false
    }
}

mod verification;
#[cfg(any(windows, test, feature = "fuzzing"))]
mod witness_protocol;
pub use verification::{process_creation_denied, verify_entry};

#[cfg(not(target_os = "linux"))]
pub fn enter(input: &std::fs::File) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        windows::network::enter(input)
    }
    #[cfg(not(windows))]
    {
        let _ = input;
        verify_entry()
    }
}

#[cfg(windows)]
pub fn network_witness(input: &std::fs::File) -> std::io::Result<()> {
    windows::network::witness(input)
}

/// Exercise the bounded witness message codec without invoking the platform sandbox.
#[cfg(feature = "fuzzing")]
pub fn fuzz_witness_protocol(bytes: &[u8]) {
    use witness_protocol::{Ticket, check_receipt, parse_ready};
    if let Ok(ticket) = Ticket::parse(bytes) {
        let _ = Ticket::parse(ticket.encode().as_bytes());
        let _ = parse_ready(
            witness_protocol::ready(&ticket.nonce, ticket.ports).as_bytes(),
            &ticket.nonce,
        );
    }
    let _ = parse_ready(bytes, &[0; 32]);
    let _ = check_receipt(bytes, &[0; 32], false);
    let _ = check_receipt(bytes, &[0; 32], true);
}
