#![forbid(unsafe_code)]

//! Bounded framing of offline PCAP and PCAPNG captures.

mod capture;
mod framing;
mod network;
mod pcapng;
mod time;

pub use capture::{CaptureReader, CaptureStats, Packet, PacketHeader};
pub use framing::{ByteOrder, CaptureError, CaptureFormat, CaptureLimit};
pub use network::{Fragment, IpMetadata, NetworkMetadata, NetworkNotice, Transport};
pub use time::{CaptureTime, ClockScale};

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
