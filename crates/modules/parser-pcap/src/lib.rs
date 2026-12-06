#![forbid(unsafe_code)]

//! Bounded framing of offline PCAP and PCAPNG captures.

mod application;
mod capture;
mod framing;

#[cfg(feature = "ingest")]
mod ingest;
mod network;
mod pcapng;
mod time;

pub use application::{ApplicationMetadata, DnsAnswer, DnsMessage, HttpRequest, TlsClientHello};
pub use capture::{CaptureReader, CaptureStats, Packet, PacketHeader};
pub use framing::{ByteOrder, CaptureError, CaptureFormat, CaptureLimit};
pub use network::{
    ArpMetadata, ArpOperation, Fragment, IpMetadata, NetworkMetadata, NetworkNotice,
    PacketProjection, Transport,
};
pub use time::{CaptureTime, ClockScale};

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;

#[cfg(feature = "ingest")]
pub use ingest::{PcapParser, PcapSourceDecoder};
