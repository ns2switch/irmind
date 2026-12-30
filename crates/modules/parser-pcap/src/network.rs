use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::{ApplicationMetadata, ByteOrder, Packet, application};

const VLAN_TAGS: usize = 2;
const IPV6_EXTENSION_HEADERS: usize = 8;
const ARP: u16 = 0x0806;
const IPV4: u16 = 0x0800;
const IPV6: u16 = 0x86dd;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkNotice {
    SnapshotTruncated,
    UnsupportedLinkType,
    UnsupportedNetwork,
    UnsupportedEtherType,
    UnsupportedTransport,
    IncompleteHeader,
    InvalidHeader,
    VlanLimit,
    ExtensionLimit,
    ArpUnsupportedLinkType,
    ArpUnsupportedHardware,
    ArpUnsupportedProtocol,
    ArpUnsupportedOperation,
    ArpInvalidLength,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetworkMetadata {
    pub vlan_ids: [Option<u16>; VLAN_TAGS],
    pub ip: Option<IpMetadata>,
    pub arp: Option<ArpMetadata>,
    pub notice: Option<NetworkNotice>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArpOperation {
    Request,
    Reply,
}

impl ArpOperation {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Reply => "reply",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArpMetadata {
    pub operation: ArpOperation,
    pub sender_ip: Ipv4Addr,
    pub sender_mac: [u8; 6],
    pub target_ip: Ipv4Addr,
    pub target_mac: [u8; 6],
    pub probe: bool,
    pub gratuitous_reply: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpMetadata {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub protocol: Option<u8>,
    pub fragment: Option<Fragment>,
    pub transport: Option<Transport>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fragment {
    pub offset_bytes: u16,
    pub more: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Tcp {
        source_port: u16,
        destination_port: u16,
        flags: u8,
        sequence: u32,
    },
    Udp {
        source_port: u16,
        destination_port: u16,
    },
    Icmp {
        kind: u8,
        code: u8,
    },
    IcmpV6 {
        kind: u8,
        code: u8,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PacketProjection<'a> {
    pub network: NetworkMetadata,
    pub application: Option<ApplicationMetadata<'a>>,
    /// Bytes after a complete transport header. Missing for fragments,
    /// truncated snapshots and unrecognized transports.
    pub transport_data_bytes: Option<usize>,
}

impl<'a> Packet<'a> {
    /// Decode bounded network metadata. No payload or decoder scratch storage
    /// leaves this projection.
    pub fn network(&self) -> NetworkMetadata {
        self.inspect().0
    }

    /// Retain only the selected protocol metadata of one complete packet.
    pub fn projection(&self) -> PacketProjection<'a> {
        let (network, payload) = self.inspect();
        let application = network.ip.and_then(|ip| {
            if ip.fragment.is_some() {
                return None;
            }
            application::inspect(ip.transport?, payload?)
        });
        let transport_data_bytes = network
            .ip
            .filter(|ip| ip.fragment.is_none() && ip.transport.is_some())
            .and_then(|_| payload.map(<[u8]>::len));
        PacketProjection {
            network,
            application,
            transport_data_bytes,
        }
    }

    fn inspect(&self) -> (NetworkMetadata, Option<&'a [u8]>) {
        let mut metadata = NetworkMetadata::default();
        match inspect(self, &mut metadata) {
            Ok(payload) => (metadata, payload),
            Err(notice) => {
                metadata.notice = Some(notice);
                (metadata, None)
            }
        }
    }
}

fn inspect<'a>(
    packet: &Packet<'a>,
    output: &mut NetworkMetadata,
) -> Result<Option<&'a [u8]>, NetworkNotice> {
    if packet.header.snapshot_truncated() {
        return Err(NetworkNotice::SnapshotTruncated);
    }
    let (mut protocol, mut data) = link(packet)?;
    for tag in &mut output.vlan_ids {
        if !is_vlan(protocol) {
            break;
        }
        *tag = Some(be16(data)? & 0x0fff);
        protocol = be16(from(data, 2)?)?;
        data = from(data, 4)?;
    }
    if is_vlan(protocol) {
        return Err(NetworkNotice::VlanLimit);
    }
    if protocol == ARP {
        output.arp = Some(arp(packet, data)?);
        return Ok(None);
    }
    let (mut ip, payload) = match protocol {
        IPV4 => ipv4(data)?,
        IPV6 => ipv6(data, &mut output.ip)?,
        _ => return Err(NetworkNotice::UnsupportedEtherType),
    };
    let result = if ip
        .fragment
        .is_some_and(|fragment| fragment.offset_bytes != 0)
    {
        Ok(None)
    } else {
        transport(&mut ip, payload)
    };
    output.ip = Some(ip);
    result
}

fn arp(packet: &Packet<'_>, data: &[u8]) -> Result<ArpMetadata, NetworkNotice> {
    if packet.header.link_type != 1 {
        return Err(NetworkNotice::ArpUnsupportedLinkType);
    }
    let message = data
        .first_chunk::<28>()
        .ok_or(NetworkNotice::ArpInvalidLength)?;
    if be16(message)? != 1 {
        return Err(NetworkNotice::ArpUnsupportedHardware);
    }
    if be16(&message[2..])? != IPV4 {
        return Err(NetworkNotice::ArpUnsupportedProtocol);
    }
    if message[4..6] != [6, 4] {
        return Err(NetworkNotice::ArpInvalidLength);
    }
    let operation = match be16(&message[6..])? {
        1 => ArpOperation::Request,
        2 => ArpOperation::Reply,
        _ => return Err(NetworkNotice::ArpUnsupportedOperation),
    };
    let sender_ip = Ipv4Addr::from(prefix(&message[14..])?);
    let target_ip = Ipv4Addr::from(prefix(&message[24..])?);
    let broadcast = packet.data.starts_with(&[0xff; 6]);
    Ok(ArpMetadata {
        operation,
        sender_ip,
        sender_mac: prefix(&message[8..])?,
        target_ip,
        target_mac: prefix(&message[18..])?,
        probe: broadcast
            && operation == ArpOperation::Request
            && sender_ip.is_unspecified()
            && !target_ip.is_unspecified(),
        gratuitous_reply: broadcast
            && operation == ArpOperation::Reply
            && !sender_ip.is_unspecified()
            && sender_ip == target_ip,
    })
}

fn is_vlan(protocol: u16) -> bool {
    matches!(protocol, 0x8100 | 0x88a8 | 0x9100)
}

fn link<'a>(packet: &Packet<'a>) -> Result<(u16, &'a [u8]), NetworkNotice> {
    let data = packet.data;
    let (protocol, start) = match packet.header.link_type {
        0 | 108 => {
            let family = prefix(data)?;
            let family =
                if packet.header.link_type == 108 || packet.header.byte_order == ByteOrder::Big {
                    u32::from_be_bytes(family)
                } else {
                    u32::from_le_bytes(family)
                };
            let protocol = match family {
                2 => IPV4,
                10 | 24 | 28 | 30 => IPV6,
                _ => return Err(NetworkNotice::UnsupportedNetwork),
            };
            (protocol, 4)
        }
        1 => (be16(from(data, 12)?)?, 14),
        113 => (be16(from(data, 14)?)?, 16),
        276 => (be16(data)?, 20),
        101 => {
            let [first] = prefix(data)?;
            match first >> 4 {
                4 => (IPV4, 0),
                6 => (IPV6, 0),
                _ => return Err(NetworkNotice::UnsupportedNetwork),
            }
        }
        228 => (IPV4, 0),
        229 => (IPV6, 0),
        _ => return Err(NetworkNotice::UnsupportedLinkType),
    };
    Ok((protocol, from(data, start)?))
}

fn ipv4(data: &[u8]) -> Result<(IpMetadata, &[u8]), NetworkNotice> {
    let header = data
        .first_chunk::<20>()
        .ok_or(NetworkNotice::IncompleteHeader)?;
    let ihl = usize::from(header[0] & 15) * 4;
    let length = usize::from(be16(&header[2..])?);
    if header[0] >> 4 != 4 || ihl < header.len() || length < ihl {
        return Err(NetworkNotice::InvalidHeader);
    }
    let payload = data
        .get(ihl..length)
        .ok_or(NetworkNotice::IncompleteHeader)?;
    let flags_and_offset = be16(&header[6..])?;
    let offset_bytes = (flags_and_offset & 0x1fff) * 8;
    let more = flags_and_offset & 0x2000 != 0;
    Ok((
        IpMetadata {
            source: Ipv4Addr::from(prefix(&header[12..])?).into(),
            destination: Ipv4Addr::from(prefix(&header[16..])?).into(),
            protocol: Some(header[9]),
            fragment: (offset_bytes != 0 || more).then_some(Fragment { offset_bytes, more }),
            transport: None,
        },
        payload,
    ))
}

fn ipv6<'a>(
    data: &'a [u8],
    observed: &mut Option<IpMetadata>,
) -> Result<(IpMetadata, &'a [u8]), NetworkNotice> {
    let header = data
        .first_chunk::<40>()
        .ok_or(NetworkNotice::IncompleteHeader)?;
    if header[0] >> 4 != 6 {
        return Err(NetworkNotice::InvalidHeader);
    }
    let length = 40 + usize::from(be16(&header[4..])?);
    let mut payload = data
        .get(40..length)
        .ok_or(NetworkNotice::IncompleteHeader)?;
    let mut ip = IpMetadata {
        source: Ipv6Addr::from(prefix(&header[8..])?).into(),
        destination: Ipv6Addr::from(prefix(&header[24..])?).into(),
        protocol: None,
        fragment: None,
        transport: None,
    };
    let mut protocol = header[6];
    for _ in 0..IPV6_EXTENSION_HEADERS {
        if !is_extension(protocol) {
            ip.protocol = Some(protocol);
            return Ok((ip, payload));
        }
        *observed = Some(ip);
        let extension = extension(protocol, payload)?;
        if let Some(fragment) = extension.fragment {
            if ip.fragment.is_some() {
                return Err(NetworkNotice::InvalidHeader);
            }
            ip.fragment = Some(fragment);
            if fragment.offset_bytes != 0 {
                ip.protocol = (!is_extension(extension.next)).then_some(extension.next);
                return Ok((ip, &[]));
            }
        }
        protocol = extension.next;
        payload = extension.remaining;
    }
    if is_extension(protocol) {
        *observed = Some(ip);
        return Err(NetworkNotice::ExtensionLimit);
    }
    ip.protocol = Some(protocol);
    Ok((ip, payload))
}

fn is_extension(protocol: u8) -> bool {
    matches!(protocol, 0 | 43 | 44 | 51 | 60)
}

struct Extension<'a> {
    next: u8,
    fragment: Option<Fragment>,
    remaining: &'a [u8],
}

fn extension(protocol: u8, data: &[u8]) -> Result<Extension<'_>, NetworkNotice> {
    let [next, units] = prefix(data)?;
    let mut fragment = None;
    let length = match protocol {
        44 => {
            let offset = be16(from(data, 2)?)?;
            fragment = Some(Fragment {
                offset_bytes: offset & 0xfff8,
                more: offset & 1 != 0,
            });
            8
        }
        51 => {
            if units == 0 {
                return Err(NetworkNotice::InvalidHeader);
            }
            (usize::from(units) + 2) * 4
        }
        _ => (usize::from(units) + 1) * 8,
    };
    Ok(Extension {
        next,
        fragment,
        remaining: from(data, length)?,
    })
}

fn transport<'a>(
    ip: &mut IpMetadata,
    payload: &'a [u8],
) -> Result<Option<&'a [u8]>, NetworkNotice> {
    let application;
    ip.transport = Some(match ip.protocol {
        Some(6) => {
            let header = payload
                .first_chunk::<20>()
                .ok_or(NetworkNotice::IncompleteHeader)?;
            let length = usize::from(header[12] >> 4) * 4;
            if length < 20 {
                return Err(NetworkNotice::InvalidHeader);
            }
            application = Some(from(payload, length)?);
            Transport::Tcp {
                source_port: be16(header)?,
                destination_port: be16(&header[2..])?,
                flags: header[13],
                sequence: u32::from_be_bytes(prefix(&header[4..])?),
            }
        }
        Some(17) => {
            let header = payload
                .first_chunk::<8>()
                .ok_or(NetworkNotice::IncompleteHeader)?;
            let length = usize::from(be16(&header[4..])?);
            if length < 8 {
                return Err(NetworkNotice::InvalidHeader);
            }
            if length > payload.len() && !ip.fragment.is_some_and(|fragment| fragment.more) {
                return Err(NetworkNotice::IncompleteHeader);
            }
            application = payload.get(8..length);
            Transport::Udp {
                source_port: be16(header)?,
                destination_port: be16(&header[2..])?,
            }
        }
        Some(1) if ip.source.is_ipv4() => {
            let [kind, code, _, _] = prefix(payload)?;
            application = payload.get(8..);
            Transport::Icmp { kind, code }
        }
        Some(58) if ip.source.is_ipv6() => {
            let [kind, code, _, _] = prefix(payload)?;
            application = payload.get(8..);
            Transport::IcmpV6 { kind, code }
        }
        _ => return Err(NetworkNotice::UnsupportedTransport),
    });
    Ok(application)
}

fn from(data: &[u8], start: usize) -> Result<&[u8], NetworkNotice> {
    data.get(start..).ok_or(NetworkNotice::IncompleteHeader)
}

fn prefix<const N: usize>(data: &[u8]) -> Result<[u8; N], NetworkNotice> {
    data.first_chunk::<N>()
        .copied()
        .ok_or(NetworkNotice::IncompleteHeader)
}

fn be16(data: &[u8]) -> Result<u16, NetworkNotice> {
    prefix(data).map(u16::from_be_bytes)
}
