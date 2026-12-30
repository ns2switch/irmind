use super::{FORMAT, PARSER, VERSION, invalid_source};
use crate::{
    ApplicationMetadata, ArpMetadata, CaptureTime, ClockScale, NetworkNotice, Packet, Transport,
};
use irmind_app::AppError;
use irmind_app::source_mapping::{
    DecodeAnnotationsV1, SourceFormatV1, SourceMetadata, SourceRecordV1, SourceValue,
};
use irmind_domain::{
    EventOrigin, EvidenceHash, IndexedInstant, IndexedTime, ParserLocation, Provenance,
    SourceNumber, Tainted, TimePrecision,
};
use std::collections::BTreeMap;

pub(super) fn source_packet(
    packet: &Packet<'_>,
    metadata: SourceMetadata<'_>,
    physical: bool,
) -> Result<Tainted<SourceRecordV1>, AppError> {
    let header = &packet.header;
    let offset = physical.then_some(header.offset);
    let provenance = Provenance::new(
        metadata.evidence_hash,
        Some(header.index),
        metadata.source.kind(),
    );
    let provenance = match offset {
        Some(offset) => provenance.with_parser_location(
            ParserLocation::new(metadata.source.reference(), PARSER, offset)
                .map_err(|_| invalid_source())?,
        ),
        None => provenance,
    };
    let origin = EventOrigin::try_new(
        EvidenceHash::from_bytes(metadata.evidence_hash),
        header.index,
        offset,
        PARSER,
        VERSION,
    )
    .map_err(|_| invalid_source())?;
    let format =
        SourceFormatV1::try_new(FORMAT, VERSION, BTreeMap::new()).map_err(|_| invalid_source())?;
    let fields = packet_fields(packet)?;
    let timestamp = packet_time(header.time)?;
    let record = SourceRecordV1::try_from_source(
        origin,
        metadata.source.clone(),
        timestamp,
        format,
        fields,
        DecodeAnnotationsV1::default(),
    )
    .map_err(|_| invalid_source())?;
    Ok(Tainted::from_external(record, provenance))
}

fn packet_fields(packet: &Packet<'_>) -> Result<SourceValue, AppError> {
    let header = &packet.header;
    let projection = packet.projection();
    let mut fields = BTreeMap::from([
        ("record_kind".into(), text("packet")),
        ("packet_index".into(), number(header.index)?),
        ("decoded_offset".into(), wide_counter(header.offset)),
        ("section".into(), number(header.section)?),
        ("interface".into(), number(header.interface)?),
        ("link_type".into(), number(header.link_type)?),
        ("captured_length".into(), number(header.captured_length)?),
        ("original_length".into(), number(header.original_length)?),
        (
            "snapshot_truncated".into(),
            SourceValue::Boolean(header.snapshot_truncated()),
        ),
        (
            "time_regressed".into(),
            SourceValue::Boolean(header.time_regressed),
        ),
    ]);
    if let Some(bytes) = projection.transport_data_bytes {
        fields.insert("transport_data_bytes".into(), number(bytes)?);
    }
    if let Some(time) = clock_fields(header.time)? {
        fields.insert("capture_clock".into(), time);
    }
    if let Some(notice) = projection.network.notice {
        fields.insert("notice".into(), text(notice_code(notice)));
    }
    let vlans = projection
        .network
        .vlan_ids
        .into_iter()
        .flatten()
        .map(number)
        .collect::<Result<Vec<_>, _>>()?;
    if !vlans.is_empty() {
        fields.insert("vlan_ids".into(), SourceValue::Array(vlans));
    }
    if let Some(ip) = projection.network.ip {
        fields.insert("source_ip".into(), text(ip.source.to_string()));
        fields.insert("destination_ip".into(), text(ip.destination.to_string()));
        if let Some(protocol) = ip.protocol {
            fields.insert("ip_protocol".into(), number(protocol)?);
        }
        if let Some(fragment) = ip.fragment {
            fields.insert(
                "fragment".into(),
                SourceValue::Object(BTreeMap::from([
                    ("offset_bytes".into(), number(fragment.offset_bytes)?),
                    ("more".into(), SourceValue::Boolean(fragment.more)),
                ])),
            );
        }
        if let Some(transport) = ip.transport {
            describe_transport(transport, &mut fields)?;
        }
    }
    if let Some(arp) = projection.network.arp {
        describe_arp(arp, &mut fields);
    }
    if let Some(app) = projection.application {
        describe_application(app, &mut fields)?;
    }
    Ok(SourceValue::Object(fields))
}

fn describe_arp(arp: ArpMetadata, fields: &mut BTreeMap<String, SourceValue>) {
    let sender = arp.sender_ip.to_string();
    let target = arp.target_ip.to_string();
    if !arp.sender_ip.is_unspecified() {
        fields.insert("source_ip".into(), text(&sender));
    }
    if !arp.target_ip.is_unspecified() {
        fields.insert("destination_ip".into(), text(&target));
    }
    fields.insert("network_protocol".into(), text("arp"));
    fields.insert(
        "arp".into(),
        SourceValue::Object(BTreeMap::from([
            ("operation".into(), text(arp.operation.name())),
            ("sender_ip".into(), text(sender)),
            ("sender_mac".into(), mac(arp.sender_mac)),
            ("target_ip".into(), text(target)),
            ("target_mac".into(), mac(arp.target_mac)),
            ("probe".into(), SourceValue::Boolean(arp.probe)),
            (
                "gratuitous_reply".into(),
                SourceValue::Boolean(arp.gratuitous_reply),
            ),
        ])),
    );
}

fn mac(octets: [u8; 6]) -> SourceValue {
    text(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5],
    ))
}

fn describe_transport(
    transport: Transport,
    fields: &mut BTreeMap<String, SourceValue>,
) -> Result<(), AppError> {
    let name = match transport {
        Transport::Tcp {
            source_port,
            destination_port,
            flags,
            sequence,
        } => {
            fields.insert("tcp_flags".into(), number(flags)?);
            fields.insert("tcp_sequence".into(), number(sequence)?);
            fields.insert("source_port".into(), number(source_port)?);
            fields.insert("destination_port".into(), number(destination_port)?);
            "tcp"
        }
        Transport::Udp {
            source_port,
            destination_port,
        } => {
            fields.insert("source_port".into(), number(source_port)?);
            fields.insert("destination_port".into(), number(destination_port)?);
            "udp"
        }
        Transport::Icmp { kind, code } | Transport::IcmpV6 { kind, code } => {
            fields.insert("icmp_type".into(), number(kind)?);
            fields.insert("icmp_code".into(), number(code)?);
            if matches!(transport, Transport::Icmp { .. }) {
                "icmp"
            } else {
                "icmpv6"
            }
        }
    };
    fields.insert("transport".into(), text(name));
    Ok(())
}

fn describe_application(
    app: ApplicationMetadata<'_>,
    fields: &mut BTreeMap<String, SourceValue>,
) -> Result<(), AppError> {
    match app {
        ApplicationMetadata::Dns(message) => {
            let answers = message
                .answers
                .into_iter()
                .map(|answer| {
                    let mut row = BTreeMap::from([
                        ("name".into(), text(answer.name)),
                        ("type".into(), number(answer.record_type)?),
                        ("ttl".into(), number(answer.ttl)?),
                    ]);
                    if let Some(value) = answer.value {
                        row.insert("value".into(), text(value));
                    }
                    Ok(SourceValue::Object(row))
                })
                .collect::<Result<Vec<_>, AppError>>()?;
            fields.insert("application".into(), text("dns"));
            fields.insert("network_protocol".into(), text("dns"));
            fields.insert(
                "dns".into(),
                SourceValue::Object(BTreeMap::from([
                    ("name".into(), text(message.name)),
                    ("type".into(), number(message.question_type)?),
                    ("rcode".into(), number(message.rcode)?),
                    ("response".into(), SourceValue::Boolean(message.response)),
                    ("answers".into(), SourceValue::Array(answers)),
                ])),
            );
        }
        ApplicationMetadata::Http(request) => {
            let mut http = BTreeMap::from([
                ("method".into(), text(request.method)),
                ("uri".into(), text(request.uri)),
            ]);
            if let Some(host) = request.host {
                http.insert("host".into(), text(host));
            }
            fields.insert("application".into(), text("http"));
            fields.insert("network_protocol".into(), text("http"));
            fields.insert("http".into(), SourceValue::Object(http));
        }
        ApplicationMetadata::Tls(hello) => {
            let alpn = SourceValue::Array(hello.alpn.into_iter().map(text).collect());
            let mut tls = BTreeMap::from([
                ("alpn".into(), alpn),
                ("offered_version".into(), text(hello.offered_version)),
            ]);
            if let Some(name) = hello.sni {
                tls.insert("sni".into(), text(name));
            }
            fields.insert("application".into(), text("tls-client-hello"));
            fields.insert("network_protocol".into(), text("tls-client-hello"));
            fields.insert("tls".into(), SourceValue::Object(tls));
        }
    }
    Ok(())
}

fn clock_fields(time: CaptureTime) -> Result<Option<SourceValue>, AppError> {
    let (ticks, scale, offset_seconds, valid) = match time {
        CaptureTime::Absent => return Ok(None),
        CaptureTime::Invalid {
            ticks,
            scale,
            offset_seconds,
        } => (ticks, scale, offset_seconds, false),
        CaptureTime::Observed {
            ticks,
            scale,
            offset_seconds,
            ..
        } => (ticks, scale, offset_seconds, true),
    };
    let (base, exponent) = match scale {
        ClockScale::Decimal(exponent) => (10, exponent),
        ClockScale::Binary(exponent) => (2, exponent),
    };
    Ok(Some(SourceValue::Object(BTreeMap::from([
        ("ticks".into(), wide_counter(ticks)),
        ("base".into(), number(base)?),
        ("exponent".into(), number(exponent)?),
        ("offset_seconds".into(), text(offset_seconds.to_string())),
        ("valid".into(), SourceValue::Boolean(valid)),
    ]))))
}

pub(super) fn packet_time(time: CaptureTime) -> Result<Option<IndexedTime>, AppError> {
    let CaptureTime::Observed { unix_ns, scale, .. } = time else {
        return Ok(None);
    };
    let micros = i64::try_from(unix_ns.div_euclid(1000)).map_err(|_| invalid_source())?;
    let rest = u16::try_from(unix_ns.rem_euclid(1000)).map_err(|_| invalid_source())?;
    let instant = IndexedInstant::new(micros, rest).map_err(|_| invalid_source())?;
    let precision = match scale {
        ClockScale::Decimal(0) => TimePrecision::Second,
        ClockScale::Decimal(3) => TimePrecision::Millisecond,
        ClockScale::Decimal(6) => TimePrecision::Microsecond,
        ClockScale::Decimal(9..) => TimePrecision::Nanosecond,
        _ => TimePrecision::Unknown,
    };
    IndexedTime::new(instant, precision, false)
        .map(Some)
        .map_err(|_| invalid_source())
}

fn notice_code(notice: NetworkNotice) -> &'static str {
    match notice {
        NetworkNotice::SnapshotTruncated => "snapshot-truncated",
        NetworkNotice::UnsupportedLinkType => "unsupported-link-type",
        NetworkNotice::UnsupportedNetwork => "unsupported-network",
        NetworkNotice::UnsupportedEtherType => "unsupported-ethertype",
        NetworkNotice::UnsupportedTransport => "unsupported-transport",
        NetworkNotice::IncompleteHeader => "incomplete-header",
        NetworkNotice::InvalidHeader => "invalid-packet-header",
        NetworkNotice::VlanLimit => "vlan-limit",
        NetworkNotice::ExtensionLimit => "extension-limit",
        NetworkNotice::ArpUnsupportedLinkType => "arp-unsupported-link-type",
        NetworkNotice::ArpUnsupportedHardware => "arp-unsupported-hardware",
        NetworkNotice::ArpUnsupportedProtocol => "arp-unsupported-protocol",
        NetworkNotice::ArpUnsupportedOperation => "arp-unsupported-operation",
        NetworkNotice::ArpInvalidLength => "arp-invalid-length",
    }
}

// Render wide packet locators as byte offsets in grouped hexadecimal.
// This also keeps digit runs in machine counters distinct from phone numbers
// when the entire record is screened by ContentGuard.
fn wide_counter(value: u64) -> SourceValue {
    text(format!("0x{:08x}_{:08x}", value >> 32, value & 0xffff_ffff))
}

fn text(text: impl Into<String>) -> SourceValue {
    SourceValue::Text(text.into())
}

fn number(number: impl ToString + Copy) -> Result<SourceValue, AppError> {
    SourceNumber::try_new(&number.to_string())
        .map(SourceValue::Number)
        .map_err(|_| invalid_source())
}
