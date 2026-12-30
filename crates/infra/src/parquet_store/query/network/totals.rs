//! Compact summaries carried in the authenticated event Parquet footer.
use super::{
    AppError, CapturePoint, InternalNetworks, NetworkView, Side, add, invalid_source, json, storage,
};
#[cfg(feature = "capture-totals")]
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use irmind_app::{ContentGuard, GuardRecordSchema, IndexedInstant, IndexedTime};
use parquet::file::metadata::KeyValue;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, btree_map::Entry};
#[cfg(feature = "capture-totals")]
use std::io::{self, Read as _, Write};
use std::net::IpAddr;

mod presentation;
pub(super) use presentation::try_read;

const KEY: &str = "irmind.pcap.transfer-totals.v1";
const HOUR: i64 = 3_600_000_000;
const GROUPS: usize = 131_072;
const DNS_NAMES: usize = 8192;
const RECENT: usize = 8;
#[cfg(feature = "capture-totals")]
const METADATA_BYTES: usize = 8 * 1024 * 1024;
#[cfg(feature = "capture-totals")]
const EXPANDED_BYTES: usize = 96 * 1024 * 1024;

#[derive(Default)]
pub(in crate::parquet_store) struct GroupBudget {
    groups: usize,
    names: BTreeMap<String, bool>,
    name_groups: usize,
    last_source: Option<(String, [u8; 32])>,
}

impl GroupBudget {
    fn source(&mut self, hash: &str) -> Result<[u8; 32], AppError> {
        if let Some((cached, bytes)) = &self.last_source
            && cached == hash
        {
            return Ok(*bytes);
        }
        let mut bytes = [0; 32];
        hex::decode_to_slice(hash, &mut bytes).map_err(|_| invalid_source())?;
        self.last_source = Some((hash.to_owned(), bytes));
        Ok(bytes)
    }
}

#[derive(Deserialize)]
struct Packet<'a> {
    record_kind: &'a str,
    #[serde(rename = "packet_index")]
    ordinal: u64,
    decoded_offset: &'a str,
    section: u32,
    interface: u32,
    vlan_ids: Option<Vec<u16>>,
    original_length: u32,
    transport_data_bytes: Option<u32>,
    tcp_sequence: Option<u32>,
    tcp_flags: Option<u8>,
    source_ip: Option<IpAddr>,
    destination_ip: Option<IpAddr>,
    source_port: Option<u16>,
    destination_port: Option<u16>,
    transport: Option<&'a str>,
    #[serde(borrow)]
    dns: Option<Dns<'a>>,
    arp: Option<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
struct Dns<'a> {
    #[serde(borrow)]
    name: Cow<'a, str>,
    response: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Arp,
    Other,
}

impl Protocol {
    const fn label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
            Self::Arp => "arp",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Endpoint(Option<IpAddr>, Option<u16>);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Key {
    source: [u8; 32],
    section: u32,
    interface: u32,
    vlan: [Option<u16>; 2],
    protocol: Protocol,
    from: Endpoint,
    to: Endpoint,
    dns: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct Point(Option<(i64, u16)>, [u8; 32], u64, u64);
impl Point {
    fn citation(self) -> String {
        CapturePoint {
            hash: self.1,
            ordinal: self.2,
            offset: self.3,
        }
        .display()
    }

    fn utc(self) -> Option<String> {
        let (micros, nanos) = self.0?;
        let instant = IndexedInstant::new(micros, nanos).ok()?;
        IndexedTime::new(instant, irmind_app::TimePrecision::Nanosecond, false)
            .ok()
            .map(IndexedTime::to_rfc3339)
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Volume {
    packets: u64,
    wire: u64,
    data: u64,
    unknown: u64,
    repeated_packets: u64,
    repeated_data: u64,
    first_syn: Option<Point>,
    first: Option<Point>,
    last: Option<Point>,
}
impl Volume {
    fn packet(
        &mut self,
        packet: &Packet<'_>,
        point: Point,
        repeated: bool,
    ) -> Result<(), AppError> {
        let data = u64::from(packet.transport_data_bytes.unwrap_or_default());
        add(&mut self.packets, 1)?;
        add(&mut self.wire, u64::from(packet.original_length))?;
        add(&mut self.data, data)?;
        if packet.transport_data_bytes.is_none() {
            add(&mut self.unknown, 1)?;
        }
        if repeated {
            add(&mut self.repeated_packets, 1)?;
            add(&mut self.repeated_data, data)?;
        }
        if packet.tcp_flags.is_some_and(|flags| flags & 0x12 == 0x02)
            && self.first_syn.is_none_or(|old| point < old)
        {
            self.first_syn = Some(point);
        }
        if self.first.is_none_or(|first| point < first) {
            self.first = Some(point);
        }
        if self.last.is_none_or(|last| point > last) {
            self.last = Some(point);
        }
        Ok(())
    }

    fn merge(&mut self, value: &Self) -> Result<(), AppError> {
        add(&mut self.packets, value.packets)?;
        add(&mut self.wire, value.wire)?;
        add(&mut self.data, value.data)?;
        add(&mut self.unknown, value.unknown)?;
        add(&mut self.repeated_packets, value.repeated_packets)?;
        add(&mut self.repeated_data, value.repeated_data)?;
        self.first_syn = self.first_syn.into_iter().chain(value.first_syn).min();
        self.first = self.first.into_iter().chain(value.first).min();
        self.last = self.last.into_iter().chain(value.last).max();
        Ok(())
    }

    fn json(self) -> serde_json::Value {
        json!({
            "packets":self.packets, "wire_bytes":self.wire,
            "observed_data_bytes":(self.packets > self.unknown).then_some(self.data),
            "data_length_unknown_packets":self.unknown, "data_volume_complete":self.unknown==0,
            "possible_repeated_packets":self.repeated_packets, "possible_repeated_data_bytes":self.repeated_data,
            "first":self.first.map(Point::citation),"last":self.last.map(Point::citation),
            "start":self.first.and_then(Point::utc),"end":self.last.and_then(Point::utc),
            "first_offset":self.first.map(|p|p.3),"last_offset":self.last.map(|p|p.3),
        })
    }
}

#[derive(Default)]
struct Group {
    volume: Volume,
    recent: [Option<(u32, u32)>; RECENT],
    cursor: usize,
}
impl Group {
    fn observe(
        &mut self,
        packet: &Packet<'_>,
        point: Point,
        protocol: Protocol,
    ) -> Result<(), AppError> {
        let segment = packet
            .tcp_sequence
            .zip(packet.transport_data_bytes)
            .filter(|(_, len)| protocol == Protocol::Tcp && *len > 0);
        let repeated = segment.is_some_and(|s| self.recent.contains(&Some(s)));
        if segment.is_some() && !repeated {
            self.recent[self.cursor] = segment;
            self.cursor = (self.cursor + 1) % RECENT;
        }
        self.volume.packet(packet, point, repeated)
    }
}

type Bucket = (Option<i64>, Key);

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
struct NameCount {
    volume: Volume,
    name_bytes: u64,
}

#[derive(Default)]
pub(in crate::parquet_store) struct PacketTotals {
    groups: BTreeMap<Bucket, Group>,
    names: BTreeMap<(Option<i64>, String), NameCount>,
    other: Volume,
    other_dns: Volume,
    other_icmp: Volume,
    hidden_names: u64,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    groups: Vec<(Bucket, Volume)>,
    names: Vec<((Option<i64>, String), NameCount)>,
    overall: Volume,
    other: Volume,
    other_dns: Volume,
    other_icmp: Volume,
    hidden_names: u64,
}

impl PacketTotals {
    pub(in crate::parquet_store) fn observe(
        &mut self,
        text: &str,
        hash: &str,
        ordinal: u64,
        time: Option<IndexedTime>,
        guard: Option<&dyn ContentGuard>,
        budget: &mut GroupBudget,
    ) -> Result<(), AppError> {
        let packet: Packet<'_> = serde_json::from_str(text).map_err(|_| invalid_source())?;
        if packet.record_kind != "packet" || packet.ordinal != ordinal {
            return Err(invalid_source());
        }
        let source = budget.source(hash)?;
        let offset = packet
            .decoded_offset
            .strip_prefix("0x")
            .ok_or_else(invalid_source)?;
        let (high, low) = offset.split_once('_').ok_or_else(invalid_source)?;
        let high = u32::from_str_radix(high, 16).map_err(|_| invalid_source())?;
        let low = u32::from_str_radix(low, 16).map_err(|_| invalid_source())?;
        let offset = (u64::from(high) << 32) | u64::from(low);
        let at = time
            .map(IndexedTime::instant)
            .map(|i| (i.unix_micros(), i.submicro_nanos()));
        let hour = at.map(|(micros, _)| micros.div_euclid(HOUR));
        let point = Point(at, source, ordinal, offset);
        let mut vlan = [None; 2];
        let tags = packet.vlan_ids.as_deref().unwrap_or_default();
        if tags.len() > vlan.len() {
            return Err(invalid_source());
        }
        for (slot, tag) in vlan.iter_mut().zip(tags) {
            *slot = Some(*tag);
        }
        let protocol = match (packet.arp.is_some(), packet.transport) {
            (true, _) => Protocol::Arp,
            (_, Some("tcp")) => Protocol::Tcp,
            (_, Some("udp")) => Protocol::Udp,
            (_, Some("icmp" | "icmpv6")) => Protocol::Icmp,
            _ => Protocol::Other,
        };
        let bucket = (
            hour,
            Key {
                source,
                section: packet.section,
                interface: packet.interface,
                vlan,
                protocol,
                from: Endpoint(packet.source_ip, packet.source_port),
                to: Endpoint(packet.destination_ip, packet.destination_port),
                dns: packet.dns.is_some(),
            },
        );
        match self.groups.entry(bucket) {
            Entry::Occupied(mut entry) => entry.get_mut().observe(&packet, point, protocol)?,
            Entry::Vacant(entry) if budget.groups < GROUPS => {
                budget.groups += 1;
                entry
                    .insert(Group::default())
                    .observe(&packet, point, protocol)?;
            }
            Entry::Vacant(_) => {
                self.other.packet(&packet, point, false)?;
                if packet.dns.is_some() {
                    self.other_dns.packet(&packet, point, false)?;
                }
                if protocol == Protocol::Icmp {
                    self.other_icmp.packet(&packet, point, false)?;
                }
            }
        }
        if let Some(dns) = packet.dns.as_ref().filter(|dns| !dns.response) {
            self.observe_dns(&packet, point, hour, dns, guard, budget)?;
        }
        Ok(())
    }

    fn observe_dns(
        &mut self,
        packet: &Packet<'_>,
        point: Point,
        hour: Option<i64>,
        dns: &Dns<'_>,
        guard: Option<&dyn ContentGuard>,
        budget: &mut GroupBudget,
    ) -> Result<(), AppError> {
        let name = dns.name.as_ref();
        if name.is_empty() || name.len() > 253 {
            return add(&mut self.hidden_names, 1);
        }
        let visible = if let Some(&known) = budget.names.get(name) {
            known
        } else if budget.names.len() < DNS_NAMES {
            let visible = guard.is_some_and(|g| {
                g.native_index_key_visible(GuardRecordSchema::Generic, "dns.name", name, false)
            });
            budget.names.insert(name.to_owned(), visible);
            visible
        } else {
            false
        };
        if !visible {
            return add(&mut self.hidden_names, 1);
        }
        let count = match self.names.entry((hour, name.to_owned())) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if budget.name_groups < DNS_NAMES => {
                budget.name_groups += 1;
                entry.insert(NameCount::default())
            }
            Entry::Vacant(_) => return add(&mut self.hidden_names, 1),
        };
        count.volume.packet(packet, point, false)?;
        add(&mut count.name_bytes, name.len() as u64)
    }

    pub(in crate::parquet_store) fn metadata(self) -> Result<KeyValue, AppError> {
        let mut overall = self.other;
        for group in self.groups.values() {
            overall.merge(&group.volume)?;
        }
        let mut record = Stored {
            groups: self
                .groups
                .into_iter()
                .map(|(key, group)| (key, group.volume))
                .collect(),
            names: self.names.into_iter().collect(),
            overall,
            other: self.other,
            other_dns: self.other_dns,
            other_icmp: self.other_icmp,
            hidden_names: self.hidden_names,
        };
        loop {
            if let Some(value) = encode(&record)? {
                return Ok(KeyValue::new(KEY.into(), value));
            }
            // A capture with unusual groups may exceed the footer bound before
            // it reaches the in-memory group bound. Keep its exact totals.
            record.collapse_tail()?;
        }
    }
}

impl Stored {
    fn collapse_tail(&mut self) -> Result<(), AppError> {
        if self.names.is_empty() && self.groups.is_empty() {
            return Err(invalid_source());
        }
        let keep_groups = self.groups.len() / 2;
        for ((_, key), volume) in self.groups.drain(keep_groups..) {
            self.other.merge(&volume)?;
            if key.dns {
                self.other_dns.merge(&volume)?;
            }
            if key.protocol == Protocol::Icmp {
                self.other_icmp.merge(&volume)?;
            }
        }
        let keep_names = self.names.len() / 2;
        for (_, count) in self.names.drain(keep_names..) {
            add(&mut self.hidden_names, count.volume.packets)?;
        }
        Ok(())
    }
}

#[cfg(feature = "capture-totals")]
struct BoundedWriter<T> {
    inner: T,
    remaining: usize,
}

#[cfg(feature = "capture-totals")]
impl<T: Write> Write for BoundedWriter<T> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > self.remaining {
            return Err(io::Error::other("network totals footer limit"));
        }
        let written = self.inner.write(data)?;
        self.remaining -= written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(feature = "capture-totals")]
fn encode(record: &Stored) -> Result<Option<String>, AppError> {
    let mut expanded = BoundedWriter {
        inner: Vec::new(),
        remaining: EXPANDED_BYTES,
    };
    if let Err(error) = serde_json::to_writer(&mut expanded, record) {
        return if error.is_io() {
            Ok(None)
        } else {
            Err(storage(error))
        };
    }
    // Compress each completed footer in one write. Serializing directly into
    // the compressor sends each JSON token as a separate compression call.
    let output = BoundedWriter {
        inner: Vec::new(),
        remaining: METADATA_BYTES / 2,
    };
    let mut encoder = GzEncoder::new(output, Compression::fast());
    if encoder.write_all(&expanded.inner).is_err() {
        return Ok(None);
    }
    Ok(encoder
        .finish()
        .ok()
        .map(|output| hex::encode(output.inner)))
}

#[cfg(feature = "capture-totals")]
fn read(value: &str, rows: u64) -> Result<Stored, AppError> {
    if value.len() > METADATA_BYTES {
        return Err(invalid_source());
    }
    let bytes = hex::decode(value).map_err(|_| invalid_source())?;
    let mut expanded = Vec::new();
    GzDecoder::new(bytes.as_slice())
        .take(EXPANDED_BYTES as u64 + 1)
        .read_to_end(&mut expanded)
        .map_err(storage)?;
    if expanded.len() > EXPANDED_BYTES {
        return Err(invalid_source());
    }
    let data: Stored = serde_json::from_slice(&expanded).map_err(|_| invalid_source())?;
    if data.groups.len() > GROUPS || data.names.len() > DNS_NAMES || data.overall.packets != rows {
        return Err(invalid_source());
    }
    let mut check = data.other;
    for (_, volume) in &data.groups {
        check.merge(volume)?;
    }
    if check != data.overall {
        return Err(invalid_source());
    }
    Ok(data)
}

// The EVTX acquisition helper shares this store but does not support capture totals.
#[cfg(not(feature = "capture-totals"))]
fn encode(_record: &Stored) -> Result<Option<String>, AppError> {
    Err(AppError::Policy(
        "This build cannot write stored capture totals".into(),
    ))
}

#[cfg(not(feature = "capture-totals"))]
fn read(_value: &str, _rows: u64) -> Result<Stored, AppError> {
    Err(AppError::Policy(
        "This build cannot read stored capture totals".into(),
    ))
}

fn direction(key: Key, internal: &InternalNetworks) -> &'static str {
    if key.protocol == Protocol::Arp {
        return "local";
    }
    let Some((source, destination)) = key.from.0.zip(key.to.0) else {
        return "indeterminate";
    };
    match (internal.side(source), internal.side(destination)) {
        (Side::Local, _) | (_, Side::Local) => "local",
        (Side::Internal, Side::External) => "outgoing",
        (Side::External, Side::Internal) => "incoming",
        (Side::Internal, Side::Internal) => "internal",
        (Side::External, Side::External) => "external",
        _ => "indeterminate",
    }
}

#[cfg(all(test, feature = "capture-totals"))]
mod tests {
    use super::*;
    use irmind_app::Screened;

    struct NameGuard;
    impl ContentGuard for NameGuard {
        fn fingerprint(&self) -> String {
            "synthetic-guard".into()
        }
        fn self_test(&self) -> Result<(), AppError> {
            Ok(())
        }
        fn screen(&self, input: &str) -> Result<Screened, AppError> {
            Ok(Screened {
                text: input.to_owned(),
                detections: Vec::new(),
            })
        }
        fn native_index_key_visible(
            &self,
            _: GuardRecordSchema,
            path: &str,
            name: &str,
            _: bool,
        ) -> bool {
            path == "dns.name" && name == "visible.example"
        }
    }

    fn packet(index: u64, port: u16, name: Option<&str>, data: Option<u32>) -> String {
        json!({
            "record_kind":"packet", "packet_index":index, "decoded_offset":"0x00000000_00000018",
            "source_ip":"192.168.10.1", "destination_ip":"203.0.113.1",
            "transport":"tcp", "source_port":port, "destination_port":53,
            "tcp_sequence":12, "interface":0, "section":0, "original_length":80,
            "transport_data_bytes":data,
            "dns":name.map(|name| json!({"name":name,"response":false}))
        })
        .to_string()
    }

    #[test]
    fn exact_million_packet_total_does_not_retain_packets() -> Result<(), AppError> {
        let hash = "a".repeat(64);
        let mut budget = GroupBudget::default();
        let mut totals = PacketTotals::default();
        for ordinal in 0..1_000_000 {
            totals.observe(
                &packet(ordinal, 128, None, Some(40)),
                &hash,
                ordinal,
                None,
                None,
                &mut budget,
            )?;
        }
        assert_eq!(totals.groups.len(), 1);
        let compressed = totals.metadata()?.value.ok_or_else(invalid_source)?;
        let result = read(&compressed, 1_000_000)?;
        assert_eq!(result.overall.wire, 80_000_000);
        assert_eq!(result.overall.data, 40_000_000);
        assert_eq!(result.overall.repeated_packets, 999_999);
        Ok(())
    }

    #[test]
    fn more_distinct_conversations_than_budget_preserve_every_byte() -> Result<(), AppError> {
        let hash = "b".repeat(64);
        let mut budget = GroupBudget::default();
        let mut totals = PacketTotals::default();
        let ports = u64::from(u16::MAX) + 1;
        for ordinal in 0..=GROUPS as u64 {
            let port = u16::try_from(ordinal % ports).map_err(storage)?;
            let mut row: serde_json::Value =
                serde_json::from_str(&packet(ordinal, port, None, Some(40))).map_err(storage)?;
            row["source_ip"] = json!(format!("192.168.10.{}", 1 + ordinal / ports));
            totals.observe(&row.to_string(), &hash, ordinal, None, None, &mut budget)?;
        }
        assert_eq!(totals.groups.len(), GROUPS);
        assert_eq!(totals.other.packets, 1);
        let metadata = totals.metadata()?.value.ok_or_else(invalid_source)?;
        let result = read(&metadata, GROUPS as u64 + 1)?;
        assert_eq!(result.overall.wire, (GROUPS as u64 + 1) * 80);
        assert_eq!(result.overall.data, (GROUPS as u64 + 1) * 40);
        assert_eq!(result.overall.unknown, 0);
        assert!(result.other.packets > 0);
        Ok(())
    }

    #[test]
    fn overflow_and_protected_names_preserve_totals() -> Result<(), AppError> {
        let hash = "a".repeat(64);
        let mut budget = GroupBudget {
            groups: GROUPS - 1,
            ..GroupBudget::default()
        };
        let mut totals = PacketTotals::default();
        for (index, (port, name, data)) in [
            (10, Some("visible.example"), Some(10)),
            (11, Some("hidden.example"), None),
            (12, Some("visible.example"), Some(30)),
        ]
        .into_iter()
        .enumerate()
        {
            let index = index as u64;
            totals.observe(
                &packet(index, port, name, data),
                &hash,
                index,
                None,
                Some(&NameGuard),
                &mut budget,
            )?;
        }
        let compressed = totals.metadata()?.value.ok_or_else(invalid_source)?;
        let decoded = read(&compressed, 3)?;
        assert_eq!(decoded.overall.wire, 240);
        assert_eq!(decoded.overall.data, 40);
        assert_eq!(decoded.overall.unknown, 1);
        assert_eq!(decoded.other.wire, 160);
        assert_eq!(decoded.other_dns.packets, 2);
        assert_eq!(decoded.hidden_names, 1);
        assert_eq!(decoded.names.len(), 1);
        assert_eq!(decoded.names[0].0.1, "visible.example");
        assert!(read(&compressed, 4).is_err());
        Ok(())
    }

    #[test]
    fn corrupted_capture_footers_cannot_change_reported_totals() -> Result<(), AppError> {
        let hash = "a".repeat(64);
        let mut totals = PacketTotals::default();
        totals.observe(
            &packet(0, 53, Some("visible.example"), Some(17)),
            &hash,
            0,
            None,
            Some(&NameGuard),
            &mut GroupBudget::default(),
        )?;
        let encoded = totals.metadata()?.value.ok_or_else(invalid_source)?;
        let original = read(&encoded, 1)?;
        let mut compressed = hex::decode(&encoded).map_err(storage)?;
        for end in 0..compressed.len() {
            assert!(read(&hex::encode(&compressed[..end]), 1).is_err());
        }
        for index in 0..compressed.len() {
            for bit in 0..8 {
                compressed[index] ^= 1 << bit;
                if let Ok(accepted) = read(&hex::encode(&compressed), 1) {
                    assert!(accepted.overall == original.overall);
                    assert!(accepted.groups == original.groups);
                    assert_eq!(accepted.names.len(), original.names.len());
                }
                compressed[index] ^= 1 << bit;
            }
        }
        Ok(())
    }
}
