//! Read-only aggregation over authenticated packet metadata.
pub(in crate::parquet_store) mod totals;
pub(in crate::parquet_store) use totals::PacketTotals;
mod flows;
mod internal;
mod names;

use super::{
    AppError, CancellationToken, CaseId, Duration, Instant, ParquetArtifact, QueryStore, ScanFlow,
    ScanSpec, ScanStatus, number, text, time_rules,
};
use crate::parquet_store::{invalid_source, storage, time_cell};
use internal::{InternalNetworks, Side};
use irmind_app::{ContentGuard, GuardRecordSchema, IndexedTime};
use irmind_domain::network_summary::NetworkSummaryQuery;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;

// The active flow state and ordered packet input share a 32 MiB logical cap.
const SEQUENCE_BYTES: usize = 14 * 1024 * 1024;
const MAX_GROUPS: usize = 8192;
const MAX_SAMPLE: usize = 3;
const EVENT_SCHEMA: &str = "irmind-events-v4";

#[derive(Clone, Copy, Eq, PartialEq)]
enum NetworkView {
    FlowsBytes,
    FlowsPackets,
    TcpBytes,
    InternalSenders,
    ExternalDestinations,
    Asymmetry,
    Hourly,
    Icmp,
    Endpoints,
    Protocols,
    Ports,
    HttpHosts,
    DnsNames,
    TlsSni,
    ArpChanges,
}

impl NetworkView {
    fn parse(query: &str) -> Option<Self> {
        Some(match query {
            "conversations" => Self::FlowsBytes,
            "packet_counts" => Self::FlowsPackets,
            "tcp" => Self::TcpBytes,
            "internal_senders" => Self::InternalSenders,
            "external_destinations" => Self::ExternalDestinations,
            "asymmetry" => Self::Asymmetry,
            "hourly" => Self::Hourly,
            "icmp" => Self::Icmp,
            "endpoints" => Self::Endpoints,
            "protocols" => Self::Protocols,
            "ports" => Self::Ports,
            "http" => Self::HttpHosts,
            "dns" => Self::DnsNames,
            "tls" => Self::TlsSni,
            "arp" => Self::ArpChanges,
            _ => return None,
        })
    }

    const fn uses_flows(self) -> bool {
        matches!(
            self,
            Self::FlowsBytes | Self::FlowsPackets | Self::TcpBytes | Self::Asymmetry
        )
    }

    fn scan_budget(self, budget: Duration) -> Duration {
        budget.saturating_sub(if self.uses_flows() {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(250)
        })
    }
}

#[derive(Deserialize)]
struct Packet {
    record_kind: String,
    #[serde(rename = "packet_index")]
    ordinal: u64,
    decoded_offset: String,
    section: u32,
    interface: u32,
    vlan_ids: Option<Vec<u16>>,
    original_length: u32,
    transport_data_bytes: Option<u32>,
    tcp_sequence: Option<u32>,
    source_ip: Option<IpAddr>,
    destination_ip: Option<IpAddr>,
    source_port: Option<u16>,
    destination_port: Option<u16>,
    transport: Option<String>,
    network_protocol: Option<String>,
    tcp_flags: Option<u8>,
    fragment: Option<serde::de::IgnoredAny>,
    http: Option<Http>,
    dns: Option<Dns>,
    tls: Option<Tls>,
    arp: Option<Arp>,
}

impl Packet {
    fn outside_flow_scope(&self, view: NetworkView) -> bool {
        self.arp.is_some()
            || matches!(self.transport.as_deref(), Some("icmp" | "icmpv6"))
            || view == NetworkView::TcpBytes && self.transport.as_deref() == Some("udp")
    }
}

#[derive(Deserialize)]
struct Http {
    host: Option<String>,
}
#[derive(Deserialize)]
struct Dns {
    name: String,
    response: bool,
    rcode: u8,
    #[serde(default)]
    answers: Vec<names::Answer>,
}
#[derive(Deserialize)]
struct Tls {
    sni: Option<String>,
}
#[derive(Deserialize)]
struct Arp {
    sender_ip: Ipv4Addr,
    sender_mac: String,
    target_ip: Ipv4Addr,
    target_mac: String,
    probe: bool,
    gratuitous_reply: bool,
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct CapturePoint {
    hash: [u8; 32],
    ordinal: u64,
    offset: u64,
}

impl CapturePoint {
    fn display(self) -> String {
        format!("[{}#{}]", irmind_app::hex(&self.hash), self.ordinal)
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct CaptureScope {
    hash: [u8; 32],
    section: u32,
    interface: u32,
    vlan: [Option<u16>; 2],
}

impl CaptureScope {
    fn json(self) -> Value {
        json!({"section":self.section,"interface":self.interface,"vlan":self.vlan.into_iter().flatten().collect::<Vec<_>>()})
    }
}

#[derive(Clone, Copy)]
struct Observation {
    point: CapturePoint,
    at: Option<IndexedTime>,
}

impl Observation {
    fn key(self) -> (Option<irmind_app::IndexedInstant>, CapturePoint) {
        (self.at.map(IndexedTime::instant), self.point)
    }
}

struct Counts {
    first: Observation,
    last: Observation,
    samples: BTreeSet<CapturePoint>,
    packets: u64,
    bytes: u64,
    data_bytes: u64,
    unknown_data_length: u64,
    outgoing_packets: u64,
    outgoing_wire_bytes: u64,
    outgoing_data_bytes: u64,
    outgoing_unknown_data_length: u64,
    dns_name_bytes: u64,
    probes: u64,
    gratuitous_replies: u64,
}

impl Counts {
    fn new(observation: Observation) -> Self {
        Self {
            first: observation,
            last: observation,
            samples: BTreeSet::new(),
            packets: 0,
            bytes: 0,
            data_bytes: 0,
            unknown_data_length: 0,
            outgoing_packets: 0,
            outgoing_wire_bytes: 0,
            outgoing_data_bytes: 0,
            outgoing_unknown_data_length: 0,
            dns_name_bytes: 0,
            probes: 0,
            gratuitous_replies: 0,
        }
    }

    fn observe(
        &mut self,
        observation: Observation,
        packet: &Packet,
        outgoing: bool,
        dns_name_len: usize,
    ) -> Result<(), AppError> {
        add(&mut self.packets, 1)?;
        add(&mut self.bytes, u64::from(packet.original_length))?;
        add(
            &mut self.dns_name_bytes,
            u64::try_from(dns_name_len).map_err(storage)?,
        )?;
        if outgoing {
            add(&mut self.outgoing_packets, 1)?;
            add(
                &mut self.outgoing_wire_bytes,
                u64::from(packet.original_length),
            )?;
        }
        if let Some(data) = packet.transport_data_bytes {
            add(&mut self.data_bytes, u64::from(data))?;
            if outgoing {
                add(&mut self.outgoing_data_bytes, u64::from(data))?;
            }
        } else {
            add(&mut self.unknown_data_length, 1)?;
            if outgoing {
                add(&mut self.outgoing_unknown_data_length, 1)?;
            }
        }
        if observation.key() < self.first.key() {
            self.first = observation;
        }
        if observation.key() > self.last.key() {
            self.last = observation;
        }
        self.sample(observation.point);
        Ok(())
    }

    fn sample(&mut self, point: CapturePoint) {
        self.samples.insert(point);
        if self.samples.len() > MAX_SAMPLE {
            self.samples.pop_last();
        }
    }

    fn json(&self) -> Value {
        json!({"packets":self.packets,"wire_bytes":self.bytes,
            "observed_data_bytes":(self.packets != self.unknown_data_length).then_some(self.data_bytes),
            "data_length_unknown_packets":self.unknown_data_length,
            "data_volume_complete":self.unknown_data_length == 0,
            "outgoing_wire_bytes":self.outgoing_wire_bytes,
            "observed_outgoing_data_bytes":(self.outgoing_packets>self.outgoing_unknown_data_length).then_some(self.outgoing_data_bytes),
            "outgoing_data_length_unknown_packets":self.outgoing_unknown_data_length,
            "dns_question_name_bytes":self.dns_name_bytes,
            "first":self.first.point.display(),"last":self.last.point.display(),
            "first_offset":self.first.point.offset,"last_offset":self.last.point.offset,
            "start":self.first.at.map(IndexedTime::to_rfc3339),"end":self.last.at.map(IndexedTime::to_rfc3339),
            "sample": self.samples.iter().map(|point| point.display()).collect::<Vec<_>>()})
    }
}

fn direction(packet: &Packet, internal: &InternalNetworks) -> &'static str {
    if packet.arp.is_some() {
        return "local";
    }
    let Some((source, destination)) = packet.source_ip.zip(packet.destination_ip) else {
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

#[derive(Eq, PartialEq, Ord, PartialOrd)]
enum GroupKey {
    Endpoint(IpAddr),
    Protocol(String),
    Port(String, u16),
    Application(String),
    Hour(String),
    Arp(CaptureScope, &'static str, Ipv4Addr, String),
}

const MAX_ARP_OBSERVATIONS: usize = 32_768;

type ArpIdentity = (CaptureScope, &'static str, Ipv4Addr);

struct ArpObservation {
    identity: ArpIdentity,
    mac: String,
    observation: Observation,
}

#[derive(Default)]
struct ArpChanges {
    count: u64,
    last: Option<(Observation, Observation)>,
}

fn arp_changes(mut observations: Vec<ArpObservation>) -> BTreeMap<ArpIdentity, ArpChanges> {
    observations.sort_unstable_by_key(|row| (row.identity, row.observation.point));
    let mut changes = BTreeMap::<ArpIdentity, ArpChanges>::new();
    for pair in observations.windows(2) {
        if pair[0].identity == pair[1].identity && pair[0].mac != pair[1].mac {
            let count = changes.entry(pair[1].identity).or_default();
            count.count += 1;
            count.last = Some((pair[0].observation, pair[1].observation));
        }
    }
    changes
}

#[derive(Default)]
struct Groups {
    rows: BTreeMap<GroupKey, Counts>,
    arp_history: Vec<ArpObservation>,
    full: bool,
}

impl Groups {
    fn observe(
        &mut self,
        key: GroupKey,
        observation: Observation,
        packet: &Packet,
        marks: (bool, bool),
        outgoing: bool,
        dns_name_len: usize,
    ) -> Result<(), AppError> {
        if self.rows.len() == MAX_GROUPS && !self.rows.contains_key(&key) {
            self.full = true;
            return Ok(());
        }
        let count = self
            .rows
            .entry(key)
            .or_insert_with(|| Counts::new(observation));
        count.observe(observation, packet, outgoing, dns_name_len)?;
        add(&mut count.probes, u64::from(marks.0))?;
        add(&mut count.gratuitous_replies, u64::from(marks.1))?;
        Ok(())
    }

    fn packet(
        &mut self,
        packet: &Packet,
        observed: Observation,
        scope: CaptureScope,
        view: NetworkView,
        internal: &InternalNetworks,
    ) -> Result<(), AppError> {
        let outgoing = direction(packet, internal) == "outgoing";
        let dns_query = packet.dns.as_ref().filter(|dns| !dns.response);
        if view == NetworkView::ArpChanges {
            return self.arp_packet(packet, observed, scope);
        }
        let keys = self.group_keys(packet, observed, view, outgoing);
        for key in keys {
            let dns_name_len = if view == NetworkView::DnsNames {
                dns_query.map_or(0, |dns| dns.name.len())
            } else {
                0
            };
            self.observe(
                key,
                observed,
                packet,
                (false, false),
                outgoing,
                dns_name_len,
            )?;
        }
        Ok(())
    }

    fn group_keys(
        &mut self,
        packet: &Packet,
        observed: Observation,
        view: NetworkView,
        outgoing: bool,
    ) -> Vec<GroupKey> {
        let mut keys = Vec::with_capacity(2);
        let dns_query = packet.dns.as_ref().filter(|dns| !dns.response);
        match view {
            NetworkView::InternalSenders if outgoing => {
                keys.extend(packet.source_ip.map(GroupKey::Endpoint));
            }
            NetworkView::ExternalDestinations if outgoing => {
                keys.extend(packet.destination_ip.map(GroupKey::Endpoint));
            }
            NetworkView::Hourly if outgoing => {
                if let Some(time) = observed.at.and_then(|time| {
                    time.to_rfc3339()
                        .get(..13)
                        .map(|hour| format!("{hour}:00:00Z"))
                }) {
                    keys.push(GroupKey::Hour(time));
                } else {
                    self.full = true;
                }
            }
            NetworkView::Icmp => {
                if let Some(protocol) = packet
                    .transport
                    .as_ref()
                    .filter(|value| matches!(value.as_str(), "icmp" | "icmpv6"))
                {
                    keys.push(GroupKey::Protocol(protocol.clone()));
                }
            }
            NetworkView::Endpoints => {
                keys.extend(packet.source_ip.map(GroupKey::Endpoint));
                if packet.destination_ip != packet.source_ip {
                    keys.extend(packet.destination_ip.map(GroupKey::Endpoint));
                }
            }
            NetworkView::Protocols => keys.extend(
                packet
                    .transport
                    .as_ref()
                    .or(packet.network_protocol.as_ref())
                    .cloned()
                    .map(GroupKey::Protocol),
            ),
            NetworkView::Ports => {
                if let Some(transport) = packet.transport.as_ref() {
                    keys.extend(
                        packet
                            .source_port
                            .map(|port| GroupKey::Port(transport.clone(), port)),
                    );
                    if packet.destination_port != packet.source_port {
                        keys.extend(
                            packet
                                .destination_port
                                .map(|port| GroupKey::Port(transport.clone(), port)),
                        );
                    }
                }
            }
            NetworkView::HttpHosts => keys.extend(
                packet
                    .http
                    .as_ref()
                    .map(|http| GroupKey::Application(http.host.clone().unwrap_or_default())),
            ),
            NetworkView::DnsNames => {
                keys.extend(dns_query.map(|dns| GroupKey::Application(dns.name.clone())));
            }
            NetworkView::TlsSni => keys.extend(
                packet
                    .tls
                    .as_ref()
                    .map(|tls| GroupKey::Application(tls.sni.clone().unwrap_or_default())),
            ),
            _ => {}
        }
        keys
    }

    fn arp_packet(
        &mut self,
        packet: &Packet,
        observed: Observation,
        scope: CaptureScope,
    ) -> Result<(), AppError> {
        let Some(arp) = &packet.arp else {
            return Ok(());
        };
        for (role, ip, mac) in [
            ("sender", arp.sender_ip, &arp.sender_mac),
            ("target", arp.target_ip, &arp.target_mac),
        ] {
            if ip.is_unspecified() || mac == "00:00:00:00:00:00" {
                continue;
            }
            if self.arp_history.len() < MAX_ARP_OBSERVATIONS {
                self.arp_history.push(ArpObservation {
                    identity: (scope, role, ip),
                    mac: mac.clone(),
                    observation: observed,
                });
            } else {
                self.full = true;
            }
            self.observe(
                GroupKey::Arp(scope, role, ip, mac.clone()),
                observed,
                packet,
                (arp.probe, arp.gratuitous_reply),
                false,
                0,
            )?;
        }
        Ok(())
    }

    fn finish(self, view: NetworkView, limit: usize) -> Vec<Value> {
        let mut arp_counts = BTreeMap::new();
        if view == NetworkView::ArpChanges {
            for key in self.rows.keys() {
                if let GroupKey::Arp(scope, role, ip, _) = key {
                    *arp_counts.entry((*scope, *role, *ip)).or_insert(0_u64) += 1;
                }
            }
        }
        let changes = arp_changes(self.arp_history);
        let mut rank = self.rows.into_iter().collect::<Vec<_>>();
        rank.sort_unstable_by(|(left_key, left), (right_key, right)| {
            let conflict = |key: &GroupKey| match key {
                GroupKey::Arp(scope, role, ip, _) => {
                    arp_counts.get(&(*scope, *role, *ip)).copied().unwrap_or(0)
                }
                _ => 0,
            };
            let order = |key, count: &Counts| {
                if matches!(
                    view,
                    NetworkView::InternalSenders
                        | NetworkView::ExternalDestinations
                        | NetworkView::Hourly
                ) {
                    (
                        count.outgoing_data_bytes,
                        count.outgoing_wire_bytes,
                        count.packets,
                    )
                } else {
                    (conflict(key), count.packets, count.bytes)
                }
            };
            order(right_key, right)
                .cmp(&order(left_key, left))
                .then_with(|| left_key.cmp(right_key))
        });
        rank.into_iter()
            .take(limit)
            .map(|(key, count)| {
                let mut row = count.json();
                match key {
                    GroupKey::Endpoint(ip) => row["endpoint"] = json!(ip),
                    GroupKey::Hour(hour) => row["hour_utc"] = json!(hour),
                    GroupKey::Protocol(protocol) => row["protocol"] = json!(protocol),
                    GroupKey::Port(protocol, port) => {
                        row["protocol"] = json!(protocol);
                        row["port"] = json!(port);
                    }
                    GroupKey::Application(value) => {
                        row["value"] = if value.is_empty() {
                            Value::Null
                        } else {
                            json!(value)
                        }
                    }
                    GroupKey::Arp(scope, role, ip, mac) => {
                        row["scope"] = scope.json();
                        row["role"] = json!(role);
                        row["ip"] = json!(ip);
                        row["mac"] = json!(mac);
                        row["observed_mac_count"] = json!(arp_counts.get(&(scope, role, ip)));
                        if let Some(change) = changes.get(&(scope,role,ip)) {
                            row["mac_changes"] = json!(change.count);
                            if let Some((before, after)) = change.last {
                                row["last_change"] = json!({
                                    "before": before.point.display(), "after": after.point.display(),
                                    "before_at": before.at.map(IndexedTime::to_rfc3339),
                                    "after_at": after.at.map(IndexedTime::to_rfc3339),
                                });
                            }
                        } else { row["mac_changes"] = json!(0); }
                        row["probe_packets"] = json!(count.probes);
                        row["gratuitous_reply_packets"] = json!(count.gratuitous_replies);
                    }
                }
                row
            })
            .collect()
    }
}

fn located_packet(
    batch: &super::RecordBatch,
    row: usize,
    screened: &str,
) -> Result<(Packet, Observation, CaptureScope), AppError> {
    let packet: Packet = serde_json::from_str(screened).map_err(|_| invalid_source())?;
    let ordinal = number(batch, "record_index", row)?;
    if packet.record_kind != "packet" || packet.ordinal != ordinal {
        return Err(invalid_source());
    }
    let mut hash = [0; 32];
    hex::decode_to_slice(text(batch, "source_hash", row)?, &mut hash)
        .map_err(|_| invalid_source())?;
    let offset = packet
        .decoded_offset
        .strip_prefix("0x")
        .ok_or_else(invalid_source)?;
    let offset = u64::from_str_radix(&offset.replace('_', ""), 16).map_err(|_| invalid_source())?;
    let observation = Observation {
        point: CapturePoint {
            hash,
            ordinal,
            offset,
        },
        at: time_cell::read_time(batch, row)?,
    };
    let mut vlan = [None; 2];
    let tags = packet.vlan_ids.as_deref().unwrap_or_default();
    if tags.len() > vlan.len() {
        return Err(invalid_source());
    }
    for (slot, tag) in vlan.iter_mut().zip(tags) {
        *slot = Some(*tag);
    }
    let scope = CaptureScope {
        hash,
        section: packet.section,
        interface: packet.interface,
        vlan,
    };
    Ok((packet, observation, scope))
}

// Charge each retained input for its maximum name and associated storage.
const MAX_FLOW_PACKETS: usize = SEQUENCE_BYTES / (std::mem::size_of::<flows::Input>() + 272);

struct PacketScan {
    groups: Groups,
    names: names::Names,
    volumes: BTreeMap<&'static str, Counts>,
    sequence: Vec<flows::Input>,
    matched: u64,
    protected: u64,
    unclassified: u64,
    outside_flow_scope: u64,
}

impl PacketScan {
    fn new(view: NetworkView) -> Self {
        Self {
            groups: Groups::default(),
            names: names::Names::default(),
            volumes: BTreeMap::new(),
            sequence: if view.uses_flows() {
                Vec::with_capacity(MAX_FLOW_PACKETS)
            } else {
                Vec::new()
            },
            matched: 0,
            protected: 0,
            unclassified: 0,
            outside_flow_scope: 0,
        }
    }

    fn visit(
        &mut self,
        batch: &super::RecordBatch,
        view: NetworkView,
        internal: &InternalNetworks,
        deadline: Instant,
        cancel: &CancellationToken,
        guard: &dyn ContentGuard,
    ) -> Result<ScanFlow, AppError> {
        for row in 0..batch.num_rows() {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Ok(ScanFlow::Stop);
            }
            self.matched = self.matched.checked_add(1).ok_or_else(invalid_source)?;
            let result = guard
                .screen_evidence_record(text(batch, "text", row)?, GuardRecordSchema::Generic)?;
            if !result.detections.is_empty() {
                self.protected = self.protected.checked_add(1).ok_or_else(invalid_source)?;
                continue;
            }
            let (packet, observation, scope) = located_packet(batch, row, &result.text)?;
            let boundary = direction(&packet, internal);
            self.volumes
                .entry(boundary)
                .or_insert_with(|| Counts::new(observation))
                .observe(observation, &packet, boundary == "outgoing", 0)?;
            if view.uses_flows() {
                self.names.observe(&packet, observation, scope);
                if let Some(input) = flows::Input::from_packet(&packet, observation, scope, view) {
                    if self.sequence.len() == MAX_FLOW_PACKETS {
                        return Ok(ScanFlow::Stop);
                    }
                    self.sequence.push(input);
                } else if packet.outside_flow_scope(view) {
                    add(&mut self.outside_flow_scope, 1)?;
                } else {
                    add(&mut self.unclassified, 1)?;
                }
            } else {
                self.groups
                    .packet(&packet, observation, scope, view, internal)?;
            }
        }
        Ok(ScanFlow::Continue)
    }
}

impl QueryStore<'_> {
    pub(crate) fn network_summary(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        query: &NetworkSummaryQuery,
        guard: &dyn ContentGuard,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        let started = Instant::now();
        let view = NetworkView::parse(query.view).ok_or_else(invalid_source)?;
        let internal =
            InternalNetworks::parse(query.internal_ranges.as_deref()).ok_or_else(|| {
                AppError::Policy("Internal ranges must be comma-separated canonical CIDRs".into())
            })?;
        let budget = Duration::from_secs(u64::from(
            self.store.query_limits.record.load(Ordering::Relaxed),
        ));
        if let Some(result) = totals::try_read(
            self,
            id,
            artifacts,
            query,
            (view, &internal),
            started + budget,
            cancel,
        )? {
            return Ok(result);
        }
        self.scan_network_packets(
            id,
            artifacts,
            query,
            guard,
            cancel,
            (view, &internal, started, budget),
        )
    }

    fn scan_network_packets(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        query: &NetworkSummaryQuery,
        guard: &dyn ContentGuard,
        cancel: &CancellationToken,
        (view, internal, started, budget): (NetworkView, &InternalNetworks, Instant, Duration),
    ) -> Result<String, AppError> {
        let limit = query.limit;
        let filter = &query.time;
        let scan_budget = view.scan_budget(budget);
        let mut scan = PacketScan::new(view);
        let status = self.scan_artifacts(
            ScanSpec {
                id,
                artifacts,
                filter,
                schema: EVENT_SCHEMA,
                columns: &["source_hash", "record_index", "text"],
                predicates: &time_rules(filter),
                deadline: started + scan_budget,
                cancel,
            },
            |batch| scan.visit(batch, view, internal, started + scan_budget, cancel, guard),
        )?;
        let PacketScan {
            groups,
            names,
            volumes,
            sequence,
            matched,
            protected,
            unclassified,
            outside_flow_scope,
        } = scan;
        let (rows, evictions, truncated) = if view.uses_flows() {
            flows::summarize(
                sequence,
                view,
                limit,
                started + budget,
                internal,
                &names,
                cancel,
            )?
        } else {
            let full = groups.full;
            (groups.finish(view, limit), 0, full)
        };
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let partial = status != ScanStatus::Complete
            || truncated
            || evictions != 0
            || protected != 0
            || unclassified != 0
            || started.elapsed() >= budget;
        let mut response = json!({
            "view":query.view, "packets_scanned":matched, "protected_packets":protected,
            "unclassified_packets":unclassified, "packets_outside_flow_scope":outside_flow_scope,
            "partial":partial, "evictions":evictions,
            "dns_associations_limited":names.limited,
            "internal_ranges":internal.labels().collect::<Vec<_>>(),
            "cites":"source hash and packet ordinal, with a separate decoded offset",
            "volumes_by_packet_direction":volumes.into_iter().map(|(key,value)| (key,value.json())).collect::<BTreeMap<_,_>>(),
            "row_limit":limit, "scope_notice":filter.coverage_notice(),
            "coverage_notes":"Totals cover captured packets in the selected interval. Retransmissions can inflate counts. NAT, proxies and VPNs may change the observed endpoints. High volume identifies traffic to investigate.",
            "rows":rows
        });
        if let Some(advice) = packet_scan_advice(self.store.packet_totals, status) {
            response["scan_advice"] = json!(advice);
        }
        serde_json::to_string(&response).map_err(storage)
    }
}

fn packet_scan_advice(capture_case: bool, status: ScanStatus) -> Option<&'static str> {
    (!capture_case && status != ScanStatus::Complete).then_some(
        r#"The packet scan stopped before covering the full interval. This case does not save capture totals and cannot be converted. Narrow the interval or create a separate local capture case with `irmind case new --capture "Network capture" --scope "local only"` and import the capture there."#,
    )
}

fn add(total: &mut u64, amount: u64) -> Result<(), AppError> {
    *total = total.checked_add(amount).ok_or_else(invalid_source)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_standard_capture_scan_explains_how_to_continue() {
        for status in [ScanStatus::Stopped, ScanStatus::Deadline] {
            assert!(packet_scan_advice(false, status).is_some_and(|advice| {
                advice.contains("Narrow the interval")
                    && advice.contains("irmind case new --capture")
            }));
            assert!(packet_scan_advice(true, status).is_none());
        }
        assert!(packet_scan_advice(false, ScanStatus::Complete).is_none());
    }

    #[test]
    fn arp_transitions_keep_roles_and_capture_boundaries() {
        let scope = CaptureScope {
            hash: [1; 32],
            section: 0,
            interface: 0,
            vlan: [None, None],
        };
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let observation = |scope: CaptureScope, role, ordinal, suffix| ArpObservation {
            identity: (scope, role, ip),
            mac: format!("02:00:00:00:00:{suffix:02x}"),
            observation: Observation {
                point: CapturePoint {
                    hash: scope.hash,
                    ordinal,
                    offset: 24 + ordinal * 64,
                },
                at: None,
            },
        };
        let other_scope = CaptureScope {
            vlan: [Some(7), None],
            ..scope
        };
        let changes = arp_changes(vec![
            observation(scope, "sender", 15, 2),
            observation(scope, "sender", 3, 1),
            observation(scope, "target", 4, 3),
            observation(other_scope, "sender", 5, 3),
            observation(scope, "sender", 2, 1),
        ]);
        assert_eq!(changes.len(), 1);
        let change = &changes[&(scope, "sender", ip)];
        assert_eq!(change.count, 1);
        assert_eq!(
            change
                .last
                .map(|(before, after)| (before.point.ordinal, after.point.ordinal)),
            Some((3, 15))
        );
    }

    #[test]
    fn known_non_flow_traffic_is_separate_from_unclassified_packets() -> Result<(), AppError> {
        let packet = |metadata: Value| {
            let mut record = json!({
                "record_kind":"packet", "packet_index":0, "decoded_offset":"0x0",
                "section":0, "interface":0, "original_length":60
            });
            record
                .as_object_mut()
                .ok_or_else(invalid_source)?
                .extend(metadata.as_object().ok_or_else(invalid_source)?.clone());
            serde_json::from_value::<Packet>(record).map_err(storage)
        };
        let arp = packet(json!({"arp":{
            "sender_ip":"192.0.2.1", "sender_mac":"02:00:00:00:00:01",
            "target_ip":"192.0.2.2", "target_mac":"02:00:00:00:00:02",
            "probe":false, "gratuitous_reply":false
        }}))?;
        let icmp = packet(json!({"transport":"icmpv6"}))?;
        let udp = packet(json!({"transport":"udp"}))?;
        let unknown = packet(json!({}))?;
        let networks = InternalNetworks::parse(None).ok_or_else(invalid_source)?;
        assert_eq!(direction(&arp, &networks), "local");
        assert!(arp.outside_flow_scope(NetworkView::FlowsBytes));
        assert!(icmp.outside_flow_scope(NetworkView::FlowsBytes));
        assert!(udp.outside_flow_scope(NetworkView::TcpBytes));
        assert!(!udp.outside_flow_scope(NetworkView::FlowsBytes));
        assert!(!unknown.outside_flow_scope(NetworkView::FlowsBytes));
        Ok(())
    }
}
