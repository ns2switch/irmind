//! Read-only aggregation over authenticated packet metadata.
mod flows;

use super::{
    AppError, CancellationToken, CaseId, Duration, GraphQueryFilter, Instant, ParquetArtifact,
    QUERY_DEADLINE, QueryStore, ScanFlow, ScanSpec, ScanStatus, number, text, time_rules,
};
use crate::parquet_store::{invalid_source, storage, time_cell};
use irmind_app::IndexedTime;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

// The active flow state and ordered packet input share a 32 MiB logical cap.
const SEQUENCE_BYTES: usize = 14 * 1024 * 1024;
const MAX_GROUPS: usize = 8192;
const MAX_SAMPLE: usize = 3;
const EVENT_SCHEMA: &str = "irmind-events-v4";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum NetworkView {
    FlowsBytes,
    FlowsPackets,
    TcpBytes,
    Endpoints,
    Protocols,
    Ports,
    HttpHosts,
    DnsNames,
    TlsSni,
    ArpChanges,
}

impl NetworkView {
    pub(crate) fn parse(query: &str) -> Option<Self> {
        Some(match query {
            "@pcap:flows-bytes" => Self::FlowsBytes,
            "@pcap:flows-packets" => Self::FlowsPackets,
            "@pcap:tcp-bytes" => Self::TcpBytes,
            "@pcap:endpoints" => Self::Endpoints,
            "@pcap:protocols" => Self::Protocols,
            "@pcap:ports" => Self::Ports,
            "@pcap:http-hosts" => Self::HttpHosts,
            "@pcap:dns-names" => Self::DnsNames,
            "@pcap:tls-sni" => Self::TlsSni,
            "@pcap:arp-changes" => Self::ArpChanges,
            _ => return None,
        })
    }

    const fn uses_flows(self) -> bool {
        matches!(self, Self::FlowsBytes | Self::FlowsPackets | Self::TcpBytes)
    }

    fn scan_budget(self) -> Duration {
        QUERY_DEADLINE.saturating_sub(if self.uses_flows() {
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

#[derive(Deserialize)]
struct Http {
    host: Option<String>,
}
#[derive(Deserialize)]
struct Dns {
    name: String,
    response: bool,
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
        format!(
            "{}#{}@0x{:x}",
            irmind_app::hex(&self.hash),
            self.ordinal,
            self.offset
        )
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
            probes: 0,
            gratuitous_replies: 0,
        }
    }

    fn observe(&mut self, observation: Observation, length: u32) {
        self.packets += 1;
        self.bytes += u64::from(length);
        if observation.key() < self.first.key() {
            self.first = observation;
        }
        if observation.key() > self.last.key() {
            self.last = observation;
        }
        self.sample(observation.point);
    }

    fn sample(&mut self, point: CapturePoint) {
        self.samples.insert(point);
        if self.samples.len() > MAX_SAMPLE {
            self.samples.pop_last();
        }
    }

    fn json(&self) -> Value {
        json!({"packets":self.packets,"bytes":self.bytes,
            "first":self.first.point.display(),"last":self.last.point.display(),
            "start":self.first.at.map(IndexedTime::to_rfc3339),"end":self.last.at.map(IndexedTime::to_rfc3339),
            "sample": self.samples.iter().map(|point| point.display()).collect::<Vec<_>>()})
    }
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
enum GroupKey {
    Endpoint(IpAddr),
    Protocol(String),
    Port(String, u16),
    Application(String),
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
        length: u32,
        marks: (bool, bool),
    ) {
        if self.rows.len() == MAX_GROUPS && !self.rows.contains_key(&key) {
            self.full = true;
            return;
        }
        let count = self
            .rows
            .entry(key)
            .or_insert_with(|| Counts::new(observation));
        count.observe(observation, length);
        count.probes += u64::from(marks.0);
        count.gratuitous_replies += u64::from(marks.1);
    }

    fn packet(
        &mut self,
        packet: Packet,
        observed: Observation,
        scope: CaptureScope,
        view: NetworkView,
    ) {
        let mut keys = Vec::with_capacity(2);
        match view {
            NetworkView::Endpoints => {
                keys.extend(packet.source_ip.map(GroupKey::Endpoint));
                if packet.destination_ip != packet.source_ip {
                    keys.extend(packet.destination_ip.map(GroupKey::Endpoint));
                }
            }
            NetworkView::Protocols => keys.extend(
                packet
                    .transport
                    .or(packet.network_protocol)
                    .map(GroupKey::Protocol),
            ),
            NetworkView::Ports => {
                if let Some(transport) = packet.transport {
                    keys.extend(
                        packet
                            .source_port
                            .map(|port| GroupKey::Port(transport.clone(), port)),
                    );
                    if packet.destination_port != packet.source_port {
                        keys.extend(
                            packet
                                .destination_port
                                .map(|port| GroupKey::Port(transport, port)),
                        );
                    }
                }
            }
            NetworkView::HttpHosts => keys.extend(
                packet
                    .http
                    .map(|http| GroupKey::Application(http.host.unwrap_or_default())),
            ),
            NetworkView::DnsNames => keys.extend(
                packet
                    .dns
                    .filter(|dns| !dns.response)
                    .map(|dns| GroupKey::Application(dns.name)),
            ),
            NetworkView::TlsSni => keys.extend(
                packet
                    .tls
                    .map(|tls| GroupKey::Application(tls.sni.unwrap_or_default())),
            ),
            NetworkView::ArpChanges => {
                if let Some(arp) = packet.arp {
                    for (role, ip, mac) in [
                        ("sender", arp.sender_ip, arp.sender_mac),
                        ("target", arp.target_ip, arp.target_mac),
                    ] {
                        if !ip.is_unspecified() && mac != "00:00:00:00:00:00" {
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
                                GroupKey::Arp(scope, role, ip, mac),
                                observed,
                                packet.original_length,
                                (arp.probe, arp.gratuitous_reply),
                            );
                        }
                    }
                }
            }
            _ => {}
        }
        for key in keys {
            self.observe(key, observed, packet.original_length, (false, false));
        }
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
            (conflict(right_key), right.packets, right.bytes)
                .cmp(&(conflict(left_key), left.packets, left.bytes))
                .then_with(|| left_key.cmp(right_key))
        });
        rank.into_iter()
            .take(limit)
            .map(|(key, count)| {
                let mut row = count.json();
                match key {
                    GroupKey::Endpoint(ip) => row["endpoint"] = json!(ip),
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
) -> Result<(Packet, Observation, CaptureScope), AppError> {
    let packet: Packet =
        serde_json::from_str(text(batch, "text", row)?).map_err(|_| invalid_source())?;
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

fn packet_artifacts(
    artifacts: &[ParquetArtifact],
    filter: &GraphQueryFilter,
) -> Vec<ParquetArtifact> {
    use crate::parquet_store::{format::same_family, scan};
    artifacts
        .iter()
        .filter(|artifact| {
            same_family(artifact.schema_version(), EVENT_SCHEMA)
                && scan::partition_matches(artifact, filter)
                && artifact.precise_metadata().is_some_and(|meta| {
                    meta.parser_id == "parser-pcap" && meta.parser_version == "pcap-source-v1"
                })
        })
        .take(scan::MAX_QUERY_FILES + 1)
        .cloned()
        .collect()
}

impl QueryStore<'_> {
    pub(crate) fn network_summary(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        filter: &GraphQueryFilter,
        view: NetworkView,
        limit: usize,
        cancel: &CancellationToken,
    ) -> Result<String, AppError> {
        let started = Instant::now();
        let selected = packet_artifacts(artifacts, filter);
        let scan_budget = view.scan_budget();
        let mut groups = Groups::default();
        let max_flow_packets = SEQUENCE_BYTES / std::mem::size_of::<flows::Input>();
        let mut sequence = if view.uses_flows() {
            Vec::with_capacity(max_flow_packets)
        } else {
            Vec::new()
        };
        let mut matched = 0_u64;
        let status = self.scan_artifacts(
            ScanSpec {
                id,
                artifacts: &selected,
                filter,
                schema: EVENT_SCHEMA,
                columns: &["source_hash", "record_index", "text"],
                predicates: &time_rules(filter),
                deadline: started + scan_budget,
                cancel,
            },
            |batch| {
                for row in 0..batch.num_rows() {
                    if cancel.is_cancelled() {
                        return Err(AppError::Cancelled);
                    }
                    if started.elapsed() >= scan_budget {
                        return Ok(ScanFlow::Stop);
                    }
                    let (packet, observation, scope) = located_packet(batch, row)?;
                    matched += 1;
                    if view.uses_flows() {
                        if let Some(input) =
                            flows::Input::from_packet(&packet, observation, scope, view)
                        {
                            if sequence.len() == max_flow_packets {
                                return Ok(ScanFlow::Stop);
                            }
                            sequence.push(input);
                        }
                    } else {
                        groups.packet(packet, observation, scope, view);
                    }
                }
                Ok(ScanFlow::Continue)
            },
        )?;
        let (rows, evictions, truncated) = if view.uses_flows() {
            flows::summarize(sequence, view, limit, started + QUERY_DEADLINE, cancel)?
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
            || started.elapsed() >= QUERY_DEADLINE;
        serde_json::to_string(
            &json!({"pcap_packets_scanned":matched,"partial":partial,"evictions":evictions,
            "cites":"hash#packet_index@decoded_offset","row_limit":limit,
            "scope_notice":filter.coverage_notice(),"rows":rows}),
        )
        .map_err(storage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
