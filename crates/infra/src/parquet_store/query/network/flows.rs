use super::internal::{InternalNetworks, Side};
use super::{
    AppError, CancellationToken, CaptureScope, Counts, Instant, NetworkView, Observation, Packet,
    Value, json,
};
use irmind_app::{IndexedInstant, IndexedTime};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

// The entry limit also leaves room for both ordered indexes and the bounded
// selected-result heap. Each active entry is budgeted at 1 KiB.
const MAX_ACTIVE: usize = 16_384;
const IDLE_MICROS: i64 = 60 * 1_000_000;
const LIFE_MICROS: i64 = 15 * 60 * 1_000_000;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum Protocol {
    Tcp,
    Udp,
}
impl Protocol {
    const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct Key {
    protocol: Protocol,
    left: SocketAddr,
    right: SocketAddr,
}

pub(super) struct Input {
    observed: Observation,
    scope: CaptureScope,
    key: Key,
    direction: bool,
    length: u32,
    data: Option<u32>,
    sequence: Option<u32>,
    sni: Option<String>,
    flags: u8,
}
impl Input {
    pub(super) fn from_packet(
        packet: &Packet,
        observed: Observation,
        scope: CaptureScope,
        view: NetworkView,
    ) -> Option<Self> {
        observed.at?;
        if packet.fragment.is_some() {
            return None;
        }
        let protocol = match packet.transport.as_deref()? {
            "tcp" => Protocol::Tcp,
            "udp" if view != NetworkView::TcpBytes => Protocol::Udp,
            _ => return None,
        };
        let source = SocketAddr::new(packet.source_ip?, packet.source_port?);
        let destination = SocketAddr::new(packet.destination_ip?, packet.destination_port?);
        let direction = source <= destination;
        let (left, right) = if direction {
            (source, destination)
        } else {
            (destination, source)
        };
        Some(Self {
            observed,
            scope,
            key: Key {
                protocol,
                left,
                right,
            },
            direction,
            length: packet.original_length,
            data: packet.transport_data_bytes,
            sequence: packet.tcp_sequence,
            sni: packet.tls.as_ref().and_then(|tls| tls.sni.clone()),
            flags: packet.tcp_flags.unwrap_or_default(),
        })
    }
}

// Compare a bounded recent history. These are possible reobserved TCP
// segments, since capture duplication cannot be distinguished on this basis.
const RECENT_SEGMENTS: usize = 8;

#[derive(Default)]
struct DirectionalVolume {
    packets: u64,
    wire_bytes: u64,
    data_bytes: u64,
    data_unknown_packets: u64,
    repeated_packets: u64,
    repeated_data_bytes: u64,
    recent: [Option<(u32, u32)>; RECENT_SEGMENTS],
    next: usize,
}

impl DirectionalVolume {
    fn add(&mut self, input: &Input) -> Result<(), AppError> {
        add(&mut self.packets, 1)?;
        add(&mut self.wire_bytes, u64::from(input.length))?;
        let Some(length) = input.data else {
            return add(&mut self.data_unknown_packets, 1);
        };
        add(&mut self.data_bytes, u64::from(length))?;
        if let Some(sequence) = input.sequence.filter(|_| length != 0) {
            let key = Some((sequence, length));
            if self.recent.contains(&key) {
                add(&mut self.repeated_packets, 1)?;
                add(&mut self.repeated_data_bytes, u64::from(length))?;
            } else {
                self.recent[self.next] = key;
                self.next = (self.next + 1) % RECENT_SEGMENTS;
            }
        }
        Ok(())
    }

    fn json(&self) -> Value {
        json!({
            "packets":self.packets,
            "wire_bytes":self.wire_bytes,
            "observed_data_bytes":(self.packets > self.data_unknown_packets).then_some(self.data_bytes),
            "data_length_unknown_packets":self.data_unknown_packets,
            "data_volume_complete":self.data_unknown_packets == 0,
            "possible_repeated_packets":self.repeated_packets,
            "possible_repeated_data_bytes":self.repeated_data_bytes,
        })
    }
}

fn add(total: &mut u64, amount: u64) -> Result<(), AppError> {
    *total = total
        .checked_add(amount)
        .ok_or_else(super::invalid_source)?;
    Ok(())
}

#[derive(Default)]
enum Opening {
    #[default]
    Unknown,
    InitialSyn(bool, super::CapturePoint),
    Conflicting,
}

impl Opening {
    fn observe(&mut self, input: &Input, first: bool) {
        if input.key.protocol != Protocol::Tcp || input.flags & 0x12 != 0x02 {
            return;
        }
        *self = match *self {
            Self::Unknown if first => Self::InitialSyn(input.direction, input.observed.point),
            Self::InitialSyn(direction, point) if direction == input.direction => {
                Self::InitialSyn(direction, point)
            }
            _ => Self::Conflicting,
        };
    }

    fn json(&self, key: Key) -> Value {
        match *self {
            Self::InitialSyn(left, point) => {
                json!({"endpoint":if left {key.left} else {key.right},"packet":point.display()})
            }
            Self::Unknown | Self::Conflicting => Value::Null,
        }
    }
}

struct Flow {
    scope: CaptureScope,
    key: Key,
    counts: Counts,
    direction: bool,
    forward: DirectionalVolume,
    reverse: DirectionalVolume,
    opening: Opening,
    sni: Option<(String, super::CapturePoint)>,
    conflicting_sni: bool,
    first_capture_time: IndexedTime,
    start: IndexedTime,
    end: IndexedTime,
    last_ordinal: u64,
    flags: u8,
    time_regressions: u64,
}
impl Flow {
    fn new(input: &Input, time: IndexedTime) -> Self {
        Self {
            scope: input.scope,
            key: input.key,
            counts: Counts::new(input.observed),
            direction: input.direction,
            forward: DirectionalVolume::default(),
            reverse: DirectionalVolume::default(),
            opening: Opening::default(),
            sni: None,
            conflicting_sni: false,
            first_capture_time: time,
            start: time,
            end: time,
            last_ordinal: input.observed.point.ordinal,
            flags: 0,
            time_regressions: 0,
        }
    }
    fn expiration(&self) -> i64 {
        (self.end.instant().unix_micros() + IDLE_MICROS)
            .min(self.first_capture_time.instant().unix_micros() + LIFE_MICROS)
    }
    fn add(&mut self, input: &Input, time: IndexedTime) -> Result<(), AppError> {
        self.opening.observe(input, self.counts.packets == 0);
        if let Some(name) = &input.sni {
            if let Some((observed, _)) = &self.sni {
                self.conflicting_sni |= observed != name;
            } else {
                self.sni = Some((name.clone(), input.observed.point));
            }
        }
        let direction = if input.direction == self.direction {
            &mut self.forward
        } else {
            &mut self.reverse
        };
        direction.add(input)?;
        add(&mut self.counts.packets, 1)?;
        add(&mut self.counts.bytes, u64::from(input.length))?;
        if let Some(data) = input.data {
            add(&mut self.counts.data_bytes, u64::from(data))?;
        } else {
            add(&mut self.counts.unknown_data_length, 1)?;
        }
        self.last_ordinal = input.observed.point.ordinal;
        if input.observed.key() < self.counts.first.key() {
            self.start = time;
            self.counts.first = input.observed;
        }
        if input.observed.key() > self.counts.last.key() {
            self.end = time;
            self.counts.last = input.observed;
        } else if time.instant() < self.end.instant() {
            add(&mut self.time_regressions, 1)?;
        }
        self.counts.sample(input.observed.point);
        self.flags |= input.flags;
        Ok(())
    }
    fn as_json(&self, networks: &InternalNetworks, names: &super::names::Names) -> Value {
        let mut row = self.counts.json();
        row["scope"] = self.scope.json();
        row["protocol"] = json!(self.key.protocol.name());
        row["left"] = json!(self.key.left);
        row["right"] = json!(self.key.right);
        row["first_direction"] = json!(if self.direction {
            "left-to-right"
        } else {
            "right-to-left"
        });
        row["forward"] = self.forward.json();
        row["reverse"] = self.reverse.json();
        row["initiator"] = self.opening.json(self.key);
        if self.conflicting_sni {
            row["sni_status"] = json!("multiple names in this conversation");
        } else if let Some((name, point)) = &self.sni {
            row["sni"] = json!({"name":name, "packet":point.display()});
        }
        if let Opening::InitialSyn(left_first, _) = self.opening {
            let (client, peer) = if left_first {
                (self.key.left, self.key.right)
            } else {
                (self.key.right, self.key.left)
            };
            if let Some(observed_name) =
                names.before(self.scope, client.ip(), peer.ip(), self.start)
            {
                row["prior_dns_response"] = observed_name;
            }
        }
        let left = networks.side(self.key.left.ip());
        let right = networks.side(self.key.right.ip());
        row["direction"] = json!(self.classification(left, right));
        if let Some((outgoing, incoming)) = self.crossing_volumes(networks) {
            row["outgoing"] = outgoing.json();
            row["incoming"] = incoming.json();
            row["outgoing_wire_bytes"] = json!(outgoing.wire_bytes);
            row["observed_outgoing_data_bytes"] = json!(
                (outgoing.packets > outgoing.data_unknown_packets).then_some(outgoing.data_bytes)
            );
            row["outgoing_data_length_unknown_packets"] = json!(outgoing.data_unknown_packets);
            row["observed_outbound_excess"] =
                json!(outgoing.data_bytes.saturating_sub(incoming.data_bytes));
        } else if let Some(fields) = row.as_object_mut() {
            fields.remove("outgoing_wire_bytes");
            fields.remove("observed_outgoing_data_bytes");
            fields.remove("outgoing_data_length_unknown_packets");
        }
        row["start"] = json!(self.start.to_rfc3339());
        row["end"] = json!(self.end.to_rfc3339());
        row["duration_ns"] = json!((nanos(self.end) - nanos(self.start)).to_string());
        row["time_regressions"] = json!(self.time_regressions);
        if self.key.protocol == Protocol::Tcp {
            row["tcp_flags"] = json!(self.flags);
            row["tcp_state"] = json!(if self.flags & 4 != 0 {
                "reset_seen"
            } else if self.flags & 1 != 0 {
                "fin_seen"
            } else {
                "incomplete_or_unknown"
            });
        }
        row
    }

    fn crossing_volumes(
        &self,
        networks: &InternalNetworks,
    ) -> Option<(&DirectionalVolume, &DirectionalVolume)> {
        let left = networks.side(self.key.left.ip());
        let right = networks.side(self.key.right.ip());
        let forward_out = match (left, right) {
            (Side::Internal, Side::External) => self.direction,
            (Side::External, Side::Internal) => !self.direction,
            _ => return None,
        };
        Some(if forward_out {
            (&self.forward, &self.reverse)
        } else {
            (&self.reverse, &self.forward)
        })
    }

    fn classification(&self, left: Side, right: Side) -> &'static str {
        match (left, right) {
            (Side::Local, _) | (_, Side::Local) => "local",
            (Side::Internal, Side::Internal) => "internal",
            (Side::External, Side::External) => "external",
            (Side::Internal, Side::External) | (Side::External, Side::Internal) => {
                let left_to_right = match self.opening {
                    Opening::InitialSyn(left_to_right, _) => Some(left_to_right),
                    _ if self.reverse.packets == 0 => Some(self.direction),
                    _ => None,
                };
                match left_to_right {
                    Some(direction) if direction == (left == Side::Internal) => "outgoing",
                    Some(_) => "incoming",
                    None => "indeterminate",
                }
            }
            _ => "indeterminate",
        }
    }
}

fn nanos(time: IndexedTime) -> i128 {
    let instant = time.instant();
    i128::from(instant.unix_micros()) * 1_000 + i128::from(instant.submicro_nanos())
}

struct Active {
    by_key: BTreeMap<Key, Flow>,
    order: BTreeSet<(u64, Key)>,
    by_expiration: BTreeSet<(i64, Key)>,
}
impl Active {
    fn take(&mut self, key: Key) -> Option<Flow> {
        let flow = self.by_key.remove(&key)?;
        self.order.remove(&(flow.last_ordinal, key));
        self.by_expiration.remove(&(flow.expiration(), key));
        Some(flow)
    }
    fn put(&mut self, flow: Flow) {
        self.order.insert((flow.last_ordinal, flow.key));
        self.by_expiration.insert((flow.expiration(), flow.key));
        self.by_key.insert(flow.key, flow);
    }
}

struct Ranked<'a> {
    chosen: Vec<Flow>,
    view: NetworkView,
    limit: usize,
    networks: &'a InternalNetworks,
}
impl Ranked<'_> {
    fn insert(&mut self, flow: Flow) {
        let rank = |f: &Flow| match self.view {
            NetworkView::FlowsPackets => (f.counts.packets, f.counts.bytes),
            NetworkView::Asymmetry => {
                f.crossing_volumes(self.networks)
                    .map_or((0, 0), |(out, incoming)| {
                        (
                            out.data_bytes.saturating_sub(incoming.data_bytes),
                            out.data_bytes,
                        )
                    })
            }
            _ => (f.counts.bytes, f.counts.packets),
        };
        if self.view == NetworkView::Asymmetry && rank(&flow).0 == 0 {
            return;
        }
        let index = self.chosen.partition_point(|old| {
            let scores = rank(old).cmp(&rank(&flow));
            scores.is_gt()
                || (scores.is_eq()
                    && (old.scope, old.key, old.counts.first.point)
                        < (flow.scope, flow.key, flow.counts.first.point))
        });
        if index < self.limit {
            if self.chosen.len() == self.limit {
                self.chosen.pop();
            }
            self.chosen.insert(index, flow);
        }
    }
}

pub(super) fn summarize(
    mut input: Vec<Input>,
    view: NetworkView,
    limit: usize,
    deadline: Instant,
    networks: &InternalNetworks,
    names: &super::names::Names,
    cancel: &CancellationToken,
) -> Result<(Vec<Value>, u64, bool), AppError> {
    input.sort_unstable_by_key(|row| (row.scope, row.observed.point.ordinal));
    let mut ranked = Ranked {
        chosen: Vec::with_capacity(limit),
        view,
        limit,
        networks,
    };
    let mut active = Active {
        by_key: BTreeMap::new(),
        order: BTreeSet::new(),
        by_expiration: BTreeSet::new(),
    };
    let mut scope = None;
    let mut evictions = 0;
    let mut truncated = false;
    let mut clock: Option<IndexedInstant> = None;
    for input in input {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if Instant::now() >= deadline {
            truncated = true;
            break;
        }
        if scope != Some(input.scope) {
            for flow in std::mem::take(&mut active.by_key).into_values() {
                ranked.insert(flow);
            }
            active.order.clear();
            active.by_expiration.clear();
            scope = Some(input.scope);
            clock = None;
        }
        let time = input.observed.at.ok_or_else(super::invalid_source)?;
        let current = clock.map_or_else(|| time.instant(), |old| old.max(time.instant()));
        clock = Some(current);
        while let Some(&(expires, key)) = active.by_expiration.first() {
            if expires > current.unix_micros() {
                break;
            }
            if let Some(flow) = active.take(key) {
                ranked.insert(flow);
            }
        }
        let mut flow = if let Some(flow) = active.take(input.key) {
            flow
        } else {
            if active.by_key.len() == MAX_ACTIVE
                && let Some(&(_, key)) = active.order.first()
                && let Some(old) = active.take(key)
            {
                ranked.insert(old);
                evictions += 1;
            }
            Flow::new(&input, time)
        };
        flow.add(&input, time)?;
        active.put(flow);
    }
    for flow in active.by_key.into_values() {
        ranked.insert(flow);
    }
    Ok((
        ranked
            .chosen
            .iter()
            .map(|flow| flow.as_json(networks, names))
            .collect(),
        evictions,
        truncated,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::parquet_store::query::network::CapturePoint;
    use irmind_app::{IndexedInstant, TimePrecision};
    use std::time::Duration;

    fn input(index: u64, seconds: i64, direction: bool, length: u32, flags: u8) -> Input {
        let time = IndexedTime::new(
            IndexedInstant::new(seconds * 1_000_000, 0).unwrap(),
            TimePrecision::Second,
            false,
        )
        .unwrap();
        Input {
            key: Key {
                protocol: Protocol::Tcp,
                left: "192.0.2.1:1234".parse().unwrap(),
                right: "198.51.100.1:80".parse().unwrap(),
            },
            scope: CaptureScope {
                hash: [1; 32],
                section: 0,
                interface: 0,
                vlan: [Some(7), None],
            },
            observed: Observation {
                point: CapturePoint {
                    hash: [1; 32],
                    ordinal: index,
                    offset: index * 16,
                },
                at: Some(time),
            },
            direction,
            length,
            data: None,
            sequence: None,
            sni: None,
            flags,
        }
    }

    #[test]
    fn keeps_capture_direction_across_regression_and_splits_on_idle() {
        let input = vec![
            input(3, 80, true, 60, 0),
            input(1, 20, false, 150, 1),
            input(0, 0, true, 120, 0),
            input(2, 10, true, 80, 0),
        ];
        let (rows, evictions, partial) = summarize(
            input,
            NetworkView::FlowsBytes,
            3,
            Instant::now() + Duration::from_secs(2),
            &InternalNetworks::parse(None).unwrap(),
            &super::super::names::Names::default(),
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(evictions, 0);
        assert!(!partial);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["scope"]["vlan"], json!([7]));
        assert_eq!(rows[0]["forward"]["packets"], json!(2));
        assert_eq!(rows[0]["forward"]["wire_bytes"], json!(200));
        assert!(rows[0]["forward"]["observed_data_bytes"].is_null());
        assert_eq!(rows[0]["reverse"]["packets"], json!(1));
        assert_eq!(rows[0]["reverse"]["wire_bytes"], json!(150));
        assert!(rows[0]["initiator"].is_null());
        assert_eq!(rows[0]["time_regressions"], 1);
        assert_eq!(rows[0]["tcp_state"], "fin_seen");
        assert!(rows[0]["last"].as_str().unwrap().ends_with("#1]"));
        assert_eq!(rows[1]["packets"], 1);
    }
    #[test]
    fn sums_validated_data_and_separates_repeated_sequence_ranges() {
        let start = input(0, 0, false, 60, 2);
        let mut data = input(1, 1, false, u32::MAX, 16);
        data.data = Some(12);
        data.sequence = Some(19);
        let mut repeated = input(2, 2, false, u32::MAX, 16);
        repeated.data = data.data;
        repeated.sequence = data.sequence;
        let reply = input(3, 3, true, 80, 16);
        let (rows, _, partial) = summarize(
            vec![start, data, repeated, reply],
            NetworkView::FlowsBytes,
            1,
            Instant::now() + Duration::from_secs(2),
            &InternalNetworks::parse(None).unwrap(),
            &super::super::names::Names::default(),
            &CancellationToken::new(),
        )
        .unwrap();
        assert!(!partial);
        assert_eq!(
            rows[0]["forward"]["wire_bytes"],
            json!(60 + 2 * u64::from(u32::MAX))
        );
        assert_eq!(rows[0]["forward"]["observed_data_bytes"], json!(24));
        assert_eq!(
            rows[0]["forward"]["possible_repeated_data_bytes"],
            json!(12)
        );
        assert_eq!(rows[0]["reverse"]["wire_bytes"], json!(80));
        assert_eq!(rows[0]["initiator"]["endpoint"], json!("198.51.100.1:80"));
        assert_eq!(rows[0]["observed_data_bytes"], 24);
        assert_eq!(rows[0]["data_length_unknown_packets"], 2);
        assert_eq!(rows[0]["duration_ns"], "3000000000");
    }

    #[test]
    fn incoming_ipv6_flow_keeps_packet_volume_in_both_directions() {
        let mut opening = input(0, 0, true, 80, 2);
        opening.key.left = "[2001:db8::1]:4321".parse().unwrap();
        opening.key.right = "[fd00::1]:443".parse().unwrap();
        opening.data = Some(0);
        let mut outbound = input(1, 1, false, 120, 16);
        outbound.key = opening.key;
        outbound.data = Some(40);
        let mut inbound = input(2, 2, true, 85, 16);
        inbound.key = opening.key;
        inbound.data = Some(5);
        let (rows, _, partial) = summarize(
            vec![opening, outbound, inbound],
            NetworkView::FlowsBytes,
            1,
            Instant::now() + Duration::from_secs(2),
            &InternalNetworks::parse(None).unwrap(),
            &super::super::names::Names::default(),
            &CancellationToken::new(),
        )
        .unwrap();
        assert!(!partial);
        assert_eq!(rows[0]["direction"], "incoming");
        assert_eq!(rows[0]["incoming"]["wire_bytes"], 165);
        assert_eq!(rows[0]["outgoing"]["observed_data_bytes"], 40);
        assert_eq!(rows[0]["observed_data_bytes"], 45);
        assert_eq!(rows[0]["observed_outbound_excess"], 35);
    }
}
