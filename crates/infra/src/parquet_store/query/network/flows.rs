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
            flags: packet.tcp_flags.unwrap_or_default(),
        })
    }
}

struct Flow {
    scope: CaptureScope,
    key: Key,
    counts: Counts,
    direction: bool,
    forward: [u64; 2],
    reverse: [u64; 2],
    start: IndexedTime,
    end: IndexedTime,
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
            forward: [0; 2],
            reverse: [0; 2],
            start: time,
            end: time,
            flags: 0,
            time_regressions: 0,
        }
    }
    fn expiration(&self) -> i64 {
        (self.end.instant().unix_micros() + IDLE_MICROS)
            .min(self.start.instant().unix_micros() + LIFE_MICROS)
    }
    fn add(&mut self, input: &Input, time: IndexedTime) {
        let direction = if input.direction == self.direction {
            &mut self.forward
        } else {
            &mut self.reverse
        };
        direction[0] += 1;
        direction[1] += u64::from(input.length);
        self.counts.packets += 1;
        self.counts.bytes += u64::from(input.length);
        self.counts.last = input.observed;
        self.counts.sample(input.observed.point);
        self.flags |= input.flags;
        if time.instant() < self.end.instant() {
            self.time_regressions += 1;
        } else {
            self.end = time;
        }
    }
    fn as_json(&self) -> Value {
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
        row["forward"] = json!({"packets":self.forward[0],"bytes":self.forward[1]});
        row["reverse"] = json!({"packets":self.reverse[0],"bytes":self.reverse[1]});
        row["start"] = json!(self.start.to_rfc3339());
        row["end"] = json!(self.end.to_rfc3339());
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
}

struct Active {
    by_key: BTreeMap<Key, Flow>,
    order: BTreeSet<(u64, Key)>,
    by_expiration: BTreeSet<(i64, Key)>,
}
impl Active {
    fn take(&mut self, key: Key) -> Option<Flow> {
        let flow = self.by_key.remove(&key)?;
        self.order.remove(&(flow.counts.last.point.ordinal, key));
        self.by_expiration.remove(&(flow.expiration(), key));
        Some(flow)
    }
    fn put(&mut self, flow: Flow) {
        self.order
            .insert((flow.counts.last.point.ordinal, flow.key));
        self.by_expiration.insert((flow.expiration(), flow.key));
        self.by_key.insert(flow.key, flow);
    }
}

struct Ranked {
    chosen: Vec<Flow>,
    view: NetworkView,
    limit: usize,
}
impl Ranked {
    fn insert(&mut self, flow: Flow) {
        let rank = |f: &Flow| {
            if self.view == NetworkView::FlowsPackets {
                (f.counts.packets, f.counts.bytes)
            } else {
                (f.counts.bytes, f.counts.packets)
            }
        };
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
    cancel: &CancellationToken,
) -> Result<(Vec<Value>, u64, bool), AppError> {
    input.sort_unstable_by_key(|row| (row.scope, row.observed.point.ordinal));
    let mut ranked = Ranked {
        chosen: Vec::with_capacity(limit),
        view,
        limit,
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
        flow.add(&input, time);
        active.put(flow);
    }
    for flow in active.by_key.into_values() {
        ranked.insert(flow);
    }
    Ok((
        ranked.chosen.iter().map(Flow::as_json).collect(),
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
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(evictions, 0);
        assert!(!partial);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["scope"]["vlan"], json!([7]));
        assert_eq!(rows[0]["forward"], json!({"packets":2,"bytes":200}));
        assert_eq!(rows[0]["reverse"], json!({"packets":1,"bytes":150}));
        assert_eq!(rows[0]["time_regressions"], 1);
        assert_eq!(rows[0]["tcp_state"], "fin_seen");
        assert!(rows[0]["last"].as_str().unwrap().ends_with("#2@0x20"));
        assert_eq!(rows[1]["packets"], 1);
    }
}
