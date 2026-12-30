use super::{
    AppError, BTreeMap, GROUPS, InternalNetworks, KEY, Key, NetworkView, Point, Protocol, Stored,
    Volume, add, direction, invalid_source, json, read, storage,
};
use crate::parquet_store::query::QueryStore;
use crate::parquet_store::{CaseId, ParquetArtifact};
use irmind_app::{CancellationToken, IndexedTime};
use irmind_domain::network_summary::NetworkSummaryQuery;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use std::net::IpAddr;
use std::time::Instant;

type Time = (i64, u16);

struct Window(Option<(Time, Time)>);

enum Inclusion {
    All,
    None,
    Edge,
    UnknownTime,
}

impl Window {
    fn new(query: &NetworkSummaryQuery) -> Result<Self, AppError> {
        let parse = |value| {
            let time = IndexedTime::from_rfc3339(value, false)
                .map_err(|_| invalid_source())?
                .instant();
            Ok::<_, AppError>((time.unix_micros(), time.submicro_nanos()))
        };
        Ok(Self(
            query
                .time
                .time_range()
                .map(|(from, to)| Ok::<_, AppError>((parse(from)?, parse(to)?)))
                .transpose()?,
        ))
    }

    fn includes(&self, volume: &Volume) -> Inclusion {
        let Some((from, to)) = self.0 else {
            return Inclusion::All;
        };
        let first = volume.first.and_then(|point| point.0);
        let last = volume.last.and_then(|point| point.0);
        let (Some(first), Some(last)) = (first, last) else {
            return Inclusion::UnknownTime;
        };
        if last < from || first > to {
            Inclusion::None
        } else if last <= to && first >= from {
            Inclusion::All
        } else {
            Inclusion::Edge
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Row {
    Endpoint(IpAddr),
    Conversation(Key),
    Hour(Option<i64>),
    Protocol(&'static str),
    Name(String),
}

#[derive(Default)]
struct RowValue {
    total: Volume,
    forward: Volume,
    reverse: Volume,
    outgoing: Volume,
    name_bytes: u64,
}

#[derive(Default)]
struct IntervalCoverage {
    cut_bucket: bool,
    undated_bucket: bool,
}

#[derive(Default)]
struct ResultSet {
    total: Volume,
    other: Volume,
    dns: Volume,
    icmp: Volume,
    direction: BTreeMap<&'static str, Volume>,
    rows: BTreeMap<Row, RowValue>,
    hidden_names: u64,
    interval_coverage: IntervalCoverage,
    rows_limited: bool,
    partial_scan: bool,
}

impl ResultSet {
    fn merge(
        &mut self,
        data: Stored,
        view: NetworkView,
        window: &Window,
        internal: &InternalNetworks,
    ) -> Result<(), AppError> {
        if window.0.is_none() {
            self.total.merge(&data.overall)?;
        }
        if window.0.is_none() {
            add(&mut self.hidden_names, data.hidden_names)?;
        }
        for ((hour, key), volume) in data.groups {
            if !self.included(window, &volume) {
                continue;
            }
            if window.0.is_some() {
                self.total.merge(&volume)?;
            }
            let boundary = direction(key, internal);
            self.direction.entry(boundary).or_default().merge(&volume)?;
            if key.dns {
                self.dns.merge(&volume)?;
            }
            if key.protocol == Protocol::Icmp {
                self.icmp.merge(&volume)?;
            }
            if let Some((row, reverse)) = row_key(view, key, hour, boundary) {
                self.merge_row(row, reverse, boundary, &volume, 0)?;
            }
        }
        if data.other.packets != 0 && self.included(window, &data.other) {
            if window.0.is_some() {
                self.total.merge(&data.other)?;
            }
            self.other.merge(&data.other)?;
        }
        if self.included(window, &data.other_dns) {
            self.dns.merge(&data.other_dns)?;
        }
        if self.included(window, &data.other_icmp) {
            self.icmp.merge(&data.other_icmp)?;
        }
        if view == NetworkView::DnsNames {
            for ((_, name), count) in data.names {
                if self.included(window, &count.volume) {
                    self.merge_row(Row::Name(name), false, "", &count.volume, count.name_bytes)?;
                }
            }
            if window.0.is_some() {
                // Stored name omissions carry no exact timestamp; conservatively
                // mark an interval as partial if any name in the file was omitted.
                add(&mut self.hidden_names, data.hidden_names)?;
            }
        }
        Ok(())
    }

    fn included(&mut self, window: &Window, volume: &Volume) -> bool {
        if volume.packets == 0 {
            return false;
        }
        match window.includes(volume) {
            Inclusion::All => true,
            Inclusion::None => false,
            Inclusion::Edge => {
                self.interval_coverage.cut_bucket = true;
                false
            }
            Inclusion::UnknownTime => {
                self.interval_coverage.undated_bucket = true;
                false
            }
        }
    }

    fn merge_row(
        &mut self,
        row: Row,
        reverse: bool,
        boundary: &str,
        volume: &Volume,
        names: u64,
    ) -> Result<(), AppError> {
        if self.rows.len() >= GROUPS && !self.rows.contains_key(&row) {
            self.rows_limited = true;
            return Ok(());
        }
        let conversation = matches!(row, Row::Conversation(_));
        let entry = self.rows.entry(row).or_default();
        entry.total.merge(volume)?;
        if conversation {
            if reverse {
                entry.reverse.merge(volume)?;
            } else {
                entry.forward.merge(volume)?;
            }
        }
        if boundary == "outgoing" {
            entry.outgoing.merge(volume)?;
        }
        add(&mut entry.name_bytes, names)
    }

    fn render(
        self,
        query: &NetworkSummaryQuery,
        view: NetworkView,
        internal: &InternalNetworks,
    ) -> Result<String, AppError> {
        let total_complete = !self.interval_coverage.cut_bucket
            && !self.interval_coverage.undated_bucket
            && !self.partial_scan;
        let detail_complete = total_complete
            && self.other.packets == 0
            && !self.rows_limited
            && (view != NetworkView::DnsNames || self.hidden_names == 0);
        let mut rows = self.rows.into_iter().collect::<Vec<_>>();
        rows.sort_unstable_by(|(a, x), (b, y)| {
            rank(view, y).cmp(&rank(view, x)).then_with(|| a.cmp(b))
        });
        let omitted = rows.len().saturating_sub(query.limit);
        let rows = rows
            .into_iter()
            .take(query.limit)
            .map(|(row, value)| render_row(row, &value))
            .collect::<Vec<_>>();
        serde_json::to_string(&json!({
            "view":query.view, "partial":!detail_complete, "totals_complete":total_complete,
            "basis":"authenticated totals collected during import", "packets_covered":self.total.packets,
            "coverage_notice":"Counts describe the capture. A high volume is a lead to investigate.",
            "scope_notice":query.time.coverage_notice(),
            "interval_edges_omitted":self.interval_coverage.cut_bucket,
            "undated_buckets_omitted":self.interval_coverage.undated_bucket, "other_groups":self.other.json(),
            "rank_groups_limited":self.rows_limited, "unknown_dns_question_names":self.hidden_names,
            "internal_ranges":internal.labels().collect::<Vec<_>>(),
            "total":self.total.json(), "dns_volume":self.dns.json(), "icmp_volume":self.icmp.json(),
            "volumes_by_packet_direction":self.direction.into_iter().map(|(key,value)| (key,value.json())).collect::<BTreeMap<_,_>>(),
            "row_limit":query.limit,"rows_omitted_by_rank_limit":omitted,"rows":rows
        })).map_err(storage)
    }
}

fn row_key(
    view: NetworkView,
    mut key: Key,
    hour: Option<i64>,
    boundary: &str,
) -> Option<(Row, bool)> {
    let row = match view {
        NetworkView::InternalSenders if boundary == "outgoing" => Row::Endpoint(key.from.0?),
        NetworkView::ExternalDestinations if boundary == "outgoing" => Row::Endpoint(key.to.0?),
        NetworkView::Hourly => Row::Hour(hour),
        NetworkView::Protocols => Row::Protocol(key.protocol.label()),
        NetworkView::Icmp if key.protocol == Protocol::Icmp => Row::Protocol("icmp"),
        NetworkView::FlowsBytes
        | NetworkView::FlowsPackets
        | NetworkView::TcpBytes
        | NetworkView::Asymmetry => {
            if !matches!(key.protocol, Protocol::Tcp | Protocol::Udp)
                || (view == NetworkView::TcpBytes && key.protocol != Protocol::Tcp)
            {
                return None;
            }
            let reverse = key.from > key.to;
            if reverse {
                std::mem::swap(&mut key.from, &mut key.to);
            }
            key.dns = false;
            return Some((Row::Conversation(key), reverse));
        }
        _ => return None,
    };
    Some((row, false))
}

fn rank(view: NetworkView, value: &RowValue) -> (u64, u64) {
    match view {
        NetworkView::InternalSenders | NetworkView::ExternalDestinations => {
            (value.outgoing.data, value.outgoing.wire)
        }
        NetworkView::FlowsPackets => (value.total.packets, value.total.wire),
        NetworkView::Asymmetry => (
            value
                .outgoing
                .data
                .saturating_sub(value.total.data.saturating_sub(value.outgoing.data)),
            value.outgoing.wire,
        ),
        _ => (value.total.data, value.total.wire),
    }
}

fn render_row(row: Row, entry: &RowValue) -> serde_json::Value {
    let mut value = entry.total.json();
    match row {
        Row::Endpoint(address) => {
            value["endpoint"] = json!(address);
            value["outgoing"] = entry.outgoing.json();
        }
        Row::Hour(hour) => {
            value["hour"] = json!(
                hour.and_then(|h| h.checked_mul(super::HOUR))
                    .and_then(|h| Point(Some((h, 0)), [0; 32], 0, 0).utc())
            );
        }
        Row::Protocol(name) => value["protocol"] = json!(name),
        Row::Name(name) => {
            value["domain"] = json!(name);
            value["query_name_bytes"] = json!(entry.name_bytes);
        }
        Row::Conversation(key) => {
            value["left"] = json!(key.from);
            value["right"] = json!(key.to);
            value["protocol"] = json!(key.protocol.label());
            value["section"] = json!(key.section);
            value["interface"] = json!(key.interface);
            value["vlan"] = json!(key.vlan.into_iter().flatten().collect::<Vec<_>>());
            value["right_to_left"] = entry.reverse.json();
            value["left_to_right"] = entry.forward.json();
            let initiator = match (entry.forward.first_syn, entry.reverse.first_syn) {
                (Some(point), None) if Some(point) == entry.total.first => Some((key.from, point)),
                (None, Some(point)) if Some(point) == entry.total.first => Some((key.to, point)),
                _ => None,
            };
            value["initiator"] =
                json!(initiator.map(
                    |(endpoint, point)| json!({"endpoint":endpoint,"packet":point.citation()})
                ));
            let duration = entry
                .total
                .first
                .zip(entry.total.last)
                .and_then(|(first, last)| first.0.zip(last.0))
                .and_then(|((first, _), (last, _))| last.checked_sub(first));
            value["duration_microseconds"] = json!(duration);
            value["outgoing"] = entry.outgoing.json();
        }
    }
    value
}

pub(in crate::parquet_store::query::network) fn try_read(
    store: &QueryStore<'_>,
    id: &CaseId,
    artifacts: &[ParquetArtifact],
    query: &NetworkSummaryQuery,
    (view, internal): (NetworkView, &InternalNetworks),
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Option<String>, AppError> {
    if !matches!(
        view,
        NetworkView::FlowsBytes
            | NetworkView::FlowsPackets
            | NetworkView::TcpBytes
            | NetworkView::Asymmetry
            | NetworkView::InternalSenders
            | NetworkView::ExternalDestinations
            | NetworkView::Hourly
            | NetworkView::Protocols
            | NetworkView::DnsNames
            | NetworkView::Icmp
    ) {
        return Ok(None);
    }
    let Some(sources) = store.source_subset else {
        return Ok(None);
    };
    let artifacts = artifacts
        .iter()
        .filter(|artifact| {
            super::super::super::super::format::same_family(
                artifact.schema_version(),
                super::super::EVENT_SCHEMA,
            ) && crate::parquet_store::scan::partition_matches(artifact, &query.time)
                && artifact
                    .source_hashes()
                    .iter()
                    .any(|hash| sources.contains(hash.as_str()))
        })
        .take(crate::parquet_store::MAX_QUERY_FILES + 1)
        .collect::<Vec<_>>();
    if artifacts.is_empty() || artifacts.len() > crate::parquet_store::MAX_QUERY_FILES {
        return Ok(None);
    }
    if artifacts.iter().any(|artifact| {
        let ParquetArtifact::V3(value) = artifact;
        value.core().builder_version != irmind_domain::PCAP_TOTALS_BUILDER
            || artifact
                .source_hashes()
                .iter()
                .any(|hash| !sources.contains(hash.as_str()))
    }) {
        return Ok(None);
    }
    let case = store.store.case_dir(id)?;
    let window = Window::new(query)?;
    let mut result = ResultSet::default();
    for artifact in artifacts {
        let Some(file) = store
            .store
            .verify_scan_input(&case, artifact, cancel, Some(deadline))?
        else {
            result.partial_scan = true;
            break;
        };
        let parquet = ParquetRecordBatchReaderBuilder::try_new(file).map_err(storage)?;
        let metadata = parquet.metadata().file_metadata();
        let stored = read_file_totals(metadata)?;
        result.merge(stored, view, &window, internal)?;
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        if Instant::now() >= deadline {
            result.partial_scan = true;
            break;
        }
    }
    result.render(query, view, internal).map(Some)
}

fn read_file_totals(metadata: &parquet::file::metadata::FileMetaData) -> Result<Stored, AppError> {
    let mut values = metadata
        .key_value_metadata()
        .into_iter()
        .flatten()
        .filter(|item| item.key == KEY);
    let value = values
        .next()
        .and_then(|item| item.value.as_deref())
        .ok_or_else(invalid_source)?;
    if values.next().is_some() {
        return Err(invalid_source());
    }
    read(value, u64::try_from(metadata.num_rows()).map_err(storage)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_intervals_do_not_claim_coverage_of_undated_packets() {
        let volume = Volume {
            packets: 2,
            first: Some(Point(None, [1; 32], 0, 0)),
            last: Some(Point(Some((100, 0)), [1; 32], 1, 16)),
            ..Volume::default()
        };
        let mut result = ResultSet::default();
        assert!(result.included(&Window(None), &volume));
        assert!(!result.included(&Window(Some(((200, 0), (300, 0)))), &volume));
        assert!(result.interval_coverage.undated_bucket);
        assert!(!result.interval_coverage.cut_bucket);
    }
}
