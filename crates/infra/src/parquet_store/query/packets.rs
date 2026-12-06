use super::{
    AppError, CancellationToken, CaseId, GraphQueryFilter, Instant, ParquetArtifact,
    QUERY_DEADLINE, QueryStore, ScanFlow, ScanSpec, complete, text,
};
use irmind_app::PacketFileStats;
use std::collections::BTreeMap;

#[derive(serde::Deserialize)]
struct PacketProjection<'a> {
    record_kind: &'a str,
    transport: Option<&'a str>,
    arp: Option<serde::de::IgnoredAny>,
    application: Option<&'a str>,
    snapshot_truncated: bool,
    fragment: Option<serde::de::IgnoredAny>,
}

impl QueryStore<'_> {
    pub(crate) fn packet_file_stats(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        cancel: &CancellationToken,
    ) -> Result<BTreeMap<String, PacketFileStats>, AppError> {
        let mut files = BTreeMap::<String, PacketFileStats>::new();
        let status = self.scan_artifacts(
            ScanSpec {
                id,
                artifacts,
                filter: &GraphQueryFilter::default(),
                schema: "irmind-events-v4",
                columns: &["source_hash", "text"],
                predicates: &[],
                deadline: Instant::now() + QUERY_DEADLINE,
                cancel,
            },
            |batch| {
                for row in 0..batch.num_rows() {
                    let source = text(batch, "source_hash", row)?;
                    let projection: PacketProjection<'_> =
                        serde_json::from_str(text(batch, "text", row)?)
                            .map_err(|_| super::super::invalid_source())?;
                    if projection.record_kind != "packet" {
                        return Err(super::super::invalid_source());
                    }
                    let sum = files.entry(source.to_owned()).or_default();
                    sum.packets += 1;
                    sum.unclassified +=
                        u64::from(projection.transport.is_none() && projection.arp.is_none());
                    sum.snapshot_truncated += u64::from(projection.snapshot_truncated);
                    sum.fragmented += u64::from(projection.fragment.is_some());
                    match projection.application {
                        None => {}
                        Some("dns") => sum.dns += 1,
                        Some("tls-client-hello") => sum.tls_client_hello += 1,
                        Some("http") => sum.http_requests += 1,
                        Some(_) => return Err(super::super::invalid_source()),
                    }
                }
                Ok(ScanFlow::Continue)
            },
        )?;
        complete(status)?;
        Ok(files)
    }
}
