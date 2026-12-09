use super::{
    AppError, CancellationToken, CaseId, EventHit, GraphQueryFilter, ParquetArtifact, QueryStore,
    ScanSpec, time_rules,
};
use irmind_app::TimelineEvent;

impl QueryStore<'_> {
    pub(crate) fn timeline_native(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        filter: &GraphQueryFilter,
        limit: usize,
        cancel: &CancellationToken,
    ) -> Result<Vec<TimelineEvent>, AppError> {
        self.timeline_answer(id, artifacts, filter, limit, cancel)?
            .strict()
    }
    pub(crate) fn timeline_answer(
        &self,
        id: &CaseId,
        artifacts: &[ParquetArtifact],
        filter: &GraphQueryFilter,
        limit: usize,
        cancel: &CancellationToken,
    ) -> Result<super::QueryAnswer<Vec<TimelineEvent>>, AppError> {
        let rules = time_rules(filter);
        let hits = self.time_ordered_hits(
            ScanSpec {
                id,
                artifacts,
                filter,
                schema: "irmind-events-v4",
                columns: &["event_time", "event", "source_hash", "record_index"],
                predicates: &rules,
                deadline: super::deadline(&self.store.query_limits.timeline),
                cancel,
            },
            limit.min(100),
            true,
        )?;
        hits.try_map(|hits| {
            hits.into_iter()
                .map(|hit| {
                    Ok(TimelineEvent {
                        at: hit.at.clone(),
                        event: hit.annotated_event(),
                        evidence_hash: hit.hash,
                        record_index: usize::try_from(hit.index).map_err(super::super::storage)?,
                    })
                })
                .collect()
        })
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep time ordering, the parallel fallback and the shared deadline and source-unit checks together."
    )]
    pub(super) fn time_ordered_hits(
        &self,
        spec: ScanSpec<'_>,
        limit: usize,
        newest: bool,
    ) -> Result<super::QueryAnswer<Vec<EventHit>>, AppError> {
        if self.source_subset.is_some() {
            let precise = spec
                .artifacts
                .iter()
                .any(|a| a.precise_metadata().is_some());
            let mut hits = Vec::new();
            let status = self.scan_artifacts(spec, |batch| {
                super::retained::retain_batch(batch, &mut hits, limit, newest, precise)?;
                Ok(super::ScanFlow::Continue)
            })?;
            return Ok(super::QueryAnswer::scanned(hits, status));
        }
        let files = self
            .store
            .time_ordered_artifacts(&spec, newest, self.source_names)?;
        let precise = spec
            .artifacts
            .iter()
            .any(|a| a.precise_metadata().is_some());
        let mut hits = Vec::<EventHit>::new();
        let mut units = std::collections::BTreeMap::new();
        for (position, (bound, artifact)) in files.iter().copied().enumerate() {
            if position == self.store.workers.count() * 2
                && hits.len() < limit
                && spec
                    .predicates
                    .iter()
                    .any(|rule| matches!(rule, super::Predicate::ContainsIgnoreCase(..)))
            {
                // Rare terms may require scanning most of the selected rows.
                // Return to the bounded parallel scanner with the same deadline.
                let remaining = files[position..]
                    .iter()
                    .map(|(_, file)| (*file).clone())
                    .collect::<Vec<_>>();
                let status = self.scan_artifacts(
                    ScanSpec {
                        artifacts: &remaining,
                        ..spec
                    },
                    |batch| {
                        super::super::time_cell::validate_source_units(batch, &mut units)?;
                        super::retained::retain_batch(batch, &mut hits, limit, newest, precise)?;
                        Ok(super::ScanFlow::Continue)
                    },
                )?;
                return Ok(super::QueryAnswer::scanned(hits, status));
            }
            if hits.len() >= limit
                && hits.last().is_some_and(|last| {
                    bound.cannot_beat(last.time.time.map(irmind_app::IndexedTime::instant), newest)
                })
            {
                // All remaining authenticated bounds are no better. Strict
                // inequality preserves every source/offset tie at the cutoff.
                break;
            }
            let cutoff = (hits.len() >= limit)
                .then(|| {
                    hits.last()
                        .map(|h| super::super::scan::TimeCutoff(h.time.clone()))
                })
                .flatten();
            let status = self.store.scan_time_ordered_file(
                ScanSpec {
                    artifacts: std::slice::from_ref(artifact),
                    ..spec
                },
                self.source_names,
                newest,
                cutoff,
                |batch| {
                    super::super::time_cell::validate_source_units(batch, &mut units)?;
                    super::retained::retain_batch(batch, &mut hits, limit, newest, precise)?;
                    Ok(if hits.len() >= limit {
                        hits.last()
                            .map(|h| super::super::scan::TimeCutoff(h.time.clone()))
                    } else {
                        None
                    })
                },
            )?;
            if status == super::ScanStatus::Deadline {
                return Ok(super::QueryAnswer::scanned(hits, status));
            }
        }
        Ok(super::QueryAnswer::complete(hits))
    }
}

#[cfg(test)]
mod tests;
