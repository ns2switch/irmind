use super::{
    AppError, ArrowReaderMetadata, EvidenceHash, EvtxQuery, EvtxQueryStatus, MAX_DECODED_BYTES,
    ParquetRecordBatchReaderBuilder, Scan, invalid_source, ordered::OpenArtifact, query, storage,
    time_cell,
};
use crate::parquet_store::scan::event_query::{pages, read_bound_event};
use crate::parquet_store::scan::native_keys;
use irmind_domain::{COMMON_EVENT_V2, CommonEventV1, CommonField, CommonValue};
use parquet::arrow::{ProjectionMask, arrow_reader::RowSelection};
use std::ops::Range;

pub(super) enum Prefilter {
    Native(ProjectionMask),
    Common(ProjectionMask),
}

impl Prefilter {
    pub(super) const fn projection(&self) -> &ProjectionMask {
        match self {
            Self::Native(mask) | Self::Common(mask) => mask,
        }
    }
}

pub(super) fn mask(
    metadata: &ArrowReaderMetadata,
    native_guard: Option<&str>,
) -> Option<Prefilter> {
    if let Some(mask) = native_keys::projection(metadata, native_guard) {
        return Some(Prefilter::Native(mask));
    }
    let schema = metadata.schema();
    if schema.metadata().get("irmind.common.schema")?.as_str() != COMMON_EVENT_V2 {
        return None;
    }
    let columns = [
        "common_payload",
        "source_hash",
        "record_index",
        "event_time",
        "submicro_nanos",
        "time_precision",
        "time_inferred",
    ];
    let leaves = columns
        .iter()
        .map(|column| schema.index_of(column).ok())
        .collect::<Option<Vec<_>>>()?;
    Some(Prefilter::Common(ProjectionMask::leaves(
        metadata.metadata().file_metadata().schema_descr(),
        leaves,
    )))
}

fn differs(query: &EvtxQuery, event: &CommonEventV1) -> bool {
    let differs_text = |field, requested: Option<&str>| {
        requested
            .zip(event.context().get(field))
            .is_some_and(|(requested, actual)| {
                matches!(actual, CommonValue::Text(text) if text.as_str() != requested)
            })
    };
    let code = event
        .event()
        .code()
        .and_then(|code| code.parse::<u16>().ok());
    query
        .event_id
        .zip(code)
        .is_some_and(|(wanted, code)| wanted != code)
        || differs_text(CommonField::EventProvider, query.provider.as_deref())
        || differs_text(CommonField::WinlogChannel, query.channel.as_deref())
}

impl Scan<'_> {
    pub(super) fn read_selected(
        &mut self,
        planner: &pages::Group<'_>,
        open: &OpenArtifact,
        predicate: Option<&Prefilter>,
        selection: pages::Selection,
        sources: &[EvidenceHash],
    ) -> Result<bool, AppError> {
        let Some(predicate) = predicate else {
            return self.read_page_selection(planner, open, selection, sources);
        };
        let rows = match predicate {
            Prefilter::Native(mask) => {
                self.decoded_bytes += selection.bytes;
                let (rows, skipped) = native_keys::read_candidates(
                    planner,
                    mask,
                    &selection.rows,
                    self.native_filter,
                )?;
                self.answer.rows_pruned_by_index += skipped;
                rows
            }
            Prefilter::Common(mask) => {
                let Some(rows) = self.prefilter(planner, mask, selection, sources)? else {
                    return Ok(false);
                };
                rows
            }
        };
        if self.stop()? {
            return Ok(false);
        }
        if !rows.selects_any() {
            return Ok(true);
        }
        if let Some(bytes) =
            planner.projected_bytes(&open.mask, &rows, self.remaining_group_bytes())?
        {
            return self.read_page_selection(
                planner,
                open,
                pages::Selection { rows, bytes },
                sources,
            );
        }
        let Some(mut parts) = planner.partition_selection(&open.mask, &rows)? else {
            self.answer.status = EvtxQueryStatus::ScanLimit;
            return Ok(false);
        };
        if self.query.descending {
            parts.reverse();
        }
        let mut complete = true;
        let mut remaining = parts.as_slice();
        while !remaining.is_empty() {
            if self.stop()? {
                return Ok(false);
            }
            if let Some(selection) = planner.select_next_part(
                &open.mask,
                &mut remaining,
                self.query.descending,
                self.remaining_group_bytes(),
            )? {
                complete &= self.read_page_selection(planner, open, selection, sources)?;
            } else {
                self.answer.status = EvtxQueryStatus::ScanLimit;
                complete = false;
            }
        }
        Ok(complete)
    }

    fn prefilter(
        &mut self,
        planner: &pages::Group<'_>,
        mask: &ProjectionMask,
        selection: pages::Selection,
        sources: &[EvidenceHash],
    ) -> Result<Option<RowSelection>, AppError> {
        let total = usize::try_from(
            planner
                .metadata
                .metadata()
                .row_group(planner.index)
                .num_rows(),
        )
        .map_err(|_| invalid_source())?;
        if selection.bytes == 0 {
            return Ok(Some(selection.rows));
        }
        self.decoded_bytes += selection.bytes;
        let expanded_row = selection.bytes.saturating_add(128);
        let physical = pages::selected_ranges(&selection.rows).flatten();
        let mut reader = ParquetRecordBatchReaderBuilder::new_with_metadata(
            planner.file.try_clone().map_err(storage)?,
            planner.metadata.clone(),
        )
        .with_projection(mask.clone())
        .with_row_groups(vec![planner.index])
        .with_row_selection(selection.rows.clone())
        .with_batch_size(1)
        .build()
        .map_err(storage)?;
        let mut keep: Vec<Range<usize>> = Vec::new();
        for index in physical {
            if self.stop()? {
                return Ok(None);
            }
            if self.decoded_bytes.saturating_add(expanded_row) > MAX_DECODED_BYTES {
                self.answer.status = EvtxQueryStatus::ScanLimit;
                return Ok(None);
            }
            let batch = reader
                .next()
                .transpose()
                .map_err(storage)?
                .ok_or_else(invalid_source)?;
            let payload = query::text(&batch, "common_payload", 0)?;
            // Decoding the common event allocates separately from its Arrow page.
            self.decoded_bytes = self.decoded_bytes.saturating_add(payload.len() + 128);
            if self.stop()? {
                return Ok(None);
            }
            if self.proves_mismatch(&batch, payload, sources)? {
                self.answer.rows_inspected += 1;
            } else if let Some(last) = keep.last_mut().filter(|last| last.end == index) {
                last.end += 1;
            } else {
                keep.push(index..index + 1);
            }
        }
        if reader.next().transpose().map_err(storage)?.is_some() {
            return Err(invalid_source());
        }
        Ok(Some(RowSelection::from_consecutive_ranges(
            keep.into_iter(),
            total,
        )))
    }

    fn proves_mismatch(
        &self,
        batch: &super::super::RecordBatch,
        common: &str,
        sources: &[EvidenceHash],
    ) -> Result<bool, AppError> {
        if common.is_empty() {
            return Ok(false);
        }
        let source = EvidenceHash::parse(query::text(batch, "source_hash", 0)?)
            .map_err(|_| invalid_source())?;
        let ordinal = query::number(batch, "record_index", 0)?;
        if !sources.contains(&source) || !self.catalog.contains_record_ordinal(&source, ordinal) {
            return Err(invalid_source());
        }
        let Some(Some((parser, version))) = self.catalog.source_decoders.get(&source) else {
            return Ok(false);
        };
        if !self.catalog.evtx_sources.contains(&source) {
            return Ok(false);
        }
        let Ok(event) = read_bound_event(
            common,
            &source,
            ordinal,
            parser,
            version,
            time_cell::read_time(batch, 0)?,
            COMMON_EVENT_V2,
        ) else {
            // Records with no usable Windows projection still go through raw EVTX.
            return Ok(false);
        };
        Ok(differs(self.query, &event))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use irmind_app::{EvtxFieldResult, EvtxFields};
    use irmind_domain::{
        BoundedObservations, CategorySet, CommonEventSchema, EventContextV1, EventHeaderV1,
        EventKind, EventOrigin, EventOutcome, EventText, EventTypeSet,
    };
    use serde_json::json;
    use std::collections::BTreeMap;

    fn common(fields: [Option<&str>; 3]) -> CommonEventV1 {
        let [code, provider, channel] = fields;
        let mut header = EventHeaderV1::new(
            CategorySet::new([]),
            EventTypeSet::new([]),
            EventOutcome::Unknown,
            EventKind::Event,
        );
        if let Some(code) = code {
            header = header.with_code(code).unwrap();
        }
        let mut context = EventContextV1::default();
        for (field, value) in [
            (CommonField::EventProvider, provider),
            (CommonField::WinlogChannel, channel),
        ] {
            if let Some(value) = value {
                context
                    .try_insert(field, CommonValue::Text(EventText::new(value).unwrap()))
                    .unwrap();
            }
        }
        CommonEventV1::try_new_versioned(
            CommonEventSchema::V2,
            EventOrigin::try_new(
                EvidenceHash::parse(&"1".repeat(64)).unwrap(),
                0,
                None,
                "parser-evtx",
                "1",
            )
            .unwrap(),
            None,
            header,
            context,
            BoundedObservations::try_new(Vec::new()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn prefilter_only_rejects_proven_native_mismatches() {
        let query = EvtxQuery::parse(&BTreeMap::from([
            ("from".into(), "2026-01-02T00:00:00Z".into()),
            ("to".into(), "2026-01-03T00:00:00Z".into()),
            ("event_id".into(), "17".into()),
            ("provider".into(), "Synthetic-Emitter".into()),
            ("channel".into(), "Synthetic/Operational".into()),
        ]))
        .unwrap();
        let mut retained = Vec::new();
        let mut complete = Vec::new();
        for code in ["17", "23"] {
            for provider in ["Synthetic-Emitter", "Other-Emitter"] {
                for channel in ["Synthetic/Operational", "Other/Operational"] {
                    let raw = json!({"Event":{"System":{
                        "EventID":code, "Provider":{"#attributes":{"Name":provider}}, "Channel":channel
                    }}})
                    .to_string();
                    let fields = EvtxFields::parse(&raw).unwrap();
                    let matched = fields.matches(&query) == EvtxFieldResult::Match;
                    if matched {
                        complete.push(raw.clone());
                    }
                    // An omitted field is never enough to rule out the original record.
                    let original = [code, provider, channel];
                    for omitted in 0..8 {
                        let projected = std::array::from_fn(|i| {
                            (omitted & (1 << i) == 0).then_some(original[i])
                        });
                        let rejected = differs(&query, &common(projected));
                        assert!(!rejected || !matched);
                        if omitted == 0 {
                            assert_eq!(rejected, !matched);
                            if !rejected && matched {
                                retained.push(raw.clone());
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(retained, complete);
    }

    #[test]
    fn absent_or_unusable_code_does_not_reject_the_raw_record() {
        let query = EvtxQuery::parse(&BTreeMap::from([
            ("from".into(), "2026-01-02T00:00:00Z".into()),
            ("to".into(), "2026-01-03T00:00:00Z".into()),
            ("event_id".into(), "17".into()),
        ]))
        .unwrap();
        assert!(!differs(&query, &common([None, None, None])));
        assert!(!differs(&query, &common([Some("unknown"), None, None])));
    }
}
