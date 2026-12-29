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
    Native {
        keys: ProjectionMask,
        common: Option<ProjectionMask>,
    },
    Common(ProjectionMask),
}

impl Prefilter {
    pub(super) const fn projection(&self) -> &ProjectionMask {
        match self {
            Self::Native { keys, .. } => keys,
            Self::Common(mask) => mask,
        }
    }
}

pub(super) fn mask(
    metadata: &ArrowReaderMetadata,
    native_guard: Option<&str>,
) -> Option<Prefilter> {
    let common = common_mask(metadata);
    match native_keys::projection(metadata, native_guard) {
        Some(keys) => Some(Prefilter::Native { keys, common }),
        None => common.map(Prefilter::Common),
    }
}

fn common_mask(metadata: &ArrowReaderMetadata) -> Option<ProjectionMask> {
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
    Some(ProjectionMask::leaves(
        metadata.metadata().file_metadata().schema_descr(),
        leaves,
    ))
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
            Prefilter::Native { keys, common } => {
                let Some(rows) = self.apply_native_prefilter(
                    planner,
                    keys,
                    common.as_ref(),
                    &selection,
                    sources,
                )?
                else {
                    return Ok(false);
                };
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

    fn apply_native_prefilter(
        &mut self,
        planner: &pages::Group<'_>,
        keys: &ProjectionMask,
        common: Option<&ProjectionMask>,
        selection: &pages::Selection,
        sources: &[EvidenceHash],
    ) -> Result<Option<RowSelection>, AppError> {
        self.decoded_bytes += selection.bytes;
        let candidates =
            super::native_selection::select(planner, keys, &selection.rows, self.native_filter);
        self.answer.rows_pruned_by_index += candidates.excluded;
        if self.stop()? {
            return Ok(None);
        }
        let mut undecided = candidates.undecided;
        if let Some(mask) = common
            && undecided.selects_any()
            && pages::selected_ranges(&undecided)
                .map(|range| range.len())
                .sum::<usize>()
                <= super::MAX_ROWS.saturating_sub(self.answer.rows_inspected)
            && let Some(bytes) =
                planner.projected_bytes(mask, &undecided, self.remaining_group_bytes())?
        {
            let Some(rows) = self.prefilter(
                planner,
                mask,
                pages::Selection {
                    rows: undecided,
                    bytes,
                },
                sources,
            )?
            else {
                return Ok(None);
            };
            undecided = rows;
        }
        Ok(Some(if candidates.known.selects_any() {
            candidates.known.union(&undecided)
        } else {
            undecided
        }))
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

    #[test]
    fn protected_candidates_reach_only_the_legacy_mismatch_filter() {
        let query = EvtxQuery::parse(&BTreeMap::from([
            ("from".into(), "2026-01-02T00:00:00Z".into()),
            ("to".into(), "2026-01-03T00:00:00Z".into()),
            ("event_id".into(), "17".into()),
        ]))
        .unwrap();
        for (code, unavailable) in [("23", 0), ("17", 1)] {
            let answer = scan_unreadable_protected_candidate(&query, code);
            assert!(answer.rows.is_empty());
            assert_eq!(answer.unavailable_rows, unavailable);
            assert_eq!(
                answer.status,
                if unavailable == 0 {
                    EvtxQueryStatus::Complete
                } else {
                    EvtxQueryStatus::Unavailable
                }
            );
        }
    }

    fn scan_unreadable_protected_candidate(
        query: &EvtxQuery,
        code: &str,
    ) -> irmind_app::EvtxQueryAnswer {
        use crate::graph_port::QueryCatalog;
        use crate::parquet_store::scan::{ScanSpec, event_query::read_page_metadata};
        use std::time::{Duration, Instant};

        let event = common([Some(code), None, None]);
        let hash = event.origin().source().clone();
        let file = protected_fixture(&event);
        let metadata = read_page_metadata(&file).unwrap();
        let mask = |columns: &[usize]| {
            ProjectionMask::leaves(
                metadata.metadata().file_metadata().schema_descr(),
                columns.iter().copied(),
            )
        };
        let open = OpenArtifact {
            file,
            metadata: metadata.clone(),
            mask: mask(&[0, 1, 2, 3, 4, 5, 7]),
            time_column: 0,
            pages: Some(metadata.clone()),
        };
        let mut catalog =
            QueryCatalog::for_evtx_test(Vec::new(), BTreeMap::from([(hash.clone(), 1)]));
        catalog
            .source_decoders
            .insert(hash.clone(), Some(("parser-evtx".into(), "1".into())));
        let cancel = irmind_app::CancellationToken::new();
        let case = irmind_app::CaseId::parse("00000000-0000-0000-0000-000000000075").unwrap();
        let scope = irmind_domain::CaseScope::LocalOnly;
        let deadline = Instant::now() + Duration::from_secs(30);
        let (from, to) = query.time.time_range().unwrap();
        let parse = |time| {
            irmind_app::IndexedTime::from_rfc3339(time, false)
                .unwrap()
                .instant()
        };
        let interval = (parse(from), parse(to));
        let planner = pages::Group {
            file: &open.file,
            metadata: &metadata,
            index: 0,
            page_sizes: std::cell::RefCell::default(),
            time_column: 0,
            interval,
            deadline,
            cancel: &cancel,
        };
        let mut scan = Scan {
            query,
            scope: &scope,
            catalog: &catalog,
            native_filter: super::super::Keys::evtx_filter(query),
            native_guard: None,
            spec: ScanSpec {
                id: &case,
                artifacts: &catalog,
                filter: &query.time,
                schema: "",
                columns: &[],
                predicates: &[],
                deadline,
                cancel: &cancel,
            },
            interval,
            decoded_bytes: 0,
            answer: irmind_app::EvtxQueryAnswer::default(),
            hits: Vec::new(),
            incomplete: None,
        };
        let predicate = Prefilter::Native {
            keys: mask(&[8, 9, 10]),
            common: Some(mask(&[0, 1, 2, 3, 4, 5, 6])),
        };
        read_protected_selection(&mut scan, &planner, &open, &predicate, &hash);
        scan.answer
    }

    fn read_protected_selection(
        scan: &mut Scan<'_>,
        planner: &pages::Group<'_>,
        open: &OpenArtifact,
        predicate: &Prefilter,
        hash: &EvidenceHash,
    ) {
        let rows = RowSelection::from_consecutive_ranges(std::iter::once(0..1), 1);
        let bytes = planner
            .projected_bytes(predicate.projection(), &rows, 3 * 1024 * 1024)
            .unwrap()
            .unwrap();
        assert!(
            scan.read_selected(
                planner,
                open,
                Some(predicate),
                pages::Selection { rows, bytes },
                std::slice::from_ref(hash),
            )
            .unwrap()
        );
    }

    fn protected_fixture(event: &CommonEventV1) -> std::fs::File {
        use crate::parquet_store::native_index::COLUMNS as KEYS;
        use arrow_array::{
            ArrayRef, BooleanArray, RecordBatch, StringArray, TimestampMicrosecondArray,
            UInt8Array, UInt16Array, UInt64Array,
        };
        use parquet::arrow::ArrowWriter;
        use parquet::file::properties::{EnabledStatistics, WriterProperties};
        use std::sync::Arc;

        let columns: Vec<(&str, ArrayRef)> = vec![
            (
                "event_time",
                Arc::new(TimestampMicrosecondArray::from(vec![None])),
            ),
            ("submicro_nanos", Arc::new(UInt16Array::from(vec![None]))),
            ("time_precision", Arc::new(UInt8Array::from(vec![0]))),
            ("time_inferred", Arc::new(BooleanArray::from(vec![false]))),
            (
                "source_hash",
                Arc::new(StringArray::from(vec![event.origin().source().as_str()])),
            ),
            ("record_index", Arc::new(UInt64Array::from(vec![0]))),
            (
                "common_payload",
                Arc::new(StringArray::from(vec![
                    irmind_app::encode_common_event(event).unwrap(),
                ])),
            ),
            (
                "text",
                Arc::new(StringArray::from(vec!["incomplete EVTX projection"])),
            ),
            (KEYS[0], Arc::new(UInt64Array::from(vec![u64::MAX]))),
            (KEYS[1], Arc::new(UInt64Array::from(vec![u64::MAX]))),
            (KEYS[2], Arc::new(UInt64Array::from(vec![u64::MAX]))),
        ];
        let batch = RecordBatch::try_from_iter(columns).unwrap();
        let file = tempfile::tempfile().unwrap();
        let mut writer = ArrowWriter::try_new(
            file.try_clone().unwrap(),
            batch.schema(),
            Some(
                WriterProperties::builder()
                    .set_statistics_enabled(EnabledStatistics::Page)
                    .build(),
            ),
        )
        .unwrap();
        writer.write(&batch).unwrap();
        writer.close().unwrap();
        file
    }
}
