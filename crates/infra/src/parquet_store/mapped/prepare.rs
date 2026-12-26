//! Pure mapping and checked projection use a share of the existing source budget.
use super::super::{AppError, ParquetStore, RecordRow, invalid_source, profile::MappingPhase};
use super::{decode, ordered_pool::OrderedPool};
use crate::parquet_store::scan::event_query::cloudtrail_hourly::filter::Preparation;
use crate::parquet_store::{local::stream::VerifiedInput, partitioning::temporary::DiskLease};
use irmind_app::source_mapping::{
    DecodeBudget, MappedSourceRecord, PreparedSourceRecord, SourceMetadata, SourceRecordAccumulator,
};
use irmind_domain::{MappingIdentityV1, SourceRecordV1, Tainted};
use std::{collections::BTreeMap, io::Write, num::NonZeroUsize};
type Routes = BTreeMap<Option<MappingIdentityV1>, String>;
const LANE_BYTES: usize = 160 * 1024 * 1024;
mod batches;

pub(super) struct TupleSpool<'a> {
    pub(super) writer: std::io::BufWriter<&'a mut std::fs::File>,
    pub(super) reservation: Option<&'a mut super::ExtentLease>,
    pub(super) bytes: u64,
    pub(super) disk: &'a mut DiskLease,
}

impl TupleSpool<'_> {
    fn reserve_record(&mut self) -> Result<(), AppError> {
        self.bytes = self.bytes.checked_add(49).ok_or_else(invalid_source)?;
        if let Some(reservation) = &mut self.reservation {
            reservation.before_write(self.writer.get_ref(), self.bytes)?;
        }
        Ok(())
    }

    pub(super) fn finish(&mut self) -> Result<(), AppError> {
        self.writer.flush().map_err(crate::parquet_store::storage)?;
        if let Some(reservation) = &mut self.reservation {
            use std::io::Seek as _;
            let size = self
                .writer
                .get_mut()
                .stream_position()
                .map_err(crate::parquet_store::storage)?;
            reservation
                .trim(self.writer.get_ref(), size)
                .map_err(crate::parquet_store::storage)?;
        }
        Ok(())
    }
}

pub(super) struct OrderedOutput<'a, 'catalog, 'file> {
    pub(super) acc: &'a mut SourceRecordAccumulator<'catalog>,
    pub(super) spool: &'a mut TupleSpool<'file>,
    pub(super) emit: &'a mut dyn FnMut(RecordRow) -> Result<(), AppError>,
}

pub(super) fn decode_projected(
    store: &ParquetStore,
    input: &mut VerifiedInput<'_>,
    decoder: &dyn irmind_app::SourceDecoder,
    metadata: SourceMetadata<'_>,
    routes: &Routes,
    projections: (
        Option<&Preparation<'_>>,
        Option<&crate::parquet_store::native_index::Preparation<'_>>,
    ),
    output: OrderedOutput<'_, '_, '_>,
) -> Result<irmind_app::ParseReport, AppError> {
    let OrderedOutput { acc, spool, emit } = output;
    let (aggregate, native_guard) = projections;
    let budget = input.decode_budget;
    let lanes = (budget.workers() / 2).min(budget.queued_bytes() / LANE_BYTES);
    let (id, hash) = (
        input.parser.identity_for_source(input.relative_path)?,
        input.hash_value,
    );
    let project = |mapped: &MappedSourceRecord, source: &Tainted<SourceRecordV1>| {
        let _timer = store
            .profile
            .as_ref()
            .map(|p| p.mapping_timer(MappingPhase::Project));
        project_row(
            mapped,
            id,
            hash,
            routes,
            aggregate.map(|aggregate| (aggregate, source)),
            source,
            (store.native_index, native_guard),
        )
    };
    if lanes == 0 {
        let output = OrderedOutput { acc, spool, emit };
        return decode_sequential(store, input, decoder, metadata, output, &project);
    }
    input.decode_budget = DecodeBudget::new(
        NonZeroUsize::new(budget.workers() - lanes).ok_or_else(invalid_source)?,
        budget.queued_bytes() - lanes * LANE_BYTES,
    )
    .with_decoded_byte_ceiling(budget.decoded_byte_ceiling());
    let transform = acc.preparer();
    let prepare = |sources, send: &mut dyn FnMut(Vec<_>, bool) -> Result<(), AppError>| {
        batches::prepare(sources, send, |source| {
            let prepared = {
                let _timer = store
                    .profile
                    .as_ref()
                    .map(|p| p.mapping_timer(MappingPhase::ValidateAndMap));
                transform.prepare(source)?
            };
            let row = project(prepared.mapped(), prepared.source())?;
            Ok((prepared, row))
        })
    };
    std::thread::scope(|scope| {
        let mut pool = OrderedPool::new(scope, lanes, &prepare)?;
        let mut commit = |outputs: Vec<(PreparedSourceRecord<'_>, RecordRow)>| {
            for (prepared, row) in outputs {
                spool.reserve_record()?;
                acc.accept_prepared(prepared, &mut spool.writer)?;
                spool.disk.add(49)?;
                emit(row)?;
            }
            Ok(())
        };
        let mut pending = batches::Inputs::default();
        decode::decode_source(input, decoder, metadata, &mut |source| {
            if let Some(source) = source {
                if let Some(batch) = pending.push(source) {
                    pool.submit(batch, metadata.cancel, &mut commit)?;
                }
            } else {
                if let Some(batch) = pending.take() {
                    pool.submit(batch, metadata.cancel, &mut commit)?;
                }
                pool.finish(metadata.cancel, &mut commit)?;
            }
            Ok(())
        })
    })
}
fn decode_sequential(
    store: &ParquetStore,
    input: &mut VerifiedInput<'_>,
    decoder: &dyn irmind_app::SourceDecoder,
    metadata: SourceMetadata<'_>,
    output: OrderedOutput<'_, '_, '_>,
    project: &impl Fn(&MappedSourceRecord, &Tainted<SourceRecordV1>) -> Result<RecordRow, AppError>,
) -> Result<irmind_app::ParseReport, AppError> {
    let OrderedOutput { acc, spool, emit } = output;
    decode::decode_source(input, decoder, metadata, &mut |source| {
        let Some(source) = source else {
            return Ok(());
        };
        let mapped = {
            let _timer = store
                .profile
                .as_ref()
                .map(|p| p.mapping_timer(MappingPhase::ValidateAndMap));
            spool.reserve_record()?;
            acc.accept(&source, &mut spool.writer)?
        };
        spool.disk.add(49)?;
        emit(project(&mapped, &source)?)
    })
}

pub(in crate::parquet_store) fn project_row(
    mapped: &MappedSourceRecord,
    id: irmind_app::ParserIdentity<'_>,
    hash: &irmind_domain::EvidenceHash,
    routes: &Routes,
    aggregate: Option<(&Preparation<'_>, &Tainted<SourceRecordV1>)>,
    source: &Tainted<SourceRecordV1>,
    native: (
        bool,
        Option<&crate::parquet_store::native_index::Preparation<'_>>,
    ),
) -> Result<RecordRow, AppError> {
    let route = routes
        .get(&mapped.identity)
        .ok_or_else(invalid_source)?
        .clone();
    let mut row = None;
    mapped.output.inspect(|output| {
        let result = RecordRow::from_mapping(output, mapped.output.provenance(), id, hash, route)
            .map(|mut row| {
                if native.0 {
                    let record = output.record();
                    let cloudtrail = mapped
                        .identity
                        .as_ref()
                        .is_some_and(|identity| identity.id() == "mapping-cloudtrail");
                    source.inspect(|source| {
                        row.native_keys = Some(native.1.map_or_else(
                            crate::parquet_store::native_index::Keys::default,
                            |index| {
                                index.certify(
                                    source,
                                    &record.indexed.record.text,
                                    &record.common,
                                    cloudtrail,
                                )
                            },
                        ));
                    });
                    row.native_guard = native.1.map(|guard| guard.identity().to_owned());
                }
                if let Some((aggregate, source)) = aggregate
                    && mapped
                        .identity
                        .as_ref()
                        .is_some_and(|identity| identity.id() == "mapping-cloudtrail")
                {
                    source.inspect(|source| {
                        let record = output.record();
                        row.aggregate = aggregate
                            .screen(source, record.indexed.record.text.len(), &record.common)
                            .ok();
                    });
                }
                row
            });
        row = Some(result);
    });
    row.ok_or_else(invalid_source)?
}
