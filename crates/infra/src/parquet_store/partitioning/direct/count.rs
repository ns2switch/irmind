//! Measure the same ordered batches without creating artifacts or object spools.
use super::{BTreeMap, CancellationToken, MappedIngestRequest, ParquetStore, SourceReservation};
use crate::parquet_store::{
    AppError, invalid_source,
    local::stream::{VerifiedInput, initial_hash},
    storage,
    writer::direct::{DirectWriting, allocation_bound},
};
use irmind_app::source_mapping::DecodeBudget;

impl ParquetStore {
    pub(super) fn measure_ordered_output(
        &self,
        request: &MappedIngestRequest<'_>,
        budgets: &mut BTreeMap<String, SourceReservation>,
        cancel: &CancellationToken,
    ) -> Result<MeasuredCapacity, AppError> {
        let block = fs4::allocation_granularity(&self.root).map_err(storage)?;
        let mut writer = self.counting_writer(request, block)?;
        let mut allocator = super::super::Allocator::from_signed_iter(
            request.committed_artifacts.iter(),
            request.limits,
        )?;
        let dir = self.root.join(request.case_id.as_str());
        // Account for filesystem metadata and the bounded case transaction.
        let mut overhead = allocation_bound(128 * 1024, block)?;
        let mut expansion = 0_u64;
        let mut sorting = 0_u64;
        for path in request.relative_paths {
            let budget = budgets.get_mut(path).ok_or_else(invalid_source)?;
            let mut file = super::open_group_source(request.source_root, path)?;
            let (_, hash, size) = initial_hash(&mut file, cancel, None)?;
            if budget
                .preflight_hash
                .is_some_and(|expected| expected != hash)
            {
                return Err(super::read::source_changed(path.to_owned())?);
            }
            budget.preflight_hash = Some(hash);
            let sample = super::super::staging::source_sample(&mut file)?;
            let hash_value = irmind_domain::EvidenceHash::from_bytes(hash);
            writer.register_source(&hash_value, request.parser.logical_source(path))?;
            let mut footprint = Footprint::default();
            let mut input = VerifiedInput {
                source: &mut file,
                sample: &sample,
                relative_path: path,
                hash,
                hash_value: &hash_value,
                size,
                cancel,
                parser: request.parser,
                decode_budget: DecodeBudget::sequential()
                    .with_decoded_byte_ceiling(budget.decoded_byte_ceiling)
                    .with_packet_ceiling(budget.packets),
            };
            let report = self.measure_mapped(request.case_id, &mut input, &mut |row| {
                footprint.observe(&row, budget.packets.is_none())?;
                if sorting == 0 && !footprint.disordered {
                    writer.push(row, &mut allocator, &dir, cancel)?;
                }
                Ok(())
            })?;
            expansion = expansion
                .checked_add(footprint.rows)
                .ok_or_else(invalid_source)?;
            if footprint.disordered {
                if budget.packets.is_some() {
                    return Err(invalid_source());
                }
                sorting = sorting
                    .checked_add(footprint.rows)
                    .ok_or_else(invalid_source)?;
            }
            overhead = overhead
                .checked_add(source_overhead(
                    budget,
                    report.accepted,
                    size,
                    request.copy_original,
                    block,
                )?)
                .ok_or_else(invalid_source)?;
        }
        let output = if sorting == 0 {
            writer.finish_count(&dir, cancel)?
        } else {
            expansion
        };
        let reserved = output
            .checked_add(overhead)
            .and_then(|n| n.checked_add(sorting.checked_mul(3)?))
            .and_then(|n| n.checked_add(if sorting == 0 { 0 } else { 64 * 1024 * 1024 }))
            .ok_or_else(invalid_source)?;
        Ok(MeasuredCapacity {
            reserved,
            ordered: sorting == 0,
        })
    }
    fn counting_writer(
        &self,
        request: &MappedIngestRequest<'_>,
        block: u64,
    ) -> Result<DirectWriting, AppError> {
        let identity = request
            .parser
            .identity_for_source(&request.relative_paths[0])?;
        let catalog = self
            .mapping_catalog
            .as_ref()
            .ok_or_else(invalid_source)?
            .for_decoder(identity);
        let routes = crate::parquet_store::mapped::projection_routes_for_direct(&catalog)?
            .into_iter()
            .map(|(mapping, route)| (route, mapping))
            .collect();
        Ok(DirectWriting::new(
            super::group_identity(request, identity),
            identity,
            routes,
            None,
        )
        .count_only(block))
    }
}

fn source_overhead(
    budget: &SourceReservation,
    accepted: usize,
    size: u64,
    copy: bool,
    block: u64,
) -> Result<u64, AppError> {
    let records = u64::try_from(accepted).map_err(storage)?;
    if budget.packets.is_some_and(|packets| records != packets) {
        return Err(invalid_source());
    }
    let tuples = allocation_bound(records.checked_mul(49).ok_or_else(invalid_source)?, block)?;
    let original = if copy {
        allocation_bound(size, block)?
    } else {
        0
    };
    tuples
        .checked_add(original)
        .and_then(|n| n.checked_add(16 * 1024))
        .ok_or_else(invalid_source)
}

pub(super) struct MeasuredCapacity {
    pub(super) reserved: u64,
    pub(super) ordered: bool,
}

#[derive(Default)]
struct Footprint {
    last: Option<irmind_domain::StableRecordKey<'static>>,
    rows: u64,
    disordered: bool,
}

impl Footprint {
    fn observe(
        &mut self,
        row: &crate::parquet_store::RecordRow,
        count_rows: bool,
    ) -> Result<(), AppError> {
        let key = row.sort_key();
        if let Some(old) = self.last {
            self.disordered |= irmind_domain::compare_record_keys(old, key, false)
                .map_err(|_| invalid_source())?
                .is_gt();
        }
        if count_rows {
            let mut bytes = Counter(0);
            serde_json::to_writer(&mut bytes, row).map_err(storage)?;
            self.rows = self
                .rows
                .checked_add(bytes.0)
                .and_then(|n| n.checked_add(1))
                .ok_or_else(invalid_source)?;
        }
        self.last = Some(key);
        Ok(())
    }
}

struct Counter(u64);
impl std::io::Write for Counter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| std::io::Error::other("projected bytes overflow"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
