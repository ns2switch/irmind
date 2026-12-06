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
    pub(super) fn measure_ordered_packets(
        &self,
        request: &MappedIngestRequest<'_>,
        budgets: &BTreeMap<String, SourceReservation>,
        cancel: &CancellationToken,
    ) -> Result<u64, AppError> {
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
        let block = fs4::allocation_granularity(&self.root).map_err(storage)?;
        let mut writer = DirectWriting::new(
            super::group_identity(request, identity),
            identity,
            routes,
            None,
        )
        .count_only(block);
        let mut allocator = super::super::Allocator::from_signed_iter(
            request.committed_artifacts.iter(),
            request.limits,
        )?;
        let dir = self.root.join(request.case_id.as_str());
        // Account for filesystem metadata and the bounded case transaction.
        let mut overhead = allocation_bound(128 * 1024, block)?;
        for path in request.relative_paths {
            let budget = budgets.get(path).ok_or_else(invalid_source)?;
            let mut file = super::open_group_source(request.source_root, path)?;
            let (_, hash, size) = initial_hash(&mut file, cancel, None)?;
            if Some(hash) != budget.preflight_hash {
                return Err(super::read::source_changed(path.to_owned())?);
            }
            let sample = super::super::staging::source_sample(&mut file)?;
            let hash_value = irmind_domain::EvidenceHash::from_bytes(hash);
            writer.register_source(&hash_value, request.parser.logical_source(path))?;
            let mut last = None;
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
                let key = row.sort_key();
                if let Some(old) = last
                    && irmind_domain::compare_record_keys(old, key, false)
                        .map_err(|_| invalid_source())?
                        .is_gt()
                {
                    return Err(invalid_source());
                }
                last = Some(key);
                writer.push(row, &mut allocator, &dir, cancel)
            })?;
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
        writer
            .finish_count(&dir, cancel)?
            .checked_add(overhead)
            .ok_or_else(invalid_source)
    }
}

fn source_overhead(
    budget: &SourceReservation,
    accepted: usize,
    size: u64,
    copy: bool,
    block: u64,
) -> Result<u64, AppError> {
    let packets = budget.packets.ok_or_else(invalid_source)?;
    if u64::try_from(accepted).map_err(storage)? != packets {
        return Err(invalid_source());
    }
    let tuples = allocation_bound(packets.checked_mul(49).ok_or_else(invalid_source)?, block)?;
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
