use super::{ParquetArtifact, Predicate};
use irmind_domain::ArtifactSchemaV2;
use parquet::{
    bloom_filter::Sbbf,
    file::{metadata::RowGroupMetaData, reader::ChunkReader},
    schema::types::SchemaDescriptor,
};

pub(super) struct EntityBloom<'a> {
    column: usize,
    value: &'a str,
    file_bytes: u64,
}

impl<'a> EntityBloom<'a> {
    pub(super) fn for_scan(
        artifact: &ParquetArtifact,
        schema: &SchemaDescriptor,
        predicates: &'a [Predicate],
    ) -> Option<Self> {
        let ParquetArtifact::V3(signed) = artifact;
        if !matches!(
            signed.core().schema,
            ArtifactSchemaV2::CommonEntities | ArtifactSchemaV2::CommonCoobservations
        ) {
            return None;
        }
        let value = predicates.iter().find_map(|predicate| match predicate {
            Predicate::Equal("entity_value", value) => Some(value.as_str()),
            _ => None,
        })?;
        let column = schema
            .columns()
            .iter()
            .position(|column| column.path().parts() == ["entity_value"])?;
        Some(Self {
            column,
            value,
            file_bytes: artifact.size(),
        })
    }

    /// The caller authenticated the full file through this same open handle.
    /// Optional or unsupported metadata leaves the exact row predicate in charge.
    pub(super) fn may_match(&self, file: &std::fs::File, group: &RowGroupMetaData) -> bool {
        self.read(file, group)
            .is_none_or(|filter| filter.check(&self.value))
    }

    fn read(&self, file: &std::fs::File, group: &RowGroupMetaData) -> Option<Sbbf> {
        const MAX_FILTER_BYTES: usize = 1024 * 1024;
        let column = group.columns().get(self.column)?;
        let offset = u64::try_from(column.bloom_filter_offset()?).ok()?;
        let bytes = usize::try_from(column.bloom_filter_length()?).ok()?;
        if offset < 4
            || bytes > MAX_FILTER_BYTES
            || offset.checked_add(bytes as u64)? > self.file_bytes
        {
            return None;
        }
        let raw = file.get_bytes(offset, bytes).ok()?;
        let filter = Sbbf::from_bytes(&raw).ok()?;
        if !filter.num_blocks().is_power_of_two() {
            return None;
        }
        // The decoder drops partial bitset blocks. Only a complete filter in
        // the format emitted by the writer can exclude a row group.
        let mut canonical = Vec::with_capacity(bytes);
        filter.write(&mut canonical).ok()?;
        (canonical.as_slice() == raw.as_ref()).then_some(filter)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::parquet_store::scan::{ScanFlow, ScanSpec};
    use irmind_app::{AppError, CancellationToken};
    use irmind_domain::{CaseId, GraphQueryFilter};
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use std::{
        collections::BTreeMap,
        fs::File,
        io::{Seek as _, SeekFrom, Write as _},
        time::{Duration, Instant},
    };

    #[test]
    fn exact_entity_bloom_prunes_an_authenticated_miss_and_keeps_real_rows() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("events.json"),
            br#"{"Records":[
          {"eventTime":"2026-10-28T12:00:00Z","eventName":"Read","sourceIPAddress":"203.0.113.4"},
          {"eventTime":"2026-10-28T12:00:01Z","eventName":"Read","sourceIPAddress":"203.0.113.6"}
        ]}"#,
        )
        .unwrap();
        let id = CaseId::parse("44444444-4444-4444-4444-444444444444").unwrap();
        let store = crate::parquet_store::fixtures::store(root.path());
        let cancel = CancellationToken::new();
        let prepared = crate::parquet_store::fixtures::one_source(
            &store,
            &id,
            root.path(),
            "events.json",
            false,
            &cancel,
        )
        .unwrap();
        let artifacts = prepared
            .artifacts
            .iter()
            .filter(|artifact| {
                artifact.schema_version() == ArtifactSchemaV2::CommonEntities.as_str()
            })
            .cloned()
            .collect::<Vec<_>>();
        let artifact = &artifacts[0];
        let path = store.case_dir(&id).unwrap().join(artifact.path());
        let file = File::open(&path).unwrap();
        let builder = ParquetRecordBatchReaderBuilder::try_new(file.try_clone().unwrap()).unwrap();
        let missing = [Predicate::Equal("entity_value", "203.0.113.5".into())];
        let filter = EntityBloom::for_scan(artifact, builder.parquet_schema(), &missing).unwrap();
        let group = &builder.metadata().row_groups()[0];
        assert!(!filter.may_match(&file, group));

        let names = artifact
            .source_hashes()
            .iter()
            .map(|hash| (hash.as_str().to_owned(), "events.json".into()))
            .collect::<BTreeMap<_, _>>();
        let scan = |predicates| {
            let mut rows = 0;
            store.scan_artifacts(
                ScanSpec {
                    id: &id,
                    artifacts: &artifacts,
                    filter: &GraphQueryFilter::default(),
                    schema: ArtifactSchemaV2::CommonEntities.as_str(),
                    columns: &["source_hash", "record_index"],
                    predicates,
                    deadline: Instant::now() + Duration::from_secs(5),
                    cancel: &cancel,
                },
                &names,
                |batch| {
                    rows += batch.num_rows();
                    Ok(ScanFlow::Continue)
                },
            )?;
            Ok::<_, AppError>(rows)
        };
        assert_eq!(scan(&missing).unwrap(), 0);
        let present = [Predicate::Equal("entity_value", "203.0.113.4".into())];
        assert_eq!(scan(&present).unwrap(), 1);
        let offset = group
            .column(filter.column)
            .bloom_filter_offset()
            .unwrap()
            .try_into()
            .unwrap();
        let mut writer = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        writer.seek(SeekFrom::Start(offset)).unwrap();
        writer.write_all(&[0; 20]).unwrap();
        drop(writer);
        // Parser-level fallback for a malformed optional filter.
        assert!(filter.may_match(&file, group));
        // A changed file in an actual scan is rejected before optional pruning.
        assert!(matches!(scan(&missing), Err(AppError::EvidenceMismatch(_))));
    }
}
