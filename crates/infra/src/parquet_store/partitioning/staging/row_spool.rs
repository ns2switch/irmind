use super::ExtentLease;
use super::{
    AppError, CaseId, DiskLease, MAX_STAGED_ROW, ParquetStore, RecordRow, invalid_source, no_space,
    normalized_source_limit, storage,
};
use sha2::{Digest, Sha256};
use std::io::{BufWriter, Seek as _, Write};

pub(in crate::parquet_store::partitioning) struct RowSpool {
    writer: BufWriter<tempfile::NamedTempFile>,
    disk: DiskLease,
    hash: Sha256,
    bytes: u64,
    budget: u64,
    rows: usize,
    reservation: Option<ExtentLease>,
}

pub(in crate::parquet_store::partitioning) struct CompletedSpool {
    pub(in crate::parquet_store::partitioning) file: tempfile::NamedTempFile,
    pub(in crate::parquet_store::partitioning) hash: [u8; 32],
    pub(in crate::parquet_store::partitioning) disk: DiskLease,
    pub(in crate::parquet_store::partitioning) reservation: Option<ExtentLease>,
}

impl RowSpool {
    pub(in crate::parquet_store::partitioning) fn new(
        store: &ParquetStore,
        case: &CaseId,
        budget: u64,
        reservation: Option<ExtentLease>,
    ) -> Result<Self, AppError> {
        let file = store.create_normalized_spool(case)?;
        if let Some(profile) = &store.profile {
            profile.record_staged_source();
        }
        Ok(Self {
            writer: BufWriter::new(file),
            disk: DiskLease::new(store.profile.clone()),
            hash: Sha256::new(),
            bytes: 0,
            budget,
            rows: 0,
            reservation,
        })
    }

    pub(in crate::parquet_store::partitioning) fn push(
        &mut self,
        row: &RecordRow,
    ) -> Result<(), AppError> {
        let encoded = serde_json::to_vec(row).map_err(storage)?;
        let count = u64::try_from(encoded.len()).map_err(storage)? + 1;
        self.bytes = self.bytes.checked_add(count).ok_or_else(no_space)?;
        if count > MAX_STAGED_ROW {
            return Err(no_space());
        }
        if self.bytes > self.budget {
            return Err(normalized_source_limit(self.bytes, self.budget));
        }
        if let Some(reservation) = &mut self.reservation {
            reservation.before_write(self.writer.get_ref().as_file(), self.bytes)?;
        }
        self.hash.update(&encoded);
        self.hash.update(b"\n");
        self.rows = self.rows.checked_add(1).ok_or_else(invalid_source)?;
        self.writer.write_all(&encoded).map_err(storage)?;
        self.writer.write_all(b"\n").map_err(storage)?;
        self.disk.add(count)
    }

    pub(super) const fn written_bytes(&self) -> u64 {
        self.bytes
    }

    pub(in crate::parquet_store::partitioning) fn finish(
        mut self,
        accepted: usize,
    ) -> Result<CompletedSpool, AppError> {
        self.writer.flush().map_err(storage)?;
        if accepted == 0 || accepted != self.rows {
            return Err(invalid_source());
        }
        let mut file = self.writer.into_inner().map_err(storage)?;
        if let Some(reservation) = &mut self.reservation {
            reservation
                .trim(file.as_file(), self.bytes)
                .map_err(storage)?;
        }
        file.as_file_mut().rewind().map_err(storage)?;
        Ok(CompletedSpool {
            file,
            hash: self.hash.finalize().into(),
            disk: self.disk,
            reservation: self.reservation,
        })
    }
}

/// Count the same JSON frame as the spill writer, without allocating its bytes.
pub(super) fn encoded_size(row: &RecordRow) -> Result<u64, AppError> {
    struct Counter(u64);
    impl Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len() as u64);
            if self.0 > MAX_STAGED_ROW {
                return Err(std::io::Error::other(
                    "normalized record size limit exceeded",
                ));
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter(1);
    serde_json::to_writer(&mut counter, row).map_err(|_| no_space())?;
    Ok(counter.0)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn normalized_spool_reports_the_first_row_that_would_exceed_the_allowance() {
        let root = tempfile::tempdir().unwrap();
        let store = ParquetStore::open(root.path()).unwrap();
        let case = CaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();
        let hash = irmind_domain::EvidenceHash::from_bytes([3; 32]);
        let row = RecordRow::from_partitioned(
            &irmind_app::IndexedGraphRecord {
                record: irmind_app::GraphRecord {
                    index: 0,
                    at: String::new(),
                    event: "Synthetic".into(),
                    text: "{}".into(),
                    entities: vec![],
                    relations: vec![],
                },
                time: None,
                source_offset: None,
            },
            &hash,
        )
        .unwrap();
        let bytes = serde_json::to_vec(&row).unwrap().len() as u64 + 1;
        let mut spool = RowSpool::new(&store, &case, bytes, None).unwrap();
        spool.push(&row).unwrap();
        assert_eq!(spool.rows, 1);
        assert!(matches!(
            spool.push(&row),
            Err(AppError::Fixed(irmind_app::FixedAppError::StorageNormalizedSourceLimit {
                required,
                allowance,
            })) if required == bytes * 2 && allowance == bytes
        ));
        assert_eq!(spool.rows, 1);
        drop(spool);
        assert_eq!(
            std::fs::read_dir(store.spool_dir(&case).unwrap())
                .unwrap()
                .count(),
            0
        );
    }
}
