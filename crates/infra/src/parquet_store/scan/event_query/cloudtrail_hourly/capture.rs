//! Private writer-side projections, tagged with the physical writer and row.
//! Scratch contains no source JSON or unredacted access keys.
use super::{
    LoadedRow,
    filter::{Filter, Profile},
    invalid_source, loaded_row, storage,
};
use crate::ParquetStore;
use crate::parquet_store::RecordRow;
use fs4::fs_std::FileExt;
use irmind_app::cloudtrail_aggregate::{Coordinate, Dimension};
use irmind_app::{AppError, CancellationToken, CaseId};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

pub(in crate::parquet_store) const PARTIAL_PREFIX: &str = ".cloudtrail-partial-";
pub(in crate::parquet_store) type CommittedPartials = Mutex<HashMap<CaseId, Operation>>;

pub(super) const PARTIAL_BUFFER_BYTES: usize = 1024 * 1024;
type Point = (i64, u32, Coordinate);

#[derive(Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(super) struct GroupKey {
    slot: u32,
    pub(super) hour: i64,
    pub(super) fields: BTreeMap<Dimension, String>,
    pub(super) absent: BTreeSet<Dimension>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Extents {
    pub(super) first: Point,
    pub(super) last: Point,
    pub(super) count: u64,
}

pub(in crate::parquet_store) struct Capture {
    file: BufWriter<tempfile::NamedTempFile>,
    hash: Sha256,
    groups: BTreeMap<GroupKey, Extents>,
    retained_bytes: usize,
    filter: Arc<Filter>,
}

pub(in crate::parquet_store) struct Scratch {
    pub(in crate::parquet_store) path: tempfile::TempPath,
    pub(in crate::parquet_store) files: BTreeMap<u32, (String, u64)>,
    hash: [u8; 32],
}

pub(super) fn accumulate_group(
    groups: &mut BTreeMap<GroupKey, Extents>,
    retained_bytes: &mut usize,
    slot: u32,
    row: LoadedRow,
) -> Result<(), AppError> {
    use std::collections::btree_map::Entry;
    let (coordinate, seconds, nanos, fields, absent) = row;
    let key = GroupKey {
        slot,
        hour: seconds.div_euclid(3600),
        fields,
        absent,
    };
    let point = (seconds, nanos, coordinate);
    match groups.entry(key) {
        Entry::Occupied(mut entry) => {
            let extents = entry.get_mut();
            extents.count = extents.count.checked_add(1).ok_or_else(invalid_source)?;
            if (point.0, point.1, point.2.row)
                < (extents.first.0, extents.first.1, extents.first.2.row)
            {
                extents.first = point;
            } else if (point.0, point.1, point.2.row)
                > (extents.last.0, extents.last.1, extents.last.2.row)
            {
                extents.last = point;
            }
        }
        Entry::Vacant(entry) => {
            *retained_bytes = retained_bytes
                .saturating_add(2048 + entry.key().fields.values().map(String::len).sum::<usize>());
            entry.insert(Extents {
                first: point.clone(),
                last: point,
                count: 1,
            });
        }
    }
    Ok(())
}

impl Capture {
    pub(in crate::parquet_store) fn new(dir: &Path, filter: Arc<Filter>) -> Result<Self, AppError> {
        let dir = dir.join("spool");
        std::fs::create_dir_all(&dir).map_err(storage)?;
        irmind_fs::private_dir(&dir).map_err(storage)?;
        let file = tempfile::Builder::new()
            .prefix(PARTIAL_PREFIX)
            .tempfile_in(&dir)
            .map_err(storage)?;
        irmind_fs::private_file(file.path()).map_err(storage)?;
        Ok(Self {
            file: BufWriter::with_capacity(64 * 1024, file),
            hash: Sha256::new(),
            groups: BTreeMap::new(),
            retained_bytes: 0,
            filter,
        })
    }

    pub(in crate::parquet_store) fn append(
        &mut self,
        rows: &[RecordRow],
        slot: u32,
        first: u64,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        let started = self
            .filter
            .profile
            .as_ref()
            .map(|_| std::time::Instant::now());
        for (offset, row) in rows.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let coordinate = Coordinate {
                parquet_sha256: String::new(),
                row: first
                    .checked_add(u64::try_from(offset).map_err(storage)?)
                    .ok_or_else(invalid_source)?,
                original_sha256: row.hash.clone(),
                record: row.index,
            };
            let time = row.time.ok_or_else(invalid_source)?;
            let dimensions = row.aggregate.clone().ok_or_else(invalid_source)?;
            self.accumulate(slot, loaded_row(time, coordinate, dimensions)?)?;
        }
        if let Some(profile) = &self.filter.profile {
            Profile::elapsed(started, &profile.accumulate_ns);
        }
        Ok(())
    }

    fn accumulate(&mut self, slot: u32, row: LoadedRow) -> Result<(), AppError> {
        accumulate_group(&mut self.groups, &mut self.retained_bytes, slot, row)?;
        if self.retained_bytes >= PARTIAL_BUFFER_BYTES {
            self.flush_groups()?;
        }
        Ok(())
    }

    fn flush_groups(&mut self) -> Result<(), AppError> {
        let mut buffer = Vec::new();
        for group in std::mem::take(&mut self.groups) {
            buffer.clear();
            serde_json::to_writer(&mut buffer, &group).map_err(storage)?;
            buffer.push(b'\n');
            self.file.write_all(&buffer).map_err(storage)?;
            self.hash.update(&buffer);
        }
        self.retained_bytes = 0;
        Ok(())
    }

    pub(in crate::parquet_store) fn memory_charge(&self) -> usize {
        self.retained_bytes
            .saturating_add(64 * 1024 + self.filter.reserved_bytes())
    }

    pub(in crate::parquet_store) fn finish(
        mut self,
        files: BTreeMap<u32, (String, u64)>,
    ) -> Result<Scratch, AppError> {
        self.flush_groups()?;
        let file = self.file.into_inner().map_err(storage)?;
        Ok(Scratch {
            path: file.into_temp_path(),
            files,
            hash: self.hash.finalize().into(),
        })
    }
}

impl Scratch {
    pub(super) fn visit(
        &self,
        root: &Path,
        cancel: &CancellationToken,
        mut consume: impl FnMut(GroupKey, Extents) -> Result<(), AppError>,
    ) -> Result<(), AppError> {
        let root = root.join("spool");
        let name = self.path.file_name().ok_or_else(invalid_source)?;
        let file = irmind_fs::open_regular_no_follow(&root, Path::new(name)).map_err(storage)?;
        let mut reader = BufReader::new(file);
        let mut positions = BTreeMap::<u32, u64>::new();
        let mut buffer = Vec::new();
        let mut read_hash = Sha256::new();
        loop {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            buffer.clear();
            if ((&mut reader).take(4 * 1024 * 1024))
                .read_until(b'\n', &mut buffer)
                .map_err(storage)?
                == 0
            {
                break;
            }
            if buffer.last() != Some(&b'\n') {
                return Err(invalid_source());
            }
            read_hash.update(&buffer);
            let (key, mut extents): (GroupKey, Extents) =
                serde_json::from_slice(&buffer).map_err(storage)?;
            let (digest, expected) = self.files.get(&key.slot).ok_or_else(invalid_source)?;
            let seen = positions.entry(key.slot).or_default();
            if extents.count == 0
                || ![&extents.first, &extents.last]
                    .iter()
                    .all(|p| p.2.row < *expected && p.2.parquet_sha256.is_empty())
            {
                return Err(invalid_source());
            }
            *seen = seen
                .checked_add(extents.count)
                .filter(|n| n <= expected)
                .ok_or_else(invalid_source)?;
            extents.first.2.parquet_sha256.clone_from(digest);
            extents.last.2.parquet_sha256.clone_from(digest);
            consume(key, extents)?;
        }
        if read_hash.finalize()[..] != self.hash
            || self
                .files
                .iter()
                .any(|(slot, (_, expected))| positions.get(slot) != Some(expected))
        {
            return Err(invalid_source());
        }
        Ok(())
    }
}

const OPERATION_LOCK: &str = ".cloudtrail-operation";
pub(in crate::parquet_store) struct Operation {
    pub(in crate::parquet_store) scratch: Vec<Scratch>,
    _lease: std::fs::File,
    owner: std::thread::ThreadId,
    filter: Arc<Filter>,
}

fn partials_lock(root: &Path) -> Result<Option<std::fs::File>, AppError> {
    let path = root.join(OPERATION_LOCK);
    let mut mode = std::fs::OpenOptions::new();
    mode.create_new(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        mode.mode(0o600);
    }
    let file = match mode.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            irmind_fs::open_regular_no_follow(root, Path::new(OPERATION_LOCK)).map_err(storage)?
        }
        Err(error) => return Err(storage(error)),
    };
    irmind_fs::private_file(&path).map_err(storage)?;
    if !irmind_fs::regular_file_has_single_link(&file).map_err(storage)? {
        return Err(invalid_source());
    }
    if FileExt::try_lock_exclusive(&file).map_err(storage)? {
        Ok(Some(file))
    } else {
        Ok(None)
    }
}

impl ParquetStore {
    pub(crate) fn begin_cloudtrail_partials(&self, id: &CaseId) -> Result<bool, AppError> {
        let root = self.case_dir(id)?;
        let mut operations = self.cloudtrail_partials.lock().map_err(storage)?;
        if operations.contains_key(id) {
            return Ok(false);
        }
        let Some(lease) = partials_lock(&root)? else {
            return Ok(false);
        };
        remove_orphans(&root)?;
        operations.insert(
            id.clone(),
            Operation {
                scratch: Vec::new(),
                _lease: lease,
                owner: std::thread::current().id(),
                filter: Arc::default(),
            },
        );
        Ok(true)
    }

    pub(in crate::parquet_store) fn cloudtrail_operation_filter(
        &self,
        id: &CaseId,
    ) -> Option<Arc<Filter>> {
        self.cloudtrail_partials
            .lock()
            .ok()?
            .get(id)
            .map(|op| op.filter.clone())
    }

    pub(crate) fn cloudtrail_partials_active(&self, id: &CaseId) -> bool {
        self.cloudtrail_partials.lock().is_ok_and(|operations| {
            operations
                .get(id)
                .is_some_and(|active| active.owner == std::thread::current().id())
        })
    }

    pub(in crate::parquet_store) fn take_cloudtrail_partials(
        &self,
        id: &CaseId,
    ) -> Result<Vec<Scratch>, AppError> {
        let mut operations = self.cloudtrail_partials.lock().map_err(storage)?;
        let active = operations
            .get_mut(id)
            .filter(|active| active.owner == std::thread::current().id())
            .ok_or_else(invalid_source)?;
        Ok(std::mem::take(&mut active.scratch))
    }

    pub(crate) fn discard_cloudtrail_partials(&self, id: &CaseId) {
        if let Ok(mut partials) = self.cloudtrail_partials.lock()
            && partials
                .get(id)
                .is_some_and(|active| active.owner == std::thread::current().id())
        {
            partials.remove(id);
        }
    }

    pub(in crate::parquet_store) fn remove_orphan_cloudtrail_partials(
        &self,
        id: &CaseId,
    ) -> Result<usize, AppError> {
        let root = self.case_dir(id)?;
        let Some(_lease) = partials_lock(&root)? else {
            return Ok(0);
        };
        remove_orphans(&root)
    }
}

fn remove_orphans(root: &Path) -> Result<usize, AppError> {
    let root = root.join("spool");
    let entries = match std::fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(storage(error)),
    };
    let mut removed = 0;
    for entry in entries {
        let entry = entry.map_err(storage)?;
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(PARTIAL_PREFIX) {
            continue;
        }
        drop(irmind_fs::open_regular_no_follow(&root, Path::new(&name)).map_err(storage)?);
        std::fs::remove_file(entry.path()).map_err(storage)?;
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn cloudtrail_cancel_drops_the_private_partial_and_operation_cache() {
        let home = tempfile::tempdir().unwrap();
        let store = ParquetStore::open(home.path()).unwrap();
        let case = CaseId::parse("00000000-0000-0000-0000-000000000001").unwrap();
        assert!(store.begin_cloudtrail_partials(&case).unwrap());
        let filter = store.cloudtrail_operation_filter(&case).unwrap();
        let lease = Arc::downgrade(&filter);
        let mut capture = Capture::new(&store.case_dir(&case).unwrap(), filter).unwrap();
        let path = capture.file.get_ref().path().to_path_buf();
        let row = RecordRow::from_record(
            &irmind_app::GraphRecord {
                index: 0,
                at: String::new(),
                event: String::new(),
                text: "{}".into(),
                entities: Vec::new(),
                relations: Vec::new(),
            },
            &irmind_domain::EvidenceHash::from_bytes([0; 32]),
        )
        .unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(matches!(
            capture.append(&[row], 0, 0, &cancel),
            Err(AppError::Cancelled)
        ));
        drop(capture);
        store.discard_cloudtrail_partials(&case);
        assert!(!path.exists());
        assert!(lease.upgrade().is_none());
    }

    #[test]
    fn cloudtrail_orphan_recovery_respects_a_live_operation() {
        let home = tempfile::tempdir().unwrap();
        let first = ParquetStore::open(home.path()).unwrap();
        let second = ParquetStore::open(home.path()).unwrap();
        let case = CaseId::parse("00000000-0000-0000-0000-000000000001").unwrap();
        assert!(first.begin_cloudtrail_partials(&case).unwrap());
        assert!(!second.begin_cloudtrail_partials(&case).unwrap());
        let root = first.case_dir(&case).unwrap();
        let partial = tempfile::Builder::new()
            .prefix(PARTIAL_PREFIX)
            .tempfile_in(first.spool_dir(&case).unwrap())
            .unwrap()
            .into_temp_path();
        assert_eq!(second.remove_orphan_cloudtrail_partials(&case).unwrap(), 0);
        assert!(partial.exists());
        first.discard_cloudtrail_partials(&case);
        assert_eq!(second.remove_orphan_cloudtrail_partials(&case).unwrap(), 1);
        assert!(
            !root
                .join("spool")
                .join(partial.file_name().unwrap())
                .exists()
        );
    }
}
