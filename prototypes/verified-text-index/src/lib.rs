#![forbid(unsafe_code)]

#[cfg(feature = "index-search")]
pub mod session_lifecycle;
#[cfg(feature = "signed-parquet")]
pub mod signed_probe;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, read_dir};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tantivy::HasLen;
use tantivy::directory::error::{DeleteError, LockError, OpenReadError, OpenWriteError};
use tantivy::directory::{
    Directory, DirectoryLock, FileHandle, Lock, META_LOCK, OwnedBytes, WatchCallback, WatchHandle,
    WritePtr,
};
use zeroize::Zeroizing;

const CHUNK: usize = 64 * 1024;
const MAX_RANGE: usize = 64 * 1024 * 1024;
const MAX_FILES: usize = 256;
const MAX_INDEX_BYTES: usize = 1 << 30;
const MAC_DOMAIN: &[u8] = b"irmind-text-index-manifest-mac-v1\0";

type Hash = [u8; 32];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Generation {
    pub case: [u8; 16],
    pub epoch: u64,
    pub number: u64,
    pub schema: u32,
    pub covered_artifact_digest: Hash,
}

#[derive(Debug)]
struct Member {
    length: usize,
    digest: Hash,
}

#[derive(Debug)]
pub struct Manifest {
    generation: Generation,
    files: BTreeMap<String, Member>,
    tag: Hash,
}

impl Manifest {
    pub fn from_built_directory(
        root: &Path,
        generation: Generation,
        cache_root: &[u8; 32],
    ) -> io::Result<Self> {
        let mut files = BTreeMap::new();
        let mut size = 0usize;
        for name in file_names(root)? {
            let mut file = open_file(root, &name)?;
            let length = usize::try_from(file.metadata()?.len()).map_err(|_| invalid())?;
            size = size
                .checked_add(length)
                .filter(|n| *n <= MAX_INDEX_BYTES)
                .ok_or_else(invalid)?;
            let (digest, _) = hash_file(&mut file, length)?;
            files.insert(name, Member { length, digest });
        }
        let mut output = Self {
            generation,
            files,
            tag: [0; 32],
        };
        output.tag = output
            .authenticator(cache_root)?
            .finalize()
            .into_bytes()
            .into();
        Ok(output)
    }

    pub fn bytes(&self) -> usize {
        self.files.values().map(|member| member.length).sum()
    }

    #[cfg(feature = "index-search")]
    fn encode_benchmark_manifest(&self) -> io::Result<Vec<u8>> {
        serde_json::to_vec(&serde_json::json!({
            "tag": self.tag,
            "members": self.files.iter().map(|(name, member)| (name, member.length, member.digest)).collect::<Vec<_>>(),
        })).map_err(io::Error::other)
    }

    #[cfg(feature = "index-search")]
    fn decode_benchmark_manifest(raw: &[u8], generation: Generation) -> io::Result<Self> {
        let encoded: serde_json::Value = serde_json::from_slice(raw).map_err(io::Error::other)?;
        let tag = serde_json::from_value(encoded.get("tag").ok_or_else(invalid)?.clone())
            .map_err(io::Error::other)?;
        let entries: Vec<(String, usize, Hash)> =
            serde_json::from_value(encoded.get("members").ok_or_else(invalid)?.clone())
                .map_err(io::Error::other)?;
        if entries.len() > MAX_FILES {
            return Err(invalid());
        }
        let mut files = BTreeMap::new();
        let mut bytes = 0usize;
        for (name, length, digest) in entries {
            bytes = bytes
                .checked_add(length)
                .filter(|n| *n <= MAX_INDEX_BYTES)
                .ok_or_else(invalid)?;
            if name.len() > 128 || files.insert(name, Member { length, digest }).is_some() {
                return Err(invalid());
            }
        }
        Ok(Self {
            generation,
            files,
            tag,
        })
    }

    fn authenticator(&self, cache_root: &[u8; 32]) -> io::Result<Hmac<Sha256>> {
        let mut key = Zeroizing::new([0u8; 32]);
        let generation = &self.generation;
        let mut info = MAC_DOMAIN.to_vec();
        info.extend_from_slice(&generation.case);
        info.extend_from_slice(&generation.epoch.to_be_bytes());
        hkdf::Hkdf::<Sha256>::new(Some(b"irmind-text-index-root-v1\0"), cache_root)
            .expand(&info, key.as_mut())
            .map_err(|_| invalid())?;
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_ref()).map_err(|_| invalid())?;
        mac.update(MAC_DOMAIN);
        mac.update(&generation.case);
        mac.update(&generation.epoch.to_be_bytes());
        mac.update(&generation.number.to_be_bytes());
        mac.update(&generation.schema.to_be_bytes());
        mac.update(&generation.covered_artifact_digest);
        mac.update(&(self.files.len() as u16).to_be_bytes());
        for (name, member) in &self.files {
            mac.update(&(name.len() as u16).to_be_bytes());
            mac.update(name.as_bytes());
            mac.update(&(member.length as u64).to_be_bytes());
            mac.update(&member.digest);
        }
        Ok(mac)
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedDirectory(
    Arc<BTreeMap<PathBuf, Arc<VerifiedFile>>>,
    Option<Arc<ReaderAllowance>>,
);

/// Reserve slices of the session budget before opening Tantivy readers. Until
/// the last reader handle drops, charge every allocation made from its slices
/// even if Tantivy has already discarded an individual buffer.
#[derive(Debug)]
struct SessionBudget {
    available: AtomicUsize,
    reader_bytes: usize,
}

#[derive(Debug)]
struct ReaderAllowance {
    pool: Arc<SessionBudget>,
    remaining: AtomicUsize,
}

impl SessionBudget {
    fn new(total: usize, reader_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            available: AtomicUsize::new(total),
            reader_bytes,
        })
    }

    fn reserve(self: &Arc<Self>) -> io::Result<Arc<ReaderAllowance>> {
        deduct(&self.available, self.reader_bytes)?;
        Ok(Arc::new(ReaderAllowance {
            pool: Arc::clone(self),
            remaining: AtomicUsize::new(self.reader_bytes),
        }))
    }
}

impl Drop for ReaderAllowance {
    fn drop(&mut self) {
        self.pool
            .available
            .fetch_add(self.pool.reader_bytes, Ordering::Relaxed);
    }
}

fn deduct(available: &AtomicUsize, bytes: usize) -> io::Result<()> {
    available
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |free| {
            free.checked_sub(bytes)
        })
        .map(|_| ())
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "index session memory allowance exhausted",
            )
        })
}

#[derive(Debug)]
struct BudgetedFile {
    file: Arc<VerifiedFile>,
    allowance: Arc<ReaderAllowance>,
}

impl HasLen for BudgetedFile {
    fn len(&self) -> usize {
        self.file.len()
    }
}

impl FileHandle for BudgetedFile {
    fn read_bytes(&self, range: Range<usize>) -> io::Result<OwnedBytes> {
        // Charge twice for range data, reserving room for atomic_read's
        // copy, plus the scratch block used to authenticate the range.
        let bytes = range
            .len()
            .checked_mul(2)
            .and_then(|bytes| bytes.checked_add(CHUNK))
            .ok_or_else(invalid)?;
        deduct(&self.allowance.remaining, bytes)?;
        self.file.read_bytes(range)
    }
}

impl VerifiedDirectory {
    pub fn open(
        root: &Path,
        manifest: &Manifest,
        expected: &Generation,
        unlocked_root: Option<&[u8; 32]>,
    ) -> io::Result<Self> {
        Self::open_with_read_limit(root, manifest, expected, unlocked_root, MAX_RANGE)
    }

    fn open_with_read_limit(
        root: &Path,
        manifest: &Manifest,
        expected: &Generation,
        unlocked_root: Option<&[u8; 32]>,
        read_limit: usize,
    ) -> io::Result<Self> {
        let key = unlocked_root.ok_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "cache key unavailable")
        })?;
        if manifest.generation != *expected || manifest.bytes() > MAX_INDEX_BYTES {
            return Err(invalid());
        }
        manifest
            .authenticator(key)?
            .verify_slice(&manifest.tag)
            .map_err(|_| invalid())?;
        if !file_names(root)?.iter().eq(manifest.files.keys()) {
            return Err(invalid());
        }
        let mut verified = BTreeMap::new();
        let root = Arc::<Path>::from(root);
        for (name, member) in &manifest.files {
            let mut file = open_file(&root, name)?;
            let (digest, chunks) = hash_file(&mut file, member.length)?;
            if digest != member.digest {
                return Err(invalid());
            }
            verified.insert(
                PathBuf::from(name),
                Arc::new(VerifiedFile {
                    length: member.length,
                    root: Arc::clone(&root),
                    name: name.clone(),
                    chunks,
                    read_limit: read_limit.min(MAX_RANGE),
                }),
            );
        }
        Ok(Self(Arc::new(verified), None))
    }

    #[cfg(feature = "index-search")]
    fn in_session(self, budget: &Arc<SessionBudget>) -> io::Result<Self> {
        Ok(Self(self.0, Some(budget.reserve()?)))
    }
}

fn file_names(root: &Path) -> io::Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let mut folded = BTreeSet::new();
    for entry in read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| invalid())?;
        if names.len() == MAX_FILES
            || name.len() > 128
            || matches!(name.as_str(), "." | "..")
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || !entry.file_type()?.is_file()
            || !folded.insert(name.to_ascii_lowercase())
        {
            return Err(invalid());
        }
        names.insert(name);
    }
    Ok(names)
}

fn open_file(root: &Path, name: &str) -> io::Result<File> {
    irmind_fs::open_regular_no_follow(root, Path::new(name))
}

fn hash_file(file: &mut File, length: usize) -> io::Result<(Hash, Vec<Hash>)> {
    if file.metadata()?.len() != length as u64 {
        return Err(invalid());
    }
    let mut archived = Sha256::new();
    let mut chunks = Vec::new();
    let mut buffer = vec![0; CHUNK];
    for offset in (0..length).step_by(CHUNK) {
        let piece = &mut buffer[..(length - offset).min(CHUNK)];
        file.read_exact(piece)?;
        archived.update(&*piece);
        chunks.push(Sha256::digest(piece).into());
    }
    if file.read(&mut buffer[..1])? != 0 {
        return Err(invalid());
    }
    Ok((archived.finalize().into(), chunks))
}

#[derive(Debug)]
struct VerifiedFile {
    length: usize,
    root: Arc<Path>,
    name: String,
    chunks: Vec<Hash>,
    read_limit: usize,
}

impl HasLen for VerifiedFile {
    fn len(&self) -> usize {
        self.length
    }
}

impl FileHandle for VerifiedFile {
    fn read_bytes(&self, range: Range<usize>) -> io::Result<OwnedBytes> {
        if range.start > range.end || range.end > self.length {
            return Err(invalid());
        }
        if range.len() > self.read_limit {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "index read exceeds its memory allowance",
            ));
        }
        if range.is_empty() {
            return Ok(OwnedBytes::new(Vec::new()));
        }
        let mut result = Vec::new();
        result
            .try_reserve_exact(range.len())
            .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))?;
        // A fresh regular-file handle costs one bounded descriptor per read.
        // Only chunks equal to the original authenticated bytes leave this API.
        let mut file = open_file(&self.root, &self.name)?;
        if file.metadata()?.len() != self.length as u64 {
            return Err(invalid());
        }
        let mut chunk = vec![0; CHUNK];
        for index in range.start / CHUNK..range.end.div_ceil(CHUNK) {
            let begin = CHUNK * index;
            let piece = &mut chunk[..(self.length - begin).min(CHUNK)];
            file.seek(SeekFrom::Start(begin as u64))?;
            file.read_exact(piece)?;
            if Hash::from(Sha256::digest(&*piece)) != self.chunks[index] {
                return Err(invalid());
            }
            let from = range.start.saturating_sub(begin);
            let until = (range.end - begin).min(piece.len());
            result.extend_from_slice(&piece[from..until]);
        }
        Ok(OwnedBytes::new(result))
    }
}

impl Directory for VerifiedDirectory {
    fn get_file_handle(&self, path: &Path) -> Result<Arc<dyn FileHandle>, OpenReadError> {
        let file = self
            .0
            .get(path)
            .cloned()
            .ok_or_else(|| OpenReadError::FileDoesNotExist(path.to_owned()))?;
        Ok(match &self.1 {
            Some(allowance) => Arc::new(BudgetedFile {
                file,
                allowance: Arc::clone(allowance),
            }),
            None => file,
        })
    }
    fn delete(&self, path: &Path) -> Result<(), DeleteError> {
        Err(DeleteError::IoError {
            io_error: Arc::new(readonly()),
            filepath: path.to_owned(),
        })
    }
    fn exists(&self, path: &Path) -> Result<bool, OpenReadError> {
        Ok(self.0.contains_key(path))
    }
    fn open_write(&self, path: &Path) -> Result<WritePtr, OpenWriteError> {
        Err(OpenWriteError::wrap_io_error(readonly(), path.to_owned()))
    }
    fn atomic_read(&self, path: &Path) -> Result<Vec<u8>, OpenReadError> {
        self.open_read(path)?
            .read_bytes()
            .map(|bytes| bytes.as_slice().to_vec())
            .map_err(|e| OpenReadError::wrap_io_error(e, path.to_owned()))
    }
    fn atomic_write(&self, _: &Path, _: &[u8]) -> io::Result<()> {
        Err(readonly())
    }
    fn sync_directory(&self) -> io::Result<()> {
        Err(readonly())
    }
    fn acquire_lock(&self, lock: &Lock) -> Result<DirectoryLock, LockError> {
        if lock.filepath == META_LOCK.filepath {
            // Keep the authenticated snapshot alive while Tantivy opens its
            // readers. Reader opens do not share an active writer.
            let guard = Box::new(self.clone());
            Ok(DirectoryLock::from(guard))
        } else {
            Err(LockError::IoError(Arc::new(readonly())))
        }
    }
    fn watch(&self, _: WatchCallback) -> tantivy::Result<WatchHandle> {
        Ok(WatchHandle::empty())
    }
}

fn readonly() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "index generation is read-only",
    )
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "index admission failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn generation() -> Generation {
        Generation {
            case: [1; 16],
            epoch: 1,
            number: 2,
            schema: 3,
            covered_artifact_digest: [4; 32],
        }
    }

    #[test]
    fn concurrent_readers_share_the_limit_and_keep_leases_until_the_last_handle() {
        let limits = SessionBudget::new(CHUNK * 4, CHUNK * 2);
        let first = limits.reserve().unwrap();
        let other_handle = Arc::clone(&first);
        let second = limits.reserve().unwrap();
        assert!(limits.reserve().is_err());
        assert!(deduct(&first.remaining, CHUNK).is_ok());
        assert!(deduct(&first.remaining, CHUNK + 1).is_err());
        drop(first);
        assert!(limits.reserve().is_err());
        drop(other_handle);
        let next = limits.reserve().unwrap();
        assert_eq!(next.remaining.load(Ordering::Relaxed), CHUNK * 2);
        drop(second);
    }

    #[test]
    fn files_require_a_current_authenticated_manifest_and_are_rechecked_on_read() {
        let root = tempfile::tempdir().unwrap();
        let generation = generation();
        let key = [42; 32];
        let path = root.path().join("meta.json");
        let original = vec![b'a'; CHUNK * 2];
        fs::write(&path, &original).unwrap();
        let manifest =
            Manifest::from_built_directory(root.path(), generation.clone(), &key).unwrap();
        assert!(VerifiedDirectory::open(root.path(), &manifest, &generation, None).is_err());
        assert!(
            VerifiedDirectory::open(
                root.path(),
                &manifest,
                &Generation {
                    epoch: 2,
                    ..generation.clone()
                },
                Some(&key)
            )
            .is_err()
        );
        assert!(
            VerifiedDirectory::open(root.path(), &manifest, &generation, Some(&[43; 32])).is_err()
        );
        let reader =
            VerifiedDirectory::open(root.path(), &manifest, &generation, Some(&key)).unwrap();
        let descriptor = reader.get_file_handle(Path::new("meta.json")).unwrap();
        assert_eq!(
            descriptor
                .read_bytes(CHUNK - 2..CHUNK + 2)
                .unwrap()
                .as_slice(),
            b"aaaa"
        );
        let mut changed = original.clone();
        changed[CHUNK] = b'b';
        fs::write(&path, &changed).unwrap();
        assert!(descriptor.read_bytes(CHUNK - 2..CHUNK + 2).is_err());
        assert!(VerifiedDirectory::open(root.path(), &manifest, &generation, Some(&key)).is_err());
        let mut forged = manifest;
        forged.files.get_mut("meta.json").unwrap().digest = Sha256::digest(changed).into();
        assert!(VerifiedDirectory::open(root.path(), &forged, &generation, Some(&key)).is_err());
        fs::write(&path, &original).unwrap();
        fs::write(root.path().join("unexpected"), b"ignored").unwrap();
        let clean_manifest =
            Manifest::from_built_directory(root.path(), generation.clone(), &key).unwrap();
        fs::remove_file(root.path().join("unexpected")).unwrap();
        assert!(
            VerifiedDirectory::open(root.path(), &clean_manifest, &generation, Some(&key)).is_err()
        );
    }
}
