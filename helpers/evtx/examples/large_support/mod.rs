use ed25519_dalek::{Signer as _, SigningKey};
mod corpus_source;
mod limit;
pub(super) use corpus_source::RECORDS_PER_CHUNK;
use corpus_source::source;
use irmind_app::Signer;
use irmind_domain::Actor;
pub(super) use limit::check as check_record_limit;
use std::{
    fs,
    path::{Path, PathBuf},
};
pub(super) type Error = Box<dyn std::error::Error>;

pub(super) struct SyntheticSigner(SigningKey);
impl SyntheticSigner {
    pub(super) fn new() -> Self {
        Self(SigningKey::from_bytes(&[19; 32]))
    }
}
impl Signer for SyntheticSigner {
    fn actor(&self) -> Actor {
        Actor::Analyst
    }
    fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, irmind_app::AppError> {
        Ok(self.0.sign(message).to_bytes().to_vec())
    }
}

pub(super) fn helper() -> Result<PathBuf, Error> {
    Ok(std::env::current_exe()?
        .parent()
        .and_then(Path::parent)
        .ok_or("missing release directory")?
        .join(if cfg!(windows) {
            "irmind-evtx.exe"
        } else {
            "irmind-evtx"
        }))
}

pub(super) fn corpus(
    root: &Path,
    mib: u32,
    single: bool,
    dense: bool,
    over_limit: bool,
) -> Result<(Vec<String>, u64, u64), Error> {
    let sources = root.join("sources");
    fs::create_dir(&sources)?;
    let mut remaining = if dense && mib == 4096 {
        irmind_evtx::MAX_RECORDS / 128 + u64::from(over_limit)
    } else {
        (u64::from(mib) * 16).min(u64::from(u16::MAX))
    };
    let records_per_chunk = if dense { 128 } else { RECORDS_PER_CHUNK };
    let mut names = Vec::new();
    let (mut bytes, mut records) = (0, 0);
    while remaining > 0 {
        let chunks = u16::try_from(remaining.min(if single { u64::from(u16::MAX) } else { 4096 }))?;
        if chunks == 0 {
            break;
        }
        let name = format!("synthetic-security-{:03}.evtx", names.len());
        let size = source(
            &sources.join(&name),
            chunks,
            records + 1,
            dense,
            evtx::checksum_ieee,
        )?;
        names.push(name);
        bytes += size;
        records += u64::from(chunks) * records_per_chunk;
        remaining -= u64::from(chunks);
    }
    Ok((names, bytes, records))
}

#[cfg(test)]
mod tests {
    #[test]
    fn corpus_has_valid_chunk_checksums_and_distinct_source_records() -> Result<(), super::Error> {
        let root = tempfile::tempdir()?;
        let (names, bytes, records) = super::corpus(root.path(), 1, false, false, false)?;
        assert_eq!(names.len(), 1);
        assert_eq!(bytes, 1_048_576 + 4096);
        assert_eq!(records, 16 * super::RECORDS_PER_CHUNK);
        let file = std::fs::File::open(root.path().join("sources").join(&names[0]))?;
        let mut output = Vec::new();
        irmind_evtx::decode(file, &mut output)?;
        let frames = std::str::from_utf8(&output)?
            .lines()
            .map(serde_json::from_str::<serde_json::Value>)
            .collect::<Result<Vec<_>, _>>()?;
        let ids = frames
            .iter()
            .filter_map(|row| row["record_id"].as_u64())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(u64::try_from(ids.len())?, records);
        assert_eq!(
            frames.last().ok_or("missing completion")?["accepted"],
            records
        );
        assert_eq!(frames.last().ok_or("missing completion")?["rejected"], 0);
        Ok(())
    }
}
