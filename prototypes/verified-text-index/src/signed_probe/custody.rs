use ed25519_dalek::{Signature, VerifyingKey};
use irmind_app::{
    ArtifactCatalog, ArtifactCatalogBuilder, CancellationToken, SealInventoryBuilder, SignedEntry,
    seal_challenge,
};
use irmind_domain::{Actor, AuditEventKind, CaseId, EvidenceHash};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{io, io::Read, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn invalid() -> io::Error {
    io::Error::other("synthetic case custody or index coordinate failed validation")
}

fn map_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<SignedEntry> {
    let failed = |_| rusqlite::Error::InvalidQuery;
    Ok(SignedEntry {
        case_id: row.get(0)?,
        seq: row.get(1)?,
        at: row.get(2)?,
        actor: Actor::parse_storage(&row.get::<_, String>(3)?).map_err(failed)?,
        origin: row.get(4)?,
        kind: AuditEventKind::parse(&row.get::<_, String>(5)?).map_err(failed)?,
        payload: row.get(6)?,
        evidence: row.get(7)?,
        prev: row
            .get::<_, Vec<u8>>(8)?
            .try_into()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        hash: row
            .get::<_, Vec<u8>>(9)?
            .try_into()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        sig: row.get(10)?,
        public_key: row.get(11)?,
    })
}

pub fn verified_catalog(
    home: &Path,
    id: &CaseId,
    fingerprint: &str,
) -> Result<ArtifactCatalog<irmind_app::SearchArtifact>> {
    verified_catalog_at(home, id, fingerprint, None, &CancellationToken::new())
}

pub(super) fn verified_catalog_at(
    home: &Path,
    id: &CaseId,
    fingerprint: &str,
    expected_head: Option<[u8; 32]>,
    cancel: &CancellationToken,
) -> Result<ArtifactCatalog<irmind_app::SearchArtifact>> {
    let connection =
        Connection::open_with_flags(home.join("irmind.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let sealed: (bool, bool) = connection.query_row(
        "SELECT sealed,seal_pending FROM cases WHERE id=?1",
        [id.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if sealed != (true, false) {
        return Err(invalid().into());
    }
    let mut statement = connection.prepare(
        "SELECT case_id,seq,at,actor,origin,kind,payload,evidence,prev,hash,sig,public_key \
         FROM audit WHERE case_id=?1 ORDER BY seq",
    )?;
    let mut entries = statement.query_map([id.as_str()], map_entry)?;
    let first = entries.next().transpose()?.ok_or_else(invalid)?;
    irmind_app::case_format::admit_case_root(&first)?;
    let key = VerifyingKey::from_bytes(first.public_key.as_slice().try_into()?)?;
    if EvidenceHash::from_bytes(Sha256::digest(key.as_bytes()).into()).as_str() != fingerprint {
        return Err(invalid().into());
    }
    let mut catalog = ArtifactCatalogBuilder::default();
    let mut inventory = SealInventoryBuilder::default();
    let mut previous = [0; 32];
    let mut last = None;
    for (index, entry) in std::iter::once(Ok(first)).chain(entries).enumerate() {
        if cancel.is_cancelled() {
            return Err(invalid().into());
        }
        let entry = entry?;
        let canonical: [u8; 32] = Sha256::digest(entry.canonical()).into();
        if last.is_some()
            || entry.seq != index as u64 + 1
            || entry.case_id != id.as_str()
            || entry.prev != previous
            || entry.hash != canonical
            || entry.public_key != key.as_bytes()
            || entry.actor != Actor::Analyst
        {
            return Err(invalid().into());
        }
        key.verify_strict(
            &entry.hash,
            &Signature::from_bytes(entry.sig.as_slice().try_into()?),
        )?;
        previous = entry.hash;
        catalog.accept(&entry)?;
        inventory.accept(&entry)?;
        if entry.kind == AuditEventKind::CaseSealed {
            last = Some(entry);
        }
    }
    let last = last.ok_or_else(invalid)?;
    if cancel.is_cancelled() || expected_head.is_some_and(|expected| expected != last.hash) {
        return Err(invalid().into());
    }

    // This harness is restricted to freshly ingested synthetic cases, with no
    // reports, run receipts or other objects outside their initial inventory.
    let name = format!("{}.json", id.as_str());
    let seal = irmind_fs::open_regular_no_follow(&home.join("seals"), Path::new(&name))?;
    if seal.metadata()?.len() > 8192 {
        return Err(invalid().into());
    }
    let seal: Value = serde_json::from_reader(seal.take(8192))?;
    if seal["case_id"] != id.as_str()
        || seal["seq"] != last.seq
        || seal["hash"] != hex::encode(last.hash)
        || seal["public_key"] != hex::encode(key.as_bytes())
    {
        return Err(invalid().into());
    }
    let signature = hex::decode(seal["signature"].as_str().ok_or_else(invalid)?)?;
    key.verify_strict(
        &seal_challenge(id, last.seq, &last.hash, &last.payload),
        &Signature::from_bytes(signature.as_slice().try_into()?),
    )?;
    inventory.verify(&last.payload)?;
    drop(inventory);
    Ok(catalog.finish_search_projection()?)
}

pub fn verified_file(
    root: &Path,
    artifact: &irmind_domain::V3PhysicalManifest,
) -> Result<bytes::Bytes> {
    const MAX_ARTIFACT_BYTES: u64 = 128 << 20;
    if !(1..=MAX_ARTIFACT_BYTES).contains(&artifact.size) {
        return Err(invalid().into());
    }
    let file = irmind_fs::open_regular_no_follow(root, Path::new(&artifact.path))?;
    let mut bytes = Vec::with_capacity(usize::try_from(artifact.size)?);
    file.take(artifact.size + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != artifact.size
        || EvidenceHash::from_bytes(Sha256::digest(&bytes).into()) != artifact.sha256
    {
        return Err(invalid().into());
    }
    Ok(bytes.into())
}

#[cfg(feature = "index-search")]
pub fn fixture_key(home: &Path, id: &CaseId, fingerprint: &str) -> Result<Vec<u8>> {
    fixture_key_for_state(home, id, fingerprint, true)
}

pub fn fixture_key_for_audit(home: &Path, id: &CaseId, fingerprint: &str) -> Result<Vec<u8>> {
    fixture_key_for_state(home, id, fingerprint, false)
}

fn fixture_key_for_state(
    home: &Path,
    id: &CaseId,
    fingerprint: &str,
    require_sealed: bool,
) -> Result<Vec<u8>> {
    let conn =
        Connection::open_with_flags(home.join("irmind.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let (sealed,key):(bool,Vec<u8>) = conn.query_row(
        "SELECT cases.sealed,audit.public_key FROM cases JOIN audit ON audit.case_id=cases.id WHERE cases.id=?1 AND cases.seal_pending=0 AND audit.seq=1",
        [id.as_str()], |row| Ok((row.get(0)?,row.get(1)?)),
    )?;
    if (require_sealed && !sealed)
        || key.len() != 32
        || EvidenceHash::from_bytes(Sha256::digest(&key).into()).as_str() != fingerprint
    {
        return Err(invalid().into());
    }
    Ok(key)
}
