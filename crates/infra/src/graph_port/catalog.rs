use super::{AppError, AuditLog, CaseId, LocalStore, Repository, storage};
use irmind_app::{SignedOperation, VerifiedIndexedCase, seal_challenge, sha256};
use std::collections::{BTreeMap, BTreeSet};

struct CatalogContents {
    native_keys_admitted: bool,
    artifacts: Option<Vec<ParquetArtifact>>,
    source_names: BTreeMap<String, String>,
    record_limits: BTreeMap<EvidenceHash, u64>,
    empty_evtx_sources: BTreeSet<EvidenceHash>,
    evtx_sources: BTreeSet<EvidenceHash>,
    source_decoders: BTreeMap<EvidenceHash, Option<(String, String)>>,
}

use irmind_domain::{AuditEventKind, EvidenceHash, ParquetArtifact, SourceManifestV2};

pub(crate) struct CachedCatalog {
    native_keys_admitted: bool,
    seq: u64,
    hash: [u8; 32],
    operation_seq: u64,
    operation_hash: [u8; 32],
    data_version: u64,
    artifacts: Option<Vec<ParquetArtifact>>,
    source_names: BTreeMap<String, String>,
    record_limits: BTreeMap<EvidenceHash, u64>,
    empty_evtx_sources: BTreeSet<EvidenceHash>,
    evtx_sources: BTreeSet<EvidenceHash>,
    source_decoders: BTreeMap<EvidenceHash, Option<(String, String)>>,
}

impl LocalStore {
    pub(crate) fn query_catalog_at(
        &self,
        id: &CaseId,
        seq: u64,
        hash: &[u8; 32],
    ) -> Result<super::QueryCatalog, AppError> {
        self.get_case(id)?;
        let mut entries = self.entries(id)?;
        let count = usize::try_from(seq).map_err(|_| AppError::InvalidChain(seq))?;
        if count == 0 || entries.len() < count {
            return Err(AppError::InvalidChain(seq));
        }
        entries.truncate(count);
        let last = entries.last().ok_or(AppError::InvalidChain(seq))?;
        if last.seq != seq || &last.hash != hash {
            return Err(AppError::InvalidChain(seq));
        }
        self.verify_installed_mapping_metadata(&entries)?;
        let contents =
            collect_signed_artifacts(&entries, Vec::new(), id, last, self.custody_worker_limit())?;
        Ok(super::QueryCatalog {
            native_keys_admitted: contents.native_keys_admitted,
            artifacts: contents.artifacts.unwrap_or_default(),
            source_names: contents.source_names,
            record_limits: contents.record_limits,
            empty_evtx_sources: contents.empty_evtx_sources,
            evtx_sources: contents.evtx_sources,
            source_decoders: contents.source_decoders,
        })
    }

    pub(crate) fn query_catalog(&self, id: &CaseId) -> Result<super::QueryCatalog, AppError> {
        self.signed_parquet_artifacts(id)?;
        let cache = self.graph_catalog.lock().map_err(storage)?;
        let data = cache.get(id).ok_or(AppError::InvalidChain(0))?;
        Ok(super::QueryCatalog {
            native_keys_admitted: data.native_keys_admitted,
            artifacts: data.artifacts.clone().unwrap_or_default(),
            source_names: data.source_names.clone(),
            record_limits: data.record_limits.clone(),
            empty_evtx_sources: data.empty_evtx_sources.clone(),
            evtx_sources: data.evtx_sources.clone(),
            source_decoders: data.source_decoders.clone(),
        })
    }

    pub(crate) fn check_verified_query_head<'case>(
        &self,
        case: &'case VerifiedIndexedCase<'_>,
    ) -> Result<&'case irmind_app::SignedEntry, AppError> {
        let id = case.id();
        let head = case.entries().last().ok_or(AppError::InvalidChain(0))?;
        if self.last_entry(id)?.map(|entry| (entry.seq, entry.hash)) != Some((head.seq, head.hash))
            || self
                .last_operation(id)?
                .map(|entry| (entry.seq, entry.hash))
                != case.operation_head()
        {
            return Err(AppError::InvalidChain(head.seq));
        }
        Ok(head)
    }

    pub(crate) fn query_catalog_from_verified_case(
        &self,
        case: &VerifiedIndexedCase<'_>,
    ) -> Result<super::QueryCatalog, AppError> {
        let head = self.check_verified_query_head(case)?;
        self.verify_installed_mapping_metadata(case.entries())?;
        let contents = catalog_from_verified_entries(case.entries(), head)?;
        Ok(super::QueryCatalog {
            native_keys_admitted: contents.native_keys_admitted,
            artifacts: contents.artifacts.unwrap_or_default(),
            source_names: contents.source_names,
            record_limits: contents.record_limits,
            empty_evtx_sources: contents.empty_evtx_sources,
            evtx_sources: contents.evtx_sources,
            source_decoders: contents.source_decoders,
        })
    }

    pub(crate) fn query_catalog_of_verified_prefix(
        &self,
        case: &VerifiedIndexedCase<'_>,
        checkpoint: &irmind_app::SignedEntry,
    ) -> Result<super::QueryCatalog, AppError> {
        self.check_verified_query_head(case)?;
        let count =
            usize::try_from(checkpoint.seq).map_err(|_| AppError::InvalidChain(checkpoint.seq))?;
        let prefix = case
            .entries()
            .get(..count)
            .ok_or(AppError::InvalidChain(checkpoint.seq))?;
        if prefix
            .last()
            .is_none_or(|entry| entry.hash != checkpoint.hash || entry.seq != checkpoint.seq)
        {
            return Err(AppError::InvalidChain(checkpoint.seq));
        }
        self.verify_installed_mapping_metadata(prefix)?;
        let contents = catalog_from_verified_entries(prefix, checkpoint)?;
        Ok(super::QueryCatalog {
            native_keys_admitted: contents.native_keys_admitted,
            artifacts: contents.artifacts.unwrap_or_default(),
            source_names: contents.source_names,
            record_limits: contents.record_limits,
            empty_evtx_sources: contents.empty_evtx_sources,
            evtx_sources: contents.evtx_sources,
            source_decoders: contents.source_decoders,
        })
    }

    fn graph_data_version(&self) -> Result<u64, AppError> {
        self.conn()?
            .query_row("PRAGMA data_version", [], |row| row.get(0))
            .map_err(storage)
    }

    pub(crate) fn signed_parquet_artifacts(
        &self,
        id: &CaseId,
    ) -> Result<Option<Vec<ParquetArtifact>>, AppError> {
        let last = self.last_entry(id)?.ok_or(AppError::InvalidChain(0))?;
        let operation = self.last_operation(id)?;
        let operation_seq = operation.as_ref().map_or(0, |entry| entry.seq);
        let operation_hash = operation.map_or([0; 32], |entry| entry.hash);
        let data_version = self.graph_data_version()?;
        if let Some(cached) = self.graph_catalog.lock().map_err(storage)?.get(id)
            && cached.seq == last.seq
            && cached.hash == last.hash
            && cached.operation_seq == operation_seq
            && cached.operation_hash == operation_hash
            && cached.data_version == data_version
        {
            return Ok(cached.artifacts.clone());
        }
        let case = self.get_case(id)?;
        let operations = if case.sealed {
            let seal = self
                .case_seal(id)?
                .ok_or(AppError::InvalidChain(last.seq))?;
            if last.kind != AuditEventKind::CaseSealed
                || seal.hash != last.hash
                || seal.seq != last.seq
                || seal.public_key != last.public_key
            {
                return Err(AppError::InvalidChain(last.seq));
            }
            crate::signing::verify_signature(
                &seal.public_key,
                &seal_challenge(id, seal.seq, &seal.hash, &last.payload),
                &seal.sig,
            )?;
            self.operations(id)?
        } else {
            Vec::new()
        };
        let CatalogContents {
            native_keys_admitted,
            artifacts: selected,
            source_names,
            record_limits,
            empty_evtx_sources,
            evtx_sources,
            source_decoders,
        } = {
            let entries = self.entries(id)?;
            self.verify_installed_mapping_metadata(&entries)?;
            collect_signed_artifacts(&entries, operations, id, &last, self.custody_worker_limit())?
        };
        self.graph_catalog.lock().map_err(storage)?.insert(
            id.clone(),
            CachedCatalog {
                native_keys_admitted,
                seq: last.seq,
                hash: last.hash,
                operation_seq,
                operation_hash,
                data_version,
                artifacts: selected.clone(),
                source_names,
                record_limits,
                empty_evtx_sources,
                evtx_sources,
                source_decoders,
            },
        );
        Ok(selected)
    }
}

fn collect_signed_artifacts(
    entries: &[irmind_app::SignedEntry],
    operations: Vec<SignedOperation>,
    id: &CaseId,
    last: &irmind_app::SignedEntry,
    workers: usize,
) -> Result<CatalogContents, AppError> {
    irmind_app::check_case_prefix_entries(
        entries,
        workers,
        &irmind_app::CancellationToken::new(),
        |index, previous, entry| {
            if entry.seq != index as u64 + 1
                || entry.case_id != id.as_str()
                || entry.prev != previous
                || irmind_app::sha256(&entry.canonical()) != entry.hash
            {
                return Err(AppError::InvalidChain(entry.seq));
            }
            crate::signing::verify_signature(&entry.public_key, &entry.hash, &entry.sig)
        },
    )?;
    verify_operations(id, operations)?;
    catalog_from_verified_entries(entries, last)
}

fn catalog_from_verified_entries(
    entries: &[irmind_app::SignedEntry],
    last: &irmind_app::SignedEntry,
) -> Result<CatalogContents, AppError> {
    let mut source_names = BTreeMap::new();
    let mut source_decoders = BTreeMap::<_, Option<_>>::new();
    let mut analyst_key = None;
    for entry in entries {
        check_analyst_key(entry, &mut analyst_key)?;
        if entry.kind == AuditEventKind::SourceManifestV2 {
            let manifest = SourceManifestV2::decode(&entry.payload)
                .map_err(|_| AppError::InvalidChain(entry.seq))?;
            let identity = (manifest.parser_id, manifest.parser_version);
            let hash = manifest.source.sha256.clone();
            source_decoders
                .entry(hash)
                .and_modify(|previous| {
                    if previous.as_ref().is_some_and(|p| p != &identity) {
                        *previous = None;
                    }
                })
                .or_insert(Some(identity));
            record_source_name(manifest.source, &mut source_names);
        }
    }
    if entries
        .last()
        .is_none_or(|entry| entry.seq != last.seq || entry.hash != last.hash)
    {
        return Err(AppError::InvalidChain(last.seq));
    }
    let catalog = irmind_app::active_artifact_catalog(entries)?;
    let selected = catalog.artifacts;
    let empty = catalog
        .empty_evtx_sources
        .iter()
        .map(EvidenceHash::as_str)
        .collect::<BTreeSet<_>>();
    source_names.retain(|hash, _| !empty.contains(hash.as_str()));
    let covered = selected
        .iter()
        .flat_map(ParquetArtifact::source_hashes)
        .map(irmind_domain::EvidenceHash::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    if source_names
        .keys()
        .any(|hash| !covered.contains(hash.as_str()))
    {
        return Err(AppError::InvalidChain(last.seq));
    }
    let first = entries.first().ok_or(AppError::InvalidChain(last.seq))?;
    let native_keys_admitted = irmind_app::case_format::case_root_version(first)
        .is_ok_and(irmind_app::case_format::permits_native_keys);
    Ok(CatalogContents {
        native_keys_admitted,
        artifacts: (!selected.is_empty()).then_some(selected),
        source_names,
        record_limits: catalog.record_limits,
        empty_evtx_sources: catalog.empty_evtx_sources,
        evtx_sources: catalog.evtx_sources,
        source_decoders,
    })
}

fn record_source_name(
    source: irmind_domain::SourceManifestV1,
    names: &mut BTreeMap<String, String>,
) {
    names
        .entry(source.sha256.as_str().into())
        .and_modify(|current| {
            if source.source < *current {
                current.clone_from(&source.source);
            }
        })
        .or_insert(source.source);
}

fn check_analyst_key(
    entry: &irmind_app::SignedEntry,
    key: &mut Option<Vec<u8>>,
) -> Result<(), AppError> {
    if entry.actor == irmind_domain::Actor::Analyst {
        if key
            .as_ref()
            .is_some_and(|previous| previous != &entry.public_key)
        {
            return Err(AppError::InvalidChain(entry.seq));
        }
        *key = Some(entry.public_key.clone());
    }
    Ok(())
}

fn verify_operations(id: &CaseId, operations: Vec<SignedOperation>) -> Result<(), AppError> {
    let mut previous = [0; 32];
    for (index, operation) in operations.into_iter().enumerate() {
        if operation.case_id != id.as_str()
            || operation.seq != index as u64 + 1
            || operation.prev != previous
            || sha256(&operation.canonical()) != operation.hash
        {
            return Err(AppError::InvalidChain(operation.seq));
        }
        crate::signing::verify_signature(&operation.public_key, &operation.hash, &operation.sig)?;
        previous = operation.hash;
    }
    Ok(())
}
