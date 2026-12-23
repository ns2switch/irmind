#![deny(unsafe_code)]

mod catalog;
mod clock;
pub use catalog::{Ed25519CatalogIndexVerifier, FileCatalogProofStore};
mod config_toml;
mod definition_fs;
pub use definition_fs::FileDefinitionStore;
mod evidence_fs;
mod graph_port;
mod parquet_store;
mod seal;
pub mod sigma_pack;
mod signing;
mod skill_package;
mod skill_store;
mod sqlite;
mod task_queries;
pub use clock::SystemClock;
pub use config_toml::TomlConfigurationStore;
use irmind_fs::{private_dir, private_file};
pub use parquet_store::ParquetStore;
pub use parquet_store::scan::event_query::cloudtrail_hourly::{
    CloudTrailAggregateRequest, PreparedCloudTrailAggregate,
};
pub use skill_package::{TomlSkillCompiler, bundled_skill_candidates, decode_skill_package};
pub use skill_store::FileSkillPackageStore;

use ed25519_dalek::{Signature, VerifyingKey};
#[cfg(test)]
use ed25519_dalek::{Signer as _, SigningKey};
use fs4::fs_std::FileExt as _;
use irmind_app::{
    AppError, AuditLog, CancellationToken, CaseExporter, CaseLock, CaseMutation, CaseSeal,
    EvidenceGraph, EvidenceStore, ExportVerifier, GLOBAL_OPERATION_SCOPE, Repository, SignedEntry,
    SignedOperation, Signer, TimelineEvent, Verifier, hex, seal_challenge, sha256,
    verify_case_metadata,
};
use irmind_domain::{Actor, AnalystApprovalVerifier, Case, CaseId, Severity};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

fn storage(_error: impl std::fmt::Display) -> AppError {
    AppError::Fixed(irmind_app::FixedAppError::AdapterStorage(
        irmind_app::AdapterStorageError::LocalStorageOperationFailed,
    ))
}

fn storage_reason(message: &'static str) -> AppError {
    AppError::Storage(message.into())
}

pub struct LocalStore {
    db: Mutex<Connection>,
    head_witness: Option<sqlite::HeadWitness>,
    head_witness_configured: bool,
    query_dispatch_ready: bool,
    parquet: ParquetStore,
    cloudtrail_inventory: Mutex<Option<graph_port::CloudTrailInventory>>,
    graph_catalog: Mutex<std::collections::HashMap<CaseId, graph_port::CachedCatalog>>,
    evidence_dir: PathBuf,
    seal_dir: PathBuf,
    lock_dir: PathBuf,
    catalog_proofs: FileCatalogProofStore,
    catalog_verifier: Ed25519CatalogIndexVerifier,
}

struct HeldCaseFile {
    _file: fs::File,
}
impl CaseLock for HeldCaseFile {}

pub use seal::{CitedReportPreview, V10PreparedObjects};
pub use seal::{
    LocalExportVerifier, verify_export, verify_export_expected, verify_v10_artifact_rows,
};
#[cfg(test)]
pub(crate) use signing::LocalSigner;
use signing::verify_signature;
pub use signing::{LocalAnalystVerifier, LocalVerifier};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::wildcard_imports)]
mod tests;
