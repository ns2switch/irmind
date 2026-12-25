#![forbid(unsafe_code)]

//! Shared, offline contract suites for product adapters.

use ed25519_dalek::{Signer as _, SigningKey, Verifier as _};
use irmind_app::{
    AppError, CancellationToken, Clock, CloudAuditPort, CompletionMessage, CompletionRequest,
    EdrPort, InternalIntelPort, KeystoreCapability, LlmPort, MessageRole, SecretBackend, SiemPort,
    SignerBackend, ThreatIntelPort, collect_model_stream,
    modules::{Module, ModuleConfig, ModuleManifest, ModulePort, ModuleRegistry},
};
use irmind_domain::{
    Actor, AnalystApprovalVerifier, AuthorizedCall, Case, CaseId, Decision, ExecutionMode,
    ProposedCall, Severity, Tool, evaluate,
};
use std::{
    collections::BTreeMap,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

mod common_event_contract;
mod skill_contract;
mod source_file_contract;
pub use skill_contract::{run_skill_compiler_contract, run_skill_store_contract};
pub use source_file_contract::run_source_file_mapping_contract;
mod contract_support;
pub use common_event_contract::{
    assert_optional_mapping_field_preserves_projection, check_optional_mapping_field,
    run_cluster_source_mapping_contract, run_source_mapping_contract,
};
mod edr_contract;
mod fakes;
mod keystore_contract;
mod memory_secrets;
mod mock_http;
mod object_contract;
mod parser_contract;
mod product_contracts;
pub use parser_contract::{decode_source, run_decode_budget_contract, run_log_parser_contract};

pub use edr_contract::{EdrFixture, EdrScenario, run_edr_contract};
pub use fakes::{FROM, FakeEdr, FixedClock, HOST, OUTSIDE, TO};
pub use keystore_contract::{secret_backend_contract, signer_backend_contract};
pub use memory_secrets::MemorySecrets;
pub use mock_http::{MockResponse, MockServer, RecordedRequest, run_http_safety_contract};
pub use object_contract::run_object_source_contract;
pub use product_contracts::{
    run_cloud_audit_contract, run_cloud_audit_recorded, run_internal_intel_contract,
    run_internal_intel_recorded, run_llm_contract, run_siem_alert_recorded, run_siem_contract,
    run_siem_recorded, run_threat_intel_contract, run_threat_intel_recorded,
};

/// Drive a development contract future with the same bounded local runtime as
/// the module suites. This helper creates no provider or application capability.
pub fn run_test_future<F: std::future::Future>(future: F) -> Result<F::Output, String> {
    Ok(contract_support::contract_runtime()?.block_on(future))
}

mod query_capture_contract;
pub use query_capture_contract::assert_capture_mapping_equivalent;

mod v074_signer_vectors;

/// Test-only Ed25519 vectors generated independently from synthetic v0.7.4 seeds.
pub const fn v074_signer_vectors() -> [(&'static str, [u8; 32], &'static str, &'static str); 2] {
    v074_signer_vectors::vectors()
}
