#![forbid(unsafe_code)]

pub mod hooks;
pub mod modules;
pub mod subagents;
pub mod tool_catalog;

pub use async_trait::async_trait;
use futures_util::{Stream, StreamExt};
use irmind_domain::{
    Actor, AnalystApprovalVerifier, AuthorizedCall, Decision, DeclassificationAuthority,
    ExecutionMode, PendingApproval, PolicyRules, Tainted,
};
pub use irmind_domain::{
    AuditEventKind, Case, CaseId, CaseScope, GraphQueryFilter, IndexedInstant, IndexedTime,
    ParserSelectionMode, ProposedCall, Provenance, Severity, SkillName, SourceKind,
    SourceManifestV1, SourceManifestV2, TimePrecision, Tool,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use thiserror::Error;
pub use tokio_util::sync::CancellationToken;

mod adapter_storage_errors;
mod approvals;
mod audit_origin;
mod canonical_j;
mod case_budget;
pub mod case_format;
mod case_lifecycle;
pub use case_lifecycle::{
    CaseDeletedV1, CaseDeletionInventory, CaseLifecycleError, CaseLifecycleStore, DeletionProgress,
    PreparedCaseDeletion, VerifiedCaseDeletion,
};
pub mod catalog;
mod citation_support;
pub use citation_support::{AccountCreationClaim, CitationEvidence, CitationSupport};
mod configuration;
pub use case_budget::{
    CaseBudgetLimits, CaseBudgetStatus, CaseBudgetUsage, case_budget_usage,
    recorded_question_token_range,
};
pub use engine::budget_status;
mod definitions;
pub use definitions::{
    ApprovedDefinition, ApprovedDefinitions, CompiledDefinition, DefinitionCompiler,
    DefinitionError, DefinitionStatus, MAX_DEFINITION_BYTES, ParserDefinitionStore,
    definition_mapping_descriptor,
};
pub mod common_event;
pub use common_event::{
    CommonGraphRecord, decode_common_event, encode_common_event, validate_common_record,
};
mod custody;
pub use custody::{
    AuditReplayWitness, IngestionBatches, StreamedCaseViews, check_case_prefix_entries,
};
mod diagnostics;
mod dispatch;
pub use dispatch::{
    AnalystToolOutcome, EvtxFieldResult, EvtxFields, EvtxQueryAnswer, EvtxQueryRow,
    EvtxQueryStatus, StructuredRecord, StructuredRecordError, split_raw_record_display,
};
mod engine;
pub mod engine_rpc;
pub mod event_query;
pub mod packet_evidence;
pub use adapter_storage_errors::AdapterStorageError;
mod adapter_signature_errors;
pub use adapter_signature_errors::AdapterSignatureError;
mod adapter_guard_errors;
pub use adapter_guard_errors::AdapterGuardError;
mod adapter_model_errors;
pub use adapter_model_errors::AdapterModelError;
mod adapter_policy_errors;
pub use adapter_policy_errors::AdapterPolicyError;
mod fixed_errors;
mod ingest;
mod logical_source;
pub use logical_source::SourceParser;
mod ingest_options;
pub mod ingest_outcome;
pub use ingest_options::{IngestOptions, command_cluster_context, command_time_context};
pub mod case_aws_key;
pub mod case_email;
pub mod case_head;
pub mod cloudtrail_aggregate;
mod keystore;
mod large_case;
pub mod mapped_ingest;
pub mod mcp;
pub use mapped_ingest::{
    MappedIngestRequest, MappedSourceAcquisition, PreparedMappedGroup, PreparedMappedIngest,
    RejectedSource, SourceFailureReason,
};
mod parser_calendar;
pub use parser_calendar::ParserCalendar;
mod parser_time;
mod parser_time_json;
mod parser_time_suggestions;
pub use parser_time::{
    ParserTimeBasis, ParserTimeContext, ParserTimeRequirement, ParserTimeSuggestion, parse_offset,
};
pub use parser_time_json::{ParserTimeFields, json_time_requirement};
mod ports;
pub use fixed_errors::{EvtxSourceFormatError, FixedAppError};
mod report;
pub use report::{
    ReportDocument, ReportDocumentFormat, ReportDocumentLanguage, ReportLimitation, ReportLocator,
    ReportPublicationPlan, ReportReplay, ReportStatement, ResolvedReportCoverage,
    report_object_keys, report_publication, report_replay_needs, verify_report_history,
    verify_streamed_reports,
};
mod skills;
pub use skills::{
    ApprovedSkills, CompiledSkill, SkillCompiler, SkillOrigin, SkillPackageStore,
    SkillServiceError, SkillStatus,
};
pub mod source_mapping;
pub mod source_queries;
pub mod v10_proofs;
pub use source_mapping::{SourceDecoder, SourceMapper};
mod source_evidence;
pub use source_evidence::SourceEvidenceReader;

pub use approvals::{ApprovalRequest, ApprovalSource};
use audit_origin::AuditOrigin;
pub use configuration::{
    ConfigChange, ConfigDifference, ConfigurationInspection, ConfigurationReview,
    ConfigurationStore, ModelConfiguration, PersistentConfig, ProductSettings, StatusBarTemplate,
    StatusColor, StatusItem, StatusSegment,
};
pub use custody::{
    SealPreview, VerifiedCaseNotices, export_case, export_case_with_originals, verify_export,
    verify_export_details,
};
pub use engine::{CaseWorkspaceSnapshot, CryptoPorts, Engine, EnginePorts, verify_case_metadata};
pub use ingest::TimelineEvent;
pub use irmind_mapping_contracts::common_event::cluster_audit;
pub use irmind_mapping_contracts::{
    GraphRecord, GraphRelation, IndexedGraphRecord, PartitionProfile,
};
mod indexed_parser;
pub use indexed_parser::indexed_rfc3339;
pub use keystore::{KeystoreCapability, KeystoreManifest, SecretBackend, SignerBackend};
pub use large_case::{
    LargeCaseUseCases, NativeIndexCheck, ParserSelection, SourceCheckMode, SourceCheckReport,
};
mod partition_preparation;
pub use partition_preparation::PartitionLimits;
pub use ports::*;
use ports::{isolate_untrusted, remote_tool_error, run_async, safe_markdown};
pub use report::{EntityDetails, Finding, FindingKind};

#[cfg(test)]
mod tests;

mod artifact_catalog;
pub mod evtx_inactive;
pub use artifact_catalog::{
    ActiveArtifactCatalog, ArtifactCatalog, ArtifactCatalogBuilder, SealInventoryBuilder,
    active_artifact_catalog, artifact_catalog, seal_inventory, verify_seal_inventory_snapshot,
};

mod source_scopes;
pub use source_scopes::{SiemScopeMode, SiemSourceScope, recorded_instance_sources};

pub use skills::{
    SkillLoadResult, SkillLoadV1, SkillReadReceipt, SkillReceiptVerifier, SkillSnapshotId,
    SkillSnapshotV2, skill_admission_references, verify_skill_admission,
};

pub use skills::SkillServices;

pub use irmind_domain::{
    ClusterContextBasis, ClusterIdentity, ClusterProvider, SourceClusterBinding,
    SourceClusterContext,
};

mod parser_cluster;
pub use parser_cluster::ParserClusterRequirement;
