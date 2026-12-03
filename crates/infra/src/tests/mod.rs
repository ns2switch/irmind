use super::evidence_fs::read_evidence_file;

use super::*;
use irmind_app::modules::{ModuleConfig, ModuleRegistry};
use irmind_app::{
    CancellationToken, CloudAuditPort, CompletionRequest, CryptoPorts, Engine, EnginePorts,
    FindingKind, InternalIntelPort, LlmPort, ModelResponse, ModelStream, ModelToolCall, ModelUsage,
    SiemPort, ThreatIntelPort, async_trait,
};

#[allow(clippy::expect_used)]
fn model_calls(proposals: Vec<ProposedCall>) -> Vec<ModelToolCall> {
    proposals
        .into_iter()
        .enumerate()
        .map(|(index, proposal)| {
            ModelToolCall::from_proposal(&format!("test_call_{index}"), proposal)
                .expect("synthetic proposal must be serializable")
        })
        .collect()
}
use irmind_domain::{
    Actor, Case, CaseId, Decision, ExecutionMode, PolicyRules, ProposedCall, Tool, evaluate,
};
use irmind_domain::{Provenance, SourceKind, Tainted};
use irmind_mod_parser_json::JsonParser;
use irmind_security::MandatoryGuard;
use irmind_testkit::FakeEdr;
use std::collections::BTreeMap;
use std::sync::Arc;

trait LegacyModel: Send + Sync {
    fn complete(&self, context: &str) -> Result<ModelResponse, AppError>;
    fn complete_with_usage(
        &self,
        context: &str,
    ) -> Result<(ModelResponse, Option<ModelUsage>), AppError> {
        self.complete(context).map(|response| (response, None))
    }
    fn complete_request(
        &self,
        request: &CompletionRequest,
    ) -> Result<(ModelResponse, Option<ModelUsage>), AppError> {
        self.complete_with_usage(&request_context(request))
    }
}

fn request_context(request: &CompletionRequest) -> String {
    request
        .messages
        .iter()
        .map(|message| {
            if message.role == irmind_app::MessageRole::Tool {
                format!("Tool result: {}", message.content)
            } else {
                message.content.clone()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

macro_rules! streaming_test_model {
    ($name:ty) => {
        #[async_trait]
        impl LlmPort for $name {
            async fn complete(
                &self,
                request: CompletionRequest,
                cancel: &CancellationToken,
            ) -> Result<ModelStream, AppError> {
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                let (response, usage) = LegacyModel::complete_request(self, &request)?;
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                Ok(irmind_app::single_completion_stream(response, usage))
            }
        }
    };
}

mod artifact_v2_foundation;
mod foundation;
mod mapped_precision;
mod test_support;
use foundation::{
    FakeExternalIntel, FindingModel, MissingReadModel, ObedientModel, QuietModel,
    RepeatingReadModel,
};
use test_support::{
    CaptureModel, EdrModel, FakeCloudAudit, FakeInternalIntel, FakeSiem, TestSigner,
    ingest_selected, ingest_synthetic, ingest_synthetic_result, json_source_parser,
    open_source_store, source_fixture,
};
#[allow(clippy::expect_used)]
mod agent_loop;
mod approvals;
mod case_findings_and_agent;
mod concurrency_and_migrations;
mod custody_operations;
mod hooks_dispatch;
mod hunteval_eval;
mod incremental_custody;
mod injection_and_taint;
mod large_case_custody;
mod mcp_admission;
mod mcp_dispatch;
mod object_storage;
mod parquet_benchmark;
mod remote_dispatch_edr_ti;
mod remote_dispatch_siem_cloud;
mod scope_and_graph;
mod scope_pending;
mod seal_export;
mod seal_recovery;
mod siem_alert;

mod common_event_custody;

mod mapped_export;

mod mapped_pipeline;
mod mapping_installation;

mod benchmark_custody;

mod skill_installation;
mod subagent_records;

mod case_deletion;
