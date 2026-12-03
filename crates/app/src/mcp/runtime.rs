use super::PendingRuntimeProof::Mcp;
use super::{
    AuthenticatedMcpAdmission, MAX_FRAME_BYTES, McpCall, McpError, McpInputSchema, McpOutcome,
    McpProtocol, McpResponse, records::digest, tool_name,
};
use crate::{
    Actor, AppError, AuditEventKind, AuditOrigin, AuthorizedCall, CancellationToken, CaseId,
    CaseScope, Engine, SignedEntry, Signer, Tool, async_trait, hex, sha256,
};
use serde_json::json;
use std::{sync::Arc, time::Duration};

const DEADLINE: Duration = Duration::from_secs(10);
const TOOL: &str = "mcp_call";

/// The server receives only the exact authenticated case source hash and
/// record index. The closed projection grants no path or evidence attachment.
pub fn case_row_projection_digest() -> [u8; 32] {
    sha256(b"irmind-mcp-case-row-reference-v1\0source:sha256,row:u64,result:text")
}

#[async_trait]
pub trait LocalSession: Send {
    async fn send(&mut self, frame: &[u8], cancel: &CancellationToken) -> Result<(), AppError>;
    async fn receive(
        &mut self,
        max_bytes: usize,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError>;
}

/// The deployment must qualify the runtime's containment before supplying
/// this port. A session owns teardown on drop, including abort or timeout.
#[async_trait]
pub trait ConstrainedLocalRunner: Send + Sync {
    async fn launch(
        &self,
        _program: AdmittedLocalProgram<'_>,
        _cancel: &CancellationToken,
    ) -> Result<Box<dyn LocalSession>, AppError> {
        Err(McpError::Unavailable.into())
    }
}

pub struct AdmittedLocalProgram<'a> {
    admission: &'a AuthenticatedMcpAdmission,
}

impl AdmittedLocalProgram<'_> {
    pub fn admission(&self) -> &AuthenticatedMcpAdmission {
        self.admission
    }
}

pub struct McpRuntime {
    runner: Arc<dyn ConstrainedLocalRunner>,
    agent: Arc<dyn Signer>,
}

impl McpRuntime {
    pub fn new(
        runner: Arc<dyn ConstrainedLocalRunner>,
        agent: Arc<dyn Signer>,
    ) -> Result<Self, AppError> {
        if !matches!(agent.actor(), Actor::Agent(_)) {
            return Err(McpError::Admission.into());
        }
        Ok(Self { runner, agent })
    }
}

pub(super) struct RowCall {
    pub admission: [u8; 32],
    pub name: String,
    pub source: String,
    pub row: u64,
}

impl RowCall {
    pub(super) fn from_args(args: &crate::BTreeMap<String, String>) -> Option<Self> {
        let name = args.get("name")?;
        let source = args.get("source")?;
        let admission = args.get("admission")?;
        let row_text = args.get("row")?;
        let row = row_text.parse::<u64>().ok()?;
        if args.len() != 4
            || !tool_name(name)
            || !digest(source)
            || !digest(admission)
            || row > 99_999
            || row.to_string() != *row_text
        {
            return None;
        }
        let mut admission_bytes = [0; 32];
        hex::decode_to_slice(admission, &mut admission_bytes).ok()?;
        Some(Self {
            admission: admission_bytes,
            name: name.clone(),
            source: source.clone(),
            row,
        })
    }
}

struct PreparedCall {
    request: RowCall,
    approved: AuthenticatedMcpAdmission,
    proposal: SignedEntry,
}

impl Engine<'_> {
    /// Only explicit composition can supply a runner. Distribution does not
    /// compose one before native containment is approved and qualified.
    pub fn with_mcp_runtime(mut self, runtime: McpRuntime) -> Result<Self, AppError> {
        self.require_attended_analyst("enable local MCP runner")?;
        if self.verifier.trusted_public_key(&runtime.agent.actor())? != runtime.agent.public_key() {
            return Err(McpError::Admission.into());
        }
        self.mcp_runtime = Some(Arc::new(runtime));
        Ok(self)
    }

    pub(crate) async fn execute_mcp(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<(String, String), AppError> {
        let runtime = self.mcp_runtime.as_ref().ok_or(McpError::Unavailable)?;
        let id_owned = id.clone();
        let authorized = call.clone();
        let cancel_local = cancel.clone();
        let prepared = self
            .blocking_local(move |host| host.prepare_mcp(&id_owned, &authorized, &cancel_local))
            .await?;
        let hooks = self
            .before_tool_hooks(id, call, Some(prepared.proposal.hash), cancel)
            .await?;
        let deadline = tokio::time::Instant::now() + DEADLINE;
        let (mut session, mut protocol, request) = bounded(
            deadline,
            cancel,
            prepare_session(runtime, &prepared, cancel),
        )
        .await
        .map_err(Outcome::app_error)?;
        let id_owned = id.clone();
        let args = call.proposal_args().clone();
        let cancel_local = cancel.clone();
        let admission = prepared.request.admission;
        let proposal = prepared.proposal.clone();
        let (dispatch, global_lock) = self
            .blocking_local(move |host| {
                let lock = host.audit_log.lock_global_operations()?;
                host.active_mcp_admission_unlocked(admission)?;
                let policy = host.policy_for_case_unlocked(&id_owned)?;
                policy
                    .permits(&Tool::McpCall, host.completed_calls_unlocked(&id_owned)?)
                    .map_err(|reason| AppError::Policy(reason.into()))?;
                if cancel_local.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                if tokio::time::Instant::now() >= deadline {
                    return Err(Outcome::Timeout.app_error());
                }
                let payload = format!("{TOOL} {args:?}");
                let dispatch = host.signed_entry(
                    &id_owned,
                    AuditOrigin::Policy,
                    AuditEventKind::Allowed,
                    &payload,
                    None,
                )?;
                let entries = host.audit_log.entries(&id_owned)?;
                host.require_runtime_proof_capacity(&entries, Mcp(admission), &cancel_local)?;
                if dispatch.prev != proposal.hash {
                    let history = super::McpJournal::from_entries(&entries, &cancel_local)?;
                    if history.proposal_tip(proposal.hash) != Some(dispatch.prev) {
                        return Err(AppError::InvalidChain(dispatch.seq));
                    }
                }
                host.audit_log.append(&dispatch)?;
                Ok((dispatch, lock))
            })
            .await?;
        let result = bounded(deadline, cancel, async {
            session.send(&request, cancel).await?;
            let frame = session.receive(MAX_FRAME_BYTES, cancel).await?;
            protocol.result(&frame).map_err(Into::into)
        })
        .await;
        drop(session);
        drop(global_lock);
        let outcome = match result {
            Ok(McpResponse::Text(text)) => Outcome::Complete(text),
            Ok(McpResponse::Declined) => Outcome::ServerDenied,
            Err(outcome) => outcome,
        };
        let id_owned = id.clone();
        let result = self
            .blocking_local(move |host| host.settle_mcp(&id_owned, &prepared, &dispatch, outcome))
            .await;
        self.finish_tool_hooks(id, call, hooks, result, cancel)
            .await
    }

    fn prepare_mcp(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<PreparedCall, AppError> {
        if cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        let case = self.repo.get_case(id)?;
        // The initial projection is for local evidence. Remote scoping would
        // require an exact binding for the account, dataset and time window.
        if call.case_id() != id
            || case.sealed
            || CaseScope::parse(&case.scope) != Ok(CaseScope::LocalOnly)
            || self.policy.scope.is_some()
        {
            return Err(McpError::Scope.into());
        }
        let request = RowCall::from_args(call.proposal_args()).ok_or(McpError::Schema)?;
        let entries = self.audit_log.entries(id)?;
        self.require_runtime_proof_capacity(&entries, Mcp(request.admission), cancel)?;
        let manifest = crate::large_case::read_manifest_index(&entries)?;
        if !manifest
            .sources
            .iter()
            .any(|source| source.sha256.as_str() == request.source)
            || self
                .graph
                .raw_record(
                    id,
                    &request.source,
                    usize::try_from(request.row).map_err(|_| McpError::Scope)?,
                )
                .is_err()
        {
            return Err(McpError::Scope.into());
        }
        let proposal = entries
            .last()
            .filter(|entry| {
                entry.kind == AuditEventKind::Proposal
                    && entry.seq.checked_add(1) == Some(call.decision_seq())
                    && entry.payload == format!("{TOOL} {:?}", call.proposal_args())
            })
            .ok_or(McpError::Record)?
            .clone();
        let approved = super::McpAdmissionStore::active_admission(self, request.admission)?;
        check_admission(&approved, &request, &self.policy_fingerprint)?;
        Ok(PreparedCall {
            request,
            approved,
            proposal,
        })
    }

    fn settle_mcp(
        &self,
        id: &CaseId,
        prepared: &PreparedCall,
        dispatch: &SignedEntry,
        outcome: Outcome,
    ) -> Result<(String, String), AppError> {
        let (result, raw) = if let Outcome::Complete(text) = &outcome {
            let raw = text.as_bytes();
            let hash = hex(&sha256(raw));
            let entry = self.signed_entry_after(
                id,
                Some(dispatch),
                AuditOrigin::System,
                AuditEventKind::ToolResult,
                &format!("{} bytes from {TOOL}", raw.len()),
                Some(&hash),
            )?;
            (Some(entry), Some((raw, hash)))
        } else {
            (None, None)
        };
        let receipt = McpCall {
            version: 1,
            case_id: id.as_str().into(),
            admission: hex(&prepared.request.admission),
            call_id: format!("mcp-{}", dispatch.seq),
            tool: prepared.request.name.clone(),
            proposal: hex(&prepared.proposal.hash),
            dispatch: hex(&dispatch.hash),
            result: result.as_ref().map(|entry| hex(&entry.hash)),
            outcome: outcome.code().code(),
        };
        let mut agent = self.local_handle();
        agent.signer = self
            .mcp_runtime
            .as_ref()
            .ok_or(McpError::Unavailable)?
            .agent
            .clone();
        let signed = agent.signed_entry_after(
            id,
            result.as_ref().or(Some(dispatch)),
            AuditOrigin::Agent,
            AuditEventKind::McpCallV1,
            &receipt.payload()?,
            None,
        )?;
        let mut batch: Vec<_> = result.into_iter().collect();
        batch.push(signed);
        if let Some((bytes, hash)) = &raw {
            self.evidence_store.put_evidence(id, hash, bytes)?;
        }
        self.audit_log.append_batch(&batch)?;
        if let Some((raw, hash)) = raw {
            let text = self.screen_model_result(
                id,
                raw,
                AuditEventKind::ToolResult.as_str(),
                Some(&hash),
            )?;
            Ok((text, hash))
        } else {
            Err(outcome.app_error())
        }
    }
}

pub(super) fn check_admission(
    admission: &AuthenticatedMcpAdmission,
    request: &RowCall,
    policy: &str,
) -> Result<(), McpError> {
    let projection = hex(&case_row_projection_digest());
    if admission.hash() != request.admission
        || admission.body().policy != policy
        || !admission
            .body()
            .tools
            .iter()
            .any(|tool| tool.name == request.name && tool.projection == projection)
    {
        return Err(McpError::Admission);
    }
    Ok(())
}

async fn prepare_session(
    runtime: &McpRuntime,
    prepared: &PreparedCall,
    cancel: &CancellationToken,
) -> Result<(Box<dyn LocalSession>, McpProtocol, Vec<u8>), AppError> {
    let (session, mut protocol, tools) = open_session(runtime, &prepared.approved, cancel).await?;
    let descriptor = tools
        .iter()
        .find(|tool| tool.name == prepared.request.name)
        .ok_or(McpError::Admission)?;
    let serde_json::Value::Object(args) =
        json!({"source":prepared.request.source,"row":prepared.request.row})
    else {
        return Err(McpError::Schema.into());
    };
    let args = McpInputSchema::decode(&descriptor.input_schema)?.arguments(args)?;
    let request = protocol.call(&prepared.request.name, &args)?;
    Ok((session, protocol, request))
}

impl McpRuntime {
    pub(super) async fn validate_admission(
        &self,
        approved: &AuthenticatedMcpAdmission,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        bounded(
            tokio::time::Instant::now() + DEADLINE,
            cancel,
            open_session(self, approved, cancel),
        )
        .await
        .map(|_| ())
        .map_err(Outcome::app_error)
    }
}

async fn open_session(
    runtime: &McpRuntime,
    approved: &AuthenticatedMcpAdmission,
    cancel: &CancellationToken,
) -> Result<
    (
        Box<dyn LocalSession>,
        McpProtocol,
        Vec<super::McpToolDescriptor>,
    ),
    AppError,
> {
    let mut session = runtime
        .runner
        .launch(
            AdmittedLocalProgram {
                admission: approved,
            },
            cancel,
        )
        .await?;
    let (mut protocol, initialize) = McpProtocol::begin()?;
    session.send(&initialize, cancel).await?;
    let (initialized, list) =
        protocol.initialized(&session.receive(MAX_FRAME_BYTES, cancel).await?)?;
    session.send(&initialized, cancel).await?;
    session.send(&list, cancel).await?;
    let tools = protocol.tools(
        &session.receive(MAX_FRAME_BYTES, cancel).await?,
        Some(approved),
    )?;
    Ok((session, protocol, tools))
}

enum Outcome {
    Complete(String),
    ServerDenied,
    ProtocolFailure,
    Timeout,
    Cancelled,
}

impl Outcome {
    const fn code(&self) -> McpOutcome {
        match self {
            Self::Complete(_) => McpOutcome::Complete,
            Self::ServerDenied => McpOutcome::ServerDenied,
            Self::ProtocolFailure => McpOutcome::ProtocolFailure,
            Self::Timeout => McpOutcome::Timeout,
            Self::Cancelled => McpOutcome::Cancelled,
        }
    }

    fn app_error(self) -> AppError {
        match self {
            Self::Cancelled => AppError::Cancelled,
            Self::Timeout => AppError::Policy("local MCP deadline exceeded".into()),
            Self::ServerDenied => AppError::Policy("local MCP server declined the call".into()),
            _ => McpError::Protocol.into(),
        }
    }
}

async fn bounded<T>(
    deadline: tokio::time::Instant,
    cancel: &CancellationToken,
    work: impl std::future::Future<Output = Result<T, AppError>>,
) -> Result<T, Outcome> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(Outcome::Cancelled),
        result = tokio::time::timeout_at(deadline, work) => match result {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(AppError::Cancelled)) => Err(Outcome::Cancelled),
            Ok(Err(_)) => Err(Outcome::ProtocolFailure),
            Err(_) => Err(Outcome::Timeout),
        }
    }
}
