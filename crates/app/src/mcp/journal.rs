//! Replay signed MCP links after the surrounding case ledger is authenticated.
use super::{
    AuthenticatedMcpAdmission, McpCall, McpOutcome,
    runtime::{RowCall, check_admission},
};
use crate::{
    Actor, AppError, AuditEventKind as Kind, CancellationToken, CaseScope, SignedEntry, hex,
};
use std::collections::{BTreeMap, BTreeSet};

const PREFIX: &str = "mcp_call ";
const RESULT_SUFFIX: &str = " bytes from mcp_call";
const MAX_DISPATCHES: usize = 10_000;

#[derive(Default)]
pub struct McpJournal {
    local_scope: bool,
    policy: Option<([u8; 32], String)>,
    proposal: Option<Proposal>,
    result: Option<ResultLink>,
    dispatches: BTreeMap<[u8; 32], Dispatch>,
    admissions: BTreeSet<[u8; 32]>,
}

struct Proposal {
    hash: [u8; 32],
    tip: [u8; 32],
    args: String,
    policy: String,
}

struct ResultLink {
    seq: u64,
    hash: [u8; 32],
    preceding: [u8; 32],
}

struct Dispatch {
    seq: u64,
    proposal: [u8; 32],
    request: RowCall,
    policy: String,
    settled: bool,
}

impl McpJournal {
    /// Stream metadata from an already authenticated ledger. The source lookup
    /// must use manifests preceding this dispatch in the same case.
    pub fn accept(
        &mut self,
        entry: &SignedEntry,
        source_present: impl FnOnce(&str) -> bool,
    ) -> Result<(), AppError> {
        let policy = self.policy.take();
        let proposal = self.proposal.take();
        let result = self.result.take();
        let invalid = || AppError::InvalidChain(entry.seq);
        if result.is_some() && entry.kind != Kind::McpCallV1 {
            return Err(invalid());
        }
        match entry.kind {
            Kind::CaseCreated => {
                let root = crate::engine::current_case_creation(entry)?;
                self.local_scope = CaseScope::parse(&root.scope) == Ok(CaseScope::LocalOnly);
            }
            Kind::CaseScopeChanged => {
                let change: crate::engine::ScopeChangedEvent =
                    serde_json::from_str(&entry.payload).map_err(|_| invalid())?;
                self.local_scope = CaseScope::parse(&change.new_scope) == Ok(CaseScope::LocalOnly);
            }
            Kind::PolicyActivated if entry.origin == "policy" => {
                self.policy = Some((entry.hash, entry.payload.clone()));
            }
            Kind::Proposal if entry.payload.starts_with(PREFIX) => {
                if let Some((hash, policy)) = policy
                    && entry.prev == hash
                {
                    self.proposal = Some(Proposal {
                        hash: entry.hash,
                        tip: entry.hash,
                        args: entry.payload.clone(),
                        policy,
                    });
                }
            }
            Kind::HookInvocationV1 if proposal.is_some() => {
                let mut proposal = proposal.ok_or_else(invalid)?;
                let hook = crate::hooks::HookInvocation::from_payload(&entry.payload)
                    .map_err(|_| invalid())?;
                if !matches!(entry.actor, Actor::Agent(_))
                    || hook.phase != 0
                    || hook.case_id != entry.case_id
                    || hook.tool_action != hex(&proposal.hash)
                    || entry.prev != proposal.tip
                    || hook.outcome == 2
                {
                    // A veto or unrelated hook receipt cannot connect a proposal
                    // to a dispatch. Retain the receipt in the case journal.
                    return Ok(());
                }
                proposal.tip = entry.hash;
                self.proposal = Some(proposal);
            }
            Kind::Allowed | Kind::ToolDispatch if entry.payload.starts_with(PREFIX) => {
                self.accept_dispatch(entry, proposal.ok_or_else(invalid)?, source_present)?;
            }
            Kind::ToolResult if entry.payload.ends_with(RESULT_SUFFIX) => {
                let reported_size = entry
                    .payload
                    .strip_suffix(RESULT_SUFFIX)
                    .and_then(|text| text.parse::<usize>().ok());
                if reported_size.is_none_or(|bytes| bytes > super::MAX_FRAME_BYTES) {
                    return Err(invalid());
                }
                if !self.dispatches.contains_key(&entry.prev)
                    || entry.origin != "system"
                    || entry
                        .evidence
                        .as_deref()
                        .is_none_or(|hash| !super::records::digest(hash))
                {
                    return Err(invalid());
                }
                self.result = Some(ResultLink {
                    seq: entry.seq,
                    hash: entry.hash,
                    preceding: entry.prev,
                });
            }
            Kind::McpCallV1 => self.settle(entry, result.as_ref())?,
            _ => {}
        }
        Ok(())
    }

    fn accept_dispatch(
        &mut self,
        entry: &SignedEntry,
        proposal: Proposal,
        source_present: impl FnOnce(&str) -> bool,
    ) -> Result<(), AppError> {
        let invalid = || AppError::InvalidChain(entry.seq);
        if entry.kind != Kind::Allowed
            || entry.origin != "policy"
            || entry.evidence.is_some()
            || !self.local_scope
            || entry.prev != proposal.tip
            || entry.payload != proposal.args
            || self.dispatches.len() >= MAX_DISPATCHES
        {
            return Err(invalid());
        }
        let args = entry.payload.strip_prefix(PREFIX).ok_or_else(invalid)?;
        let args = serde_json::from_str(args).map_err(|_| invalid())?;
        let request = RowCall::from_args(&args).ok_or_else(invalid)?;
        if !source_present(&request.source) {
            return Err(invalid());
        }
        if !self.accepts_admission(request.admission) {
            return Err(invalid());
        }
        self.admissions.insert(request.admission);
        self.dispatches.insert(
            entry.hash,
            Dispatch {
                seq: entry.seq,
                proposal: proposal.hash,
                request,
                policy: proposal.policy,
                settled: false,
            },
        );
        Ok(())
    }

    fn settle(&mut self, entry: &SignedEntry, result: Option<&ResultLink>) -> Result<(), AppError> {
        let invalid = || AppError::InvalidChain(entry.seq);
        let body = McpCall::from_payload(&entry.payload).map_err(|_| invalid())?;
        let mut hash = [0; 32];
        hex::decode_to_slice(&body.dispatch, &mut hash).map_err(|_| invalid())?;
        let dispatch = self.dispatches.get_mut(&hash).ok_or_else(invalid)?;
        if !matches!(entry.actor, Actor::Agent(_))
            || entry.origin != "agent"
            || entry.evidence.is_some()
            || dispatch.settled
            || body.case_id != entry.case_id
            || body.call_id != format!("mcp-{}", dispatch.seq)
            || body.admission != hex(&dispatch.request.admission)
            || body.tool != dispatch.request.name
            || body.proposal != hex(&dispatch.proposal)
        {
            return Err(invalid());
        }
        if body.outcome == McpOutcome::Complete.code() {
            let result = result.ok_or_else(invalid)?;
            if result.preceding != hash
                || entry.prev != result.hash
                || body.result != Some(hex(&result.hash))
            {
                return Err(invalid());
            }
        } else if body.result.is_some() || entry.prev != hash || result.is_some() {
            return Err(invalid());
        }
        dispatch.settled = true;
        Ok(())
    }

    pub(super) fn proposal_tip(&self, hash: [u8; 32]) -> Option<[u8; 32]> {
        self.proposal
            .as_ref()
            .filter(|proposal| proposal.hash == hash)
            .map(|proposal| proposal.tip)
    }

    fn accepts_admission(&self, admission: [u8; 32]) -> bool {
        self.admissions.len() < super::proofs::MAX_PROOFS || self.admissions.contains(&admission)
    }

    pub fn admissions(&self) -> &BTreeSet<[u8; 32]> {
        &self.admissions
    }

    pub fn verify_admissions(
        &self,
        admissions: &BTreeMap<[u8; 32], AuthenticatedMcpAdmission>,
    ) -> Result<(), AppError> {
        if let Some(result) = &self.result {
            return Err(AppError::InvalidChain(result.seq));
        }
        for dispatch in self.dispatches.values() {
            let admission = admissions
                .get(&dispatch.request.admission)
                .ok_or(AppError::InvalidChain(dispatch.seq))?;
            check_admission(admission, &dispatch.request, &dispatch.policy)
                .map_err(|_| AppError::InvalidChain(dispatch.seq))?;
        }
        Ok(())
    }

    pub(crate) fn requires_verification(entry: &SignedEntry) -> bool {
        entry.kind == Kind::McpCallV1
            || (entry.kind == Kind::ToolResult && entry.payload.ends_with(RESULT_SUFFIX))
            || matches!(entry.kind, Kind::Allowed | Kind::ToolDispatch)
                && entry.payload.starts_with(PREFIX)
    }

    pub(crate) fn verify_local(
        entries: &[SignedEntry],
        engine: &crate::Engine<'_>,
        cancel: &CancellationToken,
    ) -> Result<(), AppError> {
        if !entries.iter().any(Self::requires_verification) {
            return Ok(());
        }
        let journal = Self::from_entries(entries, cancel)?;
        let operations = engine.audit_log.global_operations()?;
        engine.verify_global_operation_entries(&operations)?;
        let analyst = engine.verifier.trusted_public_key(&Actor::Analyst)?;
        let mut admissions = BTreeMap::new();
        for operation in &operations {
            if journal.admissions.contains(&operation.hash) {
                let proof = super::McpAdmission::authenticate(
                    operation,
                    engine.verifier.as_ref(),
                    &analyst,
                )?;
                admissions.insert(operation.hash, proof);
            }
        }
        journal.verify_admissions(&admissions)
    }

    pub(super) fn from_entries(
        entries: &[SignedEntry],
        cancel: &CancellationToken,
    ) -> Result<Self, AppError> {
        let mut journal = Self::default();
        let mut sources = BTreeSet::new();
        for entry in entries {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if entry.kind == Kind::SourceManifestV2 {
                let manifest = irmind_domain::SourceManifestV2::decode(&entry.payload)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                sources.insert(manifest.source.sha256);
            }
            journal.accept(entry, |source| {
                irmind_domain::EvidenceHash::parse(source).is_ok_and(|hash| sources.contains(&hash))
            })?;
        }
        Ok(journal)
    }
}
