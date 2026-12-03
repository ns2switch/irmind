use super::{HookAdmission, HookError, HookRetirement};
use crate::{
    Actor, AppError, CancellationToken, Engine, SignedOperation, Signer, async_trait, hex,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HookFailure {
    TimedOut,
    Unavailable,
    InvalidResponse,
    Cancelled,
}

/// The launcher receives only an authenticated admission and the engine's
/// bounded canonical request. There is no model-facing launch operation.
#[async_trait]
pub trait ConstrainedLocalRunner: Send + Sync {
    fn profile_digest(&self) -> Option<&str> {
        None
    }

    fn verify_profile(&self, _program: &HookAdmission) -> Result<(), HookFailure> {
        Err(HookFailure::Unavailable)
    }

    async fn run(
        &self,
        _program: &HookAdmission,
        _input: &[u8],
        _cancel: &CancellationToken,
    ) -> Result<Vec<u8>, HookFailure> {
        Err(HookFailure::Unavailable)
    }
}

pub trait HookAdmissionStore: Send + Sync {
    fn active_admission(&self, _hash: [u8; 32]) -> Result<HookAdmission, AppError> {
        Err(HookError::Unavailable.into())
    }
}

pub const MAX_STATUS_EVALUATIONS_PER_CASE: usize = 256;
pub const AFTER_HOOK_RECEIPT_WARNING: &str = "An after-hook may have run without a signed receipt. IRMind withheld its output. This warning is local to this session.";

#[derive(Default)]
struct ReceiptWarnings {
    sequence: u64,
    cases: VecDeque<(crate::CaseId, u64)>,
}

impl ReceiptWarnings {
    fn record(&mut self, case: &crate::CaseId) {
        const MAX_CASES: usize = 64;
        self.sequence = self.sequence.saturating_add(1);
        self.cases.retain(|(id, _)| id != case);
        if self.cases.len() == MAX_CASES {
            self.cases.pop_front();
        }
        self.cases.push_back((case.clone(), self.sequence));
    }
}

impl HookRuntime {
    pub(super) fn record_receipt_warning(&self, case: &crate::CaseId) {
        self.receipt_warnings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(case);
    }
}

pub struct HookRuntime {
    pub(crate) launcher: Arc<dyn ConstrainedLocalRunner>,
    pub(crate) agent: Arc<dyn Signer>,
    pub(crate) slots: tokio::sync::Semaphore,
    pub(crate) status: std::sync::Mutex<Option<(crate::CaseId, String)>>,
    pub(crate) status_limit: usize,
    receipt_warnings: std::sync::Mutex<ReceiptWarnings>,
}

impl HookRuntime {
    pub fn new(
        launcher: Arc<dyn ConstrainedLocalRunner>,
        agent: Arc<dyn Signer>,
    ) -> Result<Self, HookError> {
        if !matches!(agent.actor(), Actor::Agent(_)) {
            return Err(HookError::Record);
        }
        Ok(Self {
            launcher,
            agent,
            slots: tokio::sync::Semaphore::new(4),
            status: std::sync::Mutex::new(None),
            status_limit: MAX_STATUS_EVALUATIONS_PER_CASE,
            receipt_warnings: std::sync::Mutex::default(),
        })
    }

    pub fn with_status_limit(mut self, ceiling: usize) -> Result<Self, HookError> {
        if ceiling > MAX_STATUS_EVALUATIONS_PER_CASE {
            return Err(HookError::Record);
        }
        self.status_limit = ceiling;
        Ok(self)
    }
}

impl HookAdmissionStore for Engine<'_> {
    fn active_admission(&self, hash: [u8; 32]) -> Result<HookAdmission, AppError> {
        self.active_hooks()?
            .remove(&hash)
            .ok_or_else(|| HookError::Unavailable.into())
    }
}

impl Engine<'_> {
    pub fn with_hook_runtime(mut self, runtime: HookRuntime) -> Result<Self, AppError> {
        if self.verifier.trusted_public_key(&runtime.agent.actor())? != runtime.agent.public_key() {
            return Err(HookError::Record.into());
        }
        self.hook_runtime = Some(Arc::new(runtime));
        Ok(self)
    }

    pub fn check_hook_admission_available(&self) -> Result<(), HookError> {
        if self.hook_runtime.is_some() {
            return Ok(());
        }
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        return Err(HookError::Unavailable);
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        return Err(HookError::UnsupportedPlatform);
    }

    /// In-memory analyst notice. The serial changes on each failed receipt.
    pub fn hook_receipt_warning(&self, case: &crate::CaseId) -> Option<u64> {
        self.hook_runtime
            .as_ref()?
            .receipt_warnings
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .cases
            .iter()
            .find(|(id, _)| id == case)
            .map(|(_, serial)| *serial)
    }

    pub fn admit_hook(&self, admission: &HookAdmission) -> Result<SignedOperation, AppError> {
        self.require_attended_analyst("admit local hook")?;
        self.check_hook_admission_available()?;
        let runtime = self.hook_runtime.as_ref().ok_or(HookError::Unavailable)?;
        let payload = admission.payload()?;
        if admission.policy != self.hook_policy_digest()
            || admission.configuration != HookAdmission::configuration_digest(admission.mode)?
            || admission
                .tools
                .iter()
                .any(|name| !crate::Tool::parse(name).is_ok_and(|tool| tool.as_str() == name))
        {
            return Err(HookError::Record.into());
        }
        runtime
            .launcher
            .verify_profile(admission)
            .map_err(|_| HookError::Unavailable)?;
        let lock = self.audit_log.lock_global_operations()?;
        if self
            .active_hooks_unlocked()?
            .values()
            .any(|active| active.id == admission.id || (active.mode == 3 && admission.mode == 3))
        {
            return Err(HookError::Record.into());
        }
        let signed = self.sign_global_operation_unlocked(payload)?;
        self.audit_log.append_global_operation(&signed)?;
        drop(lock);
        Ok(signed)
    }

    pub fn retire_hook(&self, hash: [u8; 32], reason: String) -> Result<(), AppError> {
        self.require_attended_analyst("retire local hook")?;
        let _lock = self.audit_log.lock_global_operations()?;
        if !self.active_hooks_unlocked()?.contains_key(&hash) {
            return Err(HookError::Unavailable.into());
        }
        self.append_global_operation_unlocked(
            HookRetirement {
                version: 1,
                admission: hex(&hash),
                reason,
            }
            .payload()?,
        )
    }

    pub fn active_hooks(&self) -> Result<BTreeMap<[u8; 32], HookAdmission>, AppError> {
        let _lock = self.audit_log.lock_global_operations()?;
        self.active_hooks_unlocked()
    }

    pub fn hook_runtime_digest(&self) -> Option<&str> {
        self.hook_runtime.as_ref()?.launcher.profile_digest()
    }

    pub fn hook_policy_digest(&self) -> String {
        if super::records::digest(&self.policy_fingerprint) {
            return self.policy_fingerprint.clone();
        }
        hex(&crate::sha256(self.policy_fingerprint.as_bytes()))
    }

    pub(crate) fn active_hooks_unlocked(
        &self,
    ) -> Result<BTreeMap<[u8; 32], HookAdmission>, AppError> {
        let operations = self.audit_log.global_operations()?;
        self.verify_global_operation_entries(&operations)?;
        let mut active = BTreeMap::new();
        if !operations
            .iter()
            .any(|operation| operation.operation.starts_with("irmind-hook-"))
        {
            return Ok(active);
        }
        let key = self.verifier.trusted_public_key(&Actor::Analyst)?;
        let verifier = self.verifier.as_ref();
        for operation in operations {
            if operation.operation.starts_with("irmind-hook-admission-v1:") {
                let body = HookAdmission::authenticate(&operation, verifier, &key)?;
                if active.insert(operation.hash, body).is_some() {
                    return Err(HookError::Record.into());
                }
            } else if operation
                .operation
                .starts_with("irmind-hook-retirement-v1:")
            {
                let retirement = HookRetirement::authenticate(&operation, verifier, &key)?;
                let hash: [u8; 32] = hex::decode(retirement.admission)
                    .ok()
                    .and_then(|bytes| bytes.try_into().ok())
                    .ok_or(HookError::Record)?;
                if active.remove(&hash).is_none() {
                    return Err(HookError::Record.into());
                }
            }
        }
        Ok(active)
    }
}
