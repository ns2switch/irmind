use crate::{AppError, CaseId};

pub struct Screened {
    pub text: String,
    pub detections: Vec<String>,
}

/// Schema obtained from the authenticated source inventory, never from row text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GuardRecordSchema {
    Generic,
    Evtx,
    EvtxSourceProjection,
    CloudTrail,
}

pub trait ContentGuard: Send + Sync {
    fn fingerprint(&self) -> String;
    /// Identify an exact evidence screening policy for authenticated pruning.
    /// A guard that cannot identify its configuration must leave pruning disabled.
    fn native_index_identity(&self) -> Option<String> {
        None
    }

    /// Screen a single native key under the exact evidence schema and field path.
    /// This does not authorise presentation of its containing record.
    fn native_index_key_visible(
        &self,
        schema: GuardRecordSchema,
        path: &str,
        key: &str,
        number: bool,
    ) -> bool {
        crate::mapped_ingest::native_guard::screen_key(self, schema, path, key, number)
    }

    fn self_test(&self) -> Result<(), AppError>;
    fn screen(&self, input: &str) -> Result<Screened, AppError>;

    fn provision_new_case(&self, _case: &CaseId) -> Result<(), AppError> {
        Ok(())
    }

    /// Protect identifiers before signing an investigation prompt for a case
    /// with authenticated `CloudTrail` sources.
    fn protect_cloudtrail_prompt<'a>(&self, input: &'a str) -> std::borrow::Cow<'a, str> {
        std::borrow::Cow::Borrowed(input)
    }

    /// Scope a presentation to an authenticated case after admission.
    fn case_evidence_guard(&self, _case: &CaseId) -> Option<Box<dyn ContentGuard + '_>> {
        None
    }

    /// Screen a complete response before the analyst sees it.
    fn screen_model_response(&self, input: &str) -> Result<Screened, AppError> {
        self.screen(input)
    }

    /// Call only for the complete structured text of a verified evidence row.
    fn screen_structured_record(&self, input: &str) -> Result<Screened, AppError> {
        self.screen(input)
    }

    fn screen_evidence_record(
        &self,
        input: &str,
        _schema: GuardRecordSchema,
    ) -> Result<Screened, AppError> {
        self.screen_structured_record(input)
    }
}

pub fn startup_check(guard: &dyn ContentGuard) -> Result<(), AppError> {
    guard.self_test()
}
