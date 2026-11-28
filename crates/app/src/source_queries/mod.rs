//! Bounded, principal-only source-query admission. Providers never grant authority.
mod acquisition;
mod admission;
mod budget;
pub use budget::SourceQueryBudgetStatus;
mod broker;
mod canonical;
mod capture;
mod capture_rows;
mod compile;
mod completion;
mod export;
mod journal;
mod page;
mod plan_execution;
mod planning;
mod ports;
mod receipts;
mod recovery;
mod reservation;
#[cfg(test)]
mod tests;
mod types;
pub use acquisition::AcquiredSourceQuery;
pub use admission::{SignedSourceQueryAdmission, SourceQueryAuthority};
pub use broker::{SourceQueryBroker, SourceQueryHold, SourceQueryResources};
pub use canonical::{canonical_query_json, query_content_id};
pub use capture::{
    CaptureColumn, CaptureError, CapturePageCompleteness, CapturePageMetadata, QueryCapturePage,
    QueryCaptureSummary, QueryCaptureWriter, read_query_capture_pages, verify_query_capture,
};
pub use capture_rows::{QueryCaptureRows, decode_query_capture, read_query_json_page};
pub use compile::*;
pub use completion::{
    SignedSourceQuerySettlement, SourceQueryExecutionV1, SourceQueryLimitNotice,
    SourceQueryResultV1, SourceQuerySettlementV1,
};
pub use export::{
    read_query_capture_section, verify_query_capture_section, write_query_capture_section,
    write_stored_query_capture_section,
};
pub use journal::SourceQueryJournal;
pub use page::{InspectedQueryPage, QueryPageInput, QueryPageSchema, SourceQueryPageDecoder};
pub use planning::PreparedSourceQuery;
pub use ports::*;
pub(crate) use receipts::BudgetReplay;
pub use receipts::{
    SourceQueryApprovalV1, SourceQueryBudgetV1, SourceQueryPlanV1, SourceQueryReservationV1,
};
pub use recovery::SourceQueryRecoveryV1;
pub use reservation::SourceQueryDispatch;
pub use types::*;

pub const QUERY_MAX_RECORD_BYTES: usize = 128 * 1024;
pub const QUERY_MAX_ROWS: u64 = 100_000;
pub const QUERY_MAX_BYTES: u64 = 100_000_000;
pub const QUERY_CASE_MAX_ROWS: u64 = 1_000_000;
pub const QUERY_CASE_MAX_BYTES: u64 = 1_000_000_000;
pub const QUERY_DEFAULT_INTERVAL_SECONDS: u64 = 31 * 86_400;
pub const QUERY_MAX_INTERVAL_SECONDS: u64 = 366 * 86_400;
const QUERY_BILLING_MEGABYTE: u64 = 1 << 20;
const QUERY_MIN_BILLED_BYTES: u64 = 10 * QUERY_BILLING_MEGABYTE;

fn rounded_scan_billed_bytes(bytes: u64) -> Option<u64> {
    bytes
        .div_ceil(QUERY_BILLING_MEGABYTE)
        .checked_mul(QUERY_BILLING_MEGABYTE)
        .map(|rounded| rounded.max(QUERY_MIN_BILLED_BYTES))
}

pub const QUERY_MAX_PAGES: u64 = 4096;
pub const QUERY_CAPTURE_MAGIC: &[u8] = b"IRMIND-QUERY-CAPTURE-V1\0";

#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SourceQueryError {
    #[error("invalid or noncanonical source-query data")]
    Invalid,
    #[error("source-query limit exceeded")]
    Limit,
    #[error("delegated source query requires its owning active task and signed assignment")]
    Subagent,
    #[error(
        "source-query allocation is disabled; ask the analyst to configure /budget within the organization ceiling"
    )]
    Disabled,
    #[error("source query exceeds case or organization scope")]
    Scope,
    #[error("source-query scan or retention budget exhausted; use /budget")]
    Budget,
    #[error("source-query approval does not match the exact plan")]
    Approval,
    #[error("source-query execution outcome remains unresolved; reconcile it before retrying")]
    Unresolved,
    #[error("source-query reservation has already been settled")]
    AlreadySettled,
    #[error("source-query field or operator has no exact translation")]
    Unsupported,
    #[error("source-query page changed the columns or types fixed by its first page")]
    PageSchemaChanged,
    #[error("source-query module is unavailable")]
    Unavailable,
    #[error("source-query frequency or concurrency quota reached for this provider resource")]
    DispatchQuota,
}

/// Collect notices only after authenticating the case chain and query journal.
pub(crate) fn result_limit_notices(
    entries: &[crate::SignedEntry],
) -> Result<Vec<SourceQueryLimitNotice>, SourceQueryError> {
    entries
        .iter()
        .filter(|entry| entry.kind == crate::AuditEventKind::SourceQueryResultV1)
        .map(|entry| SourceQueryResultV1::decode(entry.payload.as_bytes()))
        .filter_map(|result| result.map(|item| item.limit_notice()).transpose())
        .collect()
}
