//! Allowed fields for operational tracing. Evidence, arguments, URLs, and errors never enter here.

use crate::Tool;
use std::time::Duration;

pub(crate) fn tool_started(tool: &Tool) {
    tracing::info!(target: "irmind::operations", tool = tool.as_str(), "tool started");
}

pub(crate) fn tool_finished(tool: &Tool, succeeded: bool, elapsed: Duration) {
    tracing::info!(
        target: "irmind::operations",
        tool = tool.as_str(),
        outcome = if succeeded { "ok" } else { "error" },
        elapsed_ms = elapsed.as_millis(),
        "tool finished"
    );
}

pub(crate) fn finish_native_index_count(
    tool: &Tool,
    rows_inspected: &mut usize,
    pending_exclusions: &mut usize,
) {
    let rows_pruned_by_index = std::mem::take(pending_exclusions);
    *rows_inspected = rows_inspected.saturating_add(rows_pruned_by_index);
    if rows_pruned_by_index != 0 {
        tracing::info!(
            target: "irmind::operations",
            tool = tool.as_str(),
            rows_pruned_by_index,
            "authenticated native key checks"
        );
    }
}

pub(crate) fn model_input_size(request: &crate::CompletionRequest) {
    if !tracing::enabled!(target: "irmind::operations", tracing::Level::DEBUG) {
        return;
    }
    let message_bytes = request
        .messages
        .iter()
        .map(|message| message.content.len())
        .sum::<usize>();
    let tool_result_bytes = request
        .messages
        .iter()
        .filter(|message| message.role == crate::MessageRole::Tool)
        .map(|message| message.content.len())
        .sum::<usize>();
    tracing::debug!(target: "irmind::operations", message_bytes, tool_result_bytes, "model input text");
}

pub(crate) fn model_finished(succeeded: bool, elapsed: Duration) {
    tracing::info!(
        target: "irmind::operations",
        operation = "model_completion",
        outcome = if succeeded { "ok" } else { "error" },
        elapsed_ms = elapsed.as_millis(),
        "model request finished"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searchable_tool_receipts_keep_only_the_total_native_index_count() -> serde_json::Result<()> {
        let mut evtx = crate::EvtxQueryAnswer {
            rows_inspected: 3,
            rows_pruned_by_index: 5,
            ..Default::default()
        };
        let mut events = crate::event_query::EventQueryAnswer {
            rows_inspected: 3,
            rows_pruned_by_index: 5,
            ..Default::default()
        };
        finish_native_index_count(
            &Tool::EvtxQuery,
            &mut evtx.rows_inspected,
            &mut evtx.rows_pruned_by_index,
        );
        finish_native_index_count(
            &Tool::EventQuery,
            &mut events.rows_inspected,
            &mut events.rows_pruned_by_index,
        );
        for result in [serde_json::to_value(evtx)?, serde_json::to_value(events)?] {
            assert_eq!(result["rows_inspected"], 8);
            assert!(result.get("rows_pruned_by_index").is_none());
        }
        Ok(())
    }
}
