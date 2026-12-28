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

pub(crate) fn native_index_exclusions(tool: &Tool, rows_pruned_by_index: usize) {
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
