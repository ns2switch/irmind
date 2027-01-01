use std::collections::VecDeque;

use crate::{ModelToolCall, TurnToolOutcome, dispatch::ToolFeedback};
use serde_json::{Map, Value};

use super::{SUMMARY_TEXT_BYTES, citations};

#[derive(Default)]
pub(in crate::engine::investigation) struct ToolWork {
    entries: VecDeque<String>,
    bytes: usize,
    omitted: usize,
}

const ENTRY_BYTES: usize = 1_200;
const HEADING: &str = "Local record of completed tool work (no model conclusion).\n";
const RECOVERY: &str = "Review the signed tool results for earlier or omitted details.";

impl ToolWork {
    pub(in crate::engine::investigation) fn record(
        &mut self,
        call: &ModelToolCall,
        feedback: &ToolFeedback,
    ) {
        if !matches!(feedback.outcome, TurnToolOutcome::Completed(_)) {
            return;
        }
        let mut entry = compact_result(call, &feedback.text);
        entry.push('\n');
        while self.bytes + entry.len() > SUMMARY_TEXT_BYTES - HEADING.len() - RECOVERY.len() - 64 {
            let Some(removed) = self.entries.pop_front() else {
                return;
            };
            self.bytes -= removed.len();
            self.omitted += 1;
        }
        self.bytes += entry.len();
        self.entries.push_back(entry);
    }

    pub(super) fn summary(&self) -> String {
        let mut summary = HEADING.to_owned();
        for entry in &self.entries {
            summary.push_str(entry);
        }
        if self.omitted > 0 {
            use std::fmt::Write as _;
            let _ = write!(
                summary,
                "{} earlier tool result(s) omitted. {RECOVERY}",
                self.omitted
            );
        }
        summary
    }
}

fn compact_result(call: &ModelToolCall, result: &str) -> String {
    let mut entry = Map::new();
    entry.insert(
        "tool".into(),
        Value::String(call.proposal().tool.as_str().into()),
    );
    if call.arguments_json().len() <= ENTRY_BYTES / 2 {
        entry.insert("filters".into(), serde_json::json!(&call.proposal().args));
    } else {
        entry.insert(
            "filters".into(),
            Value::String("See signed query arguments".into()),
        );
    }
    let body = result.split_once('\n').map_or(result, |(_, body)| body);
    if let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(body) {
        for key in [
            "coverage",
            "acquired_coverage",
            "status",
            "count",
            "count_bounds",
            "matches_in_acquired_sources",
            "group_count_in_acquired_sources",
            "total",
            "observed",
            "interval",
        ] {
            if let Some(value) = fields.get(key)
                && value.to_string().len() <= ENTRY_BYTES / 4
            {
                entry.insert(key.into(), value.clone());
            }
        }
    } else if let Some(header) = result.lines().next()
        && (header.starts_with("Event query [") || header.starts_with("EVTX query ["))
        && !header.contains("<UNTRUSTED_")
        && header.len() <= ENTRY_BYTES / 4
    {
        entry.insert("result_header".into(), Value::String(header.into()));
    }
    let mut entry = Value::Object(entry);
    let mut line = entry.to_string();
    if line.len() > ENTRY_BYTES {
        return format!("{} completed. {RECOVERY}", call.proposal().tool.as_str());
    }
    let mut references = Vec::new();
    for citation in citations::in_order(result) {
        references.push(citation);
        entry["citations"] = serde_json::json!(references);
        let with_reference = entry.to_string();
        if with_reference.len() > ENTRY_BYTES {
            break;
        }
        line = with_reference;
    }
    line
}
