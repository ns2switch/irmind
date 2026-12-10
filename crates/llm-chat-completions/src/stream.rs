use irmind_app::{
    AdapterModelError, AppError, FixedAppError, ModelResponse, ModelToolCall, ModelUsage,
};
use irmind_domain::{ProposedCall, Tool};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read};

mod cache;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod terminal_frames;
pub(super) use cache::UsageProfile;
use cache::UsageSnapshots;

const MAX_STREAM_BYTES: usize = 2_000_000;

#[derive(Default)]
pub(super) struct TextPreview {
    pending: Vec<u8>,
    finished: bool,
}

impl TextPreview {
    pub(super) fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>, AppError> {
        self.pending.extend_from_slice(chunk);
        if self.pending.len() > MAX_STREAM_BYTES {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                irmind_app::AdapterModelError::ProviderStreamExceeds2MB,
            )));
        }
        let mut text = Vec::new();
        while let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
            let line = self.pending.drain(..=end).collect::<Vec<_>>();
            let line = std::str::from_utf8(&line).map_err(|_| {
                AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                    irmind_app::AdapterModelError::UnexpectedProviderStreamField,
                ))
            })?;
            let Some(data) = line.trim_end_matches(['\r', '\n']).strip_prefix("data:") else {
                continue;
            };
            let data = data.trim_start();
            if data == "[DONE]" {
                self.finished = true;
            }
            if self.finished {
                continue;
            }
            let value: Value = serde_json::from_str(data).map_err(|_| {
                AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                    irmind_app::AdapterModelError::UnexpectedProviderStreamField,
                ))
            })?;
            let choice = &value["choices"][0];
            let reason = choice["finish_reason"].as_str();
            if let Some(part) = choice["delta"]["content"].as_str()
                && !part.is_empty()
                && reason != Some("content_filter")
            {
                text.push(part.to_owned());
            }
            self.finished = reason.is_some();
        }
        Ok(text)
    }
}

#[derive(Default)]
struct ToolDelta {
    id: Option<String>,
    name: String,
    arguments: String,
}

#[derive(Default)]
struct StreamState {
    raw: String,
    text: String,
    tools: BTreeMap<u64, ToolDelta>,
    invalid_tool_index: bool,
    usage: UsageSnapshots,
    terminal_usage: bool,
    finish_reason: Option<FinishReason>,
    done: bool,
    bytes_read: usize,
}

#[cfg(test)]
pub(super) fn parse(reader: impl Read) -> Result<(ModelResponse, Option<ModelUsage>), AppError> {
    parse_profile(reader, UsageProfile::Compatible)
}
pub(super) fn parse_profile(
    reader: impl Read,
    profile: UsageProfile,
) -> Result<(ModelResponse, Option<ModelUsage>), AppError> {
    let mut reader = BufReader::new(reader.take((MAX_STREAM_BYTES + 1) as u64));
    let mut line = String::new();
    let mut state = StreamState {
        usage: UsageSnapshots::new(profile),
        ..StreamState::default()
    };
    loop {
        line.clear();
        let count = reader
            .read_line(&mut line)
            .map_err(|error| AppError::Model(format!("provider stream read: {error}")))?;
        if count == 0 {
            break;
        }
        state.bytes_read += count;
        if state.bytes_read > MAX_STREAM_BYTES {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                irmind_app::AdapterModelError::ProviderStreamExceeds2MB,
            )));
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        let data = line
            .strip_prefix("data:")
            .ok_or({
                AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                    irmind_app::AdapterModelError::UnexpectedProviderStreamField,
                ))
            })?
            .trim_start();
        if data == "[DONE]" {
            state.done = true;
            break;
        }
        let mut chunk: Value = serde_json::from_str(data)
            .map_err(|error| AppError::Model(format!("invalid provider chunk: {error}")))?;
        state.apply_chunk(&chunk)?;
        let removed_reasoning = chunk
            .pointer_mut("/choices/0/delta")
            .and_then(Value::as_object_mut)
            .and_then(|delta| delta.remove("reasoning_content"))
            .is_some();
        if removed_reasoning {
            chunk.sort_all_objects();
            state.raw.push_str(&chunk.to_string());
        } else {
            state.raw.push_str(data);
        }
        state.raw.push('\n');
    }
    state.finish()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FinishReason {
    Stop,
    ToolCalls,
    Length,
}

impl FinishReason {
    fn parse(reason: &str) -> Result<Self, AppError> {
        match reason {
            "stop" => Ok(Self::Stop),
            "tool_calls" => Ok(Self::ToolCalls),
            "length" => Ok(Self::Length),
            "content_filter" => Err(model_error(AdapterModelError::ProviderContentFiltered)),
            _ => Err(model_error(AdapterModelError::ProviderStoppedUnexpectedly)),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::ToolCalls => "tool_calls",
            Self::Length => "length",
        }
    }
}

fn model_error(error: AdapterModelError) -> AppError {
    AppError::Fixed(FixedAppError::AdapterModel(error))
}

impl StreamState {
    fn apply_chunk(&mut self, chunk: &Value) -> Result<(), AppError> {
        self.usage.push(chunk);
        let choices = chunk.get("choices").and_then(Value::as_array).ok_or({
            AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                irmind_app::AdapterModelError::MissingProviderChoices,
            ))
        })?;
        if choices.len() > 1 {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                irmind_app::AdapterModelError::MultipleProviderChoices,
            )));
        }
        if let Some(choice) = choices.first() {
            self.apply_choice(choice)?;
        }
        self.terminal_usage |= self.finish_reason.is_some()
            && chunk.get("usage").is_some_and(|usage| !usage.is_null());
        Ok(())
    }

    fn apply_choice(&mut self, choice: &Value) -> Result<(), AppError> {
        if choice.get("index").and_then(Value::as_u64) != Some(0) {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                irmind_app::AdapterModelError::UnexpectedProviderChoiceIndex,
            )));
        }
        if let Some(previous) = self.finish_reason {
            let same_finish = choice.get("finish_reason").is_none_or(|reason| {
                reason.is_null() || reason.as_str() == Some(previous.as_str())
            });
            let empty_delta = choice.get("delta").is_none_or(|delta| {
                delta.is_null()
                    || delta.as_object().is_some_and(|fields| {
                        fields.iter().all(|(field, value)| {
                            value.is_null()
                                || (field == "role" && value.as_str() == Some("assistant"))
                                || (field == "reasoning_content" && value.is_string())
                                || (field != "tool_calls" && value.as_str() == Some(""))
                        })
                    })
            });
            let empty_legacy_payload = choice
                .get("text")
                .is_none_or(|text| text.is_null() || text.as_str() == Some(""))
                && ["message", "function_call", "tool_calls"]
                    .into_iter()
                    .all(|field| choice.get(field).is_none_or(Value::is_null));
            if !same_finish || !empty_delta || !empty_legacy_payload {
                return Err(model_error(AdapterModelError::ProviderOutputAfterFinish));
            }
            return Ok(());
        }
        let finish_reason = choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .map(FinishReason::parse)
            .transpose()?;
        let delta = choice.get("delta").and_then(Value::as_object).ok_or({
            AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                irmind_app::AdapterModelError::MissingProviderDelta,
            ))
        })?;
        if let Some(part) = delta.get("content").and_then(Value::as_str) {
            self.text.push_str(part);
        }
        if !self.invalid_tool_index
            && let Some(calls) = delta.get("tool_calls").and_then(Value::as_array)
        {
            for call in calls {
                match self.apply_tool_delta(call) {
                    Err(AppError::Fixed(FixedAppError::AdapterModel(
                        AdapterModelError::InvalidProviderToolIndex,
                    ))) => {
                        // Discard the whole response. A valid terminal usage
                        // record can still settle the already sent request.
                        self.invalid_tool_index = true;
                        self.tools.clear();
                        break;
                    }
                    other => other?,
                }
            }
        }
        self.finish_reason = finish_reason;
        Ok(())
    }

    fn apply_tool_delta(&mut self, call: &Value) -> Result<(), AppError> {
        let invalid = || model_error(AdapterModelError::InvalidProviderToolIndex);
        let index = call
            .get("index")
            .and_then(Value::as_u64)
            .ok_or_else(invalid)?;
        // An index identifies a stream slot. Limit live slots, not the
        // numeric distance between valid slot labels.
        if !self.tools.contains_key(&index) && self.tools.len() >= 16 {
            return Err(invalid());
        }
        let id = call.get("id").and_then(Value::as_str);
        if id.is_some_and(|id| {
            self.tools
                .iter()
                .any(|(&other, tool)| other != index && tool.id.as_deref() == Some(id))
        }) {
            return Err(invalid());
        }
        let collected = self.tools.entry(index).or_default();
        if let Some(id) = id {
            if collected.id.as_deref().is_some_and(|prior| prior != id) {
                return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                    irmind_app::AdapterModelError::ProviderToolIDChanged,
                )));
            }
            collected.id = Some(id.to_owned());
        }
        if call
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind != "function")
        {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                irmind_app::AdapterModelError::UnsupportedProviderToolType,
            )));
        }
        if let Some(function) = call.get("function") {
            if let Some(name) = function.get("name").and_then(Value::as_str) {
                collected.name.push_str(name);
            }
            if let Some(arguments) = function.get("arguments").and_then(Value::as_str) {
                collected.arguments.push_str(arguments);
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<(ModelResponse, Option<ModelUsage>), AppError> {
        if !self.done || self.finish_reason.is_none() {
            return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                irmind_app::AdapterModelError::ProviderStreamIncomplete,
            )));
        }
        let truncated = self.finish_reason == Some(FinishReason::Length);
        let usage = self.usage.finish();
        let terminal_usage = usage.filter(|_| self.terminal_usage);
        if self.invalid_tool_index {
            return Err(rejected(
                AdapterModelError::InvalidProviderToolIndex,
                terminal_usage,
            ));
        }
        let mut calls = Vec::with_capacity(self.tools.len());
        for tool in self.tools.into_values() {
            if truncated {
                break;
            }
            let id = tool
                .id
                .ok_or(AppError::Fixed(irmind_app::FixedAppError::AdapterModel(
                    irmind_app::AdapterModelError::IncompleteProviderToolCall,
                )))?;
            let proposal = parse_tool(&tool.name, &tool.arguments).map_err(|error| {
                if matches!(
                    error,
                    AppError::Fixed(FixedAppError::AdapterModel(
                        AdapterModelError::UnknownProviderTool
                    ))
                ) {
                    rejected(AdapterModelError::UnknownProviderTool, terminal_usage)
                } else {
                    error
                }
            })?;
            calls.push(ModelToolCall::new(id, proposal, tool.arguments)?);
        }
        Ok((
            ModelResponse {
                text: self.text,
                calls,
                raw: self.raw,
                truncated,
            },
            usage,
        ))
    }
}

fn rejected(reason: AdapterModelError, usage: Option<ModelUsage>) -> AppError {
    match usage {
        Some(usage) => AppError::ProviderRejectedWithUsage { reason, usage },
        None => model_error(reason),
    }
}

fn parse_tool(name: &str, arguments: &str) -> Result<ProposedCall, AppError> {
    let tool =
        Tool::parse(name).map_err(|_| model_error(AdapterModelError::UnknownProviderTool))?;
    let value: Value = serde_json::from_str(arguments)
        .map_err(|error| AppError::Model(format!("invalid provider tool arguments: {error}")))?;
    let object = value.as_object().ok_or({
        AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
            irmind_app::AdapterPolicyError::ToolArgumentsMustBeAnObject,
        ))
    })?;
    let mut args = BTreeMap::new();
    for (key, value) in object {
        let value = match value {
            Value::String(value) => value.clone(),
            Value::Number(value) => value.to_string(),
            _ => {
                return Err(AppError::Fixed(irmind_app::FixedAppError::AdapterPolicy(
                    irmind_app::AdapterPolicyError::ToolArgumentMustBeStringOrNumber,
                )));
            }
        };
        args.insert(key.clone(), value);
    }
    Ok(ProposedCall { tool, args })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn unknown_tool_rejects_all_calls_and_only_settles_terminal_usage() {
        let body = concat!(
            "data: {\"id\":\"req\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[",
            "{\"index\":0,\"id\":\"known\",\"function\":{\"name\":\"graph_summary\",\"arguments\":\"{}\"}},",
            "{\"index\":1,\"id\":\"unknown\",\"function\":{\"name\":\"unsupported_synthetic_tool\",\"arguments\":\"{}\"}}",
            "]},\"finish_reason\":\"tool_calls\"}]}\n\n"
        );
        let usage = concat!(
            "data: {\"id\":\"req\",\"choices\":[],",
            "\"usage\":{\"prompt_tokens\":40,\"completion_tokens\":12}}\n\n"
        );
        let terminal = format!("{body}{usage}data: [DONE]\n\n");
        assert!(matches!(
            parse_profile(terminal.as_bytes(), UsageProfile::DeepSeek),
            Err(AppError::ProviderRejectedWithUsage {
                reason: AdapterModelError::UnknownProviderTool,
                usage: ModelUsage {
                    input_tokens: 40,
                    output_tokens: 12,
                    ..
                },
            })
        ));
        let interim_only = format!("{usage}{body}data: [DONE]\n\n");
        assert!(matches!(
            parse_profile(interim_only.as_bytes(), UsageProfile::DeepSeek),
            Err(AppError::Fixed(FixedAppError::AdapterModel(
                AdapterModelError::UnknownProviderTool
            )))
        ));
    }

    #[test]
    fn invalid_tool_index_discards_the_response_and_requires_terminal_usage() {
        let terminal = concat!(
            "data: {\"id\":\"req\",\"choices\":[],",
            "\"usage\":{\"prompt_tokens\":40,\"completion_tokens\":12}}\n\n"
        );
        for index in ["\"index\":-1,", "\"index\":null,", "\"index\":1.0,", ""] {
            let body = format!(
                "data: {{\"id\":\"req\",\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[\
                {{\"index\":0,\"id\":\"synthetic\",\"function\":{{\"name\":\"graph_summary\",\"arguments\":\"{{}}\"}}}},\
                {{{index}\"id\":\"invalid\",\"function\":{{\"name\":\"graph_summary\",\"arguments\":\"{{}}\"}}}}\
                ]}},\"finish_reason\":\"tool_calls\"}}]}}\n\n"
            );
            let complete = format!("{body}{terminal}data: [DONE]\n\n");
            let rejected = parse_profile(complete.as_bytes(), UsageProfile::DeepSeek).unwrap_err();
            assert!(matches!(
                rejected,
                AppError::ProviderRejectedWithUsage {
                    reason: AdapterModelError::InvalidProviderToolIndex,
                    usage: ModelUsage {
                        input_tokens: 40,
                        output_tokens: 12,
                        ..
                    },
                }
            ));

            let interim_only = format!("{terminal}{body}data: [DONE]\n\n");
            assert!(matches!(
                parse_profile(interim_only.as_bytes(), UsageProfile::DeepSeek).unwrap_err(),
                AppError::Fixed(FixedAppError::AdapterModel(
                    AdapterModelError::InvalidProviderToolIndex
                ))
            ));
            let regressed_usage = format!(
                "{terminal}{body}{}data: [DONE]\n\n",
                terminal.replace("\"completion_tokens\":12", "\"completion_tokens\":11")
            );
            assert!(matches!(
                parse_profile(regressed_usage.as_bytes(), UsageProfile::DeepSeek).unwrap_err(),
                AppError::Fixed(FixedAppError::AdapterModel(
                    AdapterModelError::InvalidProviderToolIndex
                ))
            ));
            let incomplete = format!("{body}{terminal}");
            assert!(matches!(
                parse_profile(incomplete.as_bytes(), UsageProfile::DeepSeek).unwrap_err(),
                AppError::Fixed(FixedAppError::AdapterModel(
                    AdapterModelError::ProviderStreamIncomplete
                ))
            ));
        }
    }

    #[test]
    fn parallel_tool_deltas_can_arrive_out_of_order_with_sparse_indices() {
        let chunks = [
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":21,"id":"later","type":"function","function":{"name":"graph_summary","arguments":"{"}},{"index":7,"id":"first","type":"function","function":{"name":"graph_summary","arguments":"{"}}]}}]}"#,
            r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":7,"function":{"arguments":"}"}},{"index":21,"id":"later","function":{"arguments":"}"}}]},"finish_reason":"tool_calls"}]}"#,
            r#"{"choices":[],"usage":{"prompt_tokens":40,"completion_tokens":12}}"#,
        ];
        let stream = chunks.map(|chunk| format!("data: {chunk}\n\n")).join("") + "data: [DONE]\n\n";
        let (reply, usage) = parse_profile(stream.as_bytes(), UsageProfile::DeepSeek).unwrap();
        assert_eq!(
            reply
                .calls
                .iter()
                .map(irmind_app::ModelToolCall::id)
                .collect::<Vec<_>>(),
            ["first", "later"]
        );
        assert!(reply.raw.contains("\"index\":21"));
        assert_eq!(usage.unwrap().input_tokens, 40);
    }

    #[test]
    fn tool_slot_count_and_ambiguous_ids_remain_invalid_with_terminal_usage() {
        for calls in [
            (0..17)
                .map(|i| {
                    serde_json::json!({"index": i*3, "id": format!("c{i}"),
                "function": {"name": "graph_summary", "arguments": "{}"}})
                })
                .collect::<Vec<_>>(),
            [0, 7]
                .into_iter()
                .map(|i| {
                    serde_json::json!({"index": i, "id": "same",
                "function": {"name": "graph_summary", "arguments": "{}"}})
                })
                .collect(),
        ] {
            let frame = serde_json::json!({"choices":[{"index":0, "delta":{"tool_calls": calls},
                "finish_reason":"tool_calls"}]});
            let sse = format!(
                "data: {frame}\n\ndata: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":40,\"completion_tokens\":12}}}}\n\ndata: [DONE]\n\n"
            );
            assert!(matches!(
                parse_profile(sse.as_bytes(), UsageProfile::DeepSeek),
                Err(AppError::ProviderRejectedWithUsage {
                    reason: AdapterModelError::InvalidProviderToolIndex,
                    usage: ModelUsage {
                        input_tokens: 40,
                        output_tokens: 12,
                        ..
                    },
                })
            ));
        }
    }

    #[test]
    fn provider_number_normalization_preserves_raw_record_policy_rejections() {
        use irmind_domain::{Case, CaseId, Decision, ExecutionMode, Severity, evaluate};

        let case = Case {
            id: CaseId::parse("00000000-0000-0000-0000-000000000001").unwrap(),
            title: "Synthetic raw record case".into(),
            severity: Severity::Medium,
            scope: "local".into(),
            sealed: false,
        };
        let hash = "a".repeat(64);
        for (index, accepted) in [
            ("100000", true),
            ("-0", false),
            ("-1", false),
            ("100000.0", false),
            ("1e5", false),
            ("18446744073709551616", false),
        ] {
            let arguments = format!(r#"{{"hash":"{hash}","index":{index}}}"#);
            let proposal = parse_tool("raw_records", &arguments).unwrap();
            let decision = evaluate(&case, proposal, 1, ExecutionMode::Attended, 1_700_000_000);
            if accepted {
                assert!(matches!(decision, Decision::Allow(_)), "{index}");
            } else {
                assert!(
                    matches!(decision, Decision::Deny("invalid tool arguments")),
                    "{index}"
                );
            }
        }
    }

    #[test]
    fn preview_emits_only_complete_text_frames() {
        let mut preview = TextPreview::default();
        let first = b"data: {\"choices\":[{\"delta\":{\"content\":\"hel";
        assert!(preview.push(first).unwrap().is_empty());
        assert_eq!(preview.push(b"lo\"}}]}\n\n").unwrap(), ["hello"]);
    }

    #[test]
    fn assembles_split_tool_call_before_authorization() {
        let wire = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"evidence_\",\"arguments\":\"{\\\"que\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"search\",\"arguments\":\"ry\\\":\\\"AssumeRole\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":14,\"completion_tokens\":7}}\n\n",
            "data: [DONE]\n\n"
        );
        let (answer, usage) = parse(wire.as_bytes()).unwrap();
        assert_eq!(answer.calls.len(), 1);
        assert_eq!(answer.calls[0].id(), "call_1");
        assert_eq!(answer.calls[0].proposal().tool, Tool::EvidenceSearch);
        assert_eq!(
            answer.calls[0]
                .proposal()
                .args
                .get("query")
                .map(String::as_str),
            Some("AssumeRole")
        );
        assert_eq!(usage.unwrap().input_tokens, 14);
        assert_eq!(usage.unwrap().output_tokens, 7);
    }

    #[test]
    fn rejects_interrupted_or_unaccounted_stream() {
        let prefix = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hello\"},\"finish_reason\":\"stop\"}]}\n\n";
        assert!(parse(prefix.as_bytes()).is_err());
        let without_usage = format!("{prefix}data: [DONE]\n\n");
        assert!(parse(without_usage.as_bytes()).unwrap().1.is_none());
    }

    #[test]
    fn length_is_a_truncated_answer_and_reasoning_is_not_answer_text() {
        let wire = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"private reasoning\",\"content\":\"partial\"},\"finish_reason\":\"length\"}]}\n\n",
            "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":10}}\n\n",
            "data: [DONE]\n\n"
        );
        let (answer, usage) = parse(wire.as_bytes()).unwrap();
        assert!(answer.truncated);
        assert_eq!(answer.text, "partial");
        assert!(!answer.text.contains("reasoning"));
        assert_eq!(usage.unwrap().output_tokens, 10);
    }
}
