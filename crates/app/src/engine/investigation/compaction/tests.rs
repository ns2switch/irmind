#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use super::*;
use crate::{ModelToolCall, ProposedCall, Tool};

const QUESTION: &str = "¿Qué se observó en la revisión?";

fn headers(system_bytes: usize) -> Vec<CompletionMessage> {
    vec![
        CompletionMessage::text(MessageRole::System, "s".repeat(system_bytes)),
        CompletionMessage::text(MessageRole::User, "Evidence available.".into()),
        CompletionMessage::text(MessageRole::User, QUESTION.into()),
    ]
}

fn tool_batch(messages: &mut Vec<CompletionMessage>, lengths: &[usize]) {
    let calls = lengths
        .iter()
        .enumerate()
        .map(|(index, _)| {
            ModelToolCall::new(
                format!("call-{}-{index}", messages.len()),
                ProposedCall {
                    tool: Tool::EvidenceSearch,
                    args: BTreeMap::new(),
                },
                "{}".into(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let results = calls
        .iter()
        .zip(lengths)
        .map(|(call, length)| {
            CompletionMessage::tool_result(call.id().into(), "é".repeat(*length / 2))
        })
        .collect::<Vec<_>>();
    messages.push(CompletionMessage::assistant_tools(String::new(), calls));
    messages.extend(results);
}

fn replace_with_max_summary(messages: &mut Vec<CompletionMessage>, question_index: &mut usize) {
    let nonce = uuid::Uuid::nil();
    let start = retained_start(messages, *question_index, &nonce, 0, CONTEXT_BYTES).unwrap();
    let condensed = untrusted_user_message(
        &format!("{SUMMARY_PREFIX}{}", "é".repeat(SUMMARY_BYTES / 2)),
        &nonce,
    );
    replace_history(messages, question_index, start, condensed);
    assert!(context_bytes(messages) <= CONTEXT_BYTES);
    assert_eq!(messages[*question_index].content, QUESTION);
    assert_eq!(
        messages
            .iter()
            .filter(|msg| msg.content == QUESTION)
            .count(),
        1
    );
    CompletionRequest {
        messages: messages.clone(),
        tools: Vec::new(),
    }
    .validate()
    .unwrap();
}

#[test]
fn fallback_keeps_both_parts_without_cutting_their_references() {
    let old_citation = format!("[{}#5]", "b".repeat(64));
    let current_citation = format!("[{}#8]", "c".repeat(64));
    let prior = format!("Earlier fact. {old_citation}\n{}", "é".repeat(3_000));
    let local = format!(
        "Local record of completed tool work. {current_citation}\n{}",
        "ñ".repeat(3_000)
    );
    let joined = merge_local_summary(&prior, &local);
    assert!(joined.len() <= SUMMARY_TEXT_BYTES);
    assert!(joined.contains("Last usable conversation summary"));
    assert!(joined.contains(&old_citation));
    assert!(joined.contains("Local record of completed tool work"));
    assert!(joined.contains(&current_citation));
    assert!(joined.find(&old_citation).unwrap() < joined.find(&current_citation).unwrap());
}

#[test]
fn exact_context_boundaries() {
    for size in [47_999, 48_000, 48_001] {
        let mut messages = headers(9_000);
        let mut question = 2;
        let fill = size - context_bytes(&messages) - 32;
        messages.push(CompletionMessage::text(
            MessageRole::Assistant,
            "x".repeat(fill),
        ));
        assert_eq!(context_bytes(&messages), size);
        if context_bytes(&messages) > CONTEXT_BYTES {
            replace_with_max_summary(&mut messages, &mut question);
        } else {
            assert_eq!(messages.last().unwrap().content.len(), fill);
        }
    }
}

#[test]
fn huge_response_and_consecutive_compactions() {
    let mut messages = headers(12_000);
    let mut question = 2;
    for lengths in [&[46_000][..], &[9_500; 4], &[4_000; 3]] {
        tool_batch(&mut messages, lengths);
        replace_with_max_summary(&mut messages, &mut question);
    }
    assert_eq!(
        messages
            .iter()
            .filter(|m| m.role == MessageRole::Tool)
            .count(),
        3
    );
    let messages = headers(41_000);
    assert!(retained_start(&messages, 2, &uuid::Uuid::nil(), 0, CONTEXT_BYTES).is_none());
}

#[test]
fn randomized_tool_batches_keep_whole_groups_and_the_question() {
    let mut seed = 198_027_u32;
    let mut next = || {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 8) as usize
    };
    for _ in 0..100 {
        let mut messages = headers(next() % 28_000);
        let mut question = 2;
        for _ in 0..4 {
            let lengths = (0..=next() % 6)
                .map(|_| next() % 19_000)
                .collect::<Vec<_>>();
            tool_batch(&mut messages, &lengths);
            if context_bytes(&messages) > CONTEXT_BYTES {
                replace_with_max_summary(&mut messages, &mut question);
            }
        }
    }
}

#[test]
fn citations_stay_whole_and_omissions_are_counted() {
    let record = format!("[{}#123]", "a".repeat(64));
    let aggregate = format!("[cloudtrail-aggregate:{}]", "b".repeat(64));
    let prose = format!("é {record} {aggregate}");
    for citation in [&record, &aggregate] {
        let start = prose.find(citation).unwrap();
        for end in start + 1..start + citation.len() {
            assert_eq!(citations::prefix(&prose, end), &prose[..start]);
        }
    }
    let mut refs = std::collections::BTreeSet::new();
    citations::collect(&prose, &mut refs);
    assert_eq!(refs.len(), 2);
    assert!(citations::render("", &refs, &[], SUMMARY_BYTES).contains(&record));
    assert!(citations::render("", &refs, &[], SUMMARY_BYTES).contains(&aggregate));
    for ordinal in 0..300 {
        citations::collect(&format!("[{}#{ordinal}]", "c".repeat(64)), &mut refs);
    }
    let output = citations::render(&"é".repeat(SUMMARY_BYTES), &refs, &[], SUMMARY_BYTES);
    let mut displayed = std::collections::BTreeSet::new();
    citations::collect(&output, &mut displayed);
    let omitted = refs.len() - displayed.len();
    assert!(omitted > 0);
    assert!(output.len() <= SUMMARY_BYTES);
    assert!(output.contains(&format!("{omitted} complete reference(s) omitted")));
}

struct CatalogModel(crate::ModelContextProfile);

#[crate::async_trait]
impl LlmPort for CatalogModel {
    fn context_profile(&self) -> crate::ModelContextProfile {
        self.0
    }

    fn case_request_bounds(
        &self,
        request: &CompletionRequest,
    ) -> Result<Option<crate::ModelRequestBounds>, AppError> {
        let tools: Vec<_> = request.tools.iter().map(|tool| serde_json::json!({
            "type": "function",
            "function": {"name":tool.name,"description":tool.description,"parameters":tool.parameters}
        })).collect();
        let mut body = serde_json::json!({
            "model":"deepseek-flash","messages":[],"stream":true,
            "stream_options":{"include_usage":true},"max_tokens":1280
        });
        if !tools.is_empty() {
            body["tools"] = serde_json::json!(tools);
            body["tool_choice"] = serde_json::json!("auto");
            body["thinking"] = serde_json::json!({"type": "disabled"});
        }
        crate::ModelRequestBounds::for_json(
            &body,
            request,
            std::num::NonZeroU32::new(1280).unwrap(),
        )
        .map(Some)
    }

    async fn complete(
        &self,
        _: CompletionRequest,
        _: &CancellationToken,
    ) -> Result<crate::ModelStream, AppError> {
        unreachable!("threshold test has no transport")
    }
}

#[test]
fn the_real_catalog_keeps_the_three_context_profiles_distinct() {
    let catalog = crate::tool_catalog::catalog();
    let mut previous = 0;
    for (size, trigger, target) in [
        (48_000, 48_000, 48_000),
        (96_000, 72_000, 43_200),
        (192_000, 144_000, 84_656),
    ] {
        let model = CatalogModel(crate::ModelContextProfile {
            provider: Some(crate::ProviderContextWindow {
                tokens: 1_000_000,
                maximum_output_tokens: 393_216,
                documentation: "synthetic adapter",
                reviewed_on: "2026-12-31",
            }),
            history_bytes: size,
        });
        let ratio = if size == 48_000 {
            InputTokenEstimate::BYTE_FOR_BYTE
        } else {
            InputTokenEstimate::TWO_BYTES
        };
        let budget = HistoryBudget::for_catalog(&model, &catalog, ratio).unwrap();
        assert_eq!((budget.trigger, budget.target), (trigger, target));
        if size == 192_000 {
            assert!(budget.trigger * 10 >= previous * 18);
        }
        previous = budget.trigger;
    }
}

#[test]
fn partial_summary_keeps_complete_items_and_prioritizes_their_citations() {
    let cited = format!("[{}#17]", "f".repeat(64));
    let recent = format!("[{}#18]", "e".repeat(64));
    let model = format!("Observed a synthetic event {cited}.\nAn unfinished claim");
    let summary = bounded_partial(&model).unwrap();
    assert!(summary.starts_with(PARTIAL_SUMMARY));
    assert!(summary.contains(&cited));
    assert!(!summary.contains("unfinished"));
    let mut refs = std::collections::BTreeSet::from([cited.clone(), recent.clone()]);
    for i in 0..200 {
        refs.insert(format!("[{}#{i}]", "a".repeat(64)));
    }
    let rendered = citations::render(&summary, &refs, std::slice::from_ref(&recent), 512);
    assert!(rendered.contains(&cited));
    assert!(rendered.contains(&recent));
    assert!(rendered.len() <= 512);
}
