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
    assert!(citations::render("", &refs, SUMMARY_BYTES).contains(&record));
    assert!(citations::render("", &refs, SUMMARY_BYTES).contains(&aggregate));
    for ordinal in 0..300 {
        citations::collect(&format!("[{}#{ordinal}]", "c".repeat(64)), &mut refs);
    }
    let output = citations::render(&"é".repeat(SUMMARY_BYTES), &refs, SUMMARY_BYTES);
    let mut displayed = std::collections::BTreeSet::new();
    citations::collect(&output, &mut displayed);
    let omitted = refs.len() - displayed.len();
    assert!(omitted > 0);
    assert!(output.len() <= SUMMARY_BYTES);
    assert!(output.contains(&format!("{omitted} complete reference(s) omitted")));
}
