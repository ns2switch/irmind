use crate::structured_v2::{Kind, identifier};
use regex::Regex;
use std::ops::Range;

/// The existing pattern still decides what a phone number or blob looks like.
/// Only a match wholly contained in a validated, delimited identifier is
/// exempt. Secrets, emails, escapes and instructions use their usual rules.
pub(super) fn replace(rule: &Regex, text: &str, marker: impl Fn(&str) -> String) -> String {
    let mut output = String::new();
    let mut written = 0;
    for matched in rule.find_iter(text) {
        if identifier_at(text, matched.range()) {
            continue;
        }
        output.push_str(&text[written..matched.start()]);
        output.push_str(&marker(matched.as_str()));
        written = matched.end();
    }
    output.push_str(&text[written..]);
    output
}

fn identifier_at(text: &str, matched: Range<usize>) -> bool {
    let token_byte = |b: u8| b.is_ascii_alphanumeric() || b"{}:._/-=+%@~".contains(&b);
    // Inspect at most the maximum v2 ARN length plus one byte on either side.
    // The extra byte prevents recognizing an identifier inside an oversized token.
    let bytes = text.as_bytes();
    let start = matched.start
        - bytes[..matched.start]
            .iter()
            .rev()
            .take(2049)
            .take_while(|&&byte| token_byte(byte))
            .count();
    let end = matched.end
        + bytes[matched.end..]
            .iter()
            .take(2049)
            .take_while(|&&byte| token_byte(byte))
            .count();
    if end - start > 2048 {
        return false;
    }
    let Some(token) = text.get(start..end) else {
        return false;
    };
    let token = token.trim_end_matches('.');
    if token.is_empty() {
        return false;
    }
    // A colon introducing an inline identifier is punctuation, except in
    // IPv6 (including ::1) and ARN tokens, which validate in their own right.
    let likely_typed = |token: &str| {
        [Kind::Guid, Kind::Sid, Kind::Ip, Kind::Hash]
            .into_iter()
            .any(|kind| identifier(kind, token))
            || (token
                .strip_prefix("arn:")
                .and_then(|value| value.split_once(':'))
                .is_some_and(|(partition, _)| partition == "aws" || partition.starts_with("aws-"))
                && identifier(Kind::Arn, token))
    };
    if likely_typed(token) || token.strip_suffix(':').is_some_and(likely_typed) {
        return true;
    }
    let context = text[..start].chars().rev().take(32).collect::<Vec<_>>();
    let context = context
        .iter()
        .rev()
        .collect::<String>()
        .to_ascii_lowercase();
    let label = context.trim_end_matches([' ', '\t', ':', '=', '`']);
    // Bare decimal account IDs can be genuine telephone numbers. Require the
    // type to be explicit in free text, just as a structured field carries it.
    ["account id", "accountid", "id de cuenta", "cuenta de aws"]
        .into_iter()
        .any(|name| {
            label.strip_suffix(name).is_some_and(|prefix| {
                prefix
                    .chars()
                    .next_back()
                    .is_none_or(|ch| !ch.is_alphanumeric())
            }) && identifier(Kind::Account, token)
        })
        || (["event id", "eventid", "id de evento"]
            .iter()
            .any(|name| label.ends_with(name))
            && identifier(Kind::EventId, token))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use crate::{ContentGuard, MandatoryGuard};
    use serde_json::Value;

    #[test]
    fn complete_response_keeps_valid_identifiers_and_other_screening() {
        let guard = MandatoryGuard::new().unwrap();
        let vectors: Vec<Value> = serde_json::from_str(include_str!(
            "../../../docs/development/v085-evidence-query-vectors/final-model-response.json"
        ))
        .unwrap();
        for vector in vectors {
            let id = vector["id"].as_str().unwrap();
            let input = vector["input"].as_str().unwrap();
            let result = guard.screen_model_response(input).unwrap().text;
            for expected in vector["keep"].as_array().unwrap() {
                assert!(
                    result.contains(expected.as_str().unwrap()),
                    "{id}: {result}"
                );
            }
            for forbidden in vector["remove"].as_array().unwrap() {
                assert!(
                    !result.contains(forbidden.as_str().unwrap()),
                    "{id}: {result}"
                );
            }
        }
    }
}
