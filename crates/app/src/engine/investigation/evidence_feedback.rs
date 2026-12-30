use crate::{CompletionMessage, MessageRole, Tool, dispatch::split_raw_record_display};
use irmind_domain::EvidenceHash;
use std::collections::{HashMap, HashSet};

/// Only shorten outbound messages. Tool receipts and the complete local
/// history remain available for citation checking and for later requests.
pub(super) fn compact(
    messages: &[CompletionMessage],
    nonce: &uuid::Uuid,
) -> Vec<CompletionMessage> {
    let open = format!("<UNTRUSTED_{nonce}>\n");
    let close = format!("\n</UNTRUSTED_{nonce}>");
    let mut proposals = HashMap::new();
    let mut raw = HashSet::new();
    let mut rows = HashSet::new();
    let mut aggregates = HashSet::new();
    messages
        .iter()
        .map(|message| {
            let mut outbound = message.clone();
            for call in &message.tool_calls {
                proposals.insert(call.id(), call.proposal());
            }
            if message.role != MessageRole::Tool {
                return outbound;
            }
            let Some(proposal) = message
                .tool_call_id
                .as_deref()
                .and_then(|id| proposals.get(id))
            else {
                return outbound;
            };
            let Some(text) = message
                .content
                .strip_prefix(&open)
                .and_then(|text| text.strip_suffix(&close))
            else {
                return outbound;
            };
            let shorter = match proposal.tool {
                Tool::RawRecords => {
                    let pointer = proposal.args.get("hash").zip(
                        proposal
                            .args
                            .get("index")
                            .and_then(|index| index.parse::<u64>().ok()),
                    );
                    pointer.and_then(|(hash, index)| {
                        let text = text
                            .strip_prefix("Repeated call; cached result: ")
                            .unwrap_or(text);
                        let (prefix, body) = split_raw_record_display(text, hash, index);
                        (!prefix.is_empty() && !raw.insert((prefix, body)))
                            .then(|| format!("{prefix}[record body already shown in this turn]"))
                    })
                }
                Tool::EventQuery => repeated_query_rows(text, &mut rows),
                Tool::CloudTrailAggregate => repeated_aggregate(text, &mut aggregates),
                _ => None,
            };
            if let Some(shorter) = shorter.filter(|shorter| shorter.len() < text.len()) {
                outbound.content = format!("{open}{shorter}{close}");
            }
            outbound
        })
        .collect()
}

fn repeated_aggregate<'a>(message: &'a str, seen: &mut HashSet<&'a str>) -> Option<String> {
    let (cache_notice, text) = message
        .strip_prefix("Repeated call; cached result: ")
        .map_or(("", message), |text| {
            ("Repeated call; cached result: ", text)
        });
    let (summary, body) = text.split_once('\n')?;
    let mut result: serde_json::Value = serde_json::from_str(body).ok()?;
    let citation = result["citations"].get(0)?.as_str()?;
    let hash = crate::citation_support::aggregate_citation_hash(citation)?;
    if result["content_sha256"].as_str() != Some(hash) {
        return None;
    }
    if !seen.insert(text) {
        return Some(format!(
            "Identical CloudTrail result already shown in this turn. See that result and its row citations for {citation}."
        ));
    }
    if remove_copied_citations(&mut result) {
        Some(format!("{cache_notice}{summary}\n{result}"))
    } else {
        None
    }
}

fn remove_copied_citations(result: &mut serde_json::Value) -> bool {
    let copies: HashSet<_> = ["rows", "tuple_rows"]
        .into_iter()
        .flat_map(|key| result[key].as_array().into_iter().flatten())
        .chain(result.get("matching_records"))
        .flat_map(|row| {
            ["first_citation", "last_citation"]
                .into_iter()
                .filter_map(|field| row[field].as_str().map(str::to_owned))
        })
        .collect();
    let Some(citations) = result["citations"].as_array_mut() else {
        return false;
    };
    let before = citations.len();
    let mut first = true;
    citations.retain(|citation| {
        std::mem::take(&mut first)
            || citation
                .as_str()
                .is_none_or(|value| !copies.contains(value))
    });
    citations.len() < before
}

fn repeated_query_rows<'a>(
    text: &'a str,
    seen: &mut HashSet<(&'a str, &'a str)>,
) -> Option<String> {
    let (header, mut records) = text.split_once('\n')?;
    if !header.starts_with("Event query [") {
        return None;
    }
    let mut rendered = format!("{header}\n");
    let mut pending = Vec::new();
    while !records.is_empty() {
        let (row, rest) = records.split_once('\n')?;
        let (coordinate, nonce) = row.split_once(" <UNTRUSTED_")?;
        let nonce = nonce.strip_suffix('>')?;
        if uuid::Uuid::parse_str(nonce).ok()?.to_string() != nonce {
            return None;
        }
        let (time, pointer) = coordinate.split_once(" source=")?;
        let (hash, index) = pointer.split_once('#')?;
        if EvidenceHash::parse(hash).is_err()
            || index.parse::<u64>().ok()?.to_string() != index
            || irmind_domain::IndexedTime::from_rfc3339(time, false).is_err()
        {
            return None;
        }
        let closing = format!("\n</UNTRUSTED_{nonce}>\n");
        let (body, rest) = rest.split_once(&closing)?;
        records = rest;
        if seen.contains(&(coordinate, body)) {
            rendered.push_str(coordinate);
            rendered.push_str(" [same fields already shown in this turn]\n");
        } else {
            rendered.push_str(row);
            rendered.push('\n');
            rendered.push_str(body);
            rendered.push_str(&closing);
            pending.push((coordinate, body));
        }
    }
    seen.extend(pending);
    Some(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_record_referents_must_match_the_view_and_the_policy_pointer()
    -> Result<(), Box<dyn std::error::Error>> {
        let nonce = uuid::Uuid::new_v4();
        let hash = "ab".repeat(32);
        let call = |id: &str| {
            crate::ModelToolCall::from_proposal(
                id,
                irmind_domain::ProposedCall {
                    tool: Tool::RawRecords,
                    args: [("hash".into(), hash.clone()), ("index".into(), "17".into())].into(),
                },
            )
        };
        let raw = "synthetic field body ".repeat(20);
        let result = |id: &str, view: &str, index| {
            CompletionMessage::tool_result(
                id.into(),
                format!(
                    "<UNTRUSTED_{nonce}>\nview={view} source={hash}#{index} {raw}\n</UNTRUSTED_{nonce}>"
                ),
            )
        };
        let first = CompletionMessage::assistant_tools(String::new(), vec![call("first")?]);
        let latest = CompletionMessage::assistant_tools(
            String::new(),
            vec![call("repeat")?, call("original")?, call("different")?],
        );
        let messages = vec![
            first,
            result("first", "indexed", 17),
            latest,
            result("repeat", "indexed", 17),
            result("original", "original verified", 17),
            result("different", "indexed", 18),
        ];
        let outbound = compact(&messages, &nonce);
        assert!(outbound[3].content.contains("record body already shown"));
        assert!(!outbound[3].content.contains(&raw));
        assert_eq!(outbound[4].content, messages[4].content);
        assert_eq!(outbound[5].content, messages[5].content);
        assert_eq!(
            compact(&messages[2..], &nonce)[1].content,
            messages[3].content
        );
        Ok(())
    }

    #[test]
    fn only_a_retained_identical_projection_can_be_referenced()
    -> Result<(), Box<dyn std::error::Error>> {
        let hash = "ab".repeat(32);
        let row = format!("2026-01-02T03:04:05Z source={hash}#17");
        let reply = |body: &str| {
            let nonce = uuid::Uuid::new_v4();
            format!(
                "Event query [synthetic): complete\n{row} <UNTRUSTED_{nonce}>\n{body}\n</UNTRUSTED_{nonce}>\n"
            )
        };
        let first = reply(r#"{"source.sshd.user":"sample","source.sshd.method":"password"}"#);
        let repeated = reply(r#"{"source.sshd.user":"sample","source.sshd.method":"password"}"#);
        let new_fields = reply(r#"{"source.sshd.from":"192.0.2.10"}"#);
        let mut seen = HashSet::new();
        assert_eq!(
            repeated_query_rows(&first, &mut seen).as_deref(),
            Some(first.as_str())
        );
        let shorter = repeated_query_rows(&repeated, &mut seen)
            .ok_or("expected an identical authenticated projection")?;
        assert!(shorter.contains(&row));
        assert!(shorter.contains("same fields already shown"));
        assert!(!shorter.contains("password"));
        assert_eq!(
            repeated_query_rows(&new_fields, &mut seen).as_deref(),
            Some(new_fields.as_str())
        );
        assert_eq!(
            repeated_query_rows(&repeated, &mut HashSet::new()).as_deref(),
            Some(repeated.as_str())
        );
        Ok(())
    }
    #[test]
    fn requires_a_retained_exact_aggregate_result_with_citation() {
        let hash = "ab".repeat(32);
        let citation = crate::citation_support::aggregate_citation(&hash);
        let answer = |count| {
            format!(
                "Count\n{}",
                serde_json::json!({"content_sha256": hash, "citations": [citation], "count":count})
            )
        };
        let one = answer(1);
        let two = answer(2);
        let mut seen = HashSet::new();
        assert!(repeated_aggregate(&one, &mut seen).is_none());
        assert!(repeated_aggregate(&two, &mut seen).is_none());
        assert!(
            repeated_aggregate(&one, &mut seen).is_some_and(|result| result.contains(&citation))
        );
        assert!(repeated_aggregate(&one, &mut HashSet::new()).is_none());
    }
    #[test]
    fn keeps_aggregate_and_record_citations_that_only_have_one_copy() {
        let hash = "ab".repeat(32);
        let citation = crate::citation_support::aggregate_citation(&hash);
        let repeated = format!("[{hash}#3]");
        let unique = format!("[{hash}#4]");
        let mut result = serde_json::json!({
            "citations": [citation, repeated, unique],
            "rows": [{"first_citation": repeated}],
        });
        assert!(remove_copied_citations(&mut result));
        assert_eq!(result["citations"], serde_json::json!([citation, unique]));
        assert_eq!(result["rows"][0]["first_citation"], repeated);
    }
}
