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
                _ => None,
            };
            if let Some(shorter) = shorter.filter(|shorter| shorter.len() < text.len()) {
                outbound.content = format!("{open}{shorter}{close}");
            }
            outbound
        })
        .collect()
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
    fn only_a_retained_identical_projection_can_be_referenced() {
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
        let shorter = repeated_query_rows(&repeated, &mut seen).unwrap();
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
    }
}
