use crate::case::conversation::{Card, CardKind};
use crate::case::state::CaseState;
use crate::case::{Engine, Result};
use irmind_app::{AuditEventKind, SignedEntry};

pub(super) fn audit_card(
    entry: &SignedEntry,
    state: &CaseState,
    engine: &Engine<'_>,
) -> Result<Option<Card>> {
    // Source manifests carry bounded but untrusted parser rejection samples.
    // The signed payload is custody data, not conversation text.
    if is_hidden_custody_payload(entry.kind) {
        return Ok(None);
    }
    let card = match entry.kind {
        AuditEventKind::Prompt => Some(Card::new(
            CardKind::Analyst,
            "Analyst",
            engine.guard.screen(&entry.payload)?.text,
            false,
        )),
        AuditEventKind::Proposal
            if entry.origin == "model" && model_result_follows(entry, &state.entries) =>
        {
            None
        }
        AuditEventKind::Proposal | AuditEventKind::ToolDispatch => {
            Some(call_card(entry, state, engine)?)
        }
        AuditEventKind::FinalAnswer => {
            Some(final_answer_card(engine.guard.screen(&entry.payload)?.text))
        }
        AuditEventKind::NeedsApproval => return approval_card(entry, state, engine),
        AuditEventKind::ApprovalGranted | AuditEventKind::ApprovalDenied => {
            Some(decision_card(entry, state, engine)?)
        }
        AuditEventKind::ToolResult => Some(result_card(entry, state, engine)?),
        AuditEventKind::SkillLoadV1 => Some(skill_load_card(entry, engine)?),
        AuditEventKind::ToolError => rejected_source_card(entry, engine)?,
        AuditEventKind::EvidenceIngested => Some(Card::new(
            CardKind::Notice,
            "Evidence ingested",
            format!(
                "Evidence ingested · {} · {}",
                engine.guard.screen(&entry.payload)?.text,
                entry
                    .evidence
                    .as_deref()
                    .map_or_else(|| "none".into(), short_hash)
            ),
            false,
        )),
        AuditEventKind::FindingProposed
        | AuditEventKind::FindingConfirmed
        | AuditEventKind::FindingDismissed => Some(Card::new(
            CardKind::Finding,
            entry.kind.as_str(),
            engine.guard.screen(&entry.payload)?.text,
            false,
        )),
        AuditEventKind::InjectionDetected => Some(Card::new(
            CardKind::Notice,
            "Injection detected",
            guard_notice(
                &engine.guard.screen(&entry.payload)?.text,
                spanish_messages(),
            ),
            false,
        )),
        _ => None,
    };
    Ok(card)
}

fn spanish_messages() -> bool {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty())
        .is_some_and(|value| value.split(['_', '-', '.', '@']).next() == Some("es"))
}

fn guard_notice(detail: &str, spanish: bool) -> String {
    let source = detail
        .strip_prefix("source=")
        .and_then(|value| value.split_once(";rule="));
    let instruction_count = source.and_then(|(source, rule)| {
        (source == AuditEventKind::ToolResult.as_str())
            .then_some(rule)?
            .strip_prefix("instruction-in-evidence;count=")?
            .parse::<usize>()
            .ok()
            .filter(|count| *count > 0)
    });
    let headline = match (instruction_count, spanish) {
        (Some(1), true) => "Se detectó un fragmento con forma de instrucción en el resultado. Se trató como dato no fiable.".into(),
        (Some(count), true) => format!("Se detectaron {count} fragmentos con forma de instrucción en el resultado. Se trataron como datos no fiables."),
        (Some(1), false) => "The tool result contained one instruction-like fragment. IRMind treated it as untrusted data.".into(),
        (Some(count), false) => format!("The tool result contained {count} instruction-like fragments. IRMind treated them as untrusted data."),
        (None, true) => "ContentGuard detectó contenido no fiable y aplicó sus controles.".into(),
        (None, false) => "ContentGuard detected untrusted content and applied its controls.".into(),
    };
    format!("{headline}\n{detail}")
}

fn final_answer_card(text: String) -> Card {
    if text.trim().is_empty() {
        Card::new(
            CardKind::Notice,
            "",
            "The model returned no visible answer. Retry or choose another model in /settings model.",
            false,
        )
    } else {
        Card::new(CardKind::Model, "IRMind", text, true)
    }
}

fn skill_load_card(entry: &SignedEntry, engine: &Engine<'_>) -> Result<Card> {
    let load = irmind_app::SkillLoadV1::decode(&entry.payload)?;
    let detail = format!(
        "Methodology, not evidence.\nResource: {}\nStatus: {:?}\n{}",
        load.resource(),
        load.result(),
        load.text()
    );
    Ok(Card::new(
        CardKind::ToolResult,
        "Forensic method",
        engine.guard.screen(&detail)?.text,
        false,
    )
    .with_summary(format!(
        "{:?} · {} bytes · Agent-signed receipt",
        load.result(),
        load.bytes()
    )))
}

fn rejected_source_card(entry: &SignedEntry, engine: &Engine<'_>) -> Result<Option<Card>> {
    let Some(source) = irmind_app::RejectedSource::from_audit(entry)? else {
        return Ok(None);
    };
    let summary = format!(
        "Rejected source: {} · {}",
        source.source(),
        source.reason().description()
    );
    let mut body = engine.guard.screen(&summary)?.text;
    for sample in source.samples() {
        body.push('\n');
        body.push_str(&engine.guard.screen(sample)?.text);
    }
    Ok(Some(
        Card::new(CardKind::Notice, "Rejected source", body, false)
            .with_summary(engine.guard.screen(&summary)?.text),
    ))
}

fn is_hidden_custody_payload(kind: AuditEventKind) -> bool {
    matches!(
        kind,
        AuditEventKind::SourceManifestV2 | AuditEventKind::SkillSnapshotV2
    )
}

fn call_card(entry: &SignedEntry, state: &CaseState, engine: &Engine<'_>) -> Result<Card> {
    let summary = if entry.kind == AuditEventKind::ToolDispatch {
        "approved"
    } else {
        proposal_status(entry, state)
    };
    Ok(Card::new(
        CardKind::Proposal,
        engine.guard.screen(&friendly_call(&entry.payload))?.text,
        engine.guard.screen(&entry.payload)?.text,
        false,
    )
    .with_summary(summary))
}

fn decision_card(entry: &SignedEntry, state: &CaseState, engine: &Engine<'_>) -> Result<Card> {
    let summary = if entry.kind == AuditEventKind::ApprovalGranted {
        "approved".to_owned()
    } else {
        let reason = serde_json::from_str::<serde_json::Value>(&entry.payload)
            .ok()
            .and_then(|value| value.get("reason")?.as_str().map(str::to_owned))
            .unwrap_or_else(|| "analyst decision".into());
        format!("denied: {reason}")
    };
    Ok(Card::new(
        CardKind::Proposal,
        engine
            .guard
            .screen(&approval_tool_title(entry, state))?
            .text,
        engine.guard.screen(&entry.payload)?.text,
        false,
    )
    .with_summary(engine.guard.screen(&summary)?.text))
}

fn result_card(entry: &SignedEntry, state: &CaseState, engine: &Engine<'_>) -> Result<Card> {
    let title = related_dispatch_title(entry, state);
    Ok(Card::new(
        CardKind::ToolResult,
        engine.guard.screen(&title)?.text,
        format!(
            "{}\nEvidence: {}",
            engine.guard.screen(&entry.payload)?.text,
            entry
                .evidence
                .as_deref()
                .map_or_else(|| "none".into(), short_hash)
        ),
        false,
    )
    .with_summary("approved · result stored"))
}

fn approval_card(
    entry: &SignedEntry,
    state: &CaseState,
    engine: &Engine<'_>,
) -> Result<Option<Card>> {
    let id = serde_json::from_str::<serde_json::Value>(&entry.payload)
        .ok()
        .and_then(|value| {
            value
                .get("id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        });
    Ok(
        if let Some((id, request)) = id.and_then(|id| {
            state
                .approvals
                .iter()
                .find(|request| request.id == id)
                .map(|request| (id, request))
        }) {
            let source = state.approval_sources.get(&id).map_or_else(
                || "No tainted source fragment".into(),
                |source| {
                    format!(
                        "UNTRUSTED {} · {:?} · evidence {} · {}\n{}",
                        source.source_label,
                        source.provenance.source_kind(),
                        short_hash(&irmind_app::hex(source.provenance.evidence_hash())),
                        source.provenance.record_index().map_or_else(
                            || "record unavailable".into(),
                            |record| format!("record {record}")
                        ),
                        highlight_match(&source.excerpt, &request.args)
                    )
                },
            );
            let tool = friendly_tool(request.tool.as_str());
            let target = request
                .args
                .values()
                .next()
                .map_or("the selected value", String::as_str);
            let question = if request.tool.as_str().contains("external") {
                format!(
                    "Allow IRMind to send {target} to {tool}? This value will leave this computer."
                )
            } else {
                format!("Allow IRMind to run {tool} for {target}?")
            };
            let detail = format!(
                "{question}\nTool: {}\nExact arguments: {}\nReason: analyst approval required\n{}",
                request.tool.as_str(),
                serde_json::to_string(&request.args)?,
                source
            );
            Some(Card::new(
                CardKind::Approval(id),
                "Approval required",
                engine.guard.screen(&detail)?.text,
                false,
            ))
        } else {
            Some(Card::new(
                CardKind::Notice,
                "Approval requested",
                engine.guard.screen(&entry.payload)?.text,
                false,
            ))
        },
    )
}

fn short_hash(hash: &str) -> String {
    if hash.len() <= 20 {
        return hash.to_owned();
    }
    format!("{}…{}", &hash[..8], &hash[hash.len() - 7..])
}

fn model_result_follows(proposal: &SignedEntry, entries: &[SignedEntry]) -> bool {
    let Some((tool, _)) = proposal.payload.split_once(' ') else {
        return false;
    };
    let start = entries.partition_point(|entry| entry.seq <= proposal.seq);
    let mut dispatched = false;
    for entry in &entries[start..] {
        match entry.kind {
            AuditEventKind::Proposal | AuditEventKind::Prompt | AuditEventKind::ToolDispatch => {
                break;
            }
            AuditEventKind::Allowed if entry.payload == proposal.payload => dispatched = true,
            AuditEventKind::ToolResult if dispatched => {
                return entry
                    .payload
                    .rsplit_once(" bytes from ")
                    .is_some_and(|(_, name)| name == tool);
            }
            _ => {}
        }
    }
    false
}

fn proposal_status(entry: &SignedEntry, state: &CaseState) -> &'static str {
    let start = state
        .entries
        .partition_point(|candidate| candidate.seq <= entry.seq);
    let mut later = state.entries[start..].iter().take_while(|candidate| {
        !matches!(
            candidate.kind,
            AuditEventKind::Proposal | AuditEventKind::Prompt
        )
    });
    let tool = entry.payload.split_whitespace().next();
    if later.clone().any(|candidate| {
        candidate.kind == AuditEventKind::ToolError && Some(candidate.payload.as_str()) == tool
    }) {
        "failed"
    } else if later.clone().any(|candidate| {
        candidate.kind == AuditEventKind::Cancelled && Some(candidate.payload.as_str()) == tool
    }) {
        "cancelled"
    } else if later
        .clone()
        .any(|candidate| candidate.kind == AuditEventKind::NeedsApproval)
    {
        "waiting for approval"
    } else if later.any(|candidate| {
        matches!(
            candidate.kind,
            AuditEventKind::Allowed | AuditEventKind::ToolDispatch
        )
    }) {
        "approved"
    } else {
        "proposed"
    }
}

fn approval_tool_title(entry: &SignedEntry, state: &CaseState) -> String {
    let id = serde_json::from_str::<serde_json::Value>(&entry.payload)
        .ok()
        .and_then(|value| value.get("id")?.as_str().map(str::to_owned));
    state
        .entries
        .iter()
        .rev()
        .filter(|candidate| {
            candidate.seq < entry.seq && candidate.kind == AuditEventKind::NeedsApproval
        })
        .find_map(|candidate| {
            let value = serde_json::from_str::<serde_json::Value>(&candidate.payload).ok()?;
            if value.get("id")?.as_str()? != id.as_deref()? {
                return None;
            }
            let tool = value.get("tool")?.as_str()?;
            let args = value.get("args")?;
            Some(friendly_call(&format!("{tool} {args}")))
        })
        .unwrap_or_else(|| "Tool call".into())
}

fn related_dispatch_title(entry: &SignedEntry, state: &CaseState) -> String {
    state
        .entries
        .iter()
        .rev()
        .find(|candidate| {
            candidate.seq < entry.seq
                && matches!(
                    candidate.kind,
                    AuditEventKind::Allowed | AuditEventKind::ToolDispatch
                )
        })
        .map_or_else(
            || "Tool result".into(),
            |candidate| friendly_call(&candidate.payload),
        )
}

fn friendly_tool(value: &str) -> String {
    let name = value.split_whitespace().next().unwrap_or(value);
    match name {
        "ti_lookup_external" => "VirusTotal lookup".into(),
        "siem_search" => "Splunk search".into(),
        "siem_get_alert" => "SIEM alert".into(),
        "cloud_audit_events" => "Cloud audit events".into(),
        "edr_process_tree" => "EDR process tree".into(),
        "skill_read" => "Read forensic method".into(),
        other => other.replace('_', " "),
    }
}

fn friendly_call(payload: &str) -> String {
    let (tool, arguments) = payload.split_once(' ').unwrap_or((payload, ""));
    let name = friendly_tool(tool);
    let Ok(value) = serde_json::from_str::<serde_json::Value>(arguments) else {
        return name;
    };
    let Some(object) = value.as_object() else {
        return name;
    };
    let primary = ["ioc", "host", "query", "id", "source", "name"]
        .iter()
        .find_map(|key| object.get(*key).and_then(serde_json::Value::as_str));
    primary.map_or(name.clone(), |value| {
        let value = value.chars().take(60).collect::<String>();
        format!("{name}({value})")
    })
}

fn highlight_match(excerpt: &str, args: &std::collections::BTreeMap<String, String>) -> String {
    let Some(value) = args
        .values()
        .find(|value| value.len() >= 4 && excerpt.contains(value.as_str()))
    else {
        return excerpt.to_owned();
    };
    excerpt.replacen(value, &format!("⟦{value}⟧"), 1)
}

#[cfg(test)]
mod tests {
    use super::{final_answer_card, friendly_call, is_hidden_custody_payload};
    use irmind_app::AuditEventKind;

    #[test]
    fn empty_completed_response_has_an_actionable_eighty_column_notice() {
        let mut conversation = crate::case::conversation::Conversation::new(false);
        conversation.set_viewport(80, 24);
        conversation.push(final_answer_card(" \n".into()));
        let text = conversation
            .visible_lines()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("The model returned no visible answer"));
        assert!(text.contains("/settings model"));
        insta::assert_snapshot!("empty_provider_answer_80", text);
    }

    #[test]
    fn proposal_title_names_the_tool_and_primary_argument() {
        assert_eq!(
            friendly_call("ti_lookup_external {\"ioc\":\"example.com\"}"),
            "VirusTotal lookup(example.com)"
        );
    }

    #[test]
    fn rejected_parser_samples_in_signed_manifests_are_not_rendered_as_chat_cards() {
        assert!(is_hidden_custody_payload(AuditEventKind::SourceManifestV2));
        assert!(!is_hidden_custody_payload(AuditEventKind::ToolResult));
    }
}
