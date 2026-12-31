use crate::{ProposedCall, Tool};

type Arguments = std::collections::BTreeMap<String, String>;

pub(super) const fn supports(tool: &Tool) -> bool {
    matches!(
        tool,
        Tool::EvtxQuery
            | Tool::EventQuery
            | Tool::TextSearch
            | Tool::CloudTrailAggregate
            | Tool::NetworkSummary
            | Tool::RawRecords
            | Tool::EntityLookup
            | Tool::EntityTimeline
    )
}

pub(super) fn for_proposal(
    proposal: &ProposedCall,
    structured_reason: Option<&'static str>,
) -> Option<String> {
    let args = &proposal.args;
    let (mut errors, example) = match proposal.tool {
        Tool::EvtxQuery => (
            irmind_domain::evtx_argument_errors(args),
            r#"{"from":"2025-01-01T00:00:00Z","to":"2025-01-02T00:00:00Z","event_id":100,"fields":"System.EventID","limit":4}"#,
        ),
        Tool::RawRecords => (
            record_errors(args),
            concat!(
                r#"{"hash":""#,
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                r#"","index":0,"view":"indexed"}"#
            ),
        ),
        Tool::TextSearch => (
            graph_errors(proposal),
            r#"{"query":"synthetic search term","limit":4}"#,
        ),
        Tool::EntityLookup => (
            graph_errors(proposal),
            r#"{"kind":"host","value":"demo.example"}"#,
        ),
        Tool::EntityTimeline => (
            graph_errors(proposal),
            r#"{"kind":"host","value":"demo.example","limit":4}"#,
        ),
        Tool::NetworkSummary => (
            network_errors(args),
            r#"{"view":"internal_senders","internal_ranges":"10.0.0.0/8","limit":4}"#,
        ),
        Tool::EventQuery => (
            crate::event_query::EventQuery::argument_errors(args),
            r#"{"parser":"parser-linux","from":"2025-01-01T00:00:00Z","to":"2025-01-02T00:00:00Z","limit":4}"#,
        ),
        Tool::CloudTrailAggregate => (
            super::cloudtrail_aggregate::argument_errors(args),
            r#"{"operation":"rank","group_by":"event.action","limit":4}"#,
        ),
        _ => return None,
    };
    if let Some(reason) = structured_reason
        && (errors.is_empty() || reason.contains("masked"))
        && !errors.contains(&reason)
    {
        errors.push(reason);
    }
    if errors.is_empty() {
        return None;
    }
    Some(format!(
        "Invalid arguments for {}. Correct each issue and retry.\n- {}\nExample: {example}",
        proposal.tool.as_str(),
        errors.join("\n- ")
    ))
}

fn unsupported(args: &Arguments, allowed: &[&str], extra: &[&str]) -> Vec<&'static str> {
    if args
        .keys()
        .any(|key| !allowed.contains(&key.as_str()) && !extra.contains(&key.as_str()))
    {
        vec!["Remove unsupported arguments. Use only properties listed in the tool schema."]
    } else {
        Vec::new()
    }
}

fn record_errors(args: &Arguments) -> Vec<&'static str> {
    let mut errors = unsupported(args, &["hash", "index", "view"], &[]);
    if !args.get("hash").is_some_and(|value| {
        value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) {
        errors.push("hash is required. Copy the full 64-character hexadecimal source hash from the citation.");
    }
    if !args.get("index").is_some_and(|value| {
        value.bytes().all(|byte| byte.is_ascii_digit()) && value.parse::<u64>().is_ok()
    }) {
        errors.push("index is required. Use the zero-based nonnegative integer following # in the citation.");
    }
    if args
        .get("view")
        .is_some_and(|value| !matches!(value.as_str(), "indexed" | "original"))
    {
        errors.push("view must be indexed or original. Omit it for indexed.");
    }
    errors
}

fn graph_errors(proposal: &ProposedCall) -> Vec<&'static str> {
    use irmind_domain::GraphQueryFilter;
    let args = &proposal.args;
    let primary: &[&str] = match proposal.tool {
        Tool::TextSearch => &["query", "limit"],
        Tool::EntityTimeline => &["kind", "value", "limit"],
        _ => &["kind", "value"],
    };
    let mut errors = unsupported(args, primary, GraphQueryFilter::ARGUMENTS);
    if proposal.tool == Tool::TextSearch {
        if !args
            .get("query")
            .is_some_and(|value| !value.trim().is_empty() && value.len() <= 128)
        {
            errors.push("query is required and must be nonempty text of at most 128 bytes.");
        }
    } else {
        let kind = args.get("kind").map(String::as_str).unwrap_or_default();
        if !irmind_domain::valid_entity(kind, "example") {
            errors.push("kind is required. Select an entity kind from the schema, such as host, ip or user.");
        }
        if !args
            .get("value")
            .is_some_and(|value| !value.is_empty() && value.len() <= 512)
        {
            errors.push("value is required and must be nonempty text of at most 512 bytes.");
        }
    }
    check_limit(
        args,
        20,
        "limit must be an integer from 1 to 20.",
        &mut errors,
    );
    check_graph_filter(args, &mut errors);
    errors
}

fn check_graph_filter(args: &Arguments, errors: &mut Vec<&'static str>) {
    use irmind_domain::GraphQueryFilter;
    let from = args.get("from").map(String::as_str);
    let to = args.get("to").map(String::as_str);
    if GraphQueryFilter::parse(from, to, None, None, None).is_err() {
        errors.push("from and to must be supplied together as RFC 3339 UTC timestamps ending in Z. to cannot precede from.");
    }
    if args.contains_key("account") && args.contains_key("project") {
        errors.push("Choose either account or project, or omit both.");
    }
    for (field, help) in [
        (
            "account",
            "account must be a nonempty partition identifier, at most 128 bytes.",
        ),
        (
            "project",
            "project must be a nonempty partition identifier, at most 128 bytes.",
        ),
        (
            "region",
            "region must be a nonempty partition identifier, at most 128 bytes.",
        ),
        (
            "host",
            "host must be a literal host identifier, such as demo.example.",
        ),
        ("cluster", "cluster must be a qualified cluster identifier."),
        (
            "event_category",
            "event_category must be a category from the common event schema.",
        ),
        (
            "event_type",
            "event_type must be a type from the common event schema.",
        ),
        (
            "event_outcome",
            "event_outcome must be an outcome from the common event schema.",
        ),
        (
            "entity_role",
            "entity_role must be a role from the common event schema.",
        ),
    ] {
        if let Some(value) = args.get(field)
            && GraphQueryFilter::from_args(&[(field.to_owned(), value.clone())].into()).is_err()
        {
            errors.push(help);
        }
    }
}

fn network_errors(args: &Arguments) -> Vec<&'static str> {
    let mut errors = unsupported(
        args,
        &["view", "from", "to", "internal_ranges", "limit"],
        &[],
    );
    if args
        .get("view")
        .is_some_and(|value| !irmind_domain::network_summary::VIEWS.contains(&value.as_str()))
    {
        errors.push("view must be conversations, internal_senders, external_destinations, asymmetry, hourly, protocols, dns, icmp, http or tls.");
    }
    check_graph_filter(args, &mut errors);
    check_limit(
        args,
        20,
        "limit must be an integer from 1 to 20.",
        &mut errors,
    );
    if args.get("internal_ranges").is_some_and(|ranges| {
        irmind_domain::network_summary::NetworkSummaryQuery::parse(
            &[("internal_ranges".to_owned(), ranges.clone())].into(),
        )
        .is_err()
    }) {
        errors.push("internal_ranges must list up to 32 canonical IPv4 or IPv6 CIDRs with zero host bits, separated by commas in one string of at most 1024 bytes.");
    }
    errors
}

fn check_limit(args: &Arguments, max: usize, help: &'static str, errors: &mut Vec<&'static str>) {
    if args.get("limit").is_some_and(|value| {
        !value
            .parse::<usize>()
            .is_ok_and(|value| (1..=max).contains(&value))
    }) {
        errors.push(help);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evtx_rejection_lists_independent_errors_without_echoing_arguments()
    -> Result<(), Box<dyn std::error::Error>> {
        let proposal = ProposedCall {
            tool: Tool::EvtxQuery,
            args: [
                ("from".into(), "untrusted marker".into()),
                ("fields".into(), "System.EventID,System.EventID".into()),
                ("data_field".into(), "untrusted field".into()),
            ]
            .into(),
        };
        let feedback = for_proposal(&proposal, None).ok_or("missing argument help")?;
        for argument in ["from", "to", "event_id", "fields", "data_op"] {
            assert!(feedback.contains(argument));
        }
        assert!(!feedback.contains("untrusted"));
        let example = feedback.lines().last().ok_or("missing synthetic example")?;
        let fields: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(example.trim_start_matches("Example: "))?;
        let args = fields
            .into_iter()
            .map(|(key, value)| {
                let value = match value {
                    serde_json::Value::String(value) => value,
                    value => value.to_string(),
                };
                (key, value)
            })
            .collect();
        assert!(irmind_domain::EvtxQuery::parse(&args).is_ok());
        Ok(())
    }
}
