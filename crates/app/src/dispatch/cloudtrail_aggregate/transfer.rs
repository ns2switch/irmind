use super::{arguments, invalid, timestamp};
use crate::{
    AppError, AuthorizedCall, CancellationToken, Engine, GraphQueryFilter, VerifiedIndexedCase,
    cloudtrail_aggregate::{
        Descriptor, Dimension, Interval, InvestigationQuery, current_descriptors, selector,
    },
    event_query::{
        CloudTrailTransferPlan, EventQuery, EventQueryAnswer, EventReadContext, TransferDirection,
        TransferGrain, TransferGroup, TransferTotals,
    },
};
use irmind_domain::EvidenceHash;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const HELP: &str = "transfer accepts optional transfer_group (all, identity, access_key, address, bucket, object), grain (hour or day), object_prefix, and exact filter pairs. Example {\"operation\":\"transfer\",\"transfer_group\":\"bucket\"}.";

pub(super) struct Arguments {
    interval: Option<Interval>,
    group: TransferGroup,
    grain: Option<TransferGrain>,
    prefix: Option<String>,
    predicates: String,
    selectors: Vec<Value>,
    limit: usize,
}

pub(super) fn parse(args: &BTreeMap<String, String>) -> Result<Arguments, &'static str> {
    if !irmind_domain::cloudtrail_args::valid(args) {
        return Err(HELP);
    }
    let get = |key: &str| args.get(key).map(String::as_str);
    let interval = arguments::parse_interval(get("from"), get("to"))?;
    let group = TransferGroup::parse(get("transfer_group").unwrap_or("all")).ok_or(HELP)?;
    let grain = get("grain")
        .map(|raw| TransferGrain::parse(raw).ok_or(HELP))
        .transpose()?;
    let prefix = get("object_prefix")
        .map(|raw| {
            if selector::display_marker(raw) {
                return Err(selector::MASKED_HELP);
            }
            (!raw.is_empty() && raw.len() <= 512 && !raw.chars().any(char::is_control))
                .then(|| raw.to_owned())
                .ok_or(HELP)
        })
        .transpose()?;
    let InvestigationQuery::AbsenceWhere { filters, .. } = arguments::filtered_query("count", get)?
    else {
        return Err(HELP);
    };
    let predicates = filters
        .into_iter()
        .map(|(field, value)| {
            let path = match field {
                Dimension::EventName => "source.eventName",
                Dimension::EventSource => "source.eventSource",
                Dimension::Region => "source.awsRegion",
                Dimension::Account => "source.recipientAccountId",
                Dimension::PrincipalId => "source.userIdentity.principalId",
                Dimension::PrincipalArn => "source.userIdentity.arn",
                Dimension::PrincipalType => "source.userIdentity.type",
                Dimension::AccessKey => "source.userIdentity.accessKeyId",
                Dimension::SourceIp if value.parse::<std::net::IpAddr>().is_ok() => {
                    "common.source.ip"
                }
                Dimension::SourceIp => "source.sourceIPAddress",
                Dimension::ErrorCode => "source.errorCode",
            };
            json!({"field":path,"op":"eq","value":value})
        })
        .collect::<Vec<_>>();
    let limit = get("limit")
        .and_then(|value| value.parse().ok())
        .unwrap_or(8);
    Ok(Arguments {
        interval,
        group,
        grain,
        prefix,
        predicates: serde_json::to_string(&predicates).map_err(|_| HELP)?,
        selectors: predicates,
        limit,
    })
}

impl Engine<'_> {
    pub(super) fn execute_cloudtrail_transfer(
        &self,
        call: &AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        let args = parse(call.proposal_args()).map_err(|_| invalid())?;
        let id = call.case_id();
        let (entries, operation_head) = self.verify_indexed_read_prefix(id, cancel)?;
        let verified = VerifiedIndexedCase {
            id,
            entries: &entries,
            operation_head,
        };
        let mut descriptor = current_descriptors(verified.entries())?
            .pop()
            .ok_or_else(|| {
                AppError::Policy("No current CloudTrail aggregate is available".into())
            })?;
        self.graph
            .bind_cloudtrail_aggregate_inventory(&verified, &mut descriptor)?;
        if descriptor.coverage.sources.is_empty() {
            return Err(invalid());
        }
        let observed = descriptor.observed;
        let interval = args.interval.unwrap_or_else(|| {
            observed
                .first
                .zip(observed.last)
                .and_then(|(first, last)| {
                    Some(Interval {
                        start: first.0,
                        end: last.0.checked_add(1)?,
                    })
                })
                .unwrap_or(descriptor.coverage.requested)
        });
        let from = timestamp(interval.start, 0).ok_or_else(invalid)?;
        let to = timestamp(interval.end, 0).ok_or_else(invalid)?;
        let time = GraphQueryFilter::parse(Some(&from), Some(&to), None, None, None)
            .map_err(|_| invalid())?;
        let sources = descriptor
            .coverage
            .sources
            .keys()
            .map(|hash| EvidenceHash::parse(hash))
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(|_| invalid())?;
        let mut query = EventQuery::for_cloudtrail_transfer(
            time,
            &args.predicates,
            CloudTrailTransferPlan {
                sources,
                group: args.group,
                grain: args.grain,
                prefix: args.prefix,
            },
        )?;
        query.limit = args.limit;
        let policy = self.policy_for_case_unlocked(id)?;
        let scoped = self.guard.case_evidence_guard(id);
        let result = self.graph.query_indexed_events(
            id,
            &query,
            EventReadContext {
                guard: scoped.as_deref().unwrap_or(self.guard.as_ref()),
                decoders: self.parser_catalog.as_ref(),
                organization_scope: policy.scope.as_ref(),
            },
            cancel,
        )?;
        let mut output = presentation(
            result,
            &descriptor,
            interval,
            (&from, &to),
            &args.selectors,
            args.group,
        )?;
        encode(&mut output, self.policy.max_model_result_bytes)
    }
}

fn presentation(
    result: EventQueryAnswer,
    descriptor: &Descriptor,
    interval: Interval,
    (from, to): (&str, &str),
    selectors: &[Value],
    group: TransferGroup,
) -> Result<Value, AppError> {
    let observed = descriptor.observed;
    let transfer = result.cloudtrail_transfer.ok_or_else(invalid)?;
    let mut reasons = result
        .reasons
        .iter()
        .map(|reason| json!(reason))
        .collect::<Vec<_>>();
    let mut rejected = 0u64;
    for source in descriptor.coverage.sources.values() {
        rejected = rejected
            .checked_add(source.rejected_records)
            .ok_or_else(invalid)?;
    }
    if rejected != 0 || descriptor.coverage.unavailable_files != 0 {
        reasons.push(json!("acquisition_incomplete"));
    }
    if transfer.totals.has_unavailable() {
        reasons.push(json!("transfer_fields_unavailable"));
    }
    if transfer.grouping_partial {
        reasons.push(json!("grouping_incomplete"));
    }
    let partial = !reasons.is_empty();
    let named_selector = selectors.iter().find_map(|value| {
        let name = value.get("value")?.as_str()?;
        (value.get("field")?.as_str() == Some(selector::ARN)
            && selector::iam_selector(name).is_some())
        .then_some(name)
    });
    let split = named_selector.is_some() && (transfer.named_account_count > 1 || partial);
    let first = observed.first.and_then(|(s, ns)| timestamp(s, ns));
    let last = observed.last.and_then(|(s, ns)| timestamp(s, ns));
    let outside = observed.outside(interval);
    let rows = transfer_rows(&transfer.rows, group, partial, action_filter(selectors));
    let mut output = json!({
        "operation":"transfer",
        // Read-time reduction has no registered aggregate artifact or aggregate citation.
        "content_sha256":null,
        "citations":sample_citations(&transfer.totals),
        "first_citation":transfer.totals.first_citation(),
        "last_citation":transfer.totals.last_citation(),
        "filters":selectors,
        "requested":{"from_inclusive":from,"to_exclusive":to},
        "observed":{"first":first,"last":last},
        "outside_observed":{
            "before_first":outside.before_first.and_then(|(s, ns)| timestamp(s, ns)),
            "after_last":outside.after_last.and_then(|(s, ns)| timestamp(s, ns)),
        },
        "coverage":if partial {"partial"} else {"complete for the acquired rows searched"},
        "account_coverage":"Not established. Selectors, regions, accounts, trail start and continuity can limit CloudTrail evidence.",
        "meaning":"AWS service perspectives. Only reported counters are summed. Missing values are unknown. Volume alone does not establish data exfiltration.",
        "next_query":if partial {Some("Narrow the time range or add a source-native action or service filter, then read the cited rows with event_query.")} else {None},
        "reasons":reasons,
        "rejected_records":rejected,
        "unavailable_files":descriptor.coverage.unavailable_files,
        "transfer":if split {Value::Null} else {figures(&transfer.totals, partial)},
        "groups":transfer.groups,
        "rows":rows,
    });
    if let Some(name) = named_selector {
        output["named_identity"] = named_accounts(name, &transfer, partial);
    }
    Ok(output)
}

fn named_accounts(
    name: &str,
    transfer: &crate::event_query::TransferAnswer,
    partial: bool,
) -> Value {
    json!({
            "applied_selector": name,
            "distinct_accounts": (!partial).then_some(transfer.named_account_count),
            "confirmed_accounts": transfer.named_account_count,
            "omitted_accounts": transfer.named_account_count.saturating_sub(transfer.named_accounts.len()),
            "rows": transfer.named_accounts.iter().enumerate().map(|(index, totals)| json!({
                "account_match":index+1, "transfer":figures(totals,partial),
                "first_citation":totals.first_citation(), "last_citation":totals.last_citation(),
            })).collect::<Vec<_>>(),
    })
}

fn action_filter(selectors: &[Value]) -> Option<&str> {
    selectors.iter().find_map(|value| {
        if value.get("field")?.as_str()? == "source.eventName" {
            value.get("value")?.as_str()
        } else {
            None
        }
    })
}

fn transfer_rows(
    rows: &[crate::event_query::TransferRow],
    group: TransferGroup,
    partial: bool,
    action: Option<&str>,
) -> Vec<Value> {
    rows.iter()
        .map(|row| {
            let dimension = match group {
                TransferGroup::Identity => Some(Dimension::PrincipalArn),
                TransferGroup::AccessKey => Some(Dimension::AccessKey),
                _ => None,
            };
            let follow_up = dimension.zip(row.group.as_deref())
                .and_then(|(dimension, value)| selector::follow_up_or_witness(dimension, value, row.totals.first_citation().as_deref()));
            let mut item = json!({
                "group":row.group, "object_bucket":row.object_bucket, "bucket_utc":row.bucket,
                "distinct_identities":row.account_match.map(|_| 1),
                "transfer":figures(&row.totals, partial), "citations":sample_citations(&row.totals),
                "first_citation":row.totals.first_citation(), "last_citation":row.totals.last_citation()
            });
            if let Some(action) = action {
                item["action_filter"] = json!(action);
            }
            if let Some(account) = row.account_match {
                item["account_match"] = json!(account);
            }
            if let Some(follow_up) = follow_up {
                item["follow_up"] = follow_up;
            }
            item
        })
        .collect::<Vec<_>>()
}

fn figures(totals: &TransferTotals, partial: bool) -> Value {
    let report = |direction: &TransferDirection| {
        let status = match (direction.recorded, partial) {
            (0, true) => "no value confirmed in evaluated matches",
            (0, false) => "not recorded",
            (_, true) => "partial sum",
            (_, false) if direction.missing != 0 || direction.unavailable != 0 => "partial sum",
            _ => "complete for acquired matches",
        };
        json!({
            "reported_bytes":(direction.recorded != 0).then(|| direction.bytes.to_string()),
            "events_with_value":direction.recorded,
            "events_without_value":direction.missing,
            "events_with_unavailable_value":direction.unavailable,
            "status":status,
        })
    };
    json!({"incoming":report(&totals.incoming),"outgoing":report(&totals.outgoing)})
}

fn sample_citations(totals: &TransferTotals) -> Vec<&str> {
    totals
        .reported_citations
        .iter()
        .chain(&totals.citations)
        .take(3)
        .map(String::as_str)
        .collect()
}

fn encode(output: &mut Value, budget: usize) -> Result<Vec<u8>, AppError> {
    let last = remove_last_citation(output);
    let mut row_last = output["rows"]
        .as_array_mut()
        .ok_or_else(invalid)?
        .iter_mut()
        .map(remove_last_citation)
        .collect::<Vec<_>>();
    let heading = b"CloudTrail transfer bytes reported in acquired evidence. Check each direction's status.\n";
    loop {
        let rows = u64::try_from(row_last.len()).map_err(|_| invalid())?;
        let groups = output["groups"].as_u64().ok_or_else(invalid)?;
        let omitted = groups.checked_sub(rows).ok_or_else(invalid)?;
        output["groups_omitted_from_display"] = json!(omitted);
        if omitted != 0 {
            output["more_rows"] = json!(super::MORE_ROWS);
        }
        let base_len = serde_json::to_vec(output).map_err(|_| invalid())?.len();
        if let Some(mut remaining) = budget.checked_sub(heading.len().saturating_add(base_len)) {
            add_last_citation(output, last, &mut remaining);
            for (row, citation) in output["rows"]
                .as_array_mut()
                .ok_or_else(invalid)?
                .iter_mut()
                .zip(row_last)
            {
                add_last_citation(row, citation, &mut remaining);
            }
            let mut answer = heading.to_vec();
            serde_json::to_writer(&mut answer, output).map_err(|_| invalid())?;
            return Ok(answer);
        }
        if row_last.pop().is_none() {
            let removed_account = output
                .get_mut("named_identity")
                .and_then(|identity| identity.get_mut("rows"))
                .and_then(Value::as_array_mut)
                .and_then(Vec::pop);
            if removed_account.is_some() {
                let omitted = output["named_identity"]["omitted_accounts"]
                    .as_u64()
                    .ok_or_else(invalid)?;
                output["named_identity"]["omitted_accounts"] = json!(omitted + 1);
                continue;
            }
            return Err(AppError::Policy(
                "CloudTrail transfer coverage and citations exceed the tool result budget".into(),
            ));
        }
        output["rows"].as_array_mut().ok_or_else(invalid)?.pop();
    }
}

fn remove_last_citation(value: &mut Value) -> Option<Value> {
    value
        .as_object_mut()?
        .remove("last_citation")
        .filter(|cite| !cite.is_null())
}

fn add_last_citation(value: &mut Value, citation: Option<Value>, remaining: &mut usize) {
    if let Some(citation) = citation {
        let extra = json!({"last_citation": citation}).to_string().len() - 1;
        if let Some(left) = remaining.checked_sub(extra) {
            *remaining = left;
            value["last_citation"] = citation;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_uses_native_selectors_and_rejects_an_invalid_prefix() {
        let mut args = BTreeMap::from([
            ("operation".into(), "transfer".into()),
            ("transfer_group".into(), "object".into()),
            ("filter_field".into(), "event.action".into()),
            ("filter_value".into(), "GetObject".into()),
        ]);
        assert_eq!(
            parse(&args).ok().map(|parsed| parsed.predicates),
            Some(r#"[{"field":"source.eventName","op":"eq","value":"GetObject"}]"#.into())
        );
        args.insert("object_prefix".into(), "invalid\nvalue".into());
        assert!(parse(&args).is_err());
    }

    #[test]
    fn missing_metrics_are_not_zero_and_partial_is_explicit() {
        let totals = TransferTotals::default();
        assert_eq!(
            figures(&totals, true)["incoming"]["reported_bytes"],
            Value::Null
        );
        let mut measured = TransferTotals::default();
        measured.outgoing = TransferDirection {
            recorded: 1,
            missing: 1,
            unavailable: 0,
            bytes: 0,
        };
        assert_eq!(figures(&measured, false)["outgoing"]["reported_bytes"], "0");
        assert_eq!(
            figures(&measured, false)["outgoing"]["status"],
            "partial sum"
        );
    }
    #[test]
    fn response_preserves_the_read_result_envelope_without_an_aggregate_hash()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut payload = json!({
            "content_sha256": null,
            "citations": ["[record]"],
            "groups": 1,
            "rows": [format!("large {}", "x".repeat(4096))]
        });
        let result = encode(&mut payload, 400)?;
        let body = std::str::from_utf8(&result)?
            .split_once('\n')
            .ok_or("missing transfer JSON result")?
            .1;
        let result: Value = serde_json::from_str(body)?;
        assert_eq!(result["groups_omitted_from_display"], 1);
        assert!(result["content_sha256"].is_null());
        assert_eq!(result["citations"], json!(["[record]"]));
        Ok(())
    }
}
