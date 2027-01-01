use crate::cloudtrail_aggregate::{
    ALL_DIMENSIONS, DenialGrain, Dimension, Interval, InvestigationQuery,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

use irmind_domain::cloudtrail_args::{FILTERS, GROUPS, MISSING, OPERATIONS, accepts_field};
const PIVOTS: [Dimension; 3] = [
    Dimension::PrincipalArn,
    Dimension::AccessKey,
    Dimension::SourceIp,
];
const DENIAL_CODES: [&str; 4] = [
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "Client.UnauthorizedOperation",
];
const ALIASES: [(&str, Dimension); 10] = [
    ("userIdentity.arn", Dimension::PrincipalArn),
    ("userIdentity.type", Dimension::PrincipalType),
    ("userIdentity.accessKeyId", Dimension::AccessKey),
    ("sourceIPAddress", Dimension::SourceIp),
    ("eventName", Dimension::EventName),
    ("eventSource", Dimension::EventSource),
    ("errorCode", Dimension::ErrorCode),
    ("awsRegion", Dimension::Region),
    ("recipientAccountId", Dimension::Account),
    ("userIdentity.principalId", Dimension::PrincipalId),
];

pub(crate) const DESCRIPTION: &str = concat!(
    "Query signed local CloudTrail coverage. Count includes zero when coverage is complete; rank defaults to event.action and orders groups by events or distinct values; denials returns a trend; activity gives first and last observations. ",
    "Use exact filters with count, rank, denials, or transfer. Each exact filter pairs filter_field with filter_value (same suffix). For count or rank, use missing_field alone for an absent field. Copy the follow_up field and value from the matching identity row. Use a name: selector or an ARN with only its account masked. Separate matching accounts by their record citations. ",
    "For activity use pivot and value to select an IP, ARN or access-key pseudonym. A name pivot returns per-account totals, endpoints and counts by address. For rank, distinct_by must differ from each group_by. Omit distinct_by to rank by event count. With distinct_by set, tuple count is distinct values and confirmed_events counts events. The group count describes how many groups matched. Use case access-key pseudonyms. Dates and hours are UTC. Copy the returned citations. Transfer sums reported incoming and outgoing bytes, with separate missing and unavailable counts. Set operation=transfer, optional transfer_group (all, identity, access_key, address, bucket, object), object_prefix, grain, and exact filter pairs. A partial sum or high volume does not establish a leak. Examples:\n",
    r#"{"operation":"count","filter_field":"event.action","filter_value":"DescribeRegions","missing_field":"error.code"}"#,
    "\n",
    r#"{"operation":"rank","group_by":"user.id","distinct_by":"source.address"}"#,
    "\n",
    r#"{"operation":"denials","grain":"day"}"#,
    "\n",
    r#"{"operation":"activity","pivot":"source.address","value":"192.0.2.10"}"#,
);

pub(crate) fn parameters() -> Value {
    let dimension = json!({"type":"string","enum":ALL_DIMENSIONS.map(Dimension::name)});
    let mut properties = serde_json::Map::new();
    for (field, value) in FILTERS {
        properties.insert(field.into(), dimension.clone());
        properties.insert(value.into(), json!({"type":"string","maxLength":512}));
    }
    for field in GROUPS.into_iter().chain(MISSING).chain(["distinct_by"]) {
        properties.insert(field.into(), dimension.clone());
    }
    properties["group_by"]["description"] =
        json!("Rank dimension. If omitted, rank groups by event.action.");
    for key in MISSING {
        properties[key]["description"] = json!(
            "Requires an absent original field. Do not send a filter_field or filter_value for this field."
        );
    }
    properties.extend([
        ("operation".into(), json!({"type":"string","enum":OPERATIONS})),
        ("pivot".into(), json!({"type":"string","enum":PIVOTS.map(Dimension::name)})),
        ("value".into(), json!({"type":"string","maxLength":512})),
        ("grain".into(), json!({"type":"string","enum":["hour","day"],"description":"Defaults to day for denials. Transfer groups by the whole interval if omitted."})),
        ("transfer_group".into(), json!({"type":"string","enum":["all","identity","access_key","address","bucket","object"]})),
        ("object_prefix".into(), json!({"type":"string","maxLength":512,"description":"Transfer only. Require a case-sensitive prefix of the guarded S3 object key."})),
        ("codes".into(), json!({"type":"string","description":"Optional comma-separated subset: AccessDenied, AccessDeniedException, UnauthorizedOperation, Client.UnauthorizedOperation. Omit for all four."})),
        ("from".into(), json!({"type":"string","description":"Inclusive RFC 3339 UTC start. Supply both bounds or neither."})),
        ("to".into(), json!({"type":"string","description":"Exclusive RFC 3339 UTC end."})),
        ("limit".into(), json!({"type":"integer","minimum":1,"maximum":20})),
    ]);
    json!({"type":"object","properties":properties,"required":["operation"],"additionalProperties":false})
}

const COUNT_EXAMPLE: &str = r#"Use operation=count; for example {"operation":"count","filter_field":"event.action","filter_value":"DescribeRegions"}."#;
const RANK_EXAMPLE: &str = r#"rank accepts ECS group_by fields and defaults to event.action; example {"operation":"rank","group_by":"user.id","distinct_by":"source.address"}."#;
const ACTIVITY_EXAMPLE: &str = r#"activity needs pivot and value. Use source.address, aws.cloudtrail.user_identity.arn, or aws.cloudtrail.user_identity.access_key_id with a case pseudonym. Example {"operation":"activity","pivot":"source.address","value":"192.0.2.10"}."#;
const DENIALS_EXAMPLE: &str = r#"denials accepts grain hour or day and optional comma-separated codes: AccessDenied, AccessDeniedException, UnauthorizedOperation, Client.UnauthorizedOperation. Example {"operation":"denials","grain":"day"}."#;
const DIMENSION_ERROR: &str = r#"Invalid field selector in filter_field or missing_field (including numbered variants). Use an ECS field from the schema: event.action, cloud.service.name, cloud.region, cloud.account.id, user.id, source.address, error.code, or aws.cloudtrail.user_identity.arn, .type, .access_key_id. Example {"operation":"count","missing_field":"error.code"}."#;
const FILTER_ERROR: &str = r#"Set each filter_field with its matching filter_value and use each field once. Values are exact strings up to 512 bytes, or a case pseudonym for access keys. Do not combine a filter and missing_field for the same field. Example {"operation":"count","filter_field":"event.action","filter_value":"DescribeRegions"}."#;

fn dimension(field: &str) -> Option<Dimension> {
    ALL_DIMENSIONS
        .into_iter()
        .find(|d| d.name() == field)
        .or_else(|| {
            ALIASES
                .iter()
                .find_map(|(alias, d)| (*alias == field).then_some(*d))
        })
}

pub(super) fn value(dimension: Dimension, raw: &str) -> Result<String, &'static str> {
    let value = if dimension == Dimension::SourceIp {
        raw.parse::<std::net::IpAddr>()
            .map_or_else(|_| raw.to_owned(), |ip| ip.to_string())
    } else if dimension == Dimension::PrincipalArn {
        crate::cloudtrail_aggregate::selector::masked_arn_name(raw)
            .unwrap_or_else(|| raw.to_owned())
    } else {
        raw.to_owned()
    };
    if !(InvestigationQuery::Count {
        dimension,
        value: value.clone(),
    })
    .valid_public_selector()
    {
        return Err(crate::cloudtrail_aggregate::selector::help_for_aggregate(
            dimension, raw,
        ));
    }
    Ok(value)
}

pub(super) fn parse(
    args: &BTreeMap<String, String>,
) -> Result<(Option<Interval>, InvestigationQuery, usize), &'static str> {
    let get = |key: &str| args.get(key).map(String::as_str);
    let operation = get("operation").filter(|op| OPERATIONS.contains(op)).ok_or(
        r#"operation is required and must be count, rank, denials, activity, or transfer. Example {"operation":"count","filter_field":"event.action","filter_value":"DescribeRegions"}."#,
    )?;
    validate_arguments(args, operation)?;
    let interval = parse_interval(get("from"), get("to"))?;
    let limit = get("limit").map_or(Some(8), |raw| raw.parse::<usize>().ok())
        .filter(|value| (1..=20).contains(value))
        .ok_or(r#"limit must be an integer from 1 to 20. Example {"operation":"rank","group_by":"event.action","limit":5}."#)?;
    if args.values().map(String::len).sum::<usize>() > 4096 {
        return Err(FILTER_ERROR);
    }
    let query = match operation {
        "activity" => activity_query(get)?,
        "denials" => denial_query(get)?,
        "count" | "rank" => filtered_query(operation, get)?,
        _ => return Err(COUNT_EXAMPLE),
    };
    Ok((interval, query, limit))
}

pub(super) fn validate_arguments(
    args: &BTreeMap<String, String>,
    operation: &str,
) -> Result<(), &'static str> {
    if let Some(key) = args.keys().find(|key| !accepts_field(operation, key)) {
        if matches!(operation, "activity" | "denials")
            && FILTERS
                .iter()
                .any(|(field, value)| key == field || key == value)
        {
            return Err(
                "filter_field and filter_value belong to count, rank, or transfer. For activity, remove them and supply only pivot and value as selectors. For denials use grain and codes.",
            );
        }
        if key == "activity" {
            return Err(
                "activity is an operation, not an argument. Set operation=activity, remove activity, and supply pivot and value.",
            );
        }
        return Err(match operation {
            "rank" => RANK_EXAMPLE,
            "denials" => DENIALS_EXAMPLE,
            "activity" => ACTIVITY_EXAMPLE,
            _ => COUNT_EXAMPLE,
        });
    }
    Ok(())
}

pub(super) fn parse_interval(
    from: Option<&str>,
    to: Option<&str>,
) -> Result<Option<Interval>, &'static str> {
    let interval_error = r#"from and to must both be valid RFC 3339 UTC timestamps in increasing order. Example {"operation":"count","from":"2025-03-01T00:00:00Z","to":"2025-03-02T00:00:00Z"}."#;
    Ok(match (from, to) {
        (None, None) => None,
        (Some(from), Some(to))
            if [from, to]
                .iter()
                .all(|value| value.len() <= 30 && value.ends_with('Z')) =>
        {
            Some(Interval::from_utc(from, to).map_err(|_| interval_error)?)
        }
        _ => return Err(interval_error),
    })
}

fn activity_query<'a>(
    get: impl Fn(&str) -> Option<&'a str>,
) -> Result<InvestigationQuery, &'static str> {
    let pivot = get("pivot")
        .and_then(dimension)
        .filter(|d| PIVOTS.contains(d))
        .ok_or(ACTIVITY_EXAMPLE)?;
    let value = value(pivot, get("value").ok_or(ACTIVITY_EXAMPLE)?)?;
    let query = InvestigationQuery::Activity { pivot, value };
    query
        .valid_public_selector()
        .then_some(query)
        .ok_or(ACTIVITY_EXAMPLE)
}

fn denial_query<'a>(
    get: impl Fn(&str) -> Option<&'a str>,
) -> Result<InvestigationQuery, &'static str> {
    let grain = match get("grain").unwrap_or("day") {
        "day" => DenialGrain::Day,
        "hour" => DenialGrain::Hour,
        _ => return Err(DENIALS_EXAMPLE),
    };
    let codes = match get("codes") {
        None => DENIAL_CODES.into_iter().map(str::to_owned).collect(),
        Some(codes) => codes
            .split(',')
            .map(str::trim)
            .map(|code| {
                DENIAL_CODES
                    .contains(&code)
                    .then(|| code.to_owned())
                    .ok_or(DENIALS_EXAMPLE)
            })
            .collect::<Result<_, _>>()?,
    };
    Ok(InvestigationQuery::DenialTrend {
        grain,
        codes,
        filters: exact_filters(get)?,
    })
}

fn exact_filters<'a>(
    get: impl Fn(&str) -> Option<&'a str>,
) -> Result<BTreeMap<Dimension, String>, &'static str> {
    let mut filters = BTreeMap::new();
    for (field, filter_value) in FILTERS {
        match (get(field), get(filter_value)) {
            (Some(field), Some(raw)) => {
                let field = dimension(field).ok_or(DIMENSION_ERROR)?;
                if filters.insert(field, value(field, raw)?).is_some() {
                    return Err(FILTER_ERROR);
                }
            }
            (None, None) => {}
            _ => return Err(FILTER_ERROR),
        }
    }
    Ok(filters)
}

pub(super) fn filtered_query<'a>(
    operation: &str,
    get: impl Fn(&str) -> Option<&'a str>,
) -> Result<InvestigationQuery, &'static str> {
    let filters = exact_filters(&get)?;
    let missing = MISSING
        .into_iter()
        .filter_map(&get)
        .map(|raw| dimension(raw).ok_or(DIMENSION_ERROR))
        .collect::<Result<BTreeSet<_>, _>>()?;
    if missing.iter().any(|field| filters.contains_key(field)) {
        return Err(FILTER_ERROR);
    }
    if operation == "count" {
        Ok(InvestigationQuery::AbsenceWhere { filters, missing })
    } else {
        rank_query(get, filters, missing)
    }
}

fn rank_query<'a>(
    get: impl Fn(&str) -> Option<&'a str>,
    filters: BTreeMap<Dimension, String>,
    missing: BTreeSet<Dimension>,
) -> Result<InvestigationQuery, &'static str> {
    let mut requested = GROUPS.into_iter().filter_map(&get).collect::<Vec<_>>();
    if get("group_by").is_none() {
        requested.insert(0, Dimension::EventName.name());
    }
    let dimensions = requested
        .iter()
        .map(|raw| dimension(raw).ok_or(RANK_EXAMPLE))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let rank_by_distinct = get("distinct_by")
        .map(|raw| dimension(raw).ok_or(RANK_EXAMPLE))
        .transpose()?;
    if dimensions.len() != requested.len() {
        return Err("group_by fields must be distinct. Remove the duplicate grouping field.");
    }
    if rank_by_distinct.is_some_and(|field| dimensions.contains(&field)) {
        return Err(
            "distinct_by cannot also be a group_by field. Choose a different field to count within each group, or omit distinct_by to rank by event count.",
        );
    }
    Ok(InvestigationQuery::DistinctTuple {
        dimensions,
        ranked: true,
        rank_by_distinct,
        filters,
        missing,
    })
}
