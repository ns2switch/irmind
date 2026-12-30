//! Shared argument envelope for the local-only `CloudTrail` aggregate read.
use crate::BTreeMap;

pub const OPERATIONS: [&str; 5] = ["count", "rank", "denials", "activity", "transfer"];
pub const FILTERS: [(&str, &str); 4] = [
    ("filter_field", "filter_value"),
    ("filter_field_2", "filter_value_2"),
    ("filter_field_3", "filter_value_3"),
    ("filter_field_4", "filter_value_4"),
];
pub const GROUPS: [&str; 3] = ["group_by", "group_by_2", "group_by_3"];
pub const MISSING: [&str; 2] = ["missing_field", "missing_field_2"];

pub fn accepts_field(operation: &str, key: &str) -> bool {
    if matches!(key, "operation" | "from" | "to" | "limit") {
        return true;
    }
    let filter = FILTERS
        .iter()
        .any(|(field, value)| key == *field || key == *value)
        || MISSING.contains(&key);
    match operation {
        "count" => filter,
        "rank" => filter || GROUPS.contains(&key) || key == "distinct_by",
        "denials" => matches!(key, "grain" | "codes"),
        "activity" => matches!(key, "pivot" | "value"),
        "transfer" => {
            FILTERS
                .iter()
                .any(|(field, value)| key == *field || key == *value)
                || matches!(key, "transfer_group" | "object_prefix" | "grain")
        }
        _ => false,
    }
}

pub fn valid(args: &BTreeMap<String, String>) -> bool {
    let Some(operation) = args
        .get("operation")
        .map(String::as_str)
        .filter(|op| OPERATIONS.contains(op))
    else {
        return false;
    };
    args.keys().all(|key| accepts_field(operation, key))
        && args.values().map(String::len).sum::<usize>() <= 4096
        && match (args.get("from"), args.get("to")) {
            (None, None) => true,
            (Some(from), Some(to)) => [from, to]
                .iter()
                .all(|value| value.len() <= 30 && value.ends_with('Z')),
            _ => false,
        }
        && args.get("limit").is_none_or(|value| {
            value
                .parse::<usize>()
                .is_ok_and(|limit| (1..=20).contains(&limit))
        })
}
