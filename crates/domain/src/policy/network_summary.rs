mod ranges;
pub use ranges::{Cidr, parse_ranges};

use crate::{BTreeMap, DomainError, GraphQueryFilter};

pub const VIEWS: &[&str] = &[
    "conversations",
    "internal_senders",
    "external_destinations",
    "asymmetry",
    "hourly",
    "protocols",
    "dns",
    "icmp",
    "http",
    "tls",
];

pub struct NetworkSummaryQuery {
    pub time: GraphQueryFilter,
    pub view: &'static str,
    pub internal_ranges: Option<String>,
    pub limit: usize,
}

impl NetworkSummaryQuery {
    pub fn parse(args: &BTreeMap<String, String>) -> Result<Self, DomainError> {
        let invalid = || DomainError::InvalidScope;
        let get = |key| args.get(key).map(String::as_str);
        if !args.keys().all(|key| {
            matches!(
                key.as_str(),
                "view" | "from" | "to" | "internal_ranges" | "limit"
            )
        }) {
            return Err(invalid());
        }
        let view = get("view").unwrap_or("conversations");
        let view = VIEWS
            .iter()
            .copied()
            .find(|mode| *mode == view)
            .ok_or_else(invalid)?;
        let time = GraphQueryFilter::parse(get("from"), get("to"), None, None, None)?;
        let limit = get("limit")
            .map_or(Some(10), |value| value.parse::<usize>().ok())
            .filter(|value| (1..=20).contains(value))
            .ok_or_else(invalid)?;
        let ranges = get("internal_ranges");
        if ranges.is_some_and(|ranges| {
            ranges.is_empty()
                || ranges.len() > 1024
                || !ranges
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || b":.,/ ".contains(&byte))
                || parse_ranges(Some(ranges)).is_none()
        }) {
            return Err(invalid());
        }
        Ok(Self {
            time,
            view,
            internal_ranges: ranges.map(str::to_owned),
            limit,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_filters_reject_invalid_or_noncanonical_cidrs_before_dispatch() {
        for ranges in ["10.0.0.1/8", "2001:db8::1/32", "10.0.0.0/33", "10.0.0.0/8,"] {
            assert!(
                NetworkSummaryQuery::parse(&BTreeMap::from([(
                    "internal_ranges".into(),
                    ranges.into()
                ),]))
                .is_err()
            );
        }
        assert!(
            NetworkSummaryQuery::parse(&BTreeMap::from([(
                "internal_ranges".into(),
                "10.0.0.0/8,2001:db8::/32".into()
            ),]))
            .is_ok()
        );
    }
}
