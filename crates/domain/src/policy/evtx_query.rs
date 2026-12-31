use crate::{BTreeMap, DomainError, GraphQueryFilter, IndexedTime};

const MAX_INTERVAL_NANOS: i128 = 7 * 24 * 60 * 60 * 1_000_000_000;
const ARGUMENTS: &[&str] = &[
    "from",
    "to",
    "channel",
    "provider",
    "event_id",
    "system_field",
    "system_op",
    "system_value",
    "data_field",
    "data_op",
    "data_value",
    "fields",
    "order",
    "limit",
];

const SYSTEM_PROJECTIONS: &[&str] = &[
    "System.EventID",
    "System.Channel",
    "System.Provider",
    "System.EventRecordID",
    "System.Computer",
    "System.Level",
    "System.Task",
    "System.Opcode",
    "System.Keywords",
    "System.Security",
    "System.TimeCreated",
    "System.UserID",
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvtxQuery {
    pub time: GraphQueryFilter,
    pub channel: Option<String>,
    pub provider: Option<String>,
    pub event_id: Option<u16>,
    pub system: Option<EvtxFieldPredicate>,
    pub event_data: Option<EvtxFieldPredicate>,
    pub fields: Vec<EvtxProjectionField>,
    pub descending: bool,
    pub limit: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvtxProjectionField {
    pub section: &'static str,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvtxFieldPredicate {
    pub field: String,
    pub matcher: EvtxMatch,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvtxMatch {
    Decimal(u64),
    Equal(String),
    Contains(String),
}

impl EvtxQuery {
    pub fn parse(args: &BTreeMap<String, String>) -> Result<Self, DomainError> {
        let invalid = || DomainError::InvalidScope;
        if args.keys().any(|key| !ARGUMENTS.contains(&key.as_str())) {
            return Err(invalid());
        }
        let from = args.get("from").ok_or_else(invalid)?;
        let to = args.get("to").ok_or_else(invalid)?;
        let elapsed = utc_nanos(to)? - utc_nanos(from)?;
        if !(1..=MAX_INTERVAL_NANOS).contains(&elapsed) {
            return Err(invalid());
        }
        let channel = optional_text(args.get("channel"), 256)?;
        let provider = optional_text(args.get("provider"), 256)?;
        let event_id = args
            .get("event_id")
            .map(|value| u16::try_from(decimal(value)?).map_err(|_| invalid()))
            .transpose()?;
        if channel.is_none() && provider.is_none() && event_id.is_none() {
            return Err(invalid());
        }
        let descending = match args.get("order").map(String::as_str) {
            Some("desc") => true,
            Some("asc") | None => false,
            _ => return Err(invalid()),
        };
        let limit = match args.get("limit") {
            Some(value) => {
                let value = decimal(value)?;
                if !(1..=50).contains(&value) {
                    return Err(invalid());
                }
                usize::try_from(value).map_err(|_| invalid())?
            }
            None => 20,
        };
        Ok(Self {
            time: GraphQueryFilter::parse(Some(from), Some(to), None, None, None)?,
            channel,
            provider,
            event_id,
            system: predicate(args, ["system_field", "system_op", "system_value"], true)?,
            event_data: predicate(args, ["data_field", "data_op", "data_value"], false)?,
            fields: projection(args.get("fields")).map_err(|_| invalid())?,
            descending,
            limit,
        })
    }
}

/// Explain invalid arguments using the same validators as the parser. Only
/// trusted parameter names and synthetic examples leave this boundary.
pub fn evtx_argument_errors(args: &BTreeMap<String, String>) -> Vec<&'static str> {
    let mut errors = Vec::new();
    if args.keys().any(|key| !ARGUMENTS.contains(&key.as_str())) {
        errors.push("Remove unsupported arguments. Use only the properties in the tool schema.");
    }
    let from = validate_bound(args, "from", &mut errors);
    let to = validate_bound(args, "to", &mut errors);
    if from
        .zip(to)
        .is_some_and(|(start, end)| !(1..=MAX_INTERVAL_NANOS).contains(&(end - start)))
    {
        errors.push("to must be later than from and no more than seven days after it.");
    }
    if !["event_id", "channel", "provider"]
        .iter()
        .any(|key| args.contains_key(*key))
    {
        errors.push("Supply at least one selector: event_id, channel or provider.");
    }
    for (key, message) in [
        (
            "channel",
            "channel must be nonempty text without control characters, up to 256 bytes.",
        ),
        (
            "provider",
            "provider must be nonempty text without control characters, up to 256 bytes.",
        ),
    ] {
        if optional_text(args.get(key), 256).is_err() {
            errors.push(message);
        }
    }
    if args.get("event_id").is_some_and(|value| {
        decimal(value)
            .ok()
            .and_then(|value| u16::try_from(value).ok())
            .is_none()
    }) {
        errors.push("event_id must be an integer from 0 to 65535.");
    }
    if args
        .get("limit")
        .is_some_and(|value| !decimal(value).is_ok_and(|value| (1..=50).contains(&value)))
    {
        errors.push("limit must be an integer from 1 to 50.");
    }
    if args
        .get("order")
        .is_some_and(|value| !matches!(value.as_str(), "asc" | "desc"))
    {
        errors.push("order must be asc or desc.");
    }
    for (keys, system, message) in [
        (
            ["system_field", "system_op", "system_value"],
            true,
            "Use system_field, system_op and system_value together. Use eq for a numeric System field (for example Level with value \"4\"); eq or contains for Computer or UserID.",
        ),
        (
            ["data_field", "data_op", "data_value"],
            false,
            "Use data_field, data_op and data_value together: for example TaskName, eq and DemoTask. Use a literal native EventData name and nonempty text without control characters.",
        ),
    ] {
        if predicate(args, keys, system).is_err() {
            errors.push(message);
        }
    }
    explain_projection_errors(args.get("fields"), &mut errors);
    errors
}

fn explain_projection_errors(value: Option<&String>, errors: &mut Vec<&'static str>) {
    if let Err(problem) = projection(value) {
        errors.push(match problem {
            ProjectionError::Size => "fields must be one comma-separated string of at most eight paths and 512 bytes. Example: System.EventID,EventData.TaskName.",
            ProjectionError::Duplicate => "fields repeats a projection path. List each path once, for example System.EventID,EventData.TaskName.",
            ProjectionError::Path => "fields contains an unsupported projection path. Use a literal System.<name> or EventData.<name> path, for example System.EventID or EventData.TaskName.",
        });
        if matches!(problem, ProjectionError::Path)
            && let Some(value) = value
        {
            for field in value.split(',').map(str::trim) {
                if let Some(canonical) = SYSTEM_PROJECTIONS
                    .iter()
                    .copied()
                    .find(|candidate| *candidate != field && candidate.eq_ignore_ascii_case(field))
                {
                    if !errors.contains(&canonical) {
                        errors.push(canonical);
                    }
                }
            }
        }
    }
}

fn validate_bound(
    args: &BTreeMap<String, String>,
    key: &str,
    errors: &mut Vec<&'static str>,
) -> Option<i128> {
    let bound = args.get(key).and_then(|value| utc_nanos(value).ok());
    if bound.is_none() {
        errors.push(if key == "from" {
            "from is required and must be an RFC 3339 UTC timestamp ending in Z."
        } else {
            "to is required and must be an RFC 3339 UTC timestamp ending in Z."
        });
    }
    bound
}

enum ProjectionError {
    Size,
    Duplicate,
    Path,
}

fn projection(value: Option<&String>) -> Result<Vec<EvtxProjectionField>, ProjectionError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.len() > 512 || value.split(',').count() > 8 {
        return Err(ProjectionError::Size);
    }
    let mut fields = Vec::new();
    for field in value.split(',') {
        let (section, name) = field.trim().split_once('.').ok_or(ProjectionError::Path)?;
        let section = match section {
            "System" if SYSTEM_PROJECTIONS.contains(&field.trim()) => "System",
            "EventData"
                if !name.is_empty()
                    && name.len() <= 64
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
            {
                "EventData"
            }
            _ => return Err(ProjectionError::Path),
        };
        let field = EvtxProjectionField {
            section,
            name: name.into(),
        };
        if fields.contains(&field) {
            return Err(ProjectionError::Duplicate);
        }
        fields.push(field);
    }
    Ok(fields)
}

fn utc_nanos(value: &str) -> Result<i128, DomainError> {
    if value.len() > 30 || !value.ends_with('Z') {
        return Err(DomainError::InvalidScope);
    }
    let instant = IndexedTime::from_rfc3339(value, false)?.instant();
    Ok(i128::from(instant.unix_micros()) * 1_000 + i128::from(instant.submicro_nanos()))
}

fn optional_text(value: Option<&String>, maximum: usize) -> Result<Option<String>, DomainError> {
    match value {
        Some(value) if !valid_text(value, maximum) => Err(DomainError::InvalidScope),
        _ => Ok(value.cloned()),
    }
}

fn valid_text(value: &str, maximum: usize) -> bool {
    !value.is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
}

fn decimal(value: &str) -> Result<u64, DomainError> {
    if value.len() > 20 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(DomainError::InvalidScope);
    }
    value.parse().map_err(|_| DomainError::InvalidScope)
}

fn predicate(
    args: &BTreeMap<String, String>,
    keys: [&str; 3],
    system: bool,
) -> Result<Option<EvtxFieldPredicate>, DomainError> {
    let [field, operator, value] = keys.map(|key| args.get(key).map(String::as_str));
    let (field, operator, value) = match (field, operator, value) {
        (None, None, None) => return Ok(None),
        (Some(field), Some(operator), Some(value)) => (field, operator, value),
        _ => return Err(DomainError::InvalidScope),
    };
    let numeric = if system {
        match field {
            "EventRecordID" | "Level" | "Task" | "Opcode" | "Keywords" => true,
            "Computer" | "UserID" => false,
            _ => return Err(DomainError::InvalidScope),
        }
    } else {
        if !valid_text(field, 128) || field.contains(['/', '\\']) || matches!(field, "." | "..") {
            return Err(DomainError::InvalidScope);
        }
        false
    };
    if !valid_text(value, 512) {
        return Err(DomainError::InvalidScope);
    }
    let matcher = match (operator, numeric) {
        ("eq", true) => EvtxMatch::Decimal(decimal(value)?),
        ("eq", false) => EvtxMatch::Equal(value.to_owned()),
        ("contains", false) => EvtxMatch::Contains(value.to_owned()),
        _ => return Err(DomainError::InvalidScope),
    };
    Ok(Some(EvtxFieldPredicate {
        field: field.to_owned(),
        matcher,
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn query_args() -> BTreeMap<String, String> {
        [
            ("from", "2026-01-02T00:00:00.000000001Z"),
            ("to", "2026-01-09T00:00:00.000000001Z"),
            ("event_id", "4698"),
            ("system_field", "EventRecordID"),
            ("system_op", "eq"),
            ("system_value", "100001"),
            ("data_field", "TaskName"),
            ("data_op", "contains"),
            ("data_value", "\\demonstration"),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
    }

    #[test]
    fn evtx_query_defaults_and_typed_predicates() {
        let query = EvtxQuery::parse(&query_args()).unwrap();
        assert_eq!(query.event_id, Some(4698));
        assert_eq!(query.limit, 20);
        assert!(!query.descending);
        assert_eq!(query.system.unwrap().matcher, EvtxMatch::Decimal(100_001));
        assert_eq!(
            query.event_data.unwrap().matcher,
            EvtxMatch::Contains("\\demonstration".into())
        );
    }

    #[test]
    fn projection_suggests_only_the_unambiguous_canonical_system_name() {
        let mut args = query_args();
        args.insert("fields".into(), "system.eventid,EventData.*".into());
        let errors = evtx_argument_errors(&args);
        assert!(errors.contains(&"System.EventID"));
        assert!(!errors.iter().any(|message| message.contains("EventData.*")));
        assert!(EvtxQuery::parse(&args).is_err());
    }

    #[test]
    fn evtx_display_projection_accepts_only_bounded_literal_fields() {
        let mut args = query_args();
        args.insert(
            "fields".into(),
            "System.EventID,EventData.TaskContent".into(),
        );
        let query = EvtxQuery::parse(&args).unwrap();
        assert_eq!(
            query.fields[1],
            EvtxProjectionField {
                section: "EventData",
                name: "TaskContent".into()
            }
        );
        for value in [
            "System.Provider.Name",
            "EventData../TaskName",
            "EventData.*",
            "EventData.TaskName,EventData.TaskName",
            "",
        ] {
            args.insert("fields".into(), value.into());
            assert!(EvtxQuery::parse(&args).is_err());
        }
    }

    #[test]
    fn evtx_query_rejects_invalid_or_unbounded_selectors() {
        for (key, value) in [
            ("to", "2026-01-09T00:00:00.000000002Z"),
            ("to", "2026-01-02T00:00:00.000000001Z"),
            ("from", "2026-01-02T00:00:00+00:00"),
            ("event_id", "65536"),
            ("event_id", "+4698"),
            ("system_op", "contains"),
            ("system_value", "1e5"),
            ("system_field", "System.Provider"),
            ("data_field", "../TaskName"),
            ("data_value", "a\u{0000}b"),
            ("limit", "51"),
            ("order", "oldest"),
            ("path", "test.evtx"),
        ] {
            let mut args = query_args();
            args.insert(key.into(), value.into());
            assert!(EvtxQuery::parse(&args).is_err(), "{key}={value:?}");
        }
        for required in ["event_id", "data_op", "system_value", "from"] {
            let mut args = query_args();
            args.remove(required);
            assert!(EvtxQuery::parse(&args).is_err(), "missing {required}");
        }
    }

    #[test]
    fn evtx_query_scope_validates_case_and_organization_time_bounds() {
        use crate::{
            Case, CaseId, CaseScope, Decision, ExecutionMode, PolicyRules, ProposedCall, Severity,
            Tool, evaluate_with_rules,
        };
        let scope = "v2;sources=local;accounts=;projects=;hosts=fixture-host;from=2026-01-02T00:00:00Z;to=2026-01-10T00:00:00Z";
        let case = Case {
            id: CaseId::parse("00000000-0000-0000-0000-000000000018").unwrap(),
            title: "EVTX query scope".into(),
            severity: Severity::Medium,
            scope: scope.into(),
            sealed: false,
        };
        let proposal = ProposedCall {
            tool: Tool::EvtxQuery,
            args: query_args(),
        };
        let default = PolicyRules::default();
        let evaluate = |case: &Case, proposal: ProposedCall, rules: &PolicyRules| {
            evaluate_with_rules(case, proposal, 1, ExecutionMode::Attended, 0, rules)
        };
        assert!(matches!(
            evaluate(&case, proposal.clone(), &default),
            Decision::Allow(_)
        ));
        let restricted = PolicyRules {
            scope: Some(CaseScope::parse(&scope.replace("2026-01-10", "2026-01-07")).unwrap()),
            ..PolicyRules::default()
        };
        assert!(matches!(
            evaluate(&case, proposal.clone(), &restricted),
            Decision::Deny(_)
        ));
        let restricted_case = Case {
            scope: scope.replace("2026-01-02", "2026-01-04"),
            ..case
        };
        assert!(matches!(
            evaluate(&restricted_case, proposal, &default),
            Decision::Deny(_)
        ));
    }
}
