use super::{StructuredRecord, StructuredRecordError};
use irmind_domain::{EvtxFieldPredicate, EvtxMatch, EvtxQuery, IndexedTime};
use serde_json::Value;

/// A bounded view of the existing indexed EVTX projection. Callers must
/// authenticate both the source parser identity and its artifact before use.
pub struct EvtxFields(StructuredRecord, Option<IndexedTime>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvtxFieldResult {
    Match,
    Different,
    Unavailable,
}

impl EvtxFields {
    pub fn parse(json: &str) -> Result<Self, StructuredRecordError> {
        StructuredRecord::parse(json).map(|row| Self(row, None))
    }

    pub fn parse_indexed(
        json: &str,
        time: Option<IndexedTime>,
    ) -> Result<Self, StructuredRecordError> {
        let mut fields = Self::parse(json)?;
        if let Some(time) = time {
            if fields
                .time()
                .is_some_and(|source| source.instant() != time.instant())
            {
                return Err(StructuredRecordError::Format);
            }
            fields.1 = Some(time);
        }
        Ok(fields)
    }

    pub fn channel(&self) -> Option<&str> {
        string(self.system("Channel"))
    }

    pub fn computer(&self) -> Option<&str> {
        string(self.system("Computer"))
    }

    pub fn provider(&self) -> Option<&str> {
        string(field_path(
            self.system("Provider"),
            &["#attributes", "Name"],
        ))
    }

    pub fn event_id(&self) -> Option<u16> {
        u16::try_from(integer(self.system("EventID"), true)?).ok()
    }

    pub fn timestamp_text(&self) -> Option<&str> {
        string(field_path(
            self.system("TimeCreated"),
            &["#attributes", "SystemTime"],
        ))
    }

    pub fn time(&self) -> Option<IndexedTime> {
        self.1
            .or_else(|| IndexedTime::from_rfc3339(self.timestamp_text()?, false).ok())
    }

    pub fn data_string(&self, name: &str) -> Option<&str> {
        string(self.data(name))
    }

    pub(crate) fn data_u16(&self, name: &str) -> Option<u16> {
        u16::try_from(integer(self.data(name), true)?).ok()
    }

    pub fn matches(&self, query: &EvtxQuery) -> EvtxFieldResult {
        use EvtxFieldResult::{Different, Match, Unavailable};
        let results = [
            query
                .channel
                .as_ref()
                .map(|expected| compare(self.channel(), |value| value == expected)),
            query
                .provider
                .as_ref()
                .map(|expected| compare(self.provider(), |value| value == expected)),
            query
                .event_id
                .map(|expected| compare(self.event_id(), |value| value == expected)),
            query
                .system
                .as_ref()
                .map(|pred| matches_predicate(self.system_value(&pred.field), pred)),
            query
                .event_data
                .as_ref()
                .map(|pred| matches_predicate(self.data(&pred.field), pred)),
        ];
        if results.contains(&Some(Different)) {
            Different
        } else if results.contains(&Some(Unavailable)) {
            Unavailable
        } else {
            Match
        }
    }

    fn system(&self, name: &str) -> Option<&StructuredRecord> {
        field_path(Some(&self.0), &["Event", "System", name])
    }

    fn system_value(&self, name: &str) -> Option<&StructuredRecord> {
        if name != "UserID" {
            return self.system(name);
        }
        match (
            self.system(name),
            field_path(self.system("Security"), &["#attributes", "UserID"]),
        ) {
            (Some(direct), Some(attribute)) => {
                let direct_value = string(Some(direct))?;
                (Some(direct_value) == string(Some(attribute))).then_some(direct)
            }
            (one, other) => one.or(other),
        }
    }

    fn data(&self, name: &str) -> Option<&StructuredRecord> {
        field_path(Some(&self.0), &["Event", "EventData", name])
    }
}

fn field_path<'a>(
    mut value: Option<&'a StructuredRecord>,
    path: &[&str],
) -> Option<&'a StructuredRecord> {
    for wanted in path {
        let StructuredRecord::Object(fields) = value? else {
            return None;
        };
        value = fields
            .iter()
            .find_map(|(name, value)| (name == wanted).then_some(value));
    }
    value
}

fn scalar(value: Option<&StructuredRecord>) -> Option<&Value> {
    match value? {
        StructuredRecord::Scalar(value) => Some(value),
        StructuredRecord::Object(fields)
            if fields
                .iter()
                .all(|(name, _)| matches!(name.as_str(), "#text" | "#attributes")) =>
        {
            match field_path(value, &["#text"])? {
                StructuredRecord::Scalar(value) => Some(value),
                _ => None,
            }
        }
        _ => None,
    }
}

fn string(value: Option<&StructuredRecord>) -> Option<&str> {
    scalar(value)?.as_str()
}

fn integer(value: Option<&StructuredRecord>, canonical: bool) -> Option<u64> {
    let value = scalar(value)?;
    if let Some(number) = value.as_u64() {
        return Some(number);
    }
    let value = value.as_str()?;
    if value.len() > 20 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let integer = value.parse::<u64>().ok()?;
    (!canonical || integer.to_string() == value).then_some(integer)
}

fn matches_predicate(
    value: Option<&StructuredRecord>,
    predicate: &EvtxFieldPredicate,
) -> EvtxFieldResult {
    match &predicate.matcher {
        EvtxMatch::Decimal(expected) => {
            compare(integer(value, false), |actual| actual == *expected)
        }
        EvtxMatch::Equal(expected) => compare(string(value), |actual| actual == expected),
        EvtxMatch::Contains(part) => compare(string(value), |actual| actual.contains(part)),
    }
}

fn compare<T>(value: Option<T>, predicate: impl FnOnce(T) -> bool) -> EvtxFieldResult {
    match value.map(predicate) {
        Some(true) => EvtxFieldResult::Match,
        Some(false) => EvtxFieldResult::Different,
        None => EvtxFieldResult::Unavailable,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn approved_query_vectors_match_the_exact_rows() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../../docs/development/security-query-vectors/vectors.json"
        ))
        .unwrap();
        for example in vectors["evtx_queries"].as_array().unwrap() {
            let args = example["args"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(key, value)| {
                    let value = value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_owned);
                    (key.clone(), value)
                })
                .collect();
            let query = EvtxQuery::parse(&args);
            if example["expected"] == "invalid-arguments" {
                assert!(query.is_err(), "{}", example["id"]);
                continue;
            }
            let query = query.unwrap();
            let (from, to) = query.time.time_range().unwrap();
            let from = IndexedTime::from_rfc3339(from, false).unwrap().instant();
            let to = IndexedTime::from_rfc3339(to, false).unwrap().instant();
            let hits = vectors["evtx_source_rows"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|row| {
                    let fields = EvtxFields::parse(&row["fields"].to_string()).unwrap();
                    let instant = fields.time().unwrap().instant();
                    (from <= instant
                        && instant < to
                        && fields.matches(&query) == EvtxFieldResult::Match)
                        .then(|| serde_json::json!([row["source_sha256"], row["record_index"]]))
                })
                .collect();
            assert_eq!(
                Value::Array(hits),
                example["expected_rows"],
                "{}",
                example["id"]
            );
        }
    }

    #[test]
    fn ambiguous_and_mismatched_event_fields_remain_unavailable() {
        let query = EvtxQuery::parse(
            &[
                ("from", "2026-01-02T00:00:00Z"),
                ("to", "2026-01-03T00:00:00Z"),
                ("event_id", "4698"),
                ("data_field", "TaskName"),
                ("data_op", "contains"),
                ("data_value", "example"),
            ]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect(),
        )
        .unwrap();
        for candidate in [
            "null",
            "123",
            "[\"example\",\"other\"]",
            "{\"other\":\"example\"}",
        ] {
            let candidate: Value = serde_json::from_str(candidate).unwrap();
            let value = serde_json::json!({"Event": {
                "System": {"EventID": {"#text": "4698"}},
                "EventData": {"TaskName": candidate},
            }});
            let fields = EvtxFields::parse(&value.to_string()).unwrap();
            assert_eq!(fields.event_id(), Some(4698));
            assert_eq!(fields.matches(&query), EvtxFieldResult::Unavailable);
        }
        let duplicate = r#"{"Event":{"EventData":{"TaskName":"example","TaskName":"other"}}}"#;
        assert!(matches!(
            EvtxFields::parse(duplicate),
            Err(StructuredRecordError::Duplicate)
        ));
    }
}
