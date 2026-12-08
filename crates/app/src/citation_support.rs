use crate::EvtxFields;
use irmind_domain::IndexedTime;

const MAX_CLAIM_BYTES: usize = 1024;
const MAX_ACCOUNT_BYTES: usize = 256;
const SECURITY_PROVIDER: &str = "Microsoft-Windows-Security-Auditing";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CitationSupport {
    Supported,
    Unsupported,
    NotCheckable,
}

/// A claim with a registered relationship, evaluated only against exact,
/// authenticated citations selected by the caller.
pub struct AccountCreationClaim<'a> {
    account: &'a str,
    utc_nanoseconds: i128,
    precision_nanoseconds: i128,
}

impl<'a> AccountCreationClaim<'a> {
    pub fn parse(text: &'a str) -> Option<Self> {
        if text.len() > MAX_CLAIM_BYTES || text.chars().any(char::is_control) {
            return None;
        }
        let text = text.trim().strip_suffix('.')?;
        let (account, timestamp) = text
            .strip_prefix("Account ")
            .and_then(|text| text.split_once(" was created at "))
            .or_else(|| {
                text.strip_prefix("La cuenta ")?
                    .split_once(" se creó a las ")
            })?;
        if account.is_empty()
            || account.len() > MAX_ACCOUNT_BYTES
            || account
                .chars()
                .any(|c| !c.is_alphanumeric() && !"_.-\\@$".contains(c))
        {
            return None;
        }
        let explicit_utc;
        let timestamp = if let Some(value) = timestamp.strip_suffix(" UTC") {
            let (date, time) = value.split_once(' ')?;
            explicit_utc = format!("{date}T{time}Z");
            &explicit_utc
        } else {
            timestamp
        };
        let instant = IndexedTime::from_rfc3339(timestamp, false).ok()?;
        let precision_nanoseconds = precision_nanoseconds(timestamp)?;
        Some(Self {
            account,
            utc_nanoseconds: nanoseconds(instant),
            precision_nanoseconds,
        })
    }

    pub fn check_windows(&self, evidence: &EvtxFields) -> CitationSupport {
        let Some((channel, provider, event_id)) = evidence
            .channel()
            .zip(evidence.provider())
            .zip(evidence.event_id())
            .map(|((channel, provider), event_id)| (channel, provider, event_id))
        else {
            return CitationSupport::NotCheckable;
        };
        if channel != "Security" || provider != SECURITY_PROVIDER || event_id != 4720 {
            return CitationSupport::Unsupported;
        }
        let Some((account, timestamp)) =
            evidence.data_string("TargetUserName").zip(evidence.time())
        else {
            return CitationSupport::NotCheckable;
        };
        if evidence
            .timestamp_text()
            .and_then(precision_nanoseconds)
            .is_none_or(|precision| precision > self.precision_nanoseconds)
        {
            return CitationSupport::NotCheckable;
        }
        if !account.eq_ignore_ascii_case(self.account)
            || nanoseconds(timestamp).div_euclid(self.precision_nanoseconds)
                != self.utc_nanoseconds.div_euclid(self.precision_nanoseconds)
        {
            return CitationSupport::Unsupported;
        }
        CitationSupport::Supported
    }
}

fn nanoseconds(time: IndexedTime) -> i128 {
    let instant = time.instant();
    i128::from(instant.unix_micros()) * 1_000 + i128::from(instant.submicro_nanos())
}

fn precision_nanoseconds(timestamp: &str) -> Option<i128> {
    let digits = timestamp
        .get(19..)?
        .strip_prefix('.')
        .map_or(0, |fraction| {
            fraction.bytes().take_while(u8::is_ascii_digit).count()
        });
    let digits = u32::try_from(digits).ok()?;
    Some(10_i128.pow(9u32.checked_sub(digits)?))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn account_creation_requires_the_approved_relationship_in_the_cited_row() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../docs/development/citation-support-vectors.json"
        ))
        .unwrap();
        for claim in vectors["claims"].as_array().unwrap() {
            let text = claim["text"].as_str().unwrap();
            let index = usize::try_from(claim["rows"][0].as_u64().unwrap()).unwrap();
            let result = AccountCreationClaim::parse(text)
                .zip(vectors["rows"].get(index))
                .map_or(CitationSupport::NotCheckable, |(claim, row)| {
                    let record = json!({"Event": {
                        "System": {
                            "Channel": "Security",
                            "EventID": row["event_id"],
                            "Provider": {"#attributes": {"Name": row["provider"]}},
                            "TimeCreated": {"#attributes": {"SystemTime": row["timestamp"]}},
                        },
                        "EventData": {
                            "TargetUserName": row["target_account"],
                            "SubjectUserName": row["subject_account"],
                            "Comment": row["comment"],
                        },
                    }});
                    claim.check_windows(&EvtxFields::parse(&record.to_string()).unwrap())
                });
            let status = match result {
                CitationSupport::Supported => "supported",
                CitationSupport::Unsupported => "unsupported",
                CitationSupport::NotCheckable => "not-checkable",
            };
            assert_eq!(status, claim["expected"].as_str().unwrap(), "{text}");
        }
    }
}
