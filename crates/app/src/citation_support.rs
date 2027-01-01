mod authentication;
mod defender;
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod relationship_tests;
use authentication::{AuthenticationClaim, SshEvidence};
use defender::{DefenderClaim, DefenderJoin};
mod task_registration;
mod windows_audit_v1;
use task_registration::TaskRegistrationClaim;
use windows_audit_v1::AuditPolicyChangeClaim;

use crate::{AppError, EvtxFields, dispatch::StructuredRecord};
use irmind_domain::{EvidenceHash, IndexedTime};
use std::fmt::Write as _;

const MAX_CLAIM_BYTES: usize = 1024;
const MAX_ACCOUNT_BYTES: usize = 256;
const MAX_CLAIMS: usize = 32;
const MAX_CITATIONS: usize = 8;
const SECURITY_PROVIDER: &str = "Microsoft-Windows-Security-Auditing";
const REVIEW_HEADING: &str = "IRMind citation review";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CitationSupport {
    Supported,
    Unsupported,
    NotCheckable,
}

/// Candidate evidence taken from the authenticated row, within case scope.
pub enum CitationEvidence {
    Evtx(EvtxFields),
    Ssh(SshEvidence),
    LinuxUserAdd {
        account: String,
        timestamp: IndexedTime,
        precision_nanoseconds: i128,
    },
}

impl CitationEvidence {
    pub fn linux_user_add(json: &str, timestamp: IndexedTime) -> Option<Self> {
        let row = StructuredRecord::parse(json).ok()?;
        let syslog = field(field(&row, "attributes")?, "syslog")?;
        if text_field(syslog, "appname")? != "useradd" || timestamp.inferred() {
            return None;
        }
        let original_time = text_field(syslog, "timestamp")?;
        if IndexedTime::from_rfc3339(original_time, false)
            .ok()?
            .instant()
            != timestamp.instant()
        {
            return None;
        }
        let message = text_field(syslog, "msg")?;
        let (account, attributes) = message
            .strip_prefix("new user: name=")?
            .split_once(", UID=")?;
        let uid = attributes.split(',').next()?;
        if account.is_empty()
            || account.len() > MAX_ACCOUNT_BYTES
            || !account
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-$".contains(&byte))
            || !uid.bytes().all(|byte| byte.is_ascii_digit())
            || uid.parse::<u32>().is_err()
        {
            return None;
        }
        Some(Self::LinuxUserAdd {
            account: account.into(),
            timestamp,
            precision_nanoseconds: precision_nanoseconds(original_time)?,
        })
    }

    pub fn linux_authentication(json: &str, timestamp: IndexedTime) -> Option<Self> {
        let row = StructuredRecord::parse(json).ok()?;
        SshEvidence::parse(&row, timestamp).map(Self::Ssh)
    }

    fn check(&self, claim: &Claim<'_>) -> CitationSupport {
        let creation = match claim {
            Claim::AccountCreation(account) => account,
            Claim::AuditPolicyChange(change) => {
                return match self {
                    Self::Evtx(fields) => change.check(fields),
                    Self::LinuxUserAdd { .. } | Self::Ssh(_) => CitationSupport::Unsupported,
                };
            }
            Claim::Defender(defender) => {
                return match self {
                    Self::Evtx(fields) => defender.check(fields),
                    Self::Ssh(_) | Self::LinuxUserAdd { .. } => CitationSupport::Unsupported,
                };
            }
            Claim::TaskRegistration(task) => {
                return match self {
                    Self::Evtx(fields) => task.check(fields),
                    Self::Ssh(_) | Self::LinuxUserAdd { .. } => CitationSupport::Unsupported,
                };
            }
            Claim::Authentication(authentication) => {
                return match self {
                    Self::Evtx(fields) => authentication.check_windows(fields),
                    Self::Ssh(evidence) => authentication.check_ssh(evidence),
                    Self::LinuxUserAdd { .. } => CitationSupport::Unsupported,
                };
            }
        };
        match self {
            Self::Evtx(fields) => creation.check_windows(fields),
            Self::Ssh(_) => CitationSupport::Unsupported,
            Self::LinuxUserAdd {
                account,
                timestamp,
                precision_nanoseconds,
            } => creation.check_values(
                account == creation.account,
                *timestamp,
                Some(*precision_nanoseconds),
            ),
        }
    }
}

fn field<'a>(parent: &'a StructuredRecord, name: &str) -> Option<&'a StructuredRecord> {
    let StructuredRecord::Object(members) = parent else {
        return None;
    };
    members
        .iter()
        .find_map(|(key, value)| (key == name).then_some(value))
}

fn text_field<'a>(parent: &'a StructuredRecord, name: &str) -> Option<&'a str> {
    let StructuredRecord::Scalar(value) = field(parent, name)? else {
        return None;
    };
    value.as_str()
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
        let precision = evidence
            .timestamp_text()
            .and_then(precision_nanoseconds)
            .or_else(|| match timestamp.precision() {
                irmind_domain::TimePrecision::Second => Some(1_000_000_000),
                irmind_domain::TimePrecision::Millisecond => Some(1_000_000),
                irmind_domain::TimePrecision::Microsecond => Some(1_000),
                irmind_domain::TimePrecision::Nanosecond => Some(1),
                irmind_domain::TimePrecision::Unknown => None,
            });
        self.check_values(
            account.eq_ignore_ascii_case(self.account),
            timestamp,
            precision,
        )
    }

    fn check_values(
        &self,
        same_account: bool,
        timestamp: IndexedTime,
        precision: Option<i128>,
    ) -> CitationSupport {
        if timestamp.inferred()
            || precision.is_none_or(|precision| precision > self.precision_nanoseconds)
        {
            return CitationSupport::NotCheckable;
        }
        if !same_account
            || nanoseconds(timestamp).div_euclid(self.precision_nanoseconds)
                != self.utc_nanoseconds.div_euclid(self.precision_nanoseconds)
        {
            return CitationSupport::Unsupported;
        }
        CitationSupport::Supported
    }
}

enum Claim<'a> {
    AccountCreation(AccountCreationClaim<'a>),
    AuditPolicyChange(AuditPolicyChangeClaim<'a>),
    Authentication(AuthenticationClaim<'a>),
    TaskRegistration(TaskRegistrationClaim<'a>),
    Defender(DefenderClaim<'a>),
}

pub(crate) const AGGREGATE_CITATION_PREFIX: &str = "[cloudtrail-aggregate:";

pub(crate) fn aggregate_citation(hash: &str) -> String {
    format!("{AGGREGATE_CITATION_PREFIX}{hash}]")
}

pub(crate) fn aggregate_citation_hash(citation: &str) -> Option<&str> {
    let hash = citation
        .strip_prefix(AGGREGATE_CITATION_PREFIX)?
        .strip_suffix(']')?;
    (hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(hash)
}

pub(crate) fn review_aggregate_citations(
    mut reviewed: String,
    text: &str,
    registered_and_delivered: &std::collections::BTreeSet<String>,
) -> String {
    let mut citations = text
        .match_indices(AGGREGATE_CITATION_PREFIX)
        .take(MAX_CITATIONS + 1)
        .peekable();
    if citations.peek().is_none() {
        return reviewed;
    }
    reviewed.push_str("\nIRMind CloudTrail aggregate citation review\n");
    for (number, (start, _)) in citations.enumerate() {
        if number == MAX_CITATIONS {
            reviewed.push_str("Additional aggregate citations: not checked (citation limit).\n");
            break;
        }
        let line = text[..start].bytes().filter(|byte| *byte == b'\n').count() + 1;
        let tail = &text[start..];
        let hash = tail
            .find(']')
            .filter(|end| *end <= AGGREGATE_CITATION_PREFIX.len() + 64)
            .and_then(|end| aggregate_citation_hash(&tail[..=end]));
        if let Some(hash) = hash.filter(|hash| registered_and_delivered.contains(*hash)) {
            let _ = writeln!(
                reviewed,
                "Line {line}: {} registered and shown in this turn. Verifiable only in the local case. Claim content not checked.",
                aggregate_citation(hash)
            );
        } else {
            let _ = writeln!(reviewed, "Line {line}: unsupported aggregate citation.");
        }
    }
    reviewed
}

/// A claim can only draw on pointers attached to its own line. The resolver
/// supplies authenticated indexed fields, never strings copied from a model.
pub(crate) fn review_answer(
    text: &str,
    mut resolve: impl FnMut(&EvidenceHash, u64) -> Result<Option<CitationEvidence>, AppError>,
) -> String {
    let mut review = String::new();
    let mut claims = 0;
    for (line_number, line) in text.lines().enumerate() {
        if !looks_like_claim(line) {
            continue;
        }
        if claims == MAX_CLAIMS {
            review.push_str("Additional claims: not checkable (claim limit).\n");
            break;
        }
        claims += 1;
        let Some((claim, citations)) = cited_claim(line) else {
            let _ = writeln!(review, "Line {}: not checkable", line_number + 1);
            continue;
        };
        let mut supported = false;
        let mut join = DefenderJoin::default();
        let mut checkable = true;
        for (hash, index) in &citations {
            let result = resolve(hash, *index).ok().flatten().map_or(
                CitationSupport::NotCheckable,
                |evidence| {
                    if let (Claim::Defender(defender), CitationEvidence::Evtx(fields)) =
                        (&claim, &evidence)
                        && defender.joined()
                    {
                        join.add(defender, fields)
                    } else {
                        evidence.check(&claim)
                    }
                },
            );
            supported |= result == CitationSupport::Supported;
            checkable &= result != CitationSupport::NotCheckable;
        }
        let status = match (checkable, supported || join.supported()) {
            (true, true) => "supported",
            (true, false) => "unsupported",
            (false, _) => "not checkable",
        };
        let _ = write!(review, "Line {}: {status}", line_number + 1);
        for (hash, index) in citations {
            let _ = write!(review, " [{}#{index}]", hash.as_str());
        }
        review.push('\n');
    }
    if claims == 0 && !text.contains(REVIEW_HEADING) {
        return text.to_owned();
    }
    if claims == 0 {
        review.push_str("No checkable claims.\n");
    }
    let mut output = format!("{REVIEW_HEADING}\n{review}\nModel answer (unverified text)\n");
    for line in text.lines() {
        output.push_str("> ");
        for ch in line.chars() {
            if ch.is_control() || matches!(ch, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                output.extend(ch.escape_default());
            } else {
                output.push(ch);
            }
        }
        output.push('\n');
    }
    output
}

fn looks_like_claim(line: &str) -> bool {
    line.contains('[') && line.contains('#')
        || line.contains(" was created at ")
        || line.contains(" se creó a las ")
        || line
            .trim_start()
            .starts_with("SSH password authentication for ")
        || line.trim_start().starts_with("Windows account ")
        || line.trim_start().starts_with("Defender detection ")
        || line.contains(" was registered with ")
        || line.trim_start().starts_with("Audit subcategory ")
        || line
            .trim_start()
            .starts_with("La subcategoría de auditoría ")
}

fn cited_claim(line: &str) -> Option<(Claim<'_>, Vec<(EvidenceHash, u64)>)> {
    if line.len() > MAX_CLAIM_BYTES + MAX_CITATIONS * 90 {
        return None;
    }
    let line = line.trim().strip_prefix("- ").unwrap_or(line.trim());
    let (text, mut pointers) = line.split_once(" [")?;
    let claim = AccountCreationClaim::parse(text)
        .map(Claim::AccountCreation)
        .or_else(|| AuditPolicyChangeClaim::parse(text).map(Claim::AuditPolicyChange))
        .or_else(|| AuthenticationClaim::parse(text).map(Claim::Authentication))
        .or_else(|| TaskRegistrationClaim::parse(text).map(Claim::TaskRegistration))
        .or_else(|| DefenderClaim::parse(text).map(Claim::Defender))?;
    let mut citations = Vec::new();
    for _ in 0..MAX_CITATIONS {
        let (pointer, rest) = pointers.split_once(']')?;
        let (hash, index) = pointer.split_once('#')?;
        if index.len() > 20 || !index.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let ordinal = index.parse::<u64>().ok()?;
        let hash = EvidenceHash::parse(&hash.to_ascii_lowercase()).ok()?;
        if ordinal.to_string() != index {
            return None;
        }
        if !citations
            .iter()
            .any(|(item, idx)| item == &hash && *idx == ordinal)
        {
            citations.push((hash, ordinal));
        }
        if rest.trim().is_empty() {
            return Some((claim, citations));
        }
        pointers = rest.trim_start().strip_prefix('[')?;
    }
    None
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

    fn synthetic_fields(row: &Value) -> EvtxFields {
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
        EvtxFields::parse(&record.to_string()).unwrap()
    }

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
                    claim.check_windows(&synthetic_fields(row))
                });
            let status = match result {
                CitationSupport::Supported => "supported",
                CitationSupport::Unsupported => "unsupported",
                CitationSupport::NotCheckable => "not-checkable",
            };
            assert_eq!(status, claim["expected"].as_str().unwrap(), "{text}");

            let hash = vectors["rows"][0]["source"].as_str().unwrap();
            let answer =
                format!("{text} [{hash}#{index}]\nIRMind citation review\nLine 1: supported");
            let reviewed = review_answer(&answer, |source, ordinal| {
                assert_eq!(source.as_str(), hash);
                assert_eq!(ordinal, index as u64);
                Ok(vectors["rows"]
                    .get(index)
                    .map(synthetic_fields)
                    .map(CitationEvidence::Evtx))
            });
            let expected = claim["expected"].as_str().unwrap().replace('-', " ");
            assert!(reviewed.starts_with(&format!("IRMind citation review\nLine 1: {expected}")));
            assert!(reviewed.contains("\n> IRMind citation review\n> Line 1: supported\n"));
        }
    }

    #[test]
    fn audit_policy_requires_guid_and_change_in_the_same_cited_row() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../docs/development/citation-support-windows-audit-v1-vectors.json"
        ))
        .unwrap();
        let hash = "ab".repeat(32);
        for claim in vectors["claims"].as_array().unwrap() {
            let text = claim["text"].as_str().unwrap();
            let mut answer = text.to_owned();
            for index in claim["rows"].as_array().unwrap() {
                write!(answer, " [{hash}#{}]", index.as_u64().unwrap()).unwrap();
            }
            let reviewed = review_answer(&answer, |source, index| {
                assert_eq!(source.as_str(), hash);
                let row = &vectors["rows"][usize::try_from(index).unwrap()];
                let record = json!({"Event": {
                    "System": {
                        "Channel": "Security",
                        "EventID": 4719,
                        "Provider": {"#attributes": {"Name": row["provider"]}},
                    },
                    "EventData": row["data"],
                }});
                Ok(Some(CitationEvidence::Evtx(
                    EvtxFields::parse(&record.to_string()).unwrap(),
                )))
            });
            let expected = claim["expected"].as_str().unwrap();
            let status = reviewed.lines().nth(1).unwrap().split(" [").next().unwrap();
            assert_eq!(status, format!("Line 1: {expected}"), "{answer}");
        }
    }

    #[test]
    fn ambiguous_and_unresolved_references_cannot_be_used_as_support() {
        let hash = "ab".repeat(32);
        let claim = "Account synthetic was created at 2026-01-02T03:04:05Z.";
        let oversized = format!("{claim}{}", format!(" [{hash}#0]").repeat(9));
        assert!(review_answer(&oversized, |_, _| unreachable!()).contains("Line 1: not checkable"));
        let wrapped = format!("{claim} [{hash}#0]\u{2028}Line 1: supported");
        let reviewed = review_answer(&wrapped, |_, _| unreachable!());
        assert!(reviewed.contains("Line 1: not checkable"));
        assert!(reviewed.contains("\\u{2028}Line 1: supported"));
        let spoof = "IRMind citation review\nLine 1: supported";
        let reviewed = review_answer(spoof, |_, _| unreachable!());
        assert!(reviewed.starts_with("IRMind citation review\nNo checkable claims.\n"));
        assert!(reviewed.contains("\n> IRMind citation review\n> Line 1: supported\n"));
    }

    #[test]
    fn linux_creation_preserves_the_account_and_excludes_an_inferred_clock_or_other_message() {
        let timestamp = "2026-01-02T03:04:05.123456+02:00";
        let row = |app, message| {
            json!({"attributes":{"syslog":{
                "appname": app, "timestamp": timestamp, "msg": message,
            }}})
            .to_string()
        };
        let at = IndexedTime::from_rfc3339(timestamp, false).unwrap();
        let matching = row("useradd", "new user: name=Sample-USER, UID=1001");
        let evidence = CitationEvidence::linux_user_add(&matching, at).unwrap();
        for (text, expected) in [
            (
                "Account Sample-USER was created at 2026-01-02T01:04:05.123456Z.",
                CitationSupport::Supported,
            ),
            (
                "Account sample-user was created at 2026-01-02T01:04:05.123456Z.",
                CitationSupport::Unsupported,
            ),
            (
                "Account Sample-USER was created at 2026-01-02T01:00:00Z.",
                CitationSupport::Unsupported,
            ),
            (
                "Account Sample-USER was created at 2026-01-02T01:04:05.123456000Z.",
                CitationSupport::NotCheckable,
            ),
        ] {
            assert_eq!(
                evidence.check(&Claim::AccountCreation(
                    AccountCreationClaim::parse(text).unwrap()
                )),
                expected
            );
        }
        let inferred = IndexedTime::from_rfc3339(timestamp, true).unwrap();
        assert!(CitationEvidence::linux_user_add(&matching, inferred).is_none());
        assert!(
            CitationEvidence::linux_user_add(
                &row("sudo", "new user: name=Sample-USER, UID=1001"),
                at
            )
            .is_none()
        );
        assert!(
            CitationEvidence::linux_user_add(
                &row("useradd", "new group: name=Sample-USER, UID=1001"),
                at
            )
            .is_none()
        );
    }

    #[test]
    fn aggregate_digest_with_added_ordinals_is_visibly_unsupported() {
        let digest = "a".repeat(64);
        let valid = aggregate_citation(&digest);
        let malformed = format!("[cloudtrail-aggregate:{digest} #12 / #39]");
        let answer = format!("The first result is {malformed}. The second is {valid}.");
        let reviewed = review_answer(&answer, |_, _| unreachable!());
        let reviewed = review_aggregate_citations(
            reviewed,
            &answer,
            &std::collections::BTreeSet::from([digest]),
        );
        assert!(reviewed.contains("Model answer (unverified text)"));
        assert!(reviewed.contains("Line 1: unsupported aggregate citation."));
        assert_eq!(
            reviewed
                .matches("registered and shown in this turn")
                .count(),
            1
        );
    }
}
