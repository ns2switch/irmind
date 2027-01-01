//! Selectable `CloudTrail` identifiers and presentation-only markers.
use super::Dimension;

pub(crate) const ARN: &str = "source.userIdentity.arn";
pub(crate) const MASKED_HELP: &str = "A masked value is not a filter and cannot establish absence. Copy the follow-up field and value from a CloudTrail row. For a named AWS identity, copy its exact name selector from the row. Use an AWSKEY_V1 case pseudonym only with the access-key field.";

fn marker_tag(tag: &str) -> bool {
    tag.starts_with("REDACTED_r")
        || tag.starts_with("PHONE_")
        || tag.starts_with("SECRET_")
        || tag.starts_with("EMAIL_")
        || tag.starts_with("URL_")
        || tag.starts_with("BLOB_")
        || tag.starts_with("AWS_ACCESS_KEY_")
        || tag.starts_with("AWSKEY_V1_")
        || matches!(
            tag,
            "REDACTED"
                | "MASKED"
                | "ENCODED_BLOB"
                | "HIDDEN_CONTENT_REMOVED"
                | "EVIDENCE_FIELD_UNAVAILABLE"
                | "STRUCTURED_RECORD_FORMAT_UNAVAILABLE"
                | "STRUCTURED_RECORD_LIMIT"
                | "UNTRUSTED_FIELD_REMOVED"
                | "UNTRUSTED_INSTRUCTION_REMOVED"
        )
}

pub(crate) fn display_marker(value: &str) -> bool {
    value
        .split(['[', '<'])
        .skip(1)
        .filter_map(|s| s.split_once([']', '>']).map(|(tag, _)| tag))
        .any(marker_tag)
}

const ACCOUNT_MARKER_PAIRS: [(char, char); 5] =
    [('<', '>'), ('[', ']'), ('‹', '›'), ('«', '»'), ('⟨', '⟩')];

/// Recognize a copied ARN whose display punctuation has been normalized by
/// a client. Only the ARN selector accepts the typographic marker spellings.
pub(crate) fn arn_display_marker(value: &str) -> bool {
    ACCOUNT_MARKER_PAIRS.iter().any(|&(open, close)| {
        value
            .split(open)
            .skip(1)
            .filter_map(|s| s.split_once(close))
            .any(|(tag, _)| marker_tag(tag))
    })
}

pub(crate) fn iam_selector(value: &str) -> Option<(&str, &str)> {
    let (kind, name) = value.strip_prefix("name:")?.split_once('/')?;
    let atom = |component: &str| {
        !component.is_empty()
            && component.len() <= 64
            && component
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
    };
    let valid = match kind {
        "user" | "role" | "federated-user" => atom(name),
        "assumed-role" => name
            .split_once('/')
            .is_some_and(|(role, session)| atom(role) && atom(session)),
        _ => false,
    };
    valid.then_some((kind, name))
}

fn arn_parts(arn: &str) -> Option<(&str, &str, &str, &str)> {
    let mut parts = arn.splitn(6, ':');
    if parts.next()? != "arn" {
        return None;
    }
    let partition = parts.next()?;
    if partition != "aws"
        && !partition.strip_prefix("aws-").is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return None;
    }
    let service = parts.next()?;
    if !parts.next()?.is_empty() {
        return None;
    }
    let account = parts.next()?;
    let resource = parts.next()?;
    if resource
        .bytes()
        .any(|b| !b.is_ascii_graphic() || b"*?[]<>:".contains(&b))
    {
        return None;
    }
    if service == "iam" && resource == "root" {
        return Some((partition, account, resource, ""));
    }
    let (kind, path) = resource.split_once('/')?;
    if path.split('/').any(str::is_empty) {
        return None;
    }
    let name = match (service, kind) {
        ("iam", "user" | "role") => path.rsplit('/').next()?,
        ("sts", "assumed-role" | "federated-user") => path,
        _ => return None,
    };
    Some((partition, account, kind, name))
}

pub(crate) fn iam_name(value: &str) -> Option<String> {
    let (_, _, kind, name) = arn_parts(value)?;
    let selector = format!("name:{kind}/{name}");
    iam_selector(&selector)?;
    Some(selector)
}

pub(crate) fn iam_matches(arn: &str, expected: &str) -> bool {
    arn_parts(arn)
        .and_then(|(_, account, kind, name)| {
            (account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit()))
                .then_some((kind, name))
        })
        .is_some_and(|identity| iam_selector(expected) == Some(identity))
}

/// Treat a copied, protected account as a name search across the acquired
/// accounts. The marker is never a selector or an account identifier.
pub(crate) fn masked_arn_name(value: &str) -> Option<String> {
    let (_, account, _, _) = arn_parts(value)?;
    let tag = ACCOUNT_MARKER_PAIRS
        .iter()
        .find_map(|&(open, close)| account.strip_prefix(open)?.strip_suffix(close))?;
    if value.len() > 512
        || !marker_tag(tag)
        || tag.is_empty()
        || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    iam_name(value)
}

pub(crate) fn arn_account(value: &str) -> Option<(&str, &str)> {
    let (partition, account, _, _) = arn_parts(value)?;
    (account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit()))
        .then_some((partition, account))
}

pub(crate) const ARN_MASKED_HELP: &str = "The protected ARN is not a usable resource name. Read its exact source hash and record index with raw_records (view=indexed), or copy the name selector from a CloudTrail row if one is shown. A protected value cannot establish absence.";

pub(crate) fn same_visible_iam_name(raw: &str, visible: &str) -> bool {
    let Some((_, _, raw_kind, raw_name)) = arn_parts(raw) else {
        return false;
    };
    let Some((_, _, visible_kind, visible_name)) = arn_parts(visible) else {
        return false;
    };
    raw_kind == visible_kind && raw_name == visible_name
}

pub(super) fn allowed(dimension: Dimension, value: &str) -> bool {
    if dimension == Dimension::AccessKey {
        return value.is_empty() || crate::case_aws_key::is_aws_key_alias(value);
    }
    if display_marker(value)
        || dimension == Dimension::PrincipalArn && arn_display_marker(value)
        || value.len() > 512
        || value.chars().any(char::is_control)
        || value.as_bytes().windows(20).any(|part| {
            (part[..4].eq_ignore_ascii_case(b"AKIA") || part[..4].eq_ignore_ascii_case(b"ASIA"))
                && part[4..].iter().all(u8::is_ascii_alphanumeric)
        })
    {
        return false;
    }
    match dimension {
        Dimension::PrincipalArn if value.starts_with("name:") => iam_selector(value).is_some(),
        Dimension::PrincipalArn if !value.is_empty() => {
            value.starts_with("arn:") && value.split(':').count() >= 6 && !value.contains('*')
        }
        Dimension::Account if !value.is_empty() => {
            value.len() == 12 && value.bytes().all(|b| b.is_ascii_digit())
        }
        _ => true,
    }
}

pub(crate) fn help_for_aggregate(dimension: Dimension, value: &str) -> &'static str {
    if display_marker(value) || dimension == Dimension::PrincipalArn && arn_display_marker(value) {
        return if dimension == Dimension::PrincipalArn {
            ARN_MASKED_HELP
        } else {
            MASKED_HELP
        };
    }
    match dimension {
        Dimension::PrincipalArn => {
            "Use an exact ARN or copy the name selector from a row. A name selector can match multiple accounts."
        }
        Dimension::Account => {
            "Use a twelve-digit account ID if it is available. If it is protected, group by identity and use the returned name selector."
        }
        Dimension::AccessKey => {
            "Use the AWSKEY_V1 pseudonym copied from this case for the access-key field."
        }
        _ => "Use a visible, case-sensitive value copied from a row.",
    }
}

pub(crate) fn follow_up(field: Dimension, value: &str) -> Option<serde_json::Value> {
    let named;
    let value = match field {
        Dimension::PrincipalArn => {
            named = iam_name(value)?;
            &named
        }
        Dimension::PrincipalId | Dimension::AccessKey => value,
        _ => return None,
    };
    if value.is_empty() || !allowed(field, value) {
        return None;
    }
    let mut selector = serde_json::json!({"filter_field":field.name(),"filter_value":value});
    if field == Dimension::PrincipalArn {
        selector["scope"] =
            serde_json::json!("Exact resource name. It can match multiple accounts.");
    }
    Some(selector)
}

pub(crate) fn follow_up_or_witness(
    field: Dimension,
    value: &str,
    citation: Option<&str>,
) -> Option<serde_json::Value> {
    if !matches!(
        field,
        Dimension::PrincipalArn | Dimension::PrincipalId | Dimension::AccessKey
    ) {
        return None;
    }
    follow_up(field, value).or_else(|| {
        let (hash, index) = citation?
            .strip_prefix('[')?
            .strip_suffix(']')?
            .split_once('#')?;
        irmind_domain::EvidenceHash::parse(hash).ok()?;
        index.parse::<u64>().ok()?;
        Some(serde_json::json!({
            "tool":"raw_records",
            "arguments":{"hash": hash, "index": index},
            "scope":"No usable identity filter. This lookup reads the exact witness record.",
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn placeholders_are_not_identities_and_followups_use_visible_names() {
        let masked = "arn:aws:iam::<PHONE_aabbccdd>:role/path/Observer";
        assert!(display_marker(masked));
        assert!(!allowed(Dimension::PrincipalArn, masked));
        let selection = follow_up(Dimension::PrincipalArn, masked);
        assert_eq!(
            selection
                .as_ref()
                .and_then(|item| item["filter_value"].as_str()),
            Some("name:role/Observer")
        );
        assert!(same_visible_iam_name(
            "arn:aws:iam::123456789012:role/path/Observer",
            masked
        ));
        assert!(iam_matches(
            "arn:aws:iam::123456789012:role/path/Observer",
            "name:role/Observer"
        ));
        assert!(!iam_matches(
            "arn:aws:iam::123456789012:user/path/Observer",
            "name:role/Observer"
        ));
        assert!(!allowed(
            Dimension::PrincipalId,
            "[AWSKEY_V1_0123456789abcdef0123456789abcdef]"
        ));
        assert!(!allowed(
            Dimension::AccessKey,
            "[EMAIL_V1_0123456789abcdef0123]"
        ));
        assert!(!allowed(Dimension::Account, "impossible"));
    }
    #[test]
    fn assumed_role_selector_preserves_role_and_session() {
        let arn = "arn:aws:sts::123456789012:assumed-role/Viewer/SyntheticSession";
        let selected = iam_name(arn);
        assert_eq!(
            selected.as_deref(),
            Some("name:assumed-role/Viewer/SyntheticSession")
        );
        assert!(iam_matches(
            arn,
            "name:assumed-role/Viewer/SyntheticSession"
        ));
        assert!(!iam_matches(
            arn,
            "name:assumed-role/Different/SyntheticSession"
        ));
        assert!(follow_up(Dimension::PrincipalArn, "arn:aws:iam::123456789012:root").is_none());
        assert!(display_marker("[UNTRUSTED_FIELD_REMOVED]"));
    }
    #[test]
    fn copied_names_only_discard_a_complete_account_marker() {
        for (arn, expected) in [
            (
                "arn:aws:iam::<PHONE_aabbccdd>:user/team/Reader",
                "name:user/Reader",
            ),
            (
                "arn:aws:iam::‹PHONE_aabbccdd›:user/team/Reader",
                "name:user/Reader",
            ),
            (
                "arn:aws:sts::<PHONE_aabbccdd>:federated-user/Reader",
                "name:federated-user/Reader",
            ),
            (
                "arn:aws:sts::<PHONE_aabbccdd>:assumed-role/Observer/Read",
                "name:assumed-role/Observer/Read",
            ),
        ] {
            assert_eq!(masked_arn_name(arn).as_deref(), Some(expected));
        }
        for arn in [
            "arn:aws:iam::<PHONE_aabbccdd>:root",
            "arn:aws:iam::<PHONE_aabbccdd>:user/[REDACTED_r1]/Reader",
            "arn:aws:sts::<PHONE_aabbccdd>:assumed-role/Observer/[REDACTED_r1]",
            "arn:aws:sts::12<PHONE_aabbccdd>:federated-user/Reader",
            "arn:aws:iam::<PHONE_aabbccdd>:user/Reader*",
        ] {
            assert!(masked_arn_name(arn).is_none());
        }
    }

    #[test]
    fn protected_identity_falls_back_to_a_specific_evidence_record() {
        let hash = "ab".repeat(32);
        let citation = format!("[{hash}#17]");
        let record = follow_up_or_witness(
            Dimension::PrincipalArn,
            "arn:aws:iam::<PHONE_aabbccdd>:root",
            Some(&citation),
        );
        assert_eq!(
            record.as_ref().and_then(|value| value["tool"].as_str()),
            Some("raw_records")
        );
        assert_eq!(
            record
                .as_ref()
                .and_then(|value| value["arguments"]["index"].as_str()),
            Some("17")
        );
    }
}
