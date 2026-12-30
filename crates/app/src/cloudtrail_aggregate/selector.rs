//! Selectable `CloudTrail` identifiers and presentation-only markers.
use super::Dimension;

pub(crate) const ARN: &str = "source.userIdentity.arn";
pub(crate) const MASKED_HELP: &str = "A masked value is not a filter and cannot establish absence. Copy the follow-up field and value from a CloudTrail row. For an IAM user or role, use its exact name:user/Name or name:role/Name selector. Use an AWSKEY_V1 case pseudonym only with the access-key field.";

pub(crate) fn display_marker(value: &str) -> bool {
    value
        .split(['[', '<'])
        .skip(1)
        .filter_map(|s| s.split_once([']', '>']).map(|(tag, _)| tag))
        .any(|tag| {
            tag.starts_with("REDACTED_r")
                || tag.starts_with("PHONE_")
                || tag.starts_with("SECRET_")
                || tag.starts_with("EMAIL_")
                || tag.starts_with("URL_")
                || tag.starts_with("BLOB_")
                || tag.starts_with("AWS_ACCESS_KEY_")
                || tag.starts_with("AWSKEY_V1_")
                || matches!(tag, "REDACTED" | "MASKED")
        })
}

pub(crate) fn iam_selector(value: &str) -> Option<(&str, &str)> {
    let (kind, name) = value.strip_prefix("name:")?.split_once('/')?;
    ((kind == "user" || kind == "role")
        && !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b)))
    .then_some((kind, name))
}

fn arn_parts(arn: &str) -> Option<(&str, &str, &str)> {
    let mut parts = arn.splitn(6, ':');
    if parts.next()? != "arn"
        || !parts.next()?.starts_with("aws")
        || parts.next()? != "iam"
        || !parts.next()?.is_empty()
    {
        return None;
    }
    let account = parts.next()?;
    let (kind, path) = parts.next()?.split_once('/')?;
    Some((account, kind, path.rsplit('/').next()?))
}

pub(crate) fn iam_name(value: &str) -> Option<String> {
    let (_, kind, name) = arn_parts(value)?;
    let selector = format!("name:{kind}/{name}");
    iam_selector(&selector)?;
    Some(selector)
}

pub(crate) fn iam_matches(arn: &str, expected: &str) -> bool {
    arn_parts(arn)
        .and_then(|(account, kind, name)| {
            (account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit()))
                .then_some((kind, name))
        })
        .is_some_and(|identity| iam_selector(expected) == Some(identity))
}

pub(crate) fn same_visible_iam_name(raw: &str, visible: &str) -> bool {
    let Some((_, raw_kind, raw_name)) = arn_parts(raw) else {
        return false;
    };
    let Some((_, visible_kind, visible_name)) = arn_parts(visible) else {
        return false;
    };
    raw_kind == visible_kind && raw_name == visible_name
}

pub(super) fn allowed(dimension: Dimension, value: &str) -> bool {
    if dimension == Dimension::AccessKey {
        return value.is_empty() || crate::case_aws_key::is_aws_key_alias(value);
    }
    if display_marker(value)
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
    if display_marker(value) {
        return MASKED_HELP;
    }
    match dimension {
        Dimension::PrincipalArn => {
            "Use an exact ARN or an exact IAM name:user/Name or name:role/Name from a row's follow-up selector. Name selectors can match multiple accounts."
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
    let name = (field == Dimension::PrincipalArn)
        .then(|| iam_name(value))
        .flatten();
    let value = name.as_deref().unwrap_or(value);
    if !matches!(
        field,
        Dimension::PrincipalArn | Dimension::PrincipalId | Dimension::AccessKey
    ) || value.is_empty()
        || !allowed(field, value)
    {
        return None;
    }
    let mut selector = serde_json::json!({"filter_field":field.name(),"filter_value":value});
    if name.is_some() {
        selector["scope"] = serde_json::json!("Exact IAM name; it can match multiple accounts.");
    }
    Some(selector)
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
}
