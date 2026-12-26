//! Candidate keys derived from decoded originals, independent of mapping rules.
//! Encoded tokens are hints. The original supplies the answer and its citation.

use irmind_domain::{EvtxQuery, SourceDiscriminator, SourceRecordV1, SourceValue};
use sha2::{Digest, Sha256};

pub(super) const VERSION: &str = "native-keys-v1";
pub(super) const METADATA: &str = "irmind.native.index";
pub(super) const COLUMNS: [&str; 3] = ["native_action", "native_service", "native_detail"];

#[derive(Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Keys([u64; COLUMNS.len()]);

impl Keys {
    pub(super) fn from_record(source: &SourceRecordV1) -> Self {
        if source.annotations().partial() {
            return Self::default();
        }
        let format = source.format();
        let fields = source.fields();
        let discriminator = |key| format.discriminators().get(&key).map(String::as_str);
        let text = |path: &[&str]| lookup(fields, path).and_then(SourceValue::as_text);
        let token = |path: &[&str]| text(path).map_or(0, fingerprint);
        let code = |path: &[&str]| lookup(fields, path).map_or(0, http_status);
        let web = |method, status| Self([token(method), 0, code(status)]);
        match (format.id(), discriminator(SourceDiscriminator::Dataset)) {
            ("evtx", _) => Self([
                discriminator(SourceDiscriminator::RecordType)
                    .and_then(|code| code.parse::<u16>().ok())
                    .map_or(0, |code| u64::from(code) + 1),
                discriminator(SourceDiscriminator::Provider).map_or(0, fingerprint),
                discriminator(SourceDiscriminator::Channel).map_or(0, fingerprint),
            ]),
            ("json", _) if text(&["eventSource"]).is_some() => Self([
                token(&["eventName"]),
                token(&["eventSource"]),
                token(&["errorCode"]),
            ]),
            ("linux", Some("journald")) => Self([
                token(&["MESSAGE_ID"]),
                token(&["_SYSTEMD_UNIT"]),
                token(&["SYSLOG_IDENTIFIER"]),
            ]),
            ("linux", Some("auditd")) => audit(fields),
            ("linux", Some("http-access")) => web(&["request", "method"], &["status"]),
            ("linux", _) => Self([0, token(&["syslog", "appname"]), 0]),
            ("syslog" | "syslog-gzip", _) => Self([0, token(&["app-name"]), 0]),
            ("iis-w3c", _) => web(&["cs-method"], &["sc-status"]),
            ("aws-elb-access", _) => web(&["request_method"], &["elb_status_code"]),
            ("aws-s3-access", _) => Self([
                token(&["operation"]),
                token(&["request_method"]),
                code(&["http_status"]),
            ]),
            // Unrecognized fields remain candidates. Use exact native paths,
            // never a value derived from event classification or free text.
            _ => Self([token(&["action"]), token(&["service"]), 0]),
        }
    }

    pub(super) const fn column(&self, index: usize) -> u64 {
        self.0[index]
    }

    pub(super) fn evtx_filter(query: &EvtxQuery) -> Self {
        Self([
            query.event_id.map_or(0, |id| u64::from(id) + 1),
            query.provider.as_deref().map_or(0, fingerprint),
            query.channel.as_deref().map_or(0, fingerprint),
        ])
    }

    pub(super) fn has_filter(self) -> bool {
        self.0.into_iter().any(|key| key != 0)
    }

    pub(super) fn proves_mismatch(&self, indexed: Self) -> bool {
        self.0
            .into_iter()
            .zip(indexed.0)
            .any(|(wanted, actual)| wanted != 0 && actual != 0 && wanted != actual)
    }

    pub(super) const fn from_columns(values: [u64; COLUMNS.len()]) -> Self {
        Self(values)
    }
}

fn lookup<'a>(value: &'a SourceValue, path: &[&str]) -> Option<&'a SourceValue> {
    path.iter()
        .try_fold(value, |current, part| current.field(part))
}

/// Only bounded native identifiers qualify. No original text or secret-bearing
/// fields enter the index. Tokens are comparison hints, never displayed fields.
fn fingerprint(token: &str) -> u64 {
    if token.is_empty()
        || token.len() > 128
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._- /&:".contains(&byte))
        || token
            .split(|character: char| !character.is_ascii_alphanumeric())
            .any(|part| part.starts_with("AKIA") || part.starts_with("ASIA"))
    {
        return 0;
    }
    let digest = Sha256::digest(token.as_bytes());
    let mut prefix = [0; 8];
    prefix.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(prefix).max(1)
}

fn http_status(value: &SourceValue) -> u64 {
    let code = match value {
        SourceValue::Number(number) => number.as_str(),
        value => match value.as_text() {
            Some(code) => code,
            None => return 0,
        },
    };
    code.parse::<u64>()
        .ok()
        .filter(|code| (100..=599).contains(code))
        .unwrap_or(0)
}

fn audit(fields: &SourceValue) -> Keys {
    let Some(SourceValue::Array(records)) = fields.field("records") else {
        return Keys::default();
    };
    let mut mask = 0;
    let mut available = true;
    let mut rule = None;
    for record in records {
        let kind = record
            .field("type")
            .and_then(SourceValue::as_text)
            .map_or(0, fingerprint);
        available &= kind != 0;
        mask |= 1 << (kind % 64);
        if let Some(value) = record.field("key").and_then(SourceValue::as_text) {
            let code = fingerprint(value);
            rule = Some(rule.map_or(code, |prior| if prior == code { code } else { 0 }));
        }
    }
    Keys([if available { mask } else { 0 }, rule.unwrap_or(0), 0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_key_never_disproves_a_match() {
        let wanted = Keys::from_columns([4, 8, 0]);
        assert!(!wanted.proves_mismatch(Keys::from_columns([0, 0, 0])));
        assert!(!wanted.proves_mismatch(Keys::from_columns([4, 0, 9])));
        assert!(wanted.proves_mismatch(Keys::from_columns([4, 5, 0])));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn keys_come_from_discriminators_and_native_fields_without_a_mapping() {
        use irmind_app::source_mapping::json::{SourceJsonLimits, decode_json_fields};
        use irmind_domain::{DecodeAnnotationsV1, EventOrigin, EvidenceHash, SourceFormatV1};
        use std::collections::BTreeMap;

        let record = |format: &str, dataset: Option<&str>, fields: &str| {
            let selectors = dataset.map_or_else(BTreeMap::new, |value: &str| {
                BTreeMap::from([(SourceDiscriminator::Dataset, value.to_owned())])
            });
            SourceRecordV1::try_new(
                EventOrigin::try_new(
                    EvidenceHash::from_bytes([7; 32]),
                    0,
                    None,
                    "parser-test",
                    "1",
                )
                .unwrap(),
                "synthetic.log",
                None,
                SourceFormatV1::try_new(format, "1", selectors).unwrap(),
                decode_json_fields(fields.as_bytes(), SourceJsonLimits::default()).unwrap(),
                DecodeAnnotationsV1::default(),
            )
            .unwrap()
        };
        let cases = [
            (
                "json",
                None,
                r#"{"eventName":"ListExample","eventSource":"example.amazonaws.com","errorCode":"Denied"}"#,
                [
                    fingerprint("ListExample"),
                    fingerprint("example.amazonaws.com"),
                    fingerprint("Denied"),
                ],
            ),
            (
                "linux",
                Some("journald"),
                r#"{"_SYSTEMD_UNIT":"example.service","SYSLOG_IDENTIFIER":"example","MESSAGE_ID":"8f8995"}"#,
                [
                    fingerprint("8f8995"),
                    fingerprint("example.service"),
                    fingerprint("example"),
                ],
            ),
            (
                "linux",
                Some("demo"),
                r#"{"syslog":{"appname":"example","msg":"Plain evidence"}}"#,
                [0, fingerprint("example"), 0],
            ),
            (
                "linux",
                Some("http-access"),
                r#"{"request":{"method":"POST"},"status":302}"#,
                [fingerprint("POST"), 0, 302],
            ),
            (
                "syslog",
                None,
                r#"{"app-name":"example","message":"Plain evidence"}"#,
                [0, fingerprint("example"), 0],
            ),
            (
                "iis-w3c",
                None,
                r#"{"cs-method":"PUT","sc-status":"206"}"#,
                [fingerprint("PUT"), 0, 206],
            ),
            (
                "unknown",
                None,
                r#"{"action":{},"service":null,"message":"application command"}"#,
                [0, 0, 0],
            ),
        ];
        for (format, dataset, row, expected) in cases {
            assert_eq!(Keys::from_record(&record(format, dataset, row)).0, expected);
        }
        let audit = record(
            "linux",
            Some("auditd"),
            r#"{"records":[{"type":"SYSCALL","key":"my-rule"},{"type":"EOE"}]}"#,
        );
        assert_eq!(
            Keys::from_record(&audit).0,
            [
                (1 << (fingerprint("SYSCALL") % 64)) | (1 << (fingerprint("EOE") % 64)),
                fingerprint("my-rule"),
                0
            ]
        );
    }

    #[test]
    fn unrepresentable_keys_remain_unknown() {
        for token in [
            "",
            "AKIA0123456789ABCDEF",
            "ASIA0123456789ABCDEF",
            "login\tother",
            "x=y; z",
        ] {
            assert_eq!(fingerprint(token), 0);
        }
        assert_eq!(fingerprint(&"a".repeat(129)), 0);
        assert_ne!(fingerprint("Microsoft-Windows-Security-Auditing"), 0);
    }
}
