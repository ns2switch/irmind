//! Candidate keys derived from decoded originals, independent of mapping rules.
//! Encoded tokens are hints. The original supplies the answer and its citation.

use irmind_domain::{EvtxQuery, SourceDiscriminator, SourceRecordV1, SourceValue};
use sha2::{Digest, Sha256};
mod guard;
pub(super) use guard::Preparation;

pub(super) const VERSION: &str = "native-keys-guarded-v1";
pub(super) const GUARD_METADATA: &str = "irmind.native.guard";
const PROTECTED: u64 = u64::MAX;
const GROUP_BITS: u32 = 60;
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
            ("json", _)
                if ["eventName", "eventSource", "errorCode"]
                    .iter()
                    .any(|field| lookup(fields, &[*field]).is_some()) =>
            {
                Self([
                    token(&["eventName"]),
                    token(&["eventSource"]),
                    token(&["errorCode"]),
                ])
            }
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

    fn confirm_evtx_projection(self, text: &str) -> Self {
        // The query marks rows outside its bounded structured projection as
        // unavailable. Such rows must survive the native prefilter.
        let Ok(fields) = irmind_app::EvtxFields::parse(text) else {
            return Self::default();
        };
        let projected = [
            fields.event_id().map_or(0, |id| u64::from(id) + 1),
            fields.provider().map_or(0, fingerprint),
            fields.channel().map_or(0, fingerprint),
        ];
        Self(std::array::from_fn(|index| {
            if self.0[index] == projected[index] {
                self.0[index]
            } else {
                0
            }
        }))
    }

    fn in_group(self, group: u64) -> Self {
        Self(self.0.map(|key| match key {
            0 | PROTECTED => key,
            key => (group << GROUP_BITS) | (key & ((1 << GROUP_BITS) - 1)),
        }))
    }

    pub(super) fn event_filter(query: &irmind_app::event_query::EventQuery) -> Self {
        let groups: &[(&str, u64, [&str; 3])] = &[
            ("parser-json", 2, ["eventName", "eventSource", "errorCode"]),
            (
                "parser-linux",
                3,
                ["MESSAGE_ID", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER"],
            ),
            ("parser-linux", 4, ["", "syslog.appname", ""]),
            ("parser-linux", 6, ["records.type", "records.key", ""]),
            ("parser-syslog", 5, ["", "syslog.appname", ""]),
        ];
        for (parser, group, fields) in groups {
            if query
                .parser
                .as_deref()
                .is_some_and(|requested| requested != *parser)
            {
                continue;
            }
            let mut keys =
                Self(fields.map(|path| query.native_equality(path).map_or(0, fingerprint)));
            if *group == 6 && keys.0[0] != 0 {
                keys.0[0] = 1 << (keys.0[0] % u64::from(GROUP_BITS));
            }
            if keys.has_filter() {
                return keys.in_group(*group);
            }
        }
        Self::default()
    }

    pub(super) const fn column(&self, index: usize) -> u64 {
        self.0[index]
    }

    pub(super) fn evtx_filter(query: &EvtxQuery) -> Self {
        let keys = [
            query.event_id.map_or(0, |id| u64::from(id) + 1),
            query.provider.as_deref().map_or(0, fingerprint),
            query.channel.as_deref().map_or(0, fingerprint),
        ];
        if query.provider.is_some() && keys[1] == 0 || query.channel.is_some() && keys[2] == 0 {
            Self::default()
        } else {
            Self(keys).in_group(1)
        }
    }

    pub(super) fn has_filter(self) -> bool {
        self.0.into_iter().any(|key| key != 0)
    }

    pub(super) fn proves_mismatch(&self, indexed: Self) -> bool {
        let mut mismatch = false;
        for (slot, (wanted, actual)) in self.0.into_iter().zip(indexed.0).enumerate() {
            if wanted == 0 {
                continue;
            }
            let group = wanted >> GROUP_BITS;
            if actual == 0 || actual == PROTECTED || actual >> GROUP_BITS != group {
                return false;
            }
            mismatch |= if slot == 0 && group == 6 {
                wanted & actual & ((1 << GROUP_BITS) - 1) == 0
            } else {
                wanted != actual
            };
        }
        mismatch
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
        mask |= 1 << (kind % u64::from(GROUP_BITS));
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
        assert!(!wanted.proves_mismatch(Keys::from_columns([5, 0, 9])));
        assert!(wanted.proves_mismatch(Keys::from_columns([4, 5, 0])));
    }

    #[allow(clippy::unwrap_used)]
    fn source_fixture(format: &str, dataset: Option<&str>, fields: &str) -> SourceRecordV1 {
        use irmind_app::source_mapping::json::{SourceJsonLimits, decode_json_fields};
        use irmind_domain::{DecodeAnnotationsV1, EventOrigin, EvidenceHash, SourceFormatV1};
        use std::collections::BTreeMap;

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
    }

    #[test]
    fn keys_come_from_discriminators_and_native_fields_without_a_mapping() {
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
            assert_eq!(
                Keys::from_record(&source_fixture(format, dataset, row)).0,
                expected
            );
        }
        let audit = source_fixture(
            "linux",
            Some("auditd"),
            r#"{"records":[{"type":"SYSCALL","key":"my-rule"},{"type":"EOE"}]}"#,
        );
        assert_eq!(
            Keys::from_record(&audit).0,
            [
                (1 << (fingerprint("SYSCALL") % u64::from(GROUP_BITS)))
                    | (1 << (fingerprint("EOE") % u64::from(GROUP_BITS))),
                fingerprint("my-rule"),
                0
            ]
        );
    }

    #[test]
    fn only_queryable_evtx_keys_can_prove_a_mismatch() {
        let key = Keys::from_columns([18, fingerprint("Example"), fingerprint("System")]);
        let available = r##"{"Event":{"System":{"EventID":17,"Provider":{"#attributes":{"Name":"Example"}},"Channel":"System"}}}"##;
        assert_eq!(key.confirm_evtx_projection(available).0, key.0);
        let different_code = available.replace(":17,", ":23,");
        assert_eq!(
            key.confirm_evtx_projection(&different_code).0,
            [0, key.0[1], key.0[2]]
        );
        let oversized = format!("{}{}", " ".repeat(16 * 1024), available);
        assert_eq!(key.confirm_evtx_projection(&oversized).0, [0; 3]);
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
