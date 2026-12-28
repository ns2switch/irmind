//! Candidate keys derived from decoded originals, independent of mapping rules.
//! Encoded tokens are hints. The original supplies the answer and its citation.

use irmind_domain::{EvtxQuery, SourceValue};
use sha2::{Digest, Sha256};
mod guard;
pub(super) use guard::Preparation;

pub(super) const VERSION: &str = "native-keys-guarded-v3";
pub(super) const GUARD_METADATA: &str = "irmind.native.guard";
const PROTECTED: u64 = u64::MAX;
const GROUP_BITS: u32 = 60;
pub(super) const METADATA: &str = "irmind.native.index";
pub(super) const COLUMNS: [&str; 3] = ["native_action", "native_service", "native_detail"];

#[derive(Clone, Copy, Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Keys([u64; COLUMNS.len()]);

impl Keys {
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
        if query
            .parser
            .as_deref()
            .is_none_or(|parser| parser == "parser-linux")
        {
            return Self([
                query
                    .native_equality("request.method")
                    .map_or(0, fingerprint),
                0,
                query
                    .native_unsigned_equality("status")
                    .filter(|code| (100..=599).contains(code))
                    .unwrap_or(0),
            ])
            .in_group(7);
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

pub(super) const MAX_SOURCE_BYTES: usize = 64 * 1024;
