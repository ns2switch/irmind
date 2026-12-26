//! Certify only the native values preserved by the same evidence projection
//! and screening used at query time.
use super::{Keys, PROTECTED};
use crate::parquet_store::scan::event_query::{
    MAX_SOURCE_BYTES, evidence_projection, source_fields, source_value,
};
use irmind_app::{ContentGuard, GuardRecordSchema, SourceDecoder};
use irmind_domain::{CommonEventV1, SourceDiscriminator, SourceRecordV1};
use serde_json::Value;

pub(in crate::parquet_store) struct Preparation<'a> {
    guard: &'a dyn ContentGuard,
    decoder: &'a dyn SourceDecoder,
    identity: String,
}

impl<'a> Preparation<'a> {
    pub(in crate::parquet_store) fn new(
        guard: &'a dyn ContentGuard,
        decoder: &'a dyn SourceDecoder,
    ) -> Option<Self> {
        Some(Self {
            guard,
            decoder,
            identity: guard.native_index_identity()?,
        })
    }

    pub(in crate::parquet_store) fn identity(&self) -> &str {
        &self.identity
    }

    pub(in crate::parquet_store) fn certify(
        &self,
        source: &SourceRecordV1,
        raw: &str,
        event: &CommonEventV1,
        cloudtrail: bool,
    ) -> Keys {
        let keys = Keys::from_record(source);
        if source.annotations().partial()
            || raw.len() > MAX_SOURCE_BYTES
            || event.timestamp().is_none()
        {
            return Keys::from_columns([PROTECTED; 3]);
        }
        if !keys.has_filter() {
            return keys;
        }
        let parser = source.origin().parser();
        if parser == "parser-evtx" {
            return self.certify_evtx(raw, keys);
        }
        let dataset = source
            .format()
            .discriminators()
            .get(&SourceDiscriminator::Dataset)
            .map(String::as_str);
        let Some((group, fields, schema)) = projection_route(parser, dataset, cloudtrail) else {
            return Keys::from_columns([PROTECTED; 3]);
        };
        let projected = if matches!(group, 4 | 5) && !raw.starts_with('{') {
            self.decoder
                .indexed_event_fields(raw)
                .and_then(source_value)
        } else {
            source_fields(raw, parser, source.origin().parser_version(), None)
        };
        let Some(projected) = projected else {
            return Keys::from_columns([PROTECTED; 3]);
        };
        let mut visible = keys.0;
        let with_code = event.event().code().is_some();
        for include_code in [false, true]
            .into_iter()
            .take(if with_code { 2 } else { 1 })
        {
            let projection = evidence_projection(event, raw, Some(&projected), include_code);
            let Ok(screened) = self
                .guard
                .screen_evidence_record(&projection.to_string(), schema)
            else {
                return Keys::from_columns([PROTECTED; 3]);
            };
            let Ok(screened) = serde_json::from_str::<Value>(body(&screened.text)) else {
                return Keys::from_columns([PROTECTED; 3]);
            };
            for (index, field) in fields.iter().enumerate() {
                if group == 6 && index < 2 {
                    if !audit_member_is_visible(
                        &projection,
                        &screened,
                        if index == 0 { "type" } else { "key" },
                    ) {
                        visible[index] = PROTECTED;
                    }
                    continue;
                }
                let (raw, screened) = (
                    field_value(&projection, field),
                    field_value(&screened, field),
                );
                if visible[index] != 0
                    && (raw != screened
                        || raw.and_then(Value::as_str).map(super::fingerprint)
                            != Some(keys.0[index]))
                {
                    visible[index] = PROTECTED;
                }
            }
        }
        Keys::from_columns(visible).in_group(group)
    }
    fn certify_evtx(&self, raw: &str, keys: Keys) -> Keys {
        let Ok(screened) = self
            .guard
            .screen_evidence_record(raw, GuardRecordSchema::Evtx)
        else {
            return Keys::from_columns([PROTECTED; 3]);
        };
        let original = keys.confirm_evtx_projection(raw);
        let checked = original.confirm_evtx_projection(body(&screened.text));
        keys.retain_visible(checked, 1)
    }
}

fn projection_route(
    parser: &str,
    dataset: Option<&str>,
    cloudtrail: bool,
) -> Option<(u64, [&'static str; 3], GuardRecordSchema)> {
    Some(match (parser, dataset, cloudtrail) {
        ("parser-json", _, _) => (
            2,
            ["eventName", "eventSource", "errorCode"],
            if cloudtrail {
                GuardRecordSchema::CloudTrail
            } else {
                GuardRecordSchema::Generic
            },
        ),
        ("parser-linux", Some("journald"), _) => (
            3,
            ["MESSAGE_ID", "_SYSTEMD_UNIT", "SYSLOG_IDENTIFIER"],
            GuardRecordSchema::Generic,
        ),
        ("parser-linux", Some(dataset), _) if !matches!(dataset, "auditd" | "http-access") => {
            (4, ["", "syslog.appname", ""], GuardRecordSchema::Generic)
        }
        ("parser-linux", Some("auditd"), _) => (
            6,
            ["records.type", "records.key", ""],
            GuardRecordSchema::Generic,
        ),
        ("parser-syslog", _, _) => (5, ["", "syslog.appname", ""], GuardRecordSchema::Generic),
        _ => return None,
    })
}

impl Keys {
    fn retain_visible(self, checked: Self, group: u64) -> Self {
        Self(std::array::from_fn(|index| {
            if self.0[index] == checked.0[index] {
                self.0[index]
            } else {
                PROTECTED
            }
        }))
        .in_group(group)
    }
}

fn field_value<'a>(projection: &'a Value, field: &str) -> Option<&'a Value> {
    field
        .split('.')
        .try_fold(projection.get("source")?, |value, field| value.get(field))
}

fn body(screened: &str) -> &str {
    screened
        .split_once("\nContentGuard: ")
        .map_or(screened, |(body, _)| body)
}

fn audit_member_is_visible(original: &Value, screened: &Value, field: &str) -> bool {
    let (Some(original), Some(screened)) = (
        original["source"]["records"].as_array(),
        screened["source"]["records"].as_array(),
    ) else {
        return false;
    };
    original.len() == screened.len()
        && original.iter().zip(screened).all(|(original, screened)| {
            original.get(field) == screened.get(field)
                && original.get(field).is_none_or(|value| {
                    value
                        .as_str()
                        .is_some_and(|text| super::fingerprint(text) != 0)
                })
        })
}
