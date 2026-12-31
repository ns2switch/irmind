//! Names in the source registry are bound to an authenticated decoder. The
//! common registry is read directly from the signed `CommonEvent` payload.
use irmind_domain::{CommonEventV1, CommonField, CommonFieldType, CommonValue, IndexedTime};
use serde_json::{Value, json};
use std::{borrow::Cow, cmp::Ordering};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Kind {
    Text,
    Unsigned,
    Boolean,
    Ip,
    Time,
}

pub(super) struct Descriptor<'a> {
    root: &'static str,
    field: &'a str,
    pub kind: Kind,
    pub evtx_integer: bool,
}

impl Descriptor<'_> {
    pub(super) fn get<'a>(&self, value: &'a Value) -> Option<&'a Value> {
        let root = value.get(self.root)?;
        if self.root == "common" {
            return root.get(self.field);
        }
        self.field
            .split('.')
            .try_fold(root, |value, field| value.get(field))
    }

    pub(super) fn scalar<'a>(&self, raw: &'a Value) -> Option<Cow<'a, Value>> {
        if !self.evtx_integer {
            return Some(Cow::Borrowed(raw));
        }
        // The EVTX System schema declares these fields as integers. The
        // decoder's text and #text forms retain their original presentation.
        let raw = raw
            .as_object()
            .and_then(|fields| fields.get("#text"))
            .unwrap_or(raw);
        if raw.is_u64() {
            return Some(Cow::Borrowed(raw));
        }
        let text = raw.as_str()?;
        let integer = text.parse::<u64>().ok()?;
        (integer.to_string() == text).then(|| Cow::Owned(Value::from(integer)))
    }
}

const LINUX: &[&str] = &[
    "MESSAGE_ID",
    "_SYSTEMD_UNIT",
    "SYSLOG_IDENTIFIER",
    "records.type",
    "records.key",
    "syslog.timestamp",
    "syslog.hostname",
    "syslog.appname",
    "syslog.procid",
    "syslog.msg",
    "sshd.verb",
    "sshd.method",
    "sshd.user",
    "sshd.from",
    "sshd.port",
    "sudo.user",
    "sudo.COMMAND",
];
const CLOUDTRAIL: &[&str] = &[
    "eventName",
    "eventTime",
    "eventSource",
    "eventID",
    "requestID",
    "awsRegion",
    "sourceIPAddress",
    "recipientAccountId",
    "errorCode",
    "errorMessage",
    "userAgent",
    "userIdentity.arn",
    "userIdentity.accountId",
    "userIdentity.type",
    "userIdentity.principalId",
    "requestParameters.roleArn",
    "responseElements.ConsoleLogin",
];
const CLOUDTRAIL_ADDITIONAL: &[&str] = &[
    "userIdentity.sessionContext.sessionIssuer.type",
    "userIdentity.sessionContext.sessionIssuer.arn",
    "userIdentity.sessionContext.sessionIssuer.principalId",
    "userIdentity.sessionContext.sessionIssuer.accountId",
    "userIdentity.sessionContext.sessionIssuer.userName",
    "requestParameters.bucketName",
    "requestParameters.key",
    "requestParameters.userName",
    "requestParameters.policyArn",
];
const CLOUDTRAIL_TRANSFER_FIELDS: &[&str] = &[
    "additionalEventData.bytesTransferredOut",
    "additionalEventData.bytesTransferredIn",
];

pub(super) fn lookup_for_row<'a>(
    parser: &str,
    name: &'a str,
    schema: crate::GuardRecordSchema,
) -> Option<Descriptor<'a>> {
    if parser == "parser-json"
        && schema != crate::GuardRecordSchema::CloudTrail
        && name.strip_prefix("source.").is_some_and(|field| {
            CLOUDTRAIL_ADDITIONAL.contains(&field)
                || field == "readOnly"
                || CLOUDTRAIL_TRANSFER_FIELDS.contains(&field)
                || crate::case_aws_key::AWS_ACCESS_KEY_FIELDS.contains(&field)
        })
    {
        return None;
    }
    lookup(parser, name)
}

const ENTRA: &[&str] = &[
    "Type",
    "ResultType",
    "ResultDescription",
    "UserPrincipalName",
    "UserId",
    "Id",
    "IPAddress",
    "AppId",
    "AppDisplayName",
    "OperationName",
    "Category",
    "CorrelationId",
    "Result",
    "TimeGenerated",
    "properties.userPrincipalName",
    "properties.ipAddress",
    "properties.status.errorCode",
];
const AWS_FLOW: &[&str] = &[
    "columns.srcaddr",
    "columns.dstaddr",
    "columns.srcport",
    "columns.dstport",
    "columns.protocol",
    "columns.packets",
    "columns.bytes",
    "columns.action",
    "columns.log-status",
];
const AZURE_FLOW: &[&str] = &[
    "columns.sourceIP",
    "columns.destinationIP",
    "columns.sourcePort",
    "columns.destinationPort",
    "columns.protocol",
    "columns.flowDirection",
    "columns.flowState",
    "columns.trafficDecision",
    "columns.packetsSent",
    "columns.packetsReceived",
    "columns.bytesSent",
    "columns.bytesReceived",
];
const GCP_FLOW: &[(&str, Kind)] = &[
    ("jsonPayload.connection.src_ip", Kind::Ip),
    ("jsonPayload.connection.dest_ip", Kind::Ip),
    ("jsonPayload.connection.src_port", Kind::Unsigned),
    ("jsonPayload.connection.dest_port", Kind::Unsigned),
    ("jsonPayload.connection.protocol", Kind::Unsigned),
    ("jsonPayload.start_time", Kind::Time),
    ("jsonPayload.end_time", Kind::Time),
    ("jsonPayload.reporter", Kind::Text),
];
const PACKET_FIELDS: &[(&str, Kind)] = &[
    ("packet_index", Kind::Unsigned),
    ("decoded_offset", Kind::Text),
    ("captured_length", Kind::Unsigned),
    ("original_length", Kind::Unsigned),
    ("transport_data_bytes", Kind::Unsigned),
    ("source_ip", Kind::Ip),
    ("destination_ip", Kind::Ip),
    ("source_port", Kind::Unsigned),
    ("destination_port", Kind::Unsigned),
    ("transport", Kind::Text),
    ("network_protocol", Kind::Text),
    ("tcp_flags", Kind::Unsigned),
    ("snapshot_truncated", Kind::Boolean),
    ("dns.name", Kind::Text),
    ("dns.response", Kind::Boolean),
    ("http.method", Kind::Text),
    ("http.host", Kind::Text),
    ("http.uri", Kind::Text),
    ("tls.sni", Kind::Text),
    ("tls.offered_version", Kind::Text),
    ("notice", Kind::Text),
];
const PARSERS: &[&str] = &[
    "parser-evtx",
    "parser-linux",
    "parser-syslog",
    "parser-json",
    "parser-entra",
    "parser-vpc-flow",
    "parser-azure-flow",
    "parser-gcp-flow",
    "parser-pcap",
];

pub(super) fn family(request: &str, parser: &str) -> bool {
    match request {
        "linux-auth" => parser == "parser-linux",
        "windows-events" => parser == "parser-evtx",
        "flow-logs" => matches!(
            parser,
            "parser-vpc-flow" | "parser-azure-flow" | "parser-gcp-flow"
        ),
        _ => false,
    }
}

pub(super) fn known_field(field: &str) -> Option<Descriptor<'_>> {
    PARSERS.iter().find_map(|parser| lookup(parser, field))
}

pub(super) fn lookup<'a>(parser: &str, name: &'a str) -> Option<Descriptor<'a>> {
    if let Some(field) = name.strip_prefix("common.") {
        let kind = if field == "event.code" {
            Kind::Text
        } else {
            match CommonField::parse(field).ok()?.value_type() {
                CommonFieldType::Boolean => Kind::Boolean,
                CommonFieldType::Ip => Kind::Ip,
                CommonFieldType::Port
                | CommonFieldType::Pid
                | CommonFieldType::Unsigned
                | CommonFieldType::HttpStatus => Kind::Unsigned,
                CommonFieldType::Time => Kind::Time,
                CommonFieldType::TextList | CommonFieldType::DnsAnswers => return None,
                _ => Kind::Text,
            }
        };
        return Some(Descriptor {
            root: "common",
            field,
            kind,
            evtx_integer: false,
        });
    }
    let field = name.strip_prefix("source.")?;
    let kind = match parser {
        "parser-evtx" => {
            if [
                "Event.System.EventID",
                "Event.System.EventRecordID",
                "Event.System.Level",
                "Event.System.Task",
                "Event.System.Opcode",
            ]
            .contains(&field)
            {
                Kind::Unsigned
            } else if field
                .strip_prefix("Event.EventData.")
                .is_some_and(|p| !p.contains('.'))
                || ["Event.System.Channel", "Event.System.Computer"].contains(&field)
            {
                Kind::Text
            } else {
                return None;
            }
        }
        "parser-linux" if field == "status" => Kind::Unsigned,
        "parser-linux" if field == "request.method" || LINUX.contains(&field) => Kind::Text,
        "parser-syslog" if field.starts_with("syslog.") && LINUX.contains(&field) => Kind::Text,
        "parser-json" if field == "readOnly" => Kind::Boolean,
        "parser-json" if CLOUDTRAIL_TRANSFER_FIELDS.contains(&field) => Kind::Unsigned,
        "parser-json"
            if CLOUDTRAIL.contains(&field)
                || CLOUDTRAIL_ADDITIONAL.contains(&field)
                || crate::case_aws_key::AWS_ACCESS_KEY_FIELDS.contains(&field) =>
        {
            Kind::Text
        }
        "parser-entra" if ENTRA.contains(&field) => {
            if field == "properties.status.errorCode" {
                Kind::Unsigned
            } else {
                Kind::Text
            }
        }
        "parser-vpc-flow" if AWS_FLOW.contains(&field) => Kind::Text,
        "parser-azure-flow" if AZURE_FLOW.contains(&field) => Kind::Text,
        "parser-gcp-flow" => GCP_FLOW.iter().find(|(path, _)| *path == field)?.1,
        "parser-pcap" => PACKET_FIELDS.iter().find(|(path, _)| *path == field)?.1,
        _ => return None,
    };
    Some(Descriptor {
        root: "source",
        field,
        kind,
        evtx_integer: parser == "parser-evtx" && kind == Kind::Unsigned,
    })
}

pub fn common_values(event: &CommonEventV1, include_event_code: bool) -> Value {
    let mut fields: serde_json::Map<String, Value> = event
        .context()
        .fields()
        .filter_map(|(name, value)| {
            Some((
                name.as_str().into(),
                match value {
                    CommonValue::Boolean(v) => Value::Bool(*v),
                    CommonValue::Unsigned(v) => json!(v),
                    CommonValue::Text(v) => json!(v.as_str()),
                    CommonValue::Ip(v) => json!(v.to_string()),
                    CommonValue::Hash(v) => json!(v.value()),
                    CommonValue::Time(v) => json!(v.to_rfc3339()),
                    CommonValue::Direction(v) => json!(v.as_str()),
                    CommonValue::TextList(_) | CommonValue::DnsAnswers(_) => return None,
                },
            ))
        })
        .collect();
    if include_event_code
        && event.schema() == irmind_domain::CommonEventSchema::V2
        && let Some(code) = event.event().code()
    {
        fields.insert("event.code".into(), Value::String(code.into()));
    }
    Value::Object(fields)
}

pub(super) fn accepts(kind: Kind, value: &Value) -> bool {
    match kind {
        Kind::Text => value.is_string(),
        Kind::Unsigned => value.is_u64(),
        Kind::Boolean => value.is_boolean(),
        Kind::Ip => value
            .as_str()
            .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok()),
        Kind::Time => value
            .as_str()
            .is_some_and(|s| IndexedTime::from_rfc3339(s, false).is_ok()),
    }
}

pub(super) fn equals(kind: Kind, value: &Value, other: &Value) -> Option<bool> {
    Some(match kind {
        Kind::Ip => {
            value.as_str()?.parse::<std::net::IpAddr>().ok()?
                == other.as_str()?.parse::<std::net::IpAddr>().ok()?
        }
        Kind::Time => order(kind, value, other)?.is_eq(),
        _ if accepts(kind, other) => value == other,
        _ => return None,
    })
}

pub(super) fn order(kind: Kind, value: &Value, other: &Value) -> Option<Ordering> {
    match kind {
        Kind::Unsigned => Some(value.as_u64()?.cmp(&other.as_u64()?)),
        Kind::Time => {
            let time = |value: &Value| {
                Some(
                    IndexedTime::from_rfc3339(value.as_str()?, false)
                        .ok()?
                        .instant(),
                )
            };
            Some(time(value)?.cmp(&time(other)?))
        }
        _ => None,
    }
}

/// Reduce a screened record without copying unapproved nested objects.
/// Keep the original paths so the subsequent guard pass sees the same field types.
pub(crate) fn cloudtrail_excerpt(screened: &str, limit: usize) -> Option<String> {
    let body = screened
        .split_once("\nContentGuard: ")
        .map_or(screened, |(body, _)| body);
    let source: Value = serde_json::from_str(body).ok()?;
    let payload = source
        .get("source")
        .filter(|source| source.is_object())
        .unwrap_or(&source);
    let mut fields = serde_json::Map::new();
    let mut omitted_fields = 0;
    for field in CLOUDTRAIL
        .iter()
        .copied()
        .chain(CLOUDTRAIL_ADDITIONAL.iter().copied())
        .chain(crate::case_aws_key::AWS_ACCESS_KEY_FIELDS.iter().copied())
        .chain(["readOnly", "additionalEventData.bytesTransferredOut"])
    {
        let value = field
            .split('.')
            .try_fold(payload, |parent, key| parent.get(key));
        let Some(value) = value.filter(|value| !value.is_array() && !value.is_object()) else {
            continue;
        };
        let mut candidate = fields.clone();
        let mut parent = &mut candidate;
        let mut path = field.split('.').peekable();
        while let Some(component) = path.next() {
            if path.peek().is_some() {
                parent = parent
                    .entry(component)
                    .or_insert_with(|| json!({}))
                    .as_object_mut()?;
            } else {
                parent.insert(component.into(), value.clone());
            }
        }
        candidate.insert(
            "cloudtrail_projection_omitted_fields".into(),
            json!(
                CLOUDTRAIL.len()
                    + CLOUDTRAIL_ADDITIONAL.len()
                    + 2
                    + crate::case_aws_key::AWS_ACCESS_KEY_FIELDS.len()
            ),
        );
        if serde_json::to_string(&candidate).ok()?.len() <= limit {
            fields = candidate;
        } else {
            omitted_fields += 1;
        }
    }
    if fields.is_empty() {
        return None;
    }
    fields.insert(
        "cloudtrail_projection_omitted_fields".into(),
        json!(omitted_fields),
    );
    serde_json::to_string(&fields).ok()
}

#[cfg(test)]
mod cloudtrail_scope_tests {
    use super::*;
    use crate::GuardRecordSchema;

    #[test]
    fn new_cloudtrail_fields_require_the_authenticated_cloudtrail_schema() {
        let field = "source.requestParameters.bucketName";
        assert!(lookup_for_row("parser-json", field, GuardRecordSchema::CloudTrail).is_some());
        assert!(lookup_for_row("parser-json", field, GuardRecordSchema::Generic).is_none());
        assert!(lookup_for_row("parser-evtx", field, GuardRecordSchema::Evtx).is_none());
        assert!(
            lookup_for_row(
                "parser-json",
                "source.eventName",
                GuardRecordSchema::Generic
            )
            .is_some()
        );
    }
}
