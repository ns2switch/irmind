use crate::app_api::{GuardRecordSchema, StructuredRecord};
use serde_json::Value;

// The exact field labels reviewed with the synthetic Defender vectors.
const LABELS: &[&str] = &[
    "Product Name",
    "Product Version",
    "Detection ID",
    "Detection Time",
    "Threat ID",
    "Threat Name",
    "Severity ID",
    "Severity Name",
    "Category ID",
    "Category Name",
    "Status Code",
    "Source ID",
    "Source Name",
    "Process Name",
    "Detection User",
    "Origin ID",
    "Origin Name",
    "Execution ID",
    "Execution Name",
    "Type ID",
    "Type Name",
    "Pre Execution Status",
    "Action ID",
    "Action Name",
    "Error Code",
    "Error Description",
    "Post Clean Status",
    "Additional Actions ID",
    "Additional Actions String",
    "Signature Version",
    "Engine Version",
    "Security intelligence Version",
];

const PROVIDER: &str = "Microsoft-Windows-Windows Defender";
const CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";

#[derive(Clone, Copy)]
pub(super) struct Scope {
    projected: bool,
}

impl Scope {
    pub(super) fn from_row(row: &StructuredRecord, schema: GuardRecordSchema) -> Option<Self> {
        let (source, projected) = match schema {
            GuardRecordSchema::Evtx => (row, false),
            GuardRecordSchema::EvtxSourceProjection => (member(row, "source")?, true),
            _ => return None,
        };
        let system = member(member(source, "Event")?, "System")?;
        let provider = member(member(system, "Provider")?, "#attributes")?;
        if member(provider, "Name").and_then(text) != Some(PROVIDER)
            || member(system, "Channel").and_then(text) != Some(CHANNEL)
        {
            return None;
        }
        let id = member(system, "EventID")?;
        let id = match id {
            StructuredRecord::Scalar(Value::Number(id)) => id.as_u64(),
            value => text(member(value, "#text").unwrap_or(value)).and_then(|id| match id {
                "1116" => Some(1116),
                "1117" => Some(1117),
                _ => None,
            }),
        };
        matches!(id, Some(1116 | 1117)).then_some(Self { projected })
    }

    pub(super) fn allows(self, path: &str, depth: usize, key: &str) -> bool {
        let (expected, levels) = if self.projected {
            ("source.Event.EventData", 3)
        } else {
            ("Event.EventData", 2)
        };
        // Require the actual object nesting as well as the flattened path.
        // A key containing dots cannot impersonate the EventData container.
        depth == levels && path == expected && LABELS.contains(&key)
    }
}

fn member<'a>(node: &'a StructuredRecord, name: &str) -> Option<&'a StructuredRecord> {
    let StructuredRecord::Object(entries) = node else {
        return None;
    };
    entries
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn text(node: &StructuredRecord) -> Option<&str> {
    let StructuredRecord::Scalar(Value::String(value)) = node else {
        return None;
    };
    Some(value)
}

pub(super) fn is_version(key: &str, value: &StructuredRecord) -> bool {
    let Some(value) = text(value) else {
        return false;
    };
    match key {
        "Product Version" => dotted(value),
        "Engine Version" => dotted(value) || pair(value, "AM: ", ", NIS: "),
        "Signature Version" | "Security intelligence Version" => {
            dotted(value) || pair(value, "AV: ", ", AS: ")
        }
        _ => false,
    }
}

fn pair(value: &str, first: &str, second: &str) -> bool {
    value
        .strip_prefix(first)
        .and_then(|rest| rest.split_once(second))
        .is_some_and(|(left, right)| dotted(left) && dotted(right))
}

fn dotted(version: &str) -> bool {
    let parts = version.split('.');
    parts.clone().count() == 4
        && parts.into_iter().all(|part| {
            !part.is_empty()
                && part.len() <= 10
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && (part.len() == 1 || !part.starts_with('0'))
                && part.parse::<u32>().is_ok()
        })
}
