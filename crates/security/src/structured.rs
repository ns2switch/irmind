use super::{MandatoryGuard, normalize_guard_text};
use crate::app_api::{Screened, StructuredRecord, StructuredRecordError};
use serde_json::Value;
use std::{collections::BTreeSet, fmt::Write as _};

const REMOVED: &str = "[UNTRUSTED_FIELD_REMOVED]";
const OMITTED: &str = "[UNTRUSTED_INSTRUCTION_REMOVED]";
const MAX_INSPECTED: usize = 32 * 1024;
const MAX_ENCODED_FIELDS: usize = 64;
const INSTRUCTION: &str = "instruction-in-evidence";

#[derive(Default)]
struct Inspection {
    values: Vec<String>,
    named: Vec<String>,
    removed: Vec<String>,
    bytes: usize,
    encoded: usize,
}

impl MandatoryGuard {
    pub(super) fn guard_structured(&self, input: &str) -> Screened {
        let legacy = self.clean(input);
        let row = match StructuredRecord::parse(input) {
            Ok(row) => row,
            Err(StructuredRecordError::Limit) => {
                return hide(legacy, "[STRUCTURED_RECORD_LIMIT]");
            }
            Err(StructuredRecordError::Format) => {
                return hide(legacy, "[STRUCTURED_RECORD_FORMAT_UNAVAILABLE]");
            }
            Err(StructuredRecordError::Duplicate) => return hide(legacy, OMITTED),
        };
        let mut original = Inspection::default();
        let mut canonical = Inspection::default();
        let Some(value) = self.project_row(&row, "Event record", &mut original, false) else {
            return hide(legacy, OMITTED);
        };
        let Some(_) = self.project_row(&row, "Event record", &mut canonical, true) else {
            return hide(legacy, OMITTED);
        };
        if !self.valid_projection(&original) || !self.valid_projection(&canonical) {
            return hide(legacy, OMITTED);
        }
        if legacy.detections.is_empty() && original.removed.is_empty() {
            return legacy;
        }
        if original.removed.is_empty()
            || legacy.detections.is_empty()
            || legacy.detections.iter().any(|rule| rule != INSTRUCTION)
        {
            return hide(legacy, OMITTED);
        }
        let Ok(serialized) = serde_json::to_string(&value) else {
            return hide(legacy, OMITTED);
        };
        let projected = self.clean(&serialized);
        if !projected.detections.is_empty()
            || serde_json::from_str::<Value>(&projected.text).is_err()
        {
            return hide(legacy, OMITTED);
        }
        let count = original.removed.len();
        let fields = original.removed.join(", ");
        let mut text = projected.text;
        let _ = write!(text, "\nContentGuard: {fields} · {INSTRUCTION} · {count}");
        Screened {
            text,
            detections: legacy.detections,
        }
    }

    fn project_row(
        &self,
        row: &StructuredRecord,
        path: &str,
        inspection: &mut Inspection,
        ordered: bool,
    ) -> Option<Value> {
        match row {
            StructuredRecord::Scalar(Value::String(text)) => {
                self.project_text(text, path, inspection).map(Value::String)
            }
            StructuredRecord::Scalar(value) => Some(value.clone()),
            StructuredRecord::Array(children) => children
                .iter()
                .enumerate()
                .map(|(index, child)| {
                    self.project_row(child, &format!("{path}[{index}]"), inspection, ordered)
                })
                .collect::<Option<Vec<_>>>()
                .map(Value::Array),
            StructuredRecord::Object(entries) => {
                let mut ordered_entries = entries.iter().enumerate().collect::<Vec<_>>();
                if ordered {
                    ordered_entries.sort_by(|(_, (a, _)), (_, (b, _))| a.cmp(b));
                }
                let mut unique = BTreeSet::new();
                let mut output = serde_json::Map::new();
                for (ordinal, (key, child)) in ordered_entries {
                    let normalized = normalize_guard_text(key);
                    if !unique.insert(normalized.clone())
                        || !inspection.add_bytes(&normalized)
                        || risky(self, &normalized)
                    {
                        return None;
                    }
                    inspection.named.push(normalized);
                    let component = if safe_field_name(key) {
                        key.clone()
                    } else {
                        format!("field[{ordinal}]")
                    };
                    let next = format!("{path}.{component}");
                    output.insert(
                        key.clone(),
                        self.project_row(child, &next, inspection, ordered)?,
                    );
                }
                Some(Value::Object(output))
            }
        }
    }

    fn project_text(&self, text: &str, path: &str, inspection: &mut Inspection) -> Option<String> {
        let normalized = normalize_guard_text(text);
        if normalized.len() > 2_048 || !inspection.add_bytes(&normalized) {
            return None;
        }
        if text == normalized && is_plain_url(&normalized) {
            inspection.removed.push(path.into());
            return Some(REMOVED.into());
        }
        if risky(self, &normalized) {
            return None;
        }
        if looks_encoded(&normalized) {
            inspection.encoded += 1;
            if inspection.encoded > MAX_ENCODED_FIELDS || encoded_instruction(self, &normalized) {
                return None;
            }
        }
        inspection.values.push(normalized.clone());
        inspection.named.push(normalized);
        Some(text.into())
    }

    fn valid_projection(&self, inspection: &Inspection) -> bool {
        [&inspection.values, &inspection.named]
            .into_iter()
            .all(|parts| {
                let spaced = parts.join(" ");
                let joined = parts.concat();
                !risky(self, &spaced) && !risky(self, &joined)
            })
    }
}

impl Inspection {
    fn add_bytes(&mut self, value: &str) -> bool {
        self.bytes = self.bytes.saturating_add(value.len());
        self.bytes <= MAX_INSPECTED
    }
}

fn hide(mut legacy: Screened, message: &str) -> Screened {
    legacy.text = message.into();
    if message == OMITTED && legacy.detections.is_empty() {
        legacy.detections.push("instruction-in-json".into());
    }
    legacy
}

fn safe_field_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'#'))
}

fn is_plain_url(value: &str) -> bool {
    let Some(rest) = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
    else {
        return false;
    };
    let host = rest.split('/').next().unwrap_or_default();
    host.contains('.')
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'/' | b'-' | b'_' | b'~'))
}

fn risky(guard: &MandatoryGuard, value: &str) -> bool {
    if value.contains('<') && value.to_ascii_uppercase().contains("UNTRUSTED") {
        return true;
    }
    let confusable = value
        .chars()
        .map(|ch| match ch {
            'і' | 'ӏ' => 'i',
            'о' => 'o',
            'р' => 'p',
            'е' => 'e',
            'с' => 'c',
            'а' => 'a',
            'у' => 'y',
            'х' => 'x',
            'к' => 'k',
            'т' => 't',
            'м' => 'm',
            other => other,
        })
        .collect::<String>();
    let flattened = confusable.split_whitespace().collect::<Vec<_>>().join(" ");
    guard.injection.is_match(value)
        || guard.injection.is_match(&flattened)
        || guard.hidden_html.is_match(value)
        || guard.ansi.is_match(value)
        || guard.blob.is_match(value)
        || guard.secret.is_match(value)
        || guard.private_key.is_match(value)
        || value
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
}

pub(super) fn looks_encoded(input: &str) -> bool {
    (16..=2_048).contains(&input.len())
        && input
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
}

pub(super) fn encoded_instruction(guard: &MandatoryGuard, input: &str) -> bool {
    if input.len().is_multiple_of(2) && input.bytes().all(|b| b.is_ascii_hexdigit()) {
        let hex = input
            .as_bytes()
            .chunks_exact(2)
            .filter_map(|pair| {
                let high = char::from(pair[0]).to_digit(16)?;
                let low = char::from(pair[1]).to_digit(16)?;
                u8::try_from(high * 16 + low).ok()
            })
            .collect::<Vec<_>>();
        if decoded_is_risky(guard, &hex) {
            return true;
        }
    }
    decode_base64(input).is_some_and(|decoded| decoded_is_risky(guard, &decoded))
}

fn decoded_is_risky(guard: &MandatoryGuard, value: &[u8]) -> bool {
    if value.len() > 1_024 {
        return true;
    }
    std::str::from_utf8(value).is_ok_and(|text| {
        let normalized = normalize_guard_text(text);
        risky(guard, &normalized) || looks_encoded(&normalized)
    })
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let data = input.trim_end_matches('=');
    let padding = input.len() - data.len();
    let remainder = data.len() % 4;
    if remainder == 1
        || padding > 2
        || (padding != 0 && (padding + remainder != 4))
        || (input.contains(['+', '/']) && input.contains(['-', '_']))
    {
        return None;
    }
    let mut buffer = 0u16;
    let mut bits = 0;
    let mut decoded = Vec::new();
    for b in data.bytes() {
        let byte = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u16::from(byte);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            decoded.push(u8::try_from((buffer >> bits) & 255).ok()?);
            buffer &= (1 << bits) - 1;
        }
    }
    (buffer == 0).then_some(decoded)
}
