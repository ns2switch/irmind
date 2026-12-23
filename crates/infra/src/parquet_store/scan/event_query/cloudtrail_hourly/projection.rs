//! Strict sparse reader for the aggregate fields of an authenticated original.
use irmind_domain::SourceValue;
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
enum Mode {
    Root,
    Identity,
    Value,
    Skip,
}

#[derive(Clone, Copy)]
struct Projection {
    mode: Mode,
    depth: u8,
}

pub(super) fn project(raw: &str) -> Option<Value> {
    if raw.len() > 64 * 1024 {
        return None;
    }
    let mut reader = serde_json::Deserializer::from_str(raw);
    let value = Projection {
        mode: Mode::Root,
        depth: 0,
    }
    .deserialize(&mut reader)
    .ok()?;
    reader.end().ok()?;
    value.is_object().then_some(value)
}

pub(super) fn project_decoded(source: &SourceValue) -> Option<Value> {
    let value = Projection {
        mode: Mode::Root,
        depth: 0,
    }
    .project_decoded(source)?;
    value.is_object().then_some(value)
}

fn valid_key(key: &str) -> bool {
    key.is_ascii() && key.len() <= 128 && !key.chars().any(char::is_control)
}

impl Projection {
    fn project_decoded(self, source: &SourceValue) -> Option<Value> {
        if self.depth > 16 {
            return None;
        }
        let value = match source {
            SourceValue::Object(fields) => {
                let mut retained = Map::new();
                for (key, value) in fields {
                    if !valid_key(key) {
                        return None;
                    }
                    let mode = self.child_mode(key);
                    let value = self.child(mode).project_decoded(value)?;
                    if !matches!(mode, Mode::Skip) {
                        retained.insert(key.clone(), value);
                    }
                }
                if matches!(self.mode, Mode::Root | Mode::Identity) {
                    Value::Object(retained)
                } else {
                    Value::Null
                }
            }
            SourceValue::Array(items) => {
                for item in items {
                    self.child(Mode::Skip).project_decoded(item)?;
                }
                Value::Null
            }
            SourceValue::Text(value) if matches!(self.mode, Mode::Value) => {
                Value::String(value.clone())
            }
            _ => Value::Null,
        };
        Some(value)
    }

    fn child(self, mode: Mode) -> Self {
        Self {
            mode,
            depth: self.depth + 1,
        }
    }

    fn child_mode(self, key: &str) -> Mode {
        match (self.mode, key) {
            (Mode::Root, "userIdentity") => Mode::Identity,
            (
                Mode::Root,
                "eventName" | "eventSource" | "awsRegion" | "recipientAccountId"
                | "sourceIPAddress" | "errorCode",
            )
            | (Mode::Identity, "principalId" | "arn" | "type" | "accessKeyId") => Mode::Value,
            _ => Mode::Skip,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Projection {
    type Value = Value;

    fn deserialize<D: serde::Deserializer<'de>>(self, reader: D) -> Result<Value, D::Error> {
        if self.depth > 16 {
            return Err(D::Error::custom("CloudTrail projection nesting limit"));
        }
        reader.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Projection {
    type Value = Value;

    fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("unambiguous CloudTrail JSON")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut source: A) -> Result<Value, A::Error> {
        let mut keys = BTreeSet::new();
        let mut retained = Map::new();
        while let Some(key) = source.next_key::<String>()? {
            // Recover only unambiguous ASCII keys. The full presentation guard
            // also rejects aliases created by normalizing Unicode field names.
            if !valid_key(&key) || !keys.insert(key.clone()) {
                return Err(A::Error::custom("ambiguous CloudTrail projection fields"));
            }
            let mode = self.child_mode(&key);
            let value = source.next_value_seed(self.child(mode))?;
            if !matches!(mode, Mode::Skip) {
                retained.insert(key, value);
            }
        }
        Ok(if matches!(self.mode, Mode::Root | Mode::Identity) {
            Value::Object(retained)
        } else {
            Value::Null
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut source: A) -> Result<Value, A::Error> {
        while source.next_element_seed(self.child(Mode::Skip))?.is_some() {}
        Ok(Value::Null)
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(if matches!(self.mode, Mode::Value) {
            Value::String(value.to_owned())
        } else {
            Value::Null
        })
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_unrelated_arrays_are_validated_without_retainment() {
        let unrelated = vec!["synthetic"; 400];
        let raw = serde_json::json!({"eventName":"ExampleOperation","errorCode":"","unrelated":unrelated});
        let projected = project(&raw.to_string());
        assert_eq!(
            projected,
            Some(serde_json::json!({"eventName":"ExampleOperation","errorCode":""}))
        );
        assert!(
            project(
                r#"{"eventName":"ExampleOperation","unrelated":{"duplicate":1,"duplicate":2}}"#
            )
            .is_none()
        );
    }
}
