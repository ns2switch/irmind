//! Admission for the field-level guard on a verified structured record.
use serde::de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::collections::BTreeSet;

const MAX_INPUT: usize = 16 * 1024;
const MAX_NODES: usize = 256;
const MAX_DEPTH: u8 = 8;
const MAX_KEY: usize = 128;
const MAX_VALUE: usize = 2048;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StructuredRecordError {
    Format,
    Limit,
    Duplicate,
}

/// A typed row also retaining the input member order for composition checks.
pub enum StructuredRecord {
    Scalar(Value),
    Array(Vec<Self>),
    Object(Vec<(String, Self)>),
}

impl StructuredRecord {
    pub fn parse(input: &str) -> Result<Self, StructuredRecordError> {
        Self::parse_with_limits(input, MAX_INPUT, MAX_DEPTH, MAX_VALUE)
    }

    /// Check the same structural bounds on the already decoded canonical EVTX tree.
    pub fn fits_decoded_evtx(value: &irmind_domain::SourceValue, bytes: usize) -> bool {
        let mut remaining = MAX_NODES;
        bytes <= MAX_INPUT
            && matches!(value, irmind_domain::SourceValue::Object(_))
            && fits_evtx(value, 0, &mut remaining)
    }

    pub fn parse_guard_v2(input: &str) -> Result<Self, StructuredRecordError> {
        Self::parse_with_limits(input, 64 * 1024, 16, 64 * 1024)
    }

    fn parse_with_limits(
        input: &str,
        bytes: usize,
        depth: u8,
        value: usize,
    ) -> Result<Self, StructuredRecordError> {
        if input.len() > bytes {
            return Err(StructuredRecordError::Limit);
        }
        let mut budget = Budget {
            remaining: MAX_NODES,
            depth,
            value,
            error: StructuredRecordError::Format,
        };
        let mut reader = serde_json::Deserializer::from_str(input);
        let parsed = Seed {
            budget: &mut budget,
            depth: 0,
        }
        .deserialize(&mut reader)
        .map_err(|_| budget.error)?;
        reader.end().map_err(|_| StructuredRecordError::Format)?;
        if matches!(parsed, Self::Object(_)) {
            Ok(parsed)
        } else {
            Err(StructuredRecordError::Format)
        }
    }
}

fn fits_evtx(value: &irmind_domain::SourceValue, depth: u8, remaining: &mut usize) -> bool {
    use irmind_domain::SourceValue;
    if depth > MAX_DEPTH || *remaining == 0 {
        return false;
    }
    *remaining -= 1;
    match value {
        SourceValue::Object(fields) => {
            if fields.len() > *remaining {
                return false;
            }
            *remaining -= fields.len();
            fields.iter().all(|(name, child)| {
                name.len() <= MAX_KEY && name.is_ascii() && fits_evtx(child, depth + 1, remaining)
            })
        }
        SourceValue::Array(values) => values
            .iter()
            .all(|child| fits_evtx(child, depth + 1, remaining)),
        SourceValue::Text(value) => value.len() <= MAX_VALUE,
        SourceValue::Bytes(_) => false,
        _ => true,
    }
}

struct Budget {
    remaining: usize,
    depth: u8,
    value: usize,
    error: StructuredRecordError,
}

impl Budget {
    fn consume<E: serde::de::Error>(&mut self) -> Result<(), E> {
        self.remaining = self.remaining.checked_sub(1).ok_or_else(|| self.limit())?;
        Ok(())
    }

    fn limit<E: serde::de::Error>(&mut self) -> E {
        self.error = StructuredRecordError::Limit;
        E::custom("structured record limit")
    }
}

struct Seed<'a> {
    budget: &'a mut Budget,
    depth: u8,
}

impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = StructuredRecord;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        if self.depth > self.budget.depth {
            return Err(self.budget.limit());
        }
        self.budget.consume()?;
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Seed<'_> {
    type Value = StructuredRecord;

    fn expecting(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("bounded structured evidence")
    }

    fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
        Ok(StructuredRecord::Scalar(Value::Bool(value)))
    }

    fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
        Ok(StructuredRecord::Scalar(value.into()))
    }

    fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
        Ok(StructuredRecord::Scalar(value.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
        serde_json::Number::from_f64(value)
            .map(|number| StructuredRecord::Scalar(Value::Number(number)))
            .ok_or_else(|| E::custom("invalid number"))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(StructuredRecord::Scalar(Value::Null))
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        if value.len() > self.budget.value {
            return Err(self.budget.limit());
        }
        Ok(StructuredRecord::Scalar(Value::String(value.to_owned())))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
        let mut children = Vec::new();
        while let Some(value) = values.next_element_seed(Seed {
            budget: self.budget,
            depth: self.depth + 1,
        })? {
            children.push(value);
        }
        Ok(StructuredRecord::Array(children))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut values: A) -> Result<Self::Value, A::Error> {
        let mut fields = Vec::new();
        let mut keys = BTreeSet::new();
        while let Some(key) = values.next_key::<String>()? {
            if key.len() > MAX_KEY {
                return Err(self.budget.limit());
            }
            self.budget.consume()?;
            if !keys.insert(key.clone()) {
                self.budget.error = StructuredRecordError::Duplicate;
                return Err(A::Error::custom("duplicate structured field"));
            }
            let value = values.next_value_seed(Seed {
                budget: self.budget,
                depth: self.depth + 1,
            })?;
            fields.push((key, value));
        }
        Ok(StructuredRecord::Object(fields))
    }
}
