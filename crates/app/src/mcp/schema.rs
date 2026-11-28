use super::{McpError, tool_name};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const MAX_FIELDS: usize = 16;
const MAX_STRING_BYTES: u64 = 4096;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpInputSchema {
    #[serde(rename = "type")]
    shape: Object,
    properties: BTreeMap<String, Field>,
    required: Vec<String>,
    additional_properties: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Object {
    Object,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Field {
    String {
        #[serde(rename = "minLength", default)]
        minimum: u64,
        #[serde(rename = "maxLength")]
        maximum: u64,
    },
    Boolean,
    Integer {
        #[serde(default)]
        minimum: u64,
        maximum: u64,
    },
}

impl McpInputSchema {
    pub fn decode(value: &Value) -> Result<Self, McpError> {
        let schema: Self = serde_json::from_value(value.clone()).map_err(|_| McpError::Schema)?;
        let Object::Object = schema.shape;
        let fields = &schema.properties;
        if schema.additional_properties
            || fields.len() > MAX_FIELDS
            || schema.required.len() > fields.len()
            || schema.required.iter().collect::<BTreeSet<_>>().len() != schema.required.len()
            || schema
                .required
                .iter()
                .any(|name| !fields.contains_key(name))
            || fields
                .iter()
                .any(|(name, field)| !tool_name(name) || !field.valid())
        {
            return Err(McpError::Schema);
        }
        Ok(schema)
    }

    pub fn arguments(&self, fields: Map<String, Value>) -> Result<McpArguments, McpError> {
        self.validate_arguments(&fields)?;
        Ok(McpArguments(fields))
    }

    pub(super) fn validate_arguments(&self, fields: &Map<String, Value>) -> Result<(), McpError> {
        if fields.len() > self.properties.len()
            || self.required.iter().any(|name| !fields.contains_key(name))
            || fields.iter().any(|(name, argument)| {
                self.properties
                    .get(name)
                    .is_none_or(|field| !field.accepts(argument))
            })
        {
            return Err(McpError::Schema);
        }
        Ok(())
    }
}

impl Field {
    fn valid(&self) -> bool {
        match *self {
            Self::String { minimum, maximum } => minimum <= maximum && maximum <= MAX_STRING_BYTES,
            Self::Boolean => true,
            Self::Integer { minimum, maximum } => minimum <= maximum,
        }
    }
    fn accepts(&self, value: &Value) -> bool {
        match *self {
            Self::String { minimum, maximum } => value.as_str().is_some_and(|text| {
                // Unicode scalar limits follow the schema. The UTF-8 byte
                // ceiling applies independently to all projected arguments.
                text.len() as u64 <= MAX_STRING_BYTES
                    && (minimum..=maximum).contains(&(text.chars().count() as u64))
            }),
            Self::Boolean => value.is_boolean(),
            Self::Integer { minimum, maximum } => value
                .as_u64()
                .is_some_and(|n| (minimum..=maximum).contains(&n)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct McpArguments(pub(super) Map<String, Value>);
