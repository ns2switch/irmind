//! Validated logical projection. Mapping is explicit and never grants authority.
mod codes;
mod context;
mod entity;
mod error;
mod field_kind;
mod fields;
mod filter;
mod header;
mod observation;
mod origin;
mod provider_process;
mod sets;
mod text;
mod value;

pub use codes::*;
pub use context::*;
pub use entity::*;
pub use error::*;
pub use field_kind::CommonFieldType;
pub use fields::*;
pub use filter::*;
pub use header::*;
pub use observation::*;
pub use origin::*;
pub use provider_process::ProcessIdentityProvider;
pub use sets::*;
pub use text::*;
pub use value::*;

use crate::IndexedTime;
pub const COMMON_DOMAIN_LOOKUP_POLICY: &str = "ascii-dns-lowercase-strip-root-v1";
pub const COMMON_EVENT_V1: &str = "irmind-common-event-v1";
pub const COMMON_EVENT_V2: &str = "irmind-common-event-v2";
pub const COMMON_EVENT_MAX_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommonEventSchema {
    V1,
    V2,
}

impl CommonEventSchema {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => COMMON_EVENT_V1,
            Self::V2 => COMMON_EVENT_V2,
        }
    }

    pub const fn admits(self, field: CommonField) -> bool {
        match self {
            Self::V1 => field.belongs_to_v1(),
            Self::V2 => true,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommonEventV1 {
    schema: CommonEventSchema,
    origin: EventOrigin,
    timestamp: Option<IndexedTime>,
    event: EventHeaderV1,
    context: EventContextV1,
    observations: BoundedObservations,
}
impl CommonEventV1 {
    pub fn try_new(
        origin: EventOrigin,
        timestamp: Option<IndexedTime>,
        event: EventHeaderV1,
        context: EventContextV1,
        observations: BoundedObservations,
    ) -> Result<Self, EventSchemaError> {
        Self::try_new_versioned(
            CommonEventSchema::V1,
            origin,
            timestamp,
            event,
            context,
            observations,
        )
    }

    pub fn try_new_versioned(
        schema: CommonEventSchema,
        origin: EventOrigin,
        timestamp: Option<IndexedTime>,
        event: EventHeaderV1,
        context: EventContextV1,
        observations: BoundedObservations,
    ) -> Result<Self, EventSchemaError> {
        if context.fields().any(|(field, _)| !schema.admits(field)) {
            return Err(EventSchemaError::UnknownCode);
        }
        observations.validate_origin(&origin)?;
        observations.validate_context(&context)?;
        let bytes = 512
            + origin.json_bytes()
            + event.json_bytes()
            + context.json_bytes()
            + observations.json_bytes();
        if bytes > COMMON_EVENT_MAX_BYTES {
            return Err(EventSchemaError::LimitExceeded);
        }
        Ok(Self {
            schema,
            origin,
            timestamp,
            event,
            context,
            observations,
        })
    }
    /// Keep a projection in V1 for cases that predate the Windows extension.
    pub fn into_v1(self) -> Result<Self, EventSchemaError> {
        if self.schema == CommonEventSchema::V1 {
            return Ok(self);
        }
        let mut context = EventContextV1::default();
        for (field, value) in self
            .context
            .fields()
            .filter(|(field, _)| field.belongs_to_v1())
        {
            context.try_insert(field, value.clone())?;
        }
        let observations = BoundedObservations::try_new(
            self.observations
                .values()
                .iter()
                .filter(|value| value.field().belongs_to_v1())
                .cloned()
                .collect(),
        )?;
        Self::try_new(
            self.origin,
            self.timestamp,
            self.event,
            context,
            observations,
        )
    }

    pub const fn schema(&self) -> CommonEventSchema {
        self.schema
    }
    pub const fn origin(&self) -> &EventOrigin {
        &self.origin
    }
    pub const fn timestamp(&self) -> Option<IndexedTime> {
        self.timestamp
    }
    pub const fn event(&self) -> &EventHeaderV1 {
        &self.event
    }
    pub const fn context(&self) -> &EventContextV1 {
        &self.context
    }
    pub const fn observations(&self) -> &BoundedObservations {
        &self.observations
    }
}

#[cfg(test)]
mod tests;

/// Deterministic construction of the first typed physical schemas.
pub const COMMON_EVENT_DIRECT_BUILDER: &str = "parquet-builder-common-event-direct-v1";
pub const PCAP_TOTALS_BUILDER: &str = "parquet-builder-common-event-pcap-totals-v1";

pub fn is_direct_builder(builder: &str) -> bool {
    matches!(builder, COMMON_EVENT_DIRECT_BUILDER | PCAP_TOTALS_BUILDER)
}

pub const COMMON_EVENT_BUILDER: &str = "parquet-builder-common-event-v1";

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod kubernetes_tests;
