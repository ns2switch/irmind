//! Pure, bounded contracts for source mappings.
mod error;
pub mod json;
mod manifest;
mod native_manifest;
mod output;
mod selector;
mod snapshot;

pub use error::MappingError;
pub use manifest::{MappingManifest, MappingProvenance};
pub use output::{MappingDiagnostic, MappingOutput, MappingPartition};
pub use selector::{SelectorCondition, SelectorPredicate, SelectorScalar, SourceSelector};

pub use irmind_domain::{
    DecodeAnnotationsV1, MappingIdentityV1, SourceDiscriminator, SourceFormatV1, SourceNumber,
    SourcePath, SourcePathSegment, SourceRecordError, SourceRecordV1, SourceReferenceV1,
    SourceValue,
};

/// A bounded pure function. Modules receive no I/O, secret, clock or tool ports.
pub trait SourceMapper: Send + Sync {
    fn manifest(&self) -> &MappingManifest;
    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError>;
}

mod structured_roles;
pub use structured_roles::{StructuredUserNamespace, structured_observations};

/// Keep a valid projection when an explicitly optional value cannot be decoded.
pub fn optional_projection<T>(
    value: Result<T, MappingError>,
    diagnostics: &mut Vec<MappingDiagnostic>,
) -> Result<Option<T>, MappingError> {
    match value {
        Ok(value) => Ok(Some(value)),
        Err(MappingError::UnsupportedSourceValue) => {
            if !diagnostics.contains(&MappingDiagnostic::UnsupportedValue) {
                diagnostics.push(MappingDiagnostic::UnsupportedValue);
            }
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// A bad value is local to its field. Duplicate bindings and full contexts are errors.
pub fn insert_optional_field(
    context: &mut irmind_domain::EventContextV1,
    field: irmind_domain::CommonField,
    value: irmind_domain::CommonValue,
    diagnostics: &mut Vec<MappingDiagnostic>,
) -> Result<bool, MappingError> {
    use irmind_domain::EventSchemaError;
    match context.try_insert(field, value) {
        Ok(()) => Ok(true),
        Err(EventSchemaError::InvalidFieldType | EventSchemaError::InvalidValue) => {
            if !diagnostics.contains(&MappingDiagnostic::UnsupportedValue) {
                diagnostics.push(MappingDiagnostic::UnsupportedValue);
            }
            Ok(false)
        }
        Err(_) => Err(MappingError::InvalidOutput),
    }
}
