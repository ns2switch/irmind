use irmind_domain::{
    CommonEventSchema, CommonEventV1, CommonField, CommonValue, EventText, SourceDiscriminator,
};
use irmind_mapping_contracts::source_mapping::{
    MappingError, MappingOutput, SourceRecordV1, SourceValue, insert_optional_field,
    optional_projection,
};

pub(super) fn project(
    source: &SourceRecordV1,
    output: MappingOutput,
    schema: CommonEventSchema,
) -> Result<MappingOutput, MappingError> {
    let extra = schema == CommonEventSchema::V2;
    let partition = output.partition().clone();
    let mut diagnostics = output.diagnostics().to_vec();
    let mut record = output.into_record();
    let mut header = record.common.event().clone();
    let native = source.format().discriminators();
    if let Some(code) = native.get(&SourceDiscriminator::RecordType) {
        header = header
            .with_code(code)
            .map_err(|_| MappingError::InvalidOutput)?;
    }
    let mut context = record.common.context().clone();
    if extra {
        for (discriminator, field) in [
            (SourceDiscriminator::Provider, CommonField::EventProvider),
            (SourceDiscriminator::Channel, CommonField::WinlogChannel),
        ] {
            if let Some(text) = native.get(&discriminator) {
                let text = EventText::new(text).map_err(|_| MappingError::InvalidOutput)?;
                context
                    .try_insert(field, CommonValue::Text(text))
                    .map_err(|_| MappingError::InvalidOutput)?;
            }
        }
        let event = source
            .fields()
            .field("Event")
            .ok_or(MappingError::InvalidOutput)?;
        let data = event.field("EventData");
        let id = native
            .get(&SourceDiscriminator::RecordType)
            .map(String::as_str);
        for (key, field) in metadata_fields(id) {
            let Some(value) = data.and_then(|data| data.field(key)) else {
                continue;
            };
            let parsed = match value {
                SourceValue::Null => continue,
                value => value
                    .as_text()
                    .filter(|value| !super::super::optional::missing_identifier(value))
                    .and_then(|value| EventText::new(value).ok())
                    .ok_or(MappingError::UnsupportedSourceValue),
            };
            if let Some(value) = optional_projection(parsed, &mut diagnostics)? {
                insert_optional_field(
                    &mut context,
                    *field,
                    CommonValue::Text(value),
                    &mut diagnostics,
                )?;
            }
        }
    }
    record.common = CommonEventV1::try_new_versioned(
        schema,
        source.origin().clone(),
        source.timestamp(),
        header,
        context,
        record.common.observations().clone(),
    )
    .map_err(|_| MappingError::InvalidOutput)?;
    MappingOutput::try_new(
        source,
        record.indexed,
        record.common,
        partition,
        diagnostics,
    )
}

fn metadata_fields(id: Option<&str>) -> &'static [(&'static str, CommonField)] {
    use CommonField as F;
    match id {
        Some("4698" | "4699" | "4700" | "4701" | "4702") => &[("TaskName", F::WinlogTaskName)],
        Some("7034") => &[("param1", F::WinlogServiceName)],
        Some("7040") => &[("param4", F::WinlogServiceName)],
        _ => &[],
    }
}
