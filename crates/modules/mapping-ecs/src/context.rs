use super::view::{View, missing_projection_text};
use irmind_domain::{
    CommonField, CommonFieldType, CommonValue, DnsAnswer, DnsAnswers, EventContextV1, EventText,
    IndexedTime,
};
use irmind_mapping_contracts::source_mapping::{
    MappingDiagnostic, MappingError, SourceValue, insert_optional_field, optional_projection,
};
pub(super) fn project(
    view: &View<'_>,
    diagnostics: &mut Vec<MappingDiagnostic>,
) -> Result<EventContextV1, MappingError> {
    let mut context = EventContextV1::default();
    for field in CommonField::all()
        .filter(|field| field.belongs_to_v1() && !field.as_str().starts_with("irmind."))
    {
        let Some(value) = view.get(field.as_str())? else {
            continue;
        };
        if matches!(value, SourceValue::Null)
            || matches!(value, SourceValue::Text(text) if missing_projection_text(field.as_str(), text))
        {
            continue;
        }
        let kind = field.value_type();
        if matches!(
            kind,
            CommonFieldType::DnsAnswers | CommonFieldType::TextList
        ) && matches!(value, SourceValue::Array(values) if values.len() > 16)
        {
            return Err(MappingError::InvalidOutput);
        }
        let typed = match kind {
            CommonFieldType::Time => value
                .as_text()
                .and_then(|text| IndexedTime::from_rfc3339(text, false).ok())
                .map(CommonValue::Time)
                .ok_or_else(invalid),
            CommonFieldType::DnsAnswers => dns_answers(value).map(CommonValue::DnsAnswers),
            _ => irmind_mapping_tables::copy_common_value(field, value),
        };
        if let Some(typed) = optional_projection(typed, diagnostics)? {
            insert_optional_field(&mut context, field, typed, diagnostics)?;
        }
    }
    Ok(context)
}
fn dns_answers(value: &SourceValue) -> Result<DnsAnswers, MappingError> {
    let SourceValue::Array(values) = value else {
        return Err(invalid());
    };
    if values.len() > 16 {
        return Err(invalid());
    }
    let text = |value: &SourceValue, key| {
        EventText::new(
            value
                .field(key)
                .and_then(SourceValue::as_text)
                .ok_or_else(invalid)?,
        )
        .map_err(|_| invalid())
    };
    let values = values
        .iter()
        .map(|value| {
            DnsAnswer::new(
                text(value, "name")?,
                text(value, "type")?,
                text(value, "data")?,
            )
            .map_err(|_| invalid())
        })
        .collect::<Result<_, _>>()?;
    DnsAnswers::new(values).map_err(|_| invalid())
}
fn invalid() -> MappingError {
    MappingError::UnsupportedSourceValue
}
