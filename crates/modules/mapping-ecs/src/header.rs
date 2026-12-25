use super::view::View;
use irmind_domain::{
    CategorySet, EventCategory, EventHeaderV1, EventKind, EventOutcome, EventType, EventTypeSet,
};
use irmind_mapping_contracts::source_mapping::{MappingDiagnostic, MappingError, SourceValue};
fn labels<T>(
    view: &View<'_>,
    path: &str,
    parse: fn(&str) -> Result<T, irmind_domain::EventSchemaError>,
    unsupported: &mut bool,
) -> Result<Vec<T>, MappingError> {
    if let Some(SourceValue::Text(value)) = view.get(path)? {
        return Ok(if let Ok(label) = parse(value) {
            vec![label]
        } else {
            *unsupported = true;
            Vec::new()
        });
    }
    let values = match view.get(path)? {
        None | Some(SourceValue::Null) => return Ok(Vec::new()),
        Some(SourceValue::Array(values)) if values.len() <= 32 => values,
        Some(SourceValue::Array(_)) => return Err(MappingError::InvalidOutput),
        _ => {
            *unsupported = true;
            return Ok(Vec::new());
        }
    };
    let mut result = Vec::new();
    for value in values {
        match value.as_text().and_then(|text| parse(text).ok()) {
            Some(label) => result.push(label),
            None => *unsupported = true,
        }
    }
    Ok(result)
}
pub(super) fn project(
    view: &View<'_>,
) -> Result<(EventHeaderV1, Vec<MappingDiagnostic>), MappingError> {
    let mut unsupported = false;
    let categories = CategorySet::new(labels(
        view,
        "event.category",
        EventCategory::parse,
        &mut unsupported,
    )?);
    let types = EventTypeSet::new(labels(
        view,
        "event.type",
        EventType::parse,
        &mut unsupported,
    )?);
    let outcome = match text(view, "event.outcome", &mut unsupported)? {
        None => EventOutcome::Unknown,
        Some(value) => EventOutcome::parse(value).unwrap_or_else(|_| {
            unsupported = true;
            EventOutcome::Unknown
        }),
    };
    let kind = match text(view, "event.kind", &mut unsupported)? {
        None => EventKind::Event,
        Some(value) => EventKind::parse(value).unwrap_or_else(|_| {
            unsupported = true;
            EventKind::Event
        }),
    };
    let mut header = EventHeaderV1::new(categories, types, outcome, kind);
    if let Some(value) = text(view, "event.action", &mut unsupported)? {
        match header.clone().with_action(value) {
            Ok(value) => header = value,
            Err(_) => unsupported = true,
        }
    }
    if let Some(value) = text(view, "event.code", &mut unsupported)? {
        match header.clone().with_code(value) {
            Ok(value) => header = value,
            Err(_) => unsupported = true,
        }
    }
    if let Some(value) = text(view, "event.id", &mut unsupported)? {
        match header.clone().with_id(value) {
            Ok(value) => header = value,
            Err(_) => unsupported = true,
        }
    }
    if let Some(value) = text(view, "event.dataset", &mut unsupported)? {
        match header.clone().with_dataset(value) {
            Ok(value) => header = value,
            Err(_) => unsupported = true,
        }
    }
    Ok((
        header,
        if unsupported {
            vec![MappingDiagnostic::UnsupportedValue]
        } else {
            Vec::new()
        },
    ))
}
fn text<'a>(
    view: &View<'a>,
    path: &str,
    unsupported: &mut bool,
) -> Result<Option<&'a str>, MappingError> {
    match view.get(path)? {
        None | Some(SourceValue::Null) => Ok(None),
        Some(SourceValue::Text(value)) => Ok(Some(value)),
        _ => {
            *unsupported = true;
            Ok(None)
        }
    }
}
