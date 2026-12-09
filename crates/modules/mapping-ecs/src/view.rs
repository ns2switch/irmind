use irmind_mapping_contracts::source_mapping::{MappingError, SourceValue};
pub(super) struct View<'a> {
    root: &'a SourceValue,
    arrays: bool,
}
impl<'a> View<'a> {
    pub(super) fn for_source(
        source: &'a irmind_mapping_contracts::source_mapping::SourceRecordV1,
    ) -> Result<Self, MappingError> {
        if source.origin().parser() != "siem-elastic" {
            return Ok(Self {
                root: source.fields(),
                arrays: false,
            });
        }
        let fields = source.fields();
        if let Some(value) = fields.field("_source") {
            if !matches!(value, SourceValue::Object(_)) {
                return Err(MappingError::UnsupportedSourceValue);
            }
            return Ok(Self {
                root: value,
                arrays: false,
            });
        }
        match fields.field("fields") {
            Some(root @ SourceValue::Object(_)) => Ok(Self { root, arrays: true }),
            _ => Err(MappingError::UnsupportedSourceValue),
        }
    }
    /// Dotted and nested names remain distinct; conflicting aliases are unsupported.
    pub(super) fn get(&self, key: &str) -> Result<Option<&'a SourceValue>, MappingError> {
        let nested = key
            .split('.')
            .try_fold(self.root, |value, part| value.field(part));
        let literal = self.root.field(key);
        match (nested, literal) {
            (Some(a), Some(b)) if a != b => Err(MappingError::UnsupportedSourceValue),
            (Some(value), _) | (_, Some(value)) => Ok(Some(
                if self.arrays && !matches!(key, "event.category" | "event.type" | "dns.answers") {
                    match value {
                        SourceValue::Array(values) if values.len() == 1 => &values[0],
                        _ => value,
                    }
                } else {
                    value
                },
            )),
            _ => Ok(None),
        }
    }
    pub(super) fn text(&self, key: &str) -> Result<Option<&'a str>, MappingError> {
        match self.get(key)? {
            None | Some(SourceValue::Null) => Ok(None),
            Some(SourceValue::Text(text)) => Ok(Some(text)),
            _ => Err(MappingError::UnsupportedSourceValue),
        }
    }
}

pub(super) fn missing_projection_text(key: &str, value: &str) -> bool {
    let identifier = key.starts_with("host.")
        || key.starts_with("user.")
        || key.starts_with("source.user.")
        || key.starts_with("destination.user.")
        || matches!(
            key,
            "source.ip"
                | "destination.ip"
                | "source.port"
                | "destination.port"
                | "source.domain"
                | "destination.domain"
                | "process.pid"
                | "process.parent.pid"
                | "process.name"
                | "process.parent.name"
                | "process.entity_id"
                | "process.executable"
                | "file.path"
                | "file.name"
        );
    let user = key.starts_with("user.")
        || key.starts_with("source.user.")
        || key.starts_with("destination.user.");
    value.is_empty()
        || (identifier && matches!(value, "-" | "N/A" | "%%1793"))
        || (user && matches!(value, "NULL SID" | "S-1-0-0"))
}
