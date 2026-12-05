use irmind_mapping_contracts::source_mapping::{MappingError, SourceValue};
pub(super) struct View<'a>(pub(super) &'a SourceValue);
impl<'a> View<'a> {
    pub(super) fn get(&self, path: &str) -> Option<&'a SourceValue> {
        path.split('.')
            .try_fold(self.0, |value, key| value.field(key))
    }
    pub(super) fn text(&self, path: &str) -> Result<Option<&'a str>, MappingError> {
        match self.get(path) {
            None | Some(SourceValue::Null) => Ok(None),
            Some(SourceValue::Text(text)) => Ok(Some(text)),
            _ => Err(MappingError::UnsupportedSourceValue),
        }
    }
    pub(super) fn uint(&self, path: &str) -> Result<Option<u32>, MappingError> {
        match self.get(path) {
            None | Some(SourceValue::Null) => Ok(None),
            Some(SourceValue::Number(value)) => value
                .as_str()
                .parse()
                .map(Some)
                .map_err(|_| MappingError::UnsupportedSourceValue),
            _ => Err(MappingError::UnsupportedSourceValue),
        }
    }
}

pub(super) fn missing_projection_text(key: &str, value: &str) -> bool {
    let identifier = key.starts_with("device.")
        || key.starts_with("actor.user.")
        || key.starts_with("user.")
        || key.starts_with("src_endpoint.")
        || key.starts_with("dst_endpoint.")
        || matches!(
            key,
            "process.pid"
                | "process.parent_process.pid"
                | "process.name"
                | "process.parent_process.name"
                | "process.uid"
                | "file.path"
                | "file.name"
        );
    let user = key.starts_with("actor.user.") || key.starts_with("user.");
    value.is_empty()
        || (identifier && matches!(value, "-" | "N/A" | "%%1793"))
        || (user && matches!(value, "NULL SID" | "S-1-0-0"))
}
