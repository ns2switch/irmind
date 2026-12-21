use crate::{
    AppError, AuditEventKind, CaseId, Engine, GuardRecordSchema, SignedEntry, VerifiedIndexedCase,
};
use irmind_domain::{EvidenceHash, SourceManifestV2};

impl Engine<'_> {
    /// Print one authenticated field on the local analyst CLI. The value is
    /// escaped and never enters a tool result, report, model call or receipt.
    pub fn analyst_indexed_field(
        &self,
        id: &CaseId,
        hash: &str,
        index: usize,
        field: &str,
    ) -> Result<String, AppError> {
        let invalid = || {
            crate::FixedAppError::AdapterPolicy(crate::AdapterPolicyError::InvalidRawRecordPointer)
        };
        if field.len() > 512 || field.chars().any(char::is_control) {
            return Err(invalid().into());
        }
        let (rendered, entries, hash) = self.verified_indexed_rendering(id, hash, index)?;
        let (prefix, body) = split_raw_record_display(&rendered, hash.as_str(), index as u64);
        if !complete_structured_candidate(prefix, body)
            || verified_record_schema(&entries, hash.as_str())?.is_none()
        {
            return Err(invalid().into());
        }
        let row = crate::StructuredRecord::parse_guard_v2(body).map_err(|_| invalid())?;
        let scalar = indexed_field(&row, field).ok_or_else(invalid)?;
        let value = match scalar {
            serde_json::Value::String(value) => value.clone(),
            value => value.to_string(),
        };
        Ok(format!(
            "source={}#{index} field={} value=\"{}\"",
            hash.as_str(),
            field.escape_default(),
            value.escape_default()
        ))
    }

    /// Resolve a CloudTrail key at a verified coordinate for a local analyst.
    /// The caller must display this only in the local UI. There is no receipt.
    pub fn analyst_cloudtrail_key(
        &self,
        id: &CaseId,
        hash: &str,
        index: usize,
        alias: &str,
    ) -> Result<String, AppError> {
        use crate::case_aws_key::{is_aws_access_key, is_aws_key_alias};
        let invalid = || {
            crate::FixedAppError::AdapterPolicy(crate::AdapterPolicyError::InvalidRawRecordPointer)
        };
        if !is_aws_key_alias(alias) {
            return Err(invalid().into());
        }
        let (rendered, entries, hash) = self.verified_indexed_rendering(id, hash, index)?;
        let (prefix, body) = split_raw_record_display(&rendered, hash.as_str(), index as u64);
        if !complete_structured_candidate(prefix, body)
            || verified_record_schema(&entries, hash.as_str())?
                != Some(GuardRecordSchema::CloudTrail)
        {
            return Err(invalid().into());
        }
        let scoped = self.guard.case_evidence_guard(id).ok_or_else(invalid)?;
        let shown = scoped.screen_evidence_record(body, GuardRecordSchema::CloudTrail)?;
        let guarded = shown
            .text
            .split_once("\nContentGuard: ")
            .map_or(shown.text.as_str(), |(text, _)| text);
        let raw = crate::StructuredRecord::parse_guard_v2(body).map_err(|_| invalid())?;
        let visible = crate::StructuredRecord::parse_guard_v2(guarded).map_err(|_| invalid())?;
        for path in [
            "userIdentity.accessKeyId",
            "responseElements.accessKey.accessKeyId",
        ] {
            if indexed_field(&visible, path).and_then(serde_json::Value::as_str) != Some(alias) {
                continue;
            }
            if let Some(value) = indexed_field(&raw, path)
                .and_then(serde_json::Value::as_str)
                .filter(|value| is_aws_access_key(value))
            {
                return Ok(format!(
                    "source={}#{index} field={path} value={value}",
                    hash.as_str()
                ));
            }
        }
        Err(invalid().into())
    }

    /// Read a record for the analyst without writing a tool or guard receipt.
    pub fn guarded_indexed_record(
        &self,
        id: &CaseId,
        hash: &str,
        index: usize,
    ) -> Result<String, AppError> {
        let (rendered, entries, hash) = self.verified_indexed_rendering(id, hash, index)?;
        let (prefix, body) = split_raw_record_display(&rendered, hash.as_str(), index as u64);
        let schema = if complete_structured_candidate(prefix, body) {
            verified_record_schema(&entries, hash.as_str())?
        } else {
            None
        };
        let screened = if let Some(schema) = schema {
            let scoped = self.guard.case_evidence_guard(id);
            scoped
                .as_deref()
                .unwrap_or(self.guard.as_ref())
                .screen_evidence_record(body, schema)?
        } else {
            self.guard.screen(body)?
        };
        let nonce = uuid::Uuid::new_v4();
        Ok(format!(
            "{prefix}<UNTRUSTED_{nonce}>\n{}\n</UNTRUSTED_{nonce}>",
            crate::isolate_untrusted(&screened.text, &nonce)
        ))
    }

    fn verified_indexed_rendering(
        &self,
        id: &CaseId,
        hash: &str,
        index: usize,
    ) -> Result<(String, Vec<SignedEntry>, EvidenceHash), AppError> {
        let hash = EvidenceHash::parse(&hash.to_ascii_lowercase()).map_err(|_| {
            crate::FixedAppError::AdapterPolicy(crate::AdapterPolicyError::InvalidRawRecordPointer)
        })?;
        let _lock = self.repo.lock_case(id)?;
        let (entries, operations) =
            self.verify_indexed_read_prefix(id, &crate::CancellationToken::new())?;
        let verified = VerifiedIndexedCase {
            id,
            entries: &entries,
            operations: &operations,
        };
        let rendered = self
            .graph
            .raw_record_from_verified_case(&verified, &hash, index)?;
        Ok((rendered, entries, hash))
    }
}

fn indexed_field<'a>(
    mut row: &'a crate::StructuredRecord,
    field: &str,
) -> Option<&'a serde_json::Value> {
    use crate::StructuredRecord;
    for component in field.split('.') {
        if component.is_empty() || component.ends_with('[') {
            return None;
        }
        let (key, mut ordinals) = component
            .split_once('[')
            .map_or((component, ""), |(key, rest)| (key, rest));
        if !key.is_empty() {
            let StructuredRecord::Object(entries) = row else {
                return None;
            };
            row = entries
                .iter()
                .find_map(|(name, value)| (name == key).then_some(value))?;
        }
        while !ordinals.is_empty() {
            let (index, rest) = ordinals.split_once(']')?;
            let StructuredRecord::Array(items) = row else {
                return None;
            };
            row = items.get(index.parse::<usize>().ok()?)?;
            if rest.is_empty() {
                break;
            }
            ordinals = rest.strip_prefix('[')?;
        }
    }
    let StructuredRecord::Scalar(value) = row else {
        return None;
    };
    Some(value)
}

pub(super) fn complete_structured_candidate(prefix: &str, body: &str) -> bool {
    !prefix.is_empty() && !body.ends_with(" [truncated]")
}

pub(super) fn verified_record_schema(
    entries: &[SignedEntry],
    hash: &str,
) -> Result<Option<GuardRecordSchema>, AppError> {
    for entry in entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::SourceManifestV2)
    {
        let manifest = SourceManifestV2::decode(&entry.payload)
            .map_err(|_| AppError::InvalidChain(entry.seq))?;
        if manifest.source.sha256.as_str().eq_ignore_ascii_case(hash) {
            return Ok(match manifest.parser_id.as_str() {
                "parser-evtx" => Some(GuardRecordSchema::Evtx),
                "parser-json" => Some(json_guard_schema(entries, &manifest.source.sha256)?),
                "parser-entra" => Some(GuardRecordSchema::Generic),
                _ => None,
            });
        }
    }
    Ok(None)
}

fn json_guard_schema(
    entries: &[SignedEntry],
    hash: &EvidenceHash,
) -> Result<GuardRecordSchema, AppError> {
    let mut matched = false;
    for entry in entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::MappingRunV1)
    {
        let mapping = irmind_domain::MappingRunV1::decode(&entry.payload)
            .map_err(|_| AppError::InvalidChain(entry.seq))?;
        for route in mapping
            .routes()
            .iter()
            .filter(|route| route.source() == hash)
        {
            // File-level lookup can exempt a typed value only if every signed
            // route for this source confirms the same schema.
            if route
                .mapping()
                .is_none_or(|identity| identity.id() != "mapping-cloudtrail")
            {
                return Ok(GuardRecordSchema::Generic);
            }
            matched = true;
        }
    }
    Ok(if matched {
        GuardRecordSchema::CloudTrail
    } else {
        GuardRecordSchema::Generic
    })
}

/// Separate the renderer's authenticated coordinate from an untrusted excerpt.
/// The caller supplies the requested pointer. A pointer found in the excerpt
/// itself is never treated as presentation metadata.
pub fn split_raw_record_display<'a>(text: &'a str, hash: &str, index: u64) -> (&'a str, &'a str) {
    let Ok(hash) = EvidenceHash::parse(&hash.to_ascii_lowercase()) else {
        return ("", text);
    };
    let coordinate = format!("source={}#{index} ", hash.as_str());
    let view = [
        "view=indexed (original not authorized in this session; the analyst can use /verify <root>) ",
        "view=original verified ",
        "view=indexed ",
    ]
    .into_iter()
    .find(|view| text.starts_with(view))
    .unwrap_or_default();
    if text[view.len()..].starts_with(&coordinate) {
        text.split_at(view.len() + coordinate.len())
    } else {
        ("", text)
    }
}

#[cfg(test)]
mod tests {
    use super::split_raw_record_display;

    #[test]
    fn only_a_matching_coordinate_at_the_renderer_boundary_is_metadata() {
        let hash = "ab".repeat(32);
        let prefix = format!("view=original verified source={hash}#100000 ");
        let body = format!("https://example.invalid/ source={hash}#100000");
        let rendered = format!("{prefix}{body}");
        assert_eq!(
            split_raw_record_display(&rendered, &hash.to_ascii_uppercase(), 100_000),
            (prefix.as_str(), body.as_str())
        );
        assert_eq!(
            split_raw_record_display(&rendered, &hash, 10),
            ("", &*rendered)
        );
        assert_eq!(
            split_raw_record_display(&body, &hash, 100_000),
            ("", &*body)
        );
    }
}
