use crate::{AppError, AuditEventKind, CaseId, Engine, SignedEntry, VerifiedIndexedCase};
use irmind_domain::{EvidenceHash, SourceManifestV2};

impl Engine<'_> {
    /// Read a record for the analyst without writing a tool or guard receipt.
    pub fn guarded_indexed_record(
        &self,
        id: &CaseId,
        hash: &str,
        index: usize,
    ) -> Result<String, AppError> {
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
        let (prefix, body) = split_raw_record_display(&rendered, hash.as_str(), index as u64);
        let screened = if complete_structured_candidate(prefix, body)
            && verified_json_record_origin(&entries, hash.as_str())?
        {
            self.guard.screen_structured_record(body)?
        } else {
            self.guard.screen(body)?
        };
        let nonce = uuid::Uuid::new_v4();
        Ok(format!(
            "{prefix}<UNTRUSTED_{nonce}>\n{}\n</UNTRUSTED_{nonce}>",
            crate::isolate_untrusted(&screened.text, &nonce)
        ))
    }
}

pub(super) fn complete_structured_candidate(prefix: &str, body: &str) -> bool {
    !prefix.is_empty() && !body.ends_with(" [truncated]")
}

pub(super) fn verified_json_record_origin(
    entries: &[SignedEntry],
    hash: &str,
) -> Result<bool, AppError> {
    for entry in entries
        .iter()
        .filter(|entry| entry.kind == AuditEventKind::SourceManifestV2)
    {
        let manifest = SourceManifestV2::decode(&entry.payload)
            .map_err(|_| AppError::InvalidChain(entry.seq))?;
        if manifest.source.sha256.as_str().eq_ignore_ascii_case(hash) {
            return Ok(matches!(
                manifest.parser_id.as_str(),
                "parser-evtx" | "parser-json"
            ));
        }
    }
    Ok(false)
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
