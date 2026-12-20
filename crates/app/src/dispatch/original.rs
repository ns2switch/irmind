use crate::{
    AdapterPolicyError, AppError, AuthorizedCall, CancellationToken, Engine, FixedAppError,
};
use irmind_domain::EvidenceHash;

impl Engine<'_> {
    pub(super) fn execute_raw_record_tool(
        &self,
        call: &AuthorizedCall,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        let hash = call
            .arg("hash")
            .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingHash))?;
        let index = call
            .arg("index")
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingIndex))?;
        let indexed = || self.graph.raw_record(call.case_id(), hash, index);
        match call.arg("view").unwrap_or("indexed") {
            "indexed" => Ok(format!("view=indexed {}", indexed()?).into_bytes()),
            "original" => {
                let source = EvidenceHash::parse(&hash.to_ascii_lowercase()).map_err(|_| {
                    FixedAppError::AdapterPolicy(AdapterPolicyError::InvalidRawRecordPointer)
                })?;
                let reader =
                    self.source_evidence_reader
                        .as_ref()
                        .ok_or(FixedAppError::AdapterPolicy(
                            AdapterPolicyError::OriginalRecordUnavailable,
                        ))?;
                let record = match reader.read_verified_record(
                    call.case_id(),
                    &source,
                    index as u64,
                    cancel,
                ) {
                    Ok(record) => record,
                    Err(AppError::Fixed(FixedAppError::AdapterPolicy(
                        AdapterPolicyError::OriginalRecordNotAuthorized,
                    ))) => {
                        if cancel.is_cancelled() {
                            return Err(AppError::Cancelled);
                        }
                        return Ok(format!(
                            "view=indexed (original not authorized in this session; the analyst can use /verify <root>) {}",
                            indexed()?
                        ).into_bytes());
                    }
                    Err(error) => return Err(error),
                };
                let mut rendered = None;
                record.inspect(|r| {
                    let fields = crate::source_mapping::json::render_source_fields(r.fields());
                    rendered = Some((r.origin().parser() == "parser-json", fields));
                });
                let invalid = || AppError::Policy("invalid original source fields".into());
                let (json_source, fields) = rendered.ok_or_else(invalid)?;
                let fields = fields.map_err(|_| invalid())?;
                let excerpt = self.present_original_source_fields(
                    call.case_id(),
                    &source,
                    json_source,
                    fields,
                )?;
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                Ok(format!(
                    "view=original verified source={}#{index} {excerpt}",
                    source.as_str()
                )
                .into_bytes())
            }
            _ => Err(AppError::Policy(
                "raw_records view must be indexed or original".into(),
            )),
        }
    }

    fn present_original_source_fields(
        &self,
        id: &crate::CaseId,
        source: &EvidenceHash,
        json_source: bool,
        fields: String,
    ) -> Result<String, AppError> {
        if json_source
            && fields.len() > 2_000
            && fields.len() <= 1_000_000 - 128
            && super::raw_record_output::verified_record_schema(
                &self.audit_log.entries(id)?,
                source.as_str(),
            )? == Some(crate::GuardRecordSchema::CloudTrail)
        {
            let guard = self.guard.case_evidence_guard(id);
            let screened = guard
                .as_deref()
                .unwrap_or(self.guard.as_ref())
                .screen_evidence_record(&fields, crate::GuardRecordSchema::CloudTrail)?;
            self.audit_screening(
                id,
                "cloudtrail original record",
                Some(source.as_str()),
                &screened,
            )?;
            return Ok(
                crate::event_query::cloudtrail_excerpt(&screened.text, 2_000)
                    .unwrap_or_else(|| "[STRUCTURED_RECORD_LIMIT]".into()),
            );
        }
        let Some((end, _)) = fields.char_indices().nth(2_000) else {
            return Ok(fields);
        };
        Ok(format!("{} [truncated]", &fields[..end]))
    }
}
