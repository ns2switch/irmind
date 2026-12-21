use super::{
    AppError, AuditEventKind, AuthorizedCall, CancellationToken, CaseId, Engine, Tool, hex,
    remote_tool_error, sha256,
};

impl Engine<'_> {
    pub(crate) async fn execute_authorized(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        approved: bool,
        cancel: &CancellationToken,
    ) -> Result<(String, String), AppError> {
        let started = std::time::Instant::now();
        crate::diagnostics::tool_started(call.tool());
        let result = async {
            if call.tool() == &Tool::McpCall {
                return self.execute_mcp(id, call, cancel).await;
            }
            if call.tool() == &Tool::SourceQuery {
                // A source-query proposal can stop at an unapproved plan.
                // Hooks surround the actual, approved provider acquisition.
                return self
                    .execute_authorized_inner(id, call, approved, cancel)
                    .await;
            }
            let hooks = self.before_tool_hooks(id, call, None, cancel).await?;
            let result = self
                .execute_authorized_inner(id, call, approved, cancel)
                .await;
            self.finish_tool_hooks(id, call, hooks, result, cancel)
                .await
        }
        .await;
        crate::diagnostics::tool_finished(call.tool(), result.is_ok(), started.elapsed());
        result.map_err(super::public_tool_error)
    }

    async fn execute_authorized_inner(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        approved: bool,
        cancel: &CancellationToken,
    ) -> Result<(String, String), AppError> {
        if call.tool() == &Tool::SourceQuery {
            let prepared = self.plan_source_query(call, cancel).await?;
            if prepared.needs_analyst_approval {
                return Ok((
                    format!(
                        "Source query plan {} requires analyst approval. Review it with /source-query show {}.",
                        prepared.plan_id, prepared.plan_id,
                    ),
                    String::new(),
                ));
            }
            let acquired = self
                .run_source_query_plan(id, &prepared.plan_id, None, cancel)
                .await?;
            return Ok((acquired.display_summary(), acquired.capture.as_str().into()));
        }
        self.prepare_siem_dispatch(id, call).await?;
        let payload = if call.tool() == &Tool::ObjectRead {
            match self.object_reservation_payload(id, call).await {
                Ok(payload) => payload,
                Err(error) => {
                    self.audit_local(
                        id,
                        crate::AuditOrigin::Policy,
                        AuditEventKind::Denied,
                        "object read blocked before transfer",
                        None,
                    )
                    .await?;
                    return Err(error);
                }
            }
        } else {
            format!("{} {:?}", call.tool().as_str(), call.proposal_args())
        };
        let (origin, kind) = if approved {
            (
                crate::AuditOrigin::Analyst,
                irmind_domain::AuditEventKind::ToolDispatch,
            )
        } else {
            (
                crate::AuditOrigin::Policy,
                irmind_domain::AuditEventKind::Allowed,
            )
        };
        self.audit_local(id, origin, kind, &payload, None).await?;
        if call.tool() == &Tool::ObjectRead {
            return self.execute_object_read(id, call, cancel).await;
        }
        let local_tool = matches!(
            call.tool(),
            Tool::EvidenceSearch
                | Tool::EvidenceRead
                | Tool::GraphSummary
                | Tool::EntityLookup
                | Tool::Neighbors
                | Tool::EntityTimeline
                | Tool::GraphPath
                | Tool::TextSearch
                | Tool::RawRecords
                | Tool::EvtxQuery
                | Tool::EventQuery
                | Tool::CaseAddFinding
        );
        let raw = self
            .checked_tool_result(id, call, local_tool, cancel)
            .await?;
        self.persist_tool_result(id, call, raw, cancel).await
    }

    async fn prepare_siem_dispatch(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
    ) -> Result<(), AppError> {
        if !matches!(call.tool(), Tool::SiemSearch | Tool::SiemGetAlert) {
            return Ok(());
        }
        if let Err(error) = self.validate_source_scope(call) {
            self.audit_local(
                id,
                crate::AuditOrigin::Policy,
                AuditEventKind::Denied,
                "instance-scoped SIEM read requires its organization ceiling",
                None,
            )
            .await?;
            return Err(error);
        }
        let case_id = id.clone();
        self.blocking_local(move |local| {
            let case = local.repo.get_case(&case_id)?;
            local.record_source_scopes_unlocked(&case)
        })
        .await
    }

    async fn checked_tool_result(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        local_tool: bool,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        let raw = self.run_authorized_tool(call, local_tool, cancel).await;
        let raw = match raw {
            Ok(raw) => raw,
            Err(AppError::Cancelled) => {
                self.audit_local(
                    id,
                    crate::AuditOrigin::System,
                    irmind_domain::AuditEventKind::Cancelled,
                    call.tool().as_str(),
                    None,
                )
                .await?;
                return Err(AppError::Cancelled);
            }
            Err(error) => {
                self.audit_local(
                    id,
                    crate::AuditOrigin::System,
                    irmind_domain::AuditEventKind::ToolError,
                    call.tool().as_str(),
                    None,
                )
                .await?;
                return Err(if local_tool {
                    error
                } else {
                    remote_tool_error(error)
                });
            }
        };
        if cancel.is_cancelled() {
            self.audit_local(
                id,
                crate::AuditOrigin::System,
                irmind_domain::AuditEventKind::Cancelled,
                call.tool().as_str(),
                None,
            )
            .await?;
            return Err(AppError::Cancelled);
        }
        if raw.len() > 5_000_000 {
            self.audit_local(
                id,
                crate::AuditOrigin::System,
                irmind_domain::AuditEventKind::ToolError,
                "tool result exceeds 5 MB",
                None,
            )
            .await?;
            return Err(AppError::Fixed(
                crate::FixedAppError::PolicyToolResultExceeds5MB,
            ));
        }
        Ok(raw)
    }

    async fn persist_tool_result(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        raw: Vec<u8>,
        cancel: &CancellationToken,
    ) -> Result<(String, String), AppError> {
        let id = id.clone();
        let call_owned = call.clone();
        let cancel = cancel.clone();
        let stored = self
            .blocking_local(move |local| {
                let record_pointer = raw_record_pointer(&call_owned);
                if let Some((source, index)) = record_pointer {
                    if super::raw_record_output::verified_record_schema(
                        &local.audit_log.entries(&id)?,
                        source,
                    )? == Some(crate::GuardRecordSchema::CloudTrail)
                    {
                        return local.persist_cloudtrail_record(
                            &id,
                            &call_owned,
                            &raw,
                            source,
                            index,
                        );
                    }
                }
                let hash = hex(&sha256(&raw));
                local.evidence_store.put_evidence(&id, &hash, &raw)?;
                local.audit(
                    &id,
                    crate::AuditOrigin::System,
                    irmind_domain::AuditEventKind::ToolResult,
                    &format!("{} bytes from {}", raw.len(), call_owned.tool().as_str()),
                    Some(&hash),
                )?;
                local.index_remote_result(&id, &call_owned, &raw, &cancel)?;
                if call_owned.tool() == &Tool::EvtxQuery {
                    let screened = local.screen_evtx_query(&id, &call_owned, &raw, &hash)?;
                    return Ok((screened, hash));
                }
                if call_owned.tool() == &Tool::EventQuery {
                    let screened = local.screen_event_query(&id, &call_owned, &raw, &hash)?;
                    return Ok((screened, hash));
                }
                let screened = local.screen_model_result_with_record_pointer(
                    &id,
                    &raw,
                    AuditEventKind::ToolResult.as_str(),
                    Some(&hash),
                    record_pointer,
                )?;
                Ok((screened, hash))
            })
            .await;
        if matches!(stored, Err(AppError::Cancelled)) {
            self.audit_local(
                call.case_id(),
                crate::AuditOrigin::System,
                irmind_domain::AuditEventKind::Cancelled,
                call.tool().as_str(),
                None,
            )
            .await?;
        }
        stored
    }

    fn persist_cloudtrail_record(
        &self,
        id: &CaseId,
        call: &AuthorizedCall,
        raw: &[u8],
        source: &str,
        index: u64,
    ) -> Result<(String, String), AppError> {
        let presented = self.screen_model_result_with_record_pointer(
            id,
            raw,
            AuditEventKind::ToolResult.as_str(),
            Some(source),
            Some((source, index)),
        )?;
        let hash = hex(&sha256(presented.as_bytes()));
        self.evidence_store
            .put_evidence(id, &hash, presented.as_bytes())?;
        self.audit(
            id,
            crate::AuditOrigin::System,
            AuditEventKind::ToolResult,
            &format!("{} bytes from {}", presented.len(), call.tool().as_str()),
            Some(&hash),
        )?;
        Ok((presented, hash))
    }

    pub(crate) async fn run_authorized_tool(
        &self,
        call: &AuthorizedCall,
        local_tool: bool,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        if local_tool {
            if cancel.is_cancelled() {
                Err(AppError::Cancelled)
            } else {
                let call = call.clone();
                let cancel = cancel.clone();
                self.blocking_local(move |local| local.execute_local_tool(&call, &cancel))
                    .await
            }
        } else {
            tokio::select! {
                biased;
                () = cancel.cancelled() => Err(AppError::Cancelled),
                result = async {
                    Ok(match call.tool() {
                    Tool::SiemSearch | Tool::SiemGetAlert => self.dispatch_siem(call, cancel).await?,
                    Tool::CloudAuditEvents | Tool::CloudIdentity => self.dispatch_cloud(call, cancel).await?,
                    Tool::EdrHostInfo | Tool::EdrProcessTree | Tool::EdrDetections => {
                        self.dispatch_edr(call, cancel).await?
                    }
                    Tool::ThreatIntelInternal => self.dispatch_internal_intel(call, cancel).await?,
                    Tool::ThreatIntelExternal => self
                        .threat_intel
                        .ok_or(AppError::Fixed(crate::FixedAppError::PolicyExternalIntelUnavailable))?
                        .execute(call, cancel).await?,
                    Tool::ObjectList => match self.dispatch_object_source(call, cancel).await? {
                        crate::ObjectSourceOutput::Listing { objects, total_bytes, truncated } =>
                            super::listing::validated_listing(call, &objects, total_bytes, truncated)?,
                        crate::ObjectSourceOutput::Object { .. } => return Err(AppError::RemoteTool),
                    },
                    _ => return Err(AppError::Fixed(crate::FixedAppError::PolicyInvalidRemoteTool)),
                    })
                } => result,
            }
        }
    }
}

fn raw_record_pointer(call: &AuthorizedCall) -> Option<(&str, u64)> {
    if call.tool() != &Tool::RawRecords {
        return None;
    }
    call.arg("hash").zip(
        call.arg("index")
            .and_then(|index| index.parse::<u64>().ok()),
    )
}
