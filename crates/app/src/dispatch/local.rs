use crate::{AppError, AuthorizedCall, Engine, EntityDetails, FindingKind, GraphQueryFilter, Tool};

impl Engine<'_> {
    pub(crate) fn execute_local_tool(
        &self,
        call: &AuthorizedCall,
        cancel: &crate::CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        match call.tool() {
            Tool::EvidenceSearch | Tool::EvidenceRead => self.execute_evidence_tool(call),
            Tool::GraphSummary | Tool::EntityLookup | Tool::Neighbors | Tool::EntityTimeline => {
                self.execute_graph_lookup_tool(call)
            }
            Tool::GraphPath | Tool::TextSearch | Tool::RawRecords => {
                self.execute_graph_search_tool(call, cancel)
            }
            Tool::EvtxQuery => self.execute_evtx_query(call, cancel),
            Tool::EventQuery => self.execute_event_query(call, cancel),
            Tool::NetworkSummary => self.execute_network_summary(call, cancel),
            Tool::CloudTrailAggregate => self.execute_cloudtrail_aggregate(call, cancel),
            Tool::CaseAddFinding => self.execute_finding_tool(call),
            _ => Err(AppError::Fixed(
                crate::FixedAppError::PolicyInvalidLocalTool,
            )),
        }
    }

    fn execute_network_summary(
        &self,
        call: &AuthorizedCall,
        cancel: &crate::CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        let query =
            irmind_domain::network_summary::NetworkSummaryQuery::parse(call.proposal_args())
                .map_err(|_| AppError::Policy("Invalid network summary arguments".into()))?;
        let id = call.case_id();
        let guard = self.guard.case_evidence_guard(id);
        let policy = self.policy_for_case_unlocked(id)?;
        if policy
            .scope
            .as_ref()
            .is_some_and(|scope| !matches!(scope, irmind_domain::CaseScope::LocalOnly))
        {
            return Err(AppError::Policy(
                "Network summary requires local organization scope".into(),
            ));
        }
        let result = self.graph.network_summary(
            id,
            &query,
            guard.as_deref().unwrap_or(self.guard.as_ref()),
            cancel,
        )?;
        let limit = policy.max_model_result_bytes;
        if result.len() <= limit {
            return Ok(result.into_bytes());
        }
        let mut result: serde_json::Value =
            serde_json::from_str(&result).map_err(|error| AppError::Storage(error.to_string()))?;
        for omitted in 1..=query.limit {
            if result["rows"].as_array_mut().and_then(Vec::pop).is_none() {
                break;
            }
            result["rows_omitted_from_display"] = omitted.into();
            let bytes = serde_json::to_vec(&result)
                .map_err(|error| AppError::Storage(error.to_string()))?;
            if bytes.len() <= limit {
                return Ok(bytes);
            }
        }
        Err(AppError::Policy(
            "Network summary exceeds the result budget".into(),
        ))
    }

    fn execute_evidence_tool(&self, call: &AuthorizedCall) -> Result<Vec<u8>, AppError> {
        Ok(match call.tool() {
            Tool::EvidenceSearch => {
                let query = call
                    .arg("query")
                    .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingQuery))?;
                let limit = call.arg("limit").and_then(|v| v.parse().ok()).unwrap_or(10);
                self.evidence_store
                    .search_evidence(call.case_id(), query, limit)?
                    .join("\n")
                    .into_bytes()
            }
            Tool::EvidenceRead => {
                let hash = call
                    .arg("hash")
                    .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingHash))?;
                let originals = crate::packet_evidence::original_hashes(
                    &self.audit_log.entries(call.case_id())?,
                )?;
                if originals
                    .iter()
                    .any(|source| source.as_str().eq_ignore_ascii_case(hash))
                {
                    return Err(AppError::Policy(
                        "Use indexed raw_records for packet metadata".into(),
                    ));
                }
                let bytes = self.evidence_store.get_evidence(call.case_id(), hash)?;
                let limit = call
                    .arg("limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(10);
                let max = limit * 500;
                bytes.into_iter().take(max).collect()
            }
            _ => {
                return Err(AppError::Fixed(
                    crate::FixedAppError::PolicyInvalidLocalTool,
                ));
            }
        })
    }

    fn execute_graph_lookup_tool(&self, call: &AuthorizedCall) -> Result<Vec<u8>, AppError> {
        let filter = graph_filter(call)?;
        Ok(match call.tool() {
            Tool::GraphSummary => self.graph.graph_summary(call.case_id())?.into_bytes(),
            Tool::EntityLookup => self
                .graph
                .entity_lookup_filtered(
                    call.case_id(),
                    &filter,
                    call.arg("kind")
                        .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingKind))?,
                    call.arg("value")
                        .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingValue))?,
                )?
                .into_bytes(),
            Tool::Neighbors => self
                .graph
                .neighbors_filtered(
                    call.case_id(),
                    &filter,
                    call.arg("kind")
                        .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingKind))?,
                    call.arg("value")
                        .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingValue))?,
                    call.arg("limit")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(10),
                )?
                .into_bytes(),
            Tool::EntityTimeline => self
                .graph
                .entity_timeline_filtered(
                    call.case_id(),
                    &filter,
                    call.arg("kind")
                        .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingKind))?,
                    call.arg("value")
                        .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingValue))?,
                    call.arg("limit")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(10),
                )?
                .into_bytes(),
            _ => {
                return Err(AppError::Fixed(
                    crate::FixedAppError::PolicyInvalidLocalTool,
                ));
            }
        })
    }

    fn execute_graph_search_tool(
        &self,
        call: &AuthorizedCall,
        cancel: &crate::CancellationToken,
    ) -> Result<Vec<u8>, AppError> {
        let filter = graph_filter(call)?;
        Ok(match call.tool() {
            Tool::GraphPath => self
                .graph
                .graph_path_filtered(
                    call.case_id(),
                    &filter,
                    (
                        call.arg("from_kind")
                            .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingFromKind))?,
                        call.arg("from_value").ok_or({
                            AppError::Fixed(crate::FixedAppError::PolicyMissingFromValue)
                        })?,
                    ),
                    (
                        call.arg("to_kind")
                            .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingToKind))?,
                        call.arg("to_value")
                            .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingToValue))?,
                    ),
                )?
                .into_bytes(),
            Tool::TextSearch => self
                .graph
                .text_search_filtered(
                    call.case_id(),
                    &filter,
                    call.arg("query")
                        .ok_or(AppError::Fixed(crate::FixedAppError::PolicyMissingQuery))?,
                    call.arg("limit")
                        .and_then(|value| value.parse().ok())
                        .unwrap_or(10),
                )?
                .into_bytes(),
            Tool::RawRecords => self.execute_raw_record_tool(call, cancel)?,
            _ => {
                return Err(AppError::Fixed(
                    crate::FixedAppError::PolicyInvalidLocalTool,
                ));
            }
        })
    }

    fn execute_finding_tool(&self, call: &AuthorizedCall) -> Result<Vec<u8>, AppError> {
        Ok(match call.tool() {
            Tool::CaseAddFinding => {
                let kind =
                    FindingKind::parse(call.arg("kind").ok_or({
                        AppError::Fixed(crate::FixedAppError::PolicyMissingFindingKind)
                    })?)?;
                let details = EntityDetails::from_args(kind, call.proposal_args())?;
                self.propose_finding_unlocked(
                    call.case_id(),
                    kind,
                    call.arg("value").ok_or(AppError::Fixed(
                        crate::FixedAppError::PolicyMissingFindingValue,
                    ))?,
                    call.arg("evidence_hash").ok_or({
                        AppError::Fixed(crate::FixedAppError::PolicyMissingFindingEvidence)
                    })?,
                    details,
                    crate::AuditOrigin::Model,
                )?
                .into_bytes()
            }
            _ => {
                return Err(AppError::Fixed(
                    crate::FixedAppError::PolicyInvalidLocalTool,
                ));
            }
        })
    }
}

fn graph_filter(call: &AuthorizedCall) -> Result<GraphQueryFilter, AppError> {
    GraphQueryFilter::from_args(call.proposal_args()).map_err(|_| {
        crate::FixedAppError::AdapterPolicy(crate::AdapterPolicyError::InvalidGraphFilter).into()
    })
}

/// Only expected execution failures are model feedback. Artifact, journal,
/// signer, guard and unspecified adapter failures still stop the turn.
pub(super) fn recoverable_tool_failure(error: &AppError) -> Option<&'static str> {
    use crate::{AdapterPolicyError as Adapter, FixedAppError as Fixed};
    let message = match error {
        AppError::Fixed(Fixed::AdapterPolicy(Adapter::SourceOriginalNotCopied)) => {
            "This source was ingested without copying the original. Use raw_records, text_search or entity_timeline, and cite the source hash and record index. The analyst can authorize original records with /verify <root> or use /ingest --copy-original when first ingesting the source in a new case."
        }
        AppError::Fixed(Fixed::AdapterPolicy(Adapter::CopiedSourceTooLarge)) => {
            "This copied source exceeds the whole-evidence read limit. Use indexed records instead."
        }
        AppError::Fixed(Fixed::AdapterPolicy(Adapter::EvidenceNotInCase)) => {
            "No evidence with that hash is available in this case."
        }
        AppError::Fixed(Fixed::AdapterPolicy(Adapter::RecordPointerIsNotIndexedInThisCase)) => {
            "No indexed event matches this source hash and record index."
        }
        AppError::Fixed(Fixed::AdapterPolicy(Adapter::OriginalRecordReadLimited)) => {
            "The original-record read reached its time or concurrency limit. Use indexed raw_records or try again later."
        }
        AppError::Fixed(Fixed::AdapterPolicy(Adapter::GraphQueryDeadline)) => {
            "The local query reached its time limit. Narrow the scope or time range."
        }
        AppError::Fixed(Fixed::AdapterPolicy(Adapter::OriginalRecordUnavailable)) => {
            "An original record is unavailable. Use the indexed view or ask the analyst to authorize the source directory."
        }
        AppError::Fixed(Fixed::AdapterPolicy(Adapter::GraphFilterOutsideCaseScope)) => {
            "The requested filter exceeds the case scope."
        }
        AppError::Fixed(
            Fixed::AdapterPolicy(
                Adapter::InvalidEvidenceHash
                | Adapter::InvalidGraphFilter
                | Adapter::InvalidGraphQueryArguments
                | Adapter::InvalidRawRecordPointer
                | Adapter::InvalidTextSearchArguments,
            )
            | Fixed::PolicyMissingQuery
            | Fixed::PolicyMissingHash
            | Fixed::PolicyMissingIndex
            | Fixed::PolicyMissingKind
            | Fixed::PolicyMissingValue
            | Fixed::PolicyMissingFromKind
            | Fixed::PolicyMissingFromValue
            | Fixed::PolicyMissingToKind
            | Fixed::PolicyMissingToValue,
        ) => "The tool arguments are invalid. Check the tool schema and try a bounded request.",
        AppError::Fixed(Fixed::PolicyToolResultExceeds5MB) => {
            "The tool result exceeded its size limit. Narrow the request."
        }
        AppError::Fixed(
            Fixed::PolicyInvalidFindingType
            | Fixed::PolicyInvalidFindingValue
            | Fixed::PolicyMissingFindingKind
            | Fixed::PolicyMissingFindingValue
            | Fixed::PolicyMissingFindingEvidence
            | Fixed::PolicyFindingEvidenceIsAbsentFromCase,
        ) => {
            "The case did not record a finding. Review the finding arguments and cite evidence in this case, or answer without proposing a finding."
        }
        AppError::RemoteTool => {
            "The remote tool failed. Review the source configuration or try a narrower request."
        }
        AppError::Hook(crate::hooks::HookError::Blocked) => {
            "A required hook blocked this request. Ask the analyst to review /hooks."
        }
        _ => return None,
    };
    Some(message)
}
