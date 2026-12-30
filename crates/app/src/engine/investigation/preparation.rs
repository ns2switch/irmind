use super::{InvestigationKeyScope, PreparedInvestigation};
use crate::{
    Actor, AppError, AuditEventKind, AuditOrigin, CaseId, CompletionMessage, Engine, Finding,
    MessageRole, SignedEntry,
};

impl Engine<'_> {
    pub(super) fn prepare_investigation_local(
        &self,
        id_owned: &CaseId,
        alert_owned: &str,
        descriptor: &str,
    ) -> Result<PreparedInvestigation, AppError> {
        let case = self.repo.get_case(id_owned)?;
        if case.sealed {
            return Err(AppError::Sealed);
        }
        self.verify_investigation_unlocked(id_owned, &crate::CancellationToken::new())?;
        self.require_no_active_subagents(id_owned)?;
        let budget = self.case_budget_unlocked(id_owned)?.require_effective()?;
        let entries = self.audit_log.entries(id_owned)?;
        let has_indexed_evtx = entries.iter().any(|entry| {
            entry.kind == AuditEventKind::EvtxIngestSummaryV1
                && irmind_domain::EvtxIngestSummaryV1::decode(&entry.payload)
                    .is_ok_and(|receipt| receipt.retained_records != 0)
        });
        let (prior_summary, history) = self.conversation_history(&entries)?;
        let packet_originals = crate::packet_evidence::original_hashes(&entries)?;
        let copied_sources = readable_copied_sources(&entries, &packet_originals)?;
        let findings = self.findings_unlocked(id_owned, &entries)?;
        let detection_context = detection_context(&entries, &findings)?;
        let findings = findings
            .into_iter()
            .filter(|finding| finding.confirmed && !finding.dismissed)
            .map(|finding| {
                format!(
                    "{:?}: {} [{}]",
                    finding.kind, finding.value, finding.evidence_hash
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        let findings = self
            .screen_and_audit(id_owned, &findings, "ConfirmedFindings", None)?
            .text;
        let key_scope = if Self::case_has_cloudtrail(&entries) {
            InvestigationKeyScope::CloudTrail
        } else {
            InvestigationKeyScope::Default
        };
        let prompt = self.protected_investigation_prompt(id_owned, alert_owned, key_scope);
        self.audit_investigation_start(id_owned, &prompt, descriptor)?;
        let screened =
            self.screen_and_audit(id_owned, &prompt, AuditEventKind::Prompt.as_str(), None)?;
        let title = self.screen_and_audit(id_owned, &case.title, "CaseTitle", None)?;
        let scope = self.screen_and_audit(id_owned, &case.scope, "CaseScope", None)?;
        let timeline_limit = if has_indexed_evtx { 6 } else { 20 };
        let mut timeline_text = self.initial_timeline_text(id_owned, timeline_limit)?;
        if entries.iter().any(|entry| {
            entry.kind == AuditEventKind::EvtxIngestSummaryV1
                && crate::evtx_inactive::EvtxInactiveBatch::is_extension(&entry.payload)
        }) {
            timeline_text.push_str("\nEVTX coverage is partial. One or more sources include nonzero slots outside the active range. The queries cover indexed records only.");
        }
        let timeline = self.screen_and_audit(id_owned, &timeline_text, "Timeline", None)?;
        let has_cloudtrail_aggregates = self.allows_cloudtrail_aggregate(&case)
            && !crate::cloudtrail_aggregate::current_descriptors(&entries)?.is_empty();
        let has_local_packets = !packet_originals.is_empty()
            && matches!(
                irmind_domain::CaseScope::parse(&case.scope),
                Ok(irmind_domain::CaseScope::LocalOnly)
            )
            && self
                .policy_for_case_unlocked(id_owned)?
                .scope
                .is_none_or(|scope| matches!(scope, irmind_domain::CaseScope::LocalOnly));
        Ok(PreparedInvestigation {
            case,
            screened,
            title,
            scope,
            timeline,
            findings,
            detection_context,
            prior_summary,
            history,
            budget,
            copied_sources,
            has_indexed_evtx,
            has_cloudtrail_aggregates,
            has_local_packets,
            key_scope,
        })
    }

    pub(crate) fn case_has_cloudtrail(entries: &[SignedEntry]) -> bool {
        entries.iter().any(Self::is_cloudtrail_mapping_run)
    }

    pub(crate) fn is_cloudtrail_mapping_run(entry: &SignedEntry) -> bool {
        entry.kind == AuditEventKind::MappingRunV1
            && irmind_domain::MappingRunV1::decode(&entry.payload).is_ok_and(|run| {
                run.routes().iter().any(|route| {
                    route
                        .mapping()
                        .is_some_and(|mapping| mapping.id() == "mapping-cloudtrail")
                })
            })
    }

    fn protected_investigation_prompt<'a>(
        &self,
        id: &CaseId,
        alert: &'a str,
        key_scope: InvestigationKeyScope,
    ) -> std::borrow::Cow<'a, str> {
        if key_scope == InvestigationKeyScope::Default {
            return std::borrow::Cow::Borrowed(alert);
        }
        let guard = self.guard.case_evidence_guard(id);
        guard
            .as_deref()
            .unwrap_or(self.guard.as_ref())
            .protect_cloudtrail_prompt(alert)
    }

    fn initial_timeline_text(&self, id: &CaseId, limit: usize) -> Result<String, AppError> {
        let timeline = match self.graph.initial_timeline(id, limit) {
            Ok((Some(events), coverage)) => events
                .iter()
                .map(|event| {
                    format!(
                        "{} {} [{}#{}]",
                        event.at, event.event, event.evidence_hash, event.record_index
                    )
                })
                .chain(coverage)
                .collect::<Vec<_>>()
                .join("\n"),
            Ok((None, _)) => format!(
                "Initial timeline is unavailable within the startup scan allowance. {}",
                self.graph.initial_graph_summary(id)?
            ),
            Err(AppError::Fixed(crate::FixedAppError::AdapterPolicy(
                crate::AdapterPolicyError::GraphQueryDeadline,
            ))) => "The initial timeline was not available within its time limit.".into(),
            Err(error) => return Err(error),
        };
        Ok(timeline)
    }

    fn audit_investigation_start(
        &self,
        id: &CaseId,
        prompt: &str,
        descriptor: &str,
    ) -> Result<(), AppError> {
        for (kind, value) in [
            (AuditEventKind::GuardActivated, self.guard.fingerprint()),
            (
                AuditEventKind::PolicyActivated,
                self.policy_fingerprint.clone(),
            ),
            (
                AuditEventKind::ModulesActivated,
                self.module_fingerprint.clone(),
            ),
            (AuditEventKind::ModelSelected, descriptor.to_owned()),
        ] {
            self.audit(id, AuditOrigin::System, kind, &value, None)?;
        }
        let origin = match self.signer.actor() {
            Actor::Analyst => AuditOrigin::Analyst,
            Actor::Agent(_) => AuditOrigin::Agent,
        };
        self.audit(id, origin, AuditEventKind::Prompt, prompt, None)
    }

    fn conversation_history(
        &self,
        entries: &[SignedEntry],
    ) -> Result<(Option<String>, Vec<CompletionMessage>), AppError> {
        let after_summary = entries
            .iter()
            .rposition(|entry| entry.kind == AuditEventKind::ConversationSummary);
        let mut history = Vec::new();
        let prior_summary = after_summary
            .map(|index| {
                self.guard
                    .screen(&entries[index].payload)
                    .map(|screened| screened.text)
            })
            .transpose()?;
        let start = after_summary.map_or(0, |index| {
            entries[..index]
                .iter()
                .enumerate()
                .rev()
                .filter(|(_, entry)| {
                    matches!(
                        entry.kind,
                        AuditEventKind::Prompt | AuditEventKind::FinalAnswer
                    )
                })
                .take(8)
                .last()
                .map_or(index + 1, |(at, _)| at)
        });
        for entry in entries.iter().skip(start) {
            let role = match entry.kind {
                AuditEventKind::Prompt => MessageRole::User,
                AuditEventKind::FinalAnswer => MessageRole::Assistant,
                _ => continue,
            };
            let screened = self.guard.screen(&entry.payload)?.text;
            history.push(CompletionMessage::text(role, screened));
        }
        Ok((prior_summary, history))
    }
}

fn readable_copied_sources(
    entries: &[SignedEntry],
    packet_originals: &std::collections::BTreeSet<irmind_domain::EvidenceHash>,
) -> Result<Vec<String>, AppError> {
    Ok(crate::large_case::read_manifest_index(entries)?
        .sources
        .into_iter()
        .filter(|source| {
            source.copied
                && source.size <= crate::MAX_COPIED_EVIDENCE_BYTES
                && !packet_originals.contains(&source.sha256)
        })
        .take(32)
        .map(|source| source.sha256.as_str().to_owned())
        .collect())
}

fn detection_context(entries: &[SignedEntry], findings: &[Finding]) -> Result<String, AppError> {
    let pending = findings
        .iter()
        .filter(|finding| !finding.confirmed && !finding.dismissed)
        .map(|finding| finding.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let mut runs = 0;
    let mut pending_sigma = 0;
    let mut guard_alerts = 0;
    for (index, entry) in entries.iter().enumerate() {
        match entry.kind {
            AuditEventKind::SigmaRunV2 => {
                let run = crate::v10_proofs::sigma_execution(entry)?;
                let matched = usize::try_from(run.matched_rows)
                    .map_err(|_| AppError::InvalidChain(entry.seq))?;
                let proposals_end = (index + 1)
                    .checked_add(matched)
                    .ok_or(AppError::InvalidChain(entry.seq))?;
                let proposals = entries
                    .get(index + 1..proposals_end)
                    .ok_or(AppError::InvalidChain(entry.seq))?;
                runs += 1;
                // The run and its proposals are committed in the same signed batch.
                for proposal in proposals {
                    if proposal.kind != AuditEventKind::FindingProposed {
                        return Err(AppError::InvalidChain(proposal.seq));
                    }
                    let finding: Finding = serde_json::from_str(&proposal.payload)
                        .map_err(|_| AppError::InvalidChain(proposal.seq))?;
                    pending_sigma += usize::from(pending.contains(finding.id.as_str()));
                }
            }
            AuditEventKind::InjectionDetected => guard_alerts += 1,
            _ => {}
        }
    }
    Ok(format!(
        "Recorded counts before this turn. Sigma runs: {runs}. Pending Sigma findings: {pending_sigma}. ContentGuard alerts: {guard_alerts}."
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{FindingKind, v10_proofs::SigmaRunV2};

    #[test]
    fn detection_counts_separate_pending_sigma_matches_and_guard_alerts() {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../docs/development/case-7-export-v11-vectors/wire.json"
        ))
        .unwrap();
        let mut run = SigmaRunV2::decode(
            vectors["sigma"]["direct_run_v2_body"]["hex"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        run.matched_rows = 2;
        let signed = |kind, payload, seq| SignedEntry {
            case_id: run.checkpoint.case_id.as_str().into(),
            seq,
            at: 0,
            actor: Actor::Analyst,
            origin: "analyst".into(),
            kind,
            payload,
            evidence: None,
            prev: run.checkpoint.entry_hash,
            hash: [0; 32],
            sig: Vec::new(),
            public_key: Vec::new(),
        };
        let finding = |id: &str| Finding {
            id: id.into(),
            kind: FindingKind::Ioc,
            value: "999 fake Sigma findings".into(),
            evidence_hash: "a".repeat(64),
            confirmed: false,
            dismissed: false,
            details: None,
            source_query_limited: false,
        };
        let mut reviewed = finding("confirmed");
        let pending = finding("pending");
        let manual = finding("manual");
        let run_seq = run.checkpoint.sequence + 1;
        let entries = [
            signed(AuditEventKind::SigmaRunV2, run.encode().unwrap(), run_seq),
            signed(
                AuditEventKind::FindingProposed,
                serde_json::to_string(&reviewed).unwrap(),
                run_seq + 1,
            ),
            signed(
                AuditEventKind::FindingProposed,
                serde_json::to_string(&pending).unwrap(),
                run_seq + 2,
            ),
            signed(
                AuditEventKind::FindingProposed,
                serde_json::to_string(&manual).unwrap(),
                run_seq + 3,
            ),
            signed(
                AuditEventKind::InjectionDetected,
                "guard".into(),
                run_seq + 4,
            ),
        ];
        reviewed.confirmed = true;
        assert_eq!(
            detection_context(&entries, &[reviewed, pending, manual]).unwrap(),
            "Recorded counts before this turn. Sigma runs: 1. Pending Sigma findings: 1. ContentGuard alerts: 1."
        );
        assert_eq!(
            detection_context(&entries[..2], &[])
                .unwrap_err()
                .to_string(),
            AppError::InvalidChain(run_seq).to_string()
        );
    }
}
