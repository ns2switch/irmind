pub(super) mod hook_footer;
mod input;
mod presentation;
pub(super) mod timeline;
use super::CaseExit;
use super::demo_guide::DemoEvent;
use super::state::{CaseMessage, CaseState, update};
use super::{
    ActiveTask, CancellationToken, CaseId, CaseWorkflow, Confirmation, CrosstermBackend, Duration,
    Engine, Event, Instant, LlmPort, Result, Terminal, WorkspaceIo, cancelled_operation, event, io,
    mpsc,
};
use crossterm::event::KeyEventKind;
use irmind_app::AnalystToolOutcome;

pub(super) struct CaseRuntime<'scope, 'env, 'ports> {
    pub terminal: &'env mut Terminal<CrosstermBackend<io::Stdout>>,
    pub engine: &'env Engine<'ports>,
    pub model: Option<&'env dyn LlmPort>,
    pub io_ops: &'env dyn WorkspaceIo,
    pub id: &'env CaseId,
    pub shutdown: &'env CancellationToken,
    pub scope: &'scope std::thread::Scope<'scope, 'env>,
    pub state: CaseState,
    pub active: Option<ActiveTask<'scope>>,
    pub(super) subagents: super::subagents::SubagentUi<'scope, 'env>,
    pub progress_tx: mpsc::Sender<String>,
    pub progress_rx: mpsc::Receiver<String>,
    pub model_tx: mpsc::Sender<irmind_app::ModelProgress>,
    pub model_rx: mpsc::Receiver<irmind_app::ModelProgress>,
    pub interrupted_summary: Option<String>,
    pub confirmation_tx: mpsc::Sender<Confirmation>,
    pub confirmation_rx: mpsc::Receiver<Confirmation>,
    pub overrides_active: bool,
    pub modules: &'env [crate::ModuleStatus],
    pub exit_to: CaseExit,
    pub status_bar: irmind_app::StatusBarTemplate,
    pub status_data: crate::status_bar::StatusData,
    pub hook_footer: hook_footer::HookFooter<'scope>,
    pub(super) timeline_refresh: timeline::TimelineRefresh<'scope>,
    pub last_hook_receipt_warning: Option<u64>,
    pub query_status: (Option<[u8; 32]>, crate::status_bar::StatusData),
    pub data_directory: Option<std::path::PathBuf>,
}

impl<'scope> CaseRuntime<'scope, '_, '_> {
    pub(super) fn run(&mut self) -> Result<CaseExit> {
        loop {
            if self.shutdown.is_cancelled() {
                break;
            }
            for _ in 0..128 {
                let Ok(progress) = self.progress_rx.try_recv() else {
                    break;
                };
                update(&mut self.state, CaseMessage::Progress(progress));
            }
            self.poll_model_progress(256)?;
            self.show_hook_receipt_warning();
            self.subagents.tick(self.engine, self.id, &mut self.state)?;
            self.finish_task()?;
            self.refresh()?;
            self.presentation_tick()?;
            self.timeline_refresh.tick(
                self.scope,
                self.engine,
                self.id,
                self.shutdown,
                &mut self.state,
                self.active.is_none(),
            );
            if self.state.case.sealed {
                self.hook_footer.stop();
                self.hook_footer.text = None;
            } else {
                self.hook_footer.tick(
                    self.scope,
                    self.engine,
                    self.id,
                    self.shutdown,
                    self.active.is_none(),
                );
            }
            self.render()?;
            if self.state.confirm_exit == crate::ExitConfirmation::Inactive {
                self.subagents.rendered();
            }
            if event::poll(Duration::from_millis(100))? {
                match event::read()? {
                    Event::Key(key)
                        if key.kind != KeyEventKind::Release
                            && self.handle_key(key.code, key.modifiers)? =>
                    {
                        break;
                    }
                    Event::Mouse(mouse) => self.handle_mouse(mouse),
                    Event::Paste(value) => self.handle_paste(&value),
                    _ => {}
                }
            }
            if self.state.confirm_exit == crate::ExitConfirmation::Inactive
                && let Err(error) = self.subagents.automatic_start()
            {
                self.state.messages.push(format!(
                    "Plan review expired: {error}. No additional tasks were started."
                ));
            }
        }
        self.hook_footer.stop();
        self.timeline_refresh.stop();
        if let Some((cancel, task, label)) = self.active.take() {
            cancel.cancel();
            if let Ok(Err(irmind_app::AppError::Cancelled)) = task.join() {
                self.engine
                    .record_cancellation(self.id, cancelled_operation(label))?;
            }
        }
        Ok(self.exit_to.clone())
    }

    fn show_hook_receipt_warning(&mut self) {
        if let Some(serial) = self.engine.hook_receipt_warning(self.id)
            && self.last_hook_receipt_warning != Some(serial)
        {
            self.last_hook_receipt_warning = Some(serial);
            self.state.conversation.push(super::conversation::Card::new(
                super::conversation::CardKind::Notice,
                "",
                irmind_app::hooks::AFTER_HOOK_RECEIPT_WARNING,
                false,
            ));
        }
    }

    fn poll_model_progress(&mut self, max_events: usize) -> Result<()> {
        let mut preview_dirty = false;
        for _ in 0..max_events {
            let Ok(progress) = self.model_rx.try_recv() else {
                break;
            };
            match progress {
                irmind_app::ModelProgress::Notice(message) => {
                    self.state.progress_status = Some(self.engine.guard.screen(&message)?.text);
                }
                irmind_app::ModelProgress::RoundStarted { round, limit } => {
                    if self.state.model_preview.is_empty() {
                        self.state.conversation.discard_preview();
                    } else {
                        let safe = irmind_app::screen_model_preview(
                            self.engine.guard.as_ref(),
                            &self.state.model_preview,
                        )?
                        .text;
                        self.state.conversation.set_preview(safe);
                        self.state.conversation.finish_preview();
                    }
                    update(
                        &mut self.state,
                        CaseMessage::ModelRoundStarted { round, limit },
                    );
                    preview_dirty = false;
                }
                irmind_app::ModelProgress::TextDelta(delta) => {
                    update(&mut self.state, CaseMessage::ModelDelta(delta));
                    preview_dirty = true;
                }
                irmind_app::ModelProgress::ToolProposed { id, tool, label } => {
                    let safe = self.engine.guard.screen(&label)?.text;
                    self.state.conversation.propose_tool(id, tool, safe);
                }
                irmind_app::ModelProgress::ToolFinished { id, outcome } => {
                    self.state.conversation.finish_tool(id, outcome);
                }
                irmind_app::ModelProgress::TurnInterrupted { reason } => {
                    self.show_interrupted_turn(reason);
                    preview_dirty = false;
                }
            }
        }
        if preview_dirty {
            let safe = irmind_app::screen_model_preview(
                self.engine.guard.as_ref(),
                &self.state.model_preview,
            )?
            .text;
            self.state.conversation.set_preview(safe);
        }
        Ok(())
    }

    fn show_interrupted_turn(&mut self, reason: &str) {
        self.state.model_preview.clear();
        self.state.conversation.discard_preview();
        let summary = self.state.conversation.interrupted_turn_summary(reason);
        self.state.conversation.push(super::conversation::Card::new(
            super::conversation::CardKind::Notice,
            "",
            summary.clone(),
            false,
        ));
        self.interrupted_summary = Some(summary);
    }

    fn finish_task(&mut self) -> Result<()> {
        if !self
            .active
            .as_ref()
            .is_some_and(|(_, task, _)| task.is_finished())
        {
            if self.active.is_some() && self.state.running_since.is_none() {
                self.state.running_since = Some(Instant::now());
            }
            return Ok(());
        }
        if let Some((_, task, label)) = self.active.take() {
            self.state.model_preview.clear();
            let result = task.join();
            if label == "IRMind" {
                // All worker sends are complete. Drain before removing live IDs
                // or projecting corresponding audit entries into conversation.
                self.poll_model_progress(usize::MAX)?;
                if result.is_err() && self.interrupted_summary.is_none() {
                    self.show_interrupted_turn("The investigation worker stopped unexpectedly.");
                }
                self.state.conversation.finish_turn_tools();
            }
            let evidence_snapshot = label == "Case evidence"
                && matches!(
                    &result,
                    Ok(Ok(_)
                        | Err(irmind_app::AppError::Fixed(
                            irmind_app::FixedAppError::EvidenceStatusDeadline { .. }
                        )))
                );
            let report_snapshot =
                matches!(&result, Ok(Ok(AnalystToolOutcome::ReportPublished { .. })));
            match result {
                Ok(Ok(AnalystToolOutcome::ReportPublished { text, snapshot })) => {
                    self.finish_success(label, AnalystToolOutcome::Result(text))?;
                    self.install_case_snapshot(*snapshot)?;
                }
                Ok(Ok(text)) => self.finish_success(label, text)?,
                Ok(Err(irmind_app::AppError::Cancelled)) => {
                    if label == "Ingest" {
                        self.state.pending_ingest = None;
                    }
                    if label == "IRMind" {
                        self.state.conversation.discard_preview();
                    }
                    self.engine
                        .record_cancellation(self.id, cancelled_operation(label))?;
                    self.presentation_failed("The current action was cancelled and audited");
                    update(
                        &mut self.state,
                        CaseMessage::TaskFinished(format!("{label} cancelled and audited")),
                    );
                }
                Ok(Err(error)) => {
                    if self.finish_task_error(label, &error) {
                        return Ok(());
                    }
                }
                Err(_) => {
                    let message = self.task_failure(label, "unexpected task failure");
                    self.presentation_failed(&message);
                    update(&mut self.state, CaseMessage::TaskFinished(message));
                }
            }
            // /evidence does not change approvals, findings or the audit head.
            // Avoid another custody traversal if the summary timed out.
            self.refresh_finished_task(evidence_snapshot || report_snapshot)?;
        }
        self.state.running_since = None;
        self.state.model_round = None;
        self.state.progress_status = None;
        self.state.demo_pending_event = None;
        Ok(())
    }

    fn refresh_finished_task(&mut self, snapshot_is_current: bool) -> Result<()> {
        let refreshed = if snapshot_is_current {
            Ok(())
        } else {
            self.refresh_after_task()
        };
        if let Some(summary) = self.interrupted_summary.take() {
            refreshed.and_then(|()| self.refresh()).map_err(|_| {
                anyhow::anyhow!(
                    "{summary}\nThe case view could not be refreshed. Check custody with /verify before continuing."
                )
            })
        } else {
            refreshed
        }
    }

    fn finish_task_error(&mut self, label: &str, error: &irmind_app::AppError) -> bool {
        if label == "Ingest" {
            let message = match error {
                irmind_app::AppError::CaptureImportConfirmation(notice) => {
                    self.state.capture_import_notice = Some(notice);
                    Some("Choose whether to import the capture without saved totals.")
                }
                irmind_app::AppError::ParserClusterContextRequired {
                    source_name,
                    requirement,
                } => {
                    self.state.cluster_prompt = Some(super::cluster_prompt::ClusterPrompt::new(
                        source_name.clone(),
                        requirement,
                    ));
                    Some("Confirm the source cluster identity before ingestion.")
                }
                irmind_app::AppError::ParserTimeContextRequired {
                    source_name,
                    requirement,
                    suggestions,
                } => {
                    self.state.time_prompt = Some(super::time_prompt::TimePrompt::new(
                        source_name.clone(),
                        requirement.clone(),
                        suggestions.clone(),
                    ));
                    Some("Confirm the source year and fixed UTC offset before ingestion.")
                }
                irmind_app::AppError::ParserSelection {
                    source_name,
                    candidates,
                } => {
                    self.present_parser_candidates(source_name.clone(), candidates.clone());
                    Some("Choose a parser and press Enter, or Esc to cancel.")
                }
                _ => None,
            };
            if let Some(message) = message {
                self.state.overlay_scroll = 0;
                self.state.running_since = None;
                self.state.progress_status = None;
                self.state.demo_pending_event = None;
                update(&mut self.state, CaseMessage::TaskFinished(message.into()));
                return true;
            }
            self.state.pending_ingest = None;
        }
        if label == "IRMind" {
            self.state.conversation.discard_preview();
        }
        let message = self.task_failure(label, &error.to_string());
        self.presentation_failed(&message);
        update(&mut self.state, CaseMessage::TaskFinished(message));
        false
    }

    fn present_parser_candidates(&mut self, source: String, mut candidates: Vec<(String, u8)>) {
        let mut descriptions = std::collections::BTreeMap::new();
        if let Some(catalog) = self.io_ops.parser_catalog() {
            candidates.retain(|(id, _)| catalog.can_ingest(id));
            descriptions.extend(candidates.iter().filter_map(|(id, _)| {
                catalog
                    .get(id)
                    .ok()
                    .map(|parser| (id.clone(), parser.description().to_owned()))
            }));
        }
        self.state.parser_prompt = Some(super::state::ParserPrompt::new(
            source,
            candidates,
            descriptions,
        ));
    }

    pub(super) fn show_next_folder_prompt(&mut self) {
        let Some(file) = self.state.folder_queue.pop_front() else {
            return;
        };
        self.state.parser_prompt = None;
        self.state.time_prompt = None;
        self.state.cluster_prompt = None;
        if matches!(
            file.prompt,
            irmind_app::AppError::UnsupportedCompressedSource { .. }
        ) {
            self.present_parser_candidates(file.path.clone(), Vec::new());
            self.state.messages.push(file.prompt.to_string());
        } else {
            self.finish_task_error("Ingest", &file.prompt);
        }
        self.state.folder_current = Some(file);
    }

    fn task_failure(&self, label: &str, reason: &str) -> String {
        let retry = if self
            .state
            .demo_guide
            .as_ref()
            .is_some_and(|guide| !guide.hidden())
        {
            "See the current guide step."
        } else {
            "Retry the command or use /help."
        };
        format!("{label} failed: {reason}. {retry}")
    }

    fn refresh_after_task(&mut self) -> Result<()> {
        let snapshot = self.engine.refresh_case_workspace(self.id, self.shutdown)?;
        self.install_case_snapshot(snapshot)
    }

    fn install_case_snapshot(&mut self, snapshot: irmind_app::CaseWorkspaceSnapshot) -> Result<()> {
        if let Some(base) = snapshot.audit_base
            && self.state.entries.last().map(|entry| entry.hash) != Some(base)
        {
            return self.refresh_after_task();
        }
        self.state.case = snapshot.case;
        self.state.approvals = snapshot.approvals;
        self.state.approval_sources =
            super::load_approval_sources(self.engine, self.id, &self.state.approvals)?;
        self.state.findings = snapshot.findings;
        let audit = if snapshot.audit_base.is_some() {
            let mut audit = std::mem::take(&mut self.state.entries);
            audit.extend(snapshot.audit);
            audit
        } else {
            snapshot.audit
        };
        self.install_case_history(snapshot.hashes, audit, snapshot.operations)
    }

    fn finish_success(&mut self, label: &'static str, outcome: AnalystToolOutcome) -> Result<()> {
        if let AnalystToolOutcome::LocalCloudTrailKey(key) = outcome {
            self.state.conversation.push(super::conversation::Card::new(
                super::conversation::CardKind::Notice,
                label,
                key.display_to_local_analyst(),
                false,
            ));
            return Ok(());
        }
        let is_policy_notice = matches!(outcome, AnalystToolOutcome::PolicyNotice(_));
        let mut text = outcome.into_text();
        if label == "Ingest" {
            let pass = self
                .state
                .pending_ingest
                .as_ref()
                .and_then(|pending| pending.folder_output.lock().ok()?.take());
            if let Some(mut pass) = pass {
                self.state.folder_current = None;
                self.state
                    .folder_queue
                    .extend(std::mem::take(&mut pass.pending));
                self.state.folder_totals.accumulate(pass);
                if !self.state.folder_queue.is_empty() {
                    self.show_next_folder_prompt();
                    return Ok(());
                }
                text = std::mem::take(&mut self.state.folder_totals).summary();
            }
        }
        let text = if label == "Ingest" && self.io_ops.demo_mode() {
            super::demo_ingest_result(self.engine, self.id, 1)?
        } else {
            text
        };
        if label == "Ingest" {
            self.state.pending_ingest = None;
        }
        if label == "IRMind" {
            self.state.conversation.discard_preview();
            self.state.pending_final_reply = Some(self.engine.guard.screen(&text)?.text);
        }
        if matches!(
            label,
            "Prepare seal"
                | "Prepare Sigma pack"
                | "Prepare Sigma package"
                | "Prepare Sigma deactivation"
                | "Prepare Sigma run"
        ) {
            let preview = self
                .confirmation_rx
                .try_recv()
                .map_err(|_| anyhow::anyhow!("confirmation preview was not delivered"))?;
            self.state.confirmation_option = 0;
            self.state.confirmation = Some(preview);
        }
        if label == "Cloud objects" && self.capture_object_listing().is_err() {
            self.state.messages.push(
                "Cloud object listing could not be displayed safely; retry or narrow the prefix"
                    .into(),
            );
        }
        if should_show_completion(label) {
            if is_result_card_label(label) && !is_policy_notice {
                self.state.result_cards.push((label, text));
            } else {
                update(
                    &mut self.state,
                    CaseMessage::TaskFinished(format!("{label}: {text}")),
                );
            }
        }
        self.record_demo_task(label)?;
        Ok(())
    }

    fn record_demo_task(&mut self, label: &str) -> Result<()> {
        let parser = if label == "Ingest" && self.state.demo_guide.is_some() {
            self.engine
                .audit_log
                .entries(self.id)?
                .into_iter()
                .rev()
                .find(|entry| entry.kind == irmind_app::AuditEventKind::SourceManifestV2)
                .map(|entry| irmind_app::SourceManifestV2::decode(&entry.payload))
                .transpose()
                .map_err(|error| anyhow::anyhow!("Invalid signed demo manifest: {error:?}"))?
                .map(|manifest| (manifest.parser_id, manifest.confidence))
        } else {
            None
        };
        let Some(guide) = self.state.demo_guide.as_mut() else {
            return Ok(());
        };
        if let Some((name, confidence)) = parser {
            guide.record_ingest(&name, confidence);
        }
        let event = match label {
            "IRMind" => Some(DemoEvent::QuestionAnswered),
            "Approval" => Some(DemoEvent::ApprovalResolved),
            "Verify" | "Verify originals" => Some(DemoEvent::CustodyVerified),
            "Seal" => Some(DemoEvent::Sealed),
            "Export" => Some(DemoEvent::Exported),
            "Verify export" => Some(DemoEvent::ExportVerified),
            _ => self.state.demo_pending_event.take(),
        };
        if let Some(event) = event {
            guide.record(event);
        }
        Ok(())
    }

    fn refresh(&mut self) -> Result<()> {
        self.state.selected_approval = self
            .state
            .selected_approval
            .min(self.state.approvals.len().saturating_sub(1));
        self.state.selected_finding = self.state.selected_finding.min(
            super::state::panel_findings(&self.state)
                .len()
                .saturating_sub(1),
        );
        if self.active.is_none() && self.state.needs_refresh {
            self.refresh_after_task()?;
        }
        Ok(())
    }

    fn install_case_history(
        &mut self,
        hashes: Vec<String>,
        entries: Vec<irmind_app::SignedEntry>,
        operations: Vec<irmind_app::SignedOperation>,
    ) -> Result<()> {
        self.state.instance_sources = irmind_app::recorded_instance_sources(&entries)?;
        if !super::no_case_evidence(hashes.is_empty(), entries.iter().map(|entry| entry.kind)) {
            self.state.conversation.clear_empty_evidence_hint();
        }
        self.state.hashes = hashes;
        self.state.entries = entries;
        self.state.operations = operations;
        self.state.needs_refresh = false;
        Ok(())
    }

    pub(super) fn start_approval(&mut self, request_id: String) {
        if self.active.is_some() {
            self.subagents.approval_command(
                &format!("/approve {request_id}"),
                self.engine,
                self.id,
                &mut self.state,
            );
            return;
        }
        let workflow = CaseWorkflow {
            engine: self.engine,
            model: self.model,
            io_ops: self.io_ops,
        };
        let id = self.id;
        self.start_task("Approval", move |cancel| {
            workflow.approve(id, &request_id, &cancel)
        });
    }

    pub(super) fn start_task<F>(&mut self, label: &'static str, work: F)
    where
        F: FnOnce(CancellationToken) -> Result<String, irmind_app::AppError> + Send + 'scope,
    {
        self.start_tool_task(label, move |cancel| {
            work(cancel).map(AnalystToolOutcome::Result)
        });
    }

    pub(super) fn start_tool_task<F>(&mut self, label: &'static str, work: F)
    where
        F: FnOnce(CancellationToken) -> Result<AnalystToolOutcome, irmind_app::AppError>
            + Send
            + 'scope,
    {
        let cancel = self.shutdown.child_token();
        let worker_cancel = cancel.clone();
        let task = self.scope.spawn(move || work(worker_cancel));
        self.active = Some((cancel, task, label));
    }
}

fn is_result_card_label(label: &str) -> bool {
    matches!(
        label,
        "Report preview"
            | "Publish report"
            | "Sigma pack"
            | "SIEM alert"
            | "Show source query plan"
            | "Acquire source query"
            | "Cloud objects"
            | "Cloud object"
            | "Entity lookup"
            | "Graph neighbors"
            | "Entity timeline"
            | "Graph path"
            | "Case evidence"
            | "Evidence search"
            | "Source record"
            | "Case timeline"
    )
}

fn should_show_completion(label: &str) -> bool {
    !matches!(label, "IRMind" | "Cloud objects")
}

#[cfg(test)]
mod completion_tests {
    use super::should_show_completion;

    #[test]
    fn ingest_completion_remains_visible_after_progress_clears() {
        assert!(should_show_completion("Ingest"));
    }
}
