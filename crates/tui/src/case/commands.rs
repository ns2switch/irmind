use super::command_registry;
use super::conversation::{Card, CardKind};
use super::demo_guide::DemoEvent;
use super::runtime::CaseRuntime;
use super::{CaseWorkflow, FindingKind, PathBuf, PathPicker, Result, parse_approval_args};
use irmind_app::CaseScope;

mod export;
mod hooks;
mod parsers;
mod recovery;
mod skills;
mod source_queries;

impl<'env, 'ports> CaseRuntime<'_, 'env, 'ports> {
    pub(super) fn submit(&mut self, prompt: String) -> Result<bool> {
        if prompt.is_empty() {
            return Ok(false);
        }
        if prompt == "/demo exit" && self.io_ops.demo_mode() {
            self.exit_to = super::CaseExit::Quit;
            return Ok(true);
        }
        if self.demo_command(&prompt)? {
            return Ok(false);
        }
        if prompt == "/quit" {
            self.exit_to = super::CaseExit::Quit;
            return Ok(true);
        }
        if let Some(result) = self.deletion_destination(&prompt) {
            return Ok(result);
        }
        if prompt == "/home" || prompt == "/cases" {
            return Ok(true);
        }
        if let Some(destination) = command_destination(&prompt) {
            self.exit_to = destination;
            return Ok(true);
        }
        if let Some(section) = prompt.strip_prefix("/settings ") {
            self.exit_to = super::CaseExit::Settings(Some(section.trim().to_owned()));
            return Ok(true);
        }
        if prompt.starts_with("/module ") {
            self.exit_to = super::CaseExit::Settings(Some("connectors".into()));
            return Ok(true);
        }
        if self.session_command(&prompt) || self.recover_subagents_command(&prompt) {
            return Ok(false);
        }
        if self
            .subagents
            .command(&prompt, self.engine, self.id, &mut self.state.messages)
        {
            return Ok(false);
        }
        if self.active.is_some() {
            self.active_turn_command(&prompt);
            return Ok(false);
        }
        if let Some(exit) = self.skill_command(&prompt) {
            return Ok(exit);
        }
        if self.parser_command(&prompt) {
            return Ok(self.parser_exit_requested());
        }
        if !(self.budget_command(&prompt)
            || self.long_command(&prompt)?
            || self.case_command(&prompt)?
            || self.graph_command(&prompt)
            || self.objects_command(&prompt)
            || self.siem_command(&prompt)
            || self.finding_command(&prompt)?
            || self.approval_command(&prompt)?
            || self.evidence_command(&prompt))
        {
            self.unhandled_input(prompt);
        }
        Ok(false)
    }

    fn active_turn_command(&mut self, prompt: &str) {
        if self.source_query_command(prompt) {
            return;
        }
        if self
            .subagents
            .approval_command(prompt, self.engine, self.id, &mut self.state)
        {
            return;
        }
        let message = if self
            .state
            .demo_guide
            .as_ref()
            .is_some_and(|guide| !guide.hidden())
        {
            "Investigation running."
        } else {
            "Investigation running; use /pause before another command."
        };
        self.state.messages.push(message.into());
    }

    fn unhandled_input(&mut self, prompt: String) {
        if retired_keystore_command(&prompt) {
            self.state
                .messages
                .push("Unknown command; use /help.".into());
        } else {
            self.investigate_prompt(prompt);
        }
    }

    fn deletion_destination(&mut self, prompt: &str) -> Option<bool> {
        if prompt == "/case delete" || prompt == "/case" || prompt == "/cases deleted" {
            if prompt != "/cases deleted" && self.state.case.sealed {
                self.state.messages.push(
                    "Sealed cases cannot be deleted. Their signed custody must be preserved."
                        .into(),
                );
                return Some(false);
            }
            self.exit_to = super::CaseExit::CaseCommand(if prompt == "/cases deleted" {
                prompt.to_owned()
            } else {
                format!("/case delete {}", self.id.as_str())
            });
            return Some(true);
        }
        None
    }

    fn budget_command(&mut self, prompt: &str) -> bool {
        if prompt.starts_with("/budget ") {
            self.state.messages.push(
                "Use /budget and edit the visible fields; values are not command arguments.".into(),
            );
            return true;
        }
        if prompt == "/budget" {
            match self.engine.case_budget(self.id) {
                Ok(status) => {
                    if self.state.case.sealed {
                        let allocation = status.allocated.map_or_else(
                            || "No signed allocation".to_owned(),
                            |limits| {
                                format!(
                                    "{} tokens · {} calls · {} cloud bytes",
                                    limits.model_tokens, limits.tool_calls, limits.cloud_bytes
                                )
                            },
                        );
                        self.state.messages.push(format!("Sealed case · limits are read-only.\n{allocation}\nRecorded token subtotal {} · calls {} · reserved cloud bytes {}", status.usage.model_tokens, status.usage.tool_calls, status.usage.cloud_bytes));
                    } else {
                        let mut editor = crate::budgets::BudgetEditor::for_case(status);
                        editor.set_observed_question_usage(
                            irmind_app::recorded_question_token_range(&self.state.entries),
                        );
                        self.state.budget.editor = Some(editor);
                    }
                }
                Err(error) => self.state.messages.push(error.to_string()),
            }
            self.show_source_query_budget();
            self.state.overlay_scroll = 0;
            return true;
        }
        false
    }

    fn session_command(&mut self, prompt: &str) -> bool {
        if let Some(name) = prompt.strip_prefix("/help ") {
            self.state.messages.push(
                command_registry::skill_help(name, &self.state.skill_commands)
                    .unwrap_or_else(|| command_registry::help_for(name)),
            );
            return true;
        }
        if prompt == "/expand" {
            self.state.conversation.toggle_selected();
            return true;
        }
        if prompt == "/sidebar" {
            self.state.sidebar_visible = !self.state.sidebar_visible;
            self.state.focus = if self.state.sidebar_visible {
                super::Focus::Sidebar
            } else {
                super::Focus::Composer
            };
            return true;
        }
        if prompt == "/pause" {
            if let Some((cancel, _, _)) = &self.active {
                cancel.cancel();
                self.state
                    .messages
                    .push("Cancelling active investigation…".into());
            } else {
                self.state
                    .messages
                    .push("No investigation is running.".into());
            }
            return true;
        }
        self.continue_command(prompt)
    }

    fn demo_command(&mut self, prompt: &str) -> Result<bool> {
        if prompt.starts_with("/demo ") && !self.io_ops.demo_mode() {
            self.state
                .messages
                .push("Start /demo from the home screen first.".into());
            return Ok(true);
        }
        if let Some(action) = prompt.strip_prefix("/demo ")
            && let Some(guide) = self.state.demo_guide.as_mut()
        {
            match action {
                "next" => guide.next(),
                "back" => guide.back(),
                "hint" => guide.hint(),
                "skip" => guide.skip(),
                "hide" => guide.hide(),
                "show" => guide.show(),
                "check" => {}
                _ => {
                    self.state.messages.push(
                        "Use /demo next, back, hint, skip, hide, show, check, or exit.".into(),
                    );
                    return Ok(true);
                }
            }
            if action != "check" {
                if matches!(action, "next" | "back" | "skip") {
                    self.state
                        .messages
                        .push(format!("Demo step {}/10", guide.step() + 1));
                }
                return Ok(true);
            }
        }
        if prompt == "/demo check" {
            match self.io_ops.demo_check(self.engine, self.id)? {
                Some(result) => {
                    let safe = self.engine.guard.screen(&result)?.text;
                    self.state.conversation.push(
                        Card::new(CardKind::ToolResult, "Demo check", safe.clone(), false)
                            .with_summary(safe),
                    );
                    if let Some(guide) = self.state.demo_guide.as_mut() {
                        guide.record(DemoEvent::Checked);
                    }
                }
                None => self
                    .state
                    .messages
                    .push("/demo check is available only in the demo".into()),
            }
            return Ok(true);
        }
        if prompt == "/demo" {
            self.state
                .messages
                .push(if let Some(guide) = self.state.demo_guide.as_mut() {
                    guide.show();
                    "The demo guide is visible.".into()
                } else {
                    "Return to /home before starting /demo.".into()
                });
            return Ok(true);
        }
        if self.demo_verify_command(prompt)
            || self.demo_export_command(prompt)?
            || self.demo_verify_export_command(prompt)
        {
            return Ok(true);
        }
        if self.io_ops.demo_mode()
            && prompt != "/ingest events.json"
            && ["/ingest", "/settings", "/objects", "/object-read"]
                .iter()
                .any(|command| prompt == *command || prompt.starts_with(&format!("{command} ")))
        {
            self.state.messages.push("The demo uses only its bundled synthetic evidence. Leave the demo to configure connectors or export a real case.".into());
            return Ok(true);
        }
        Ok(false)
    }

    fn demo_export_command(&mut self, prompt: &str) -> Result<bool> {
        if self.io_ops.demo_mode() && (prompt == "/export" || prompt.starts_with("/export ")) {
            if self.active.is_some() {
                self.state
                    .messages
                    .push("Waiting for the current task.".into());
                return Ok(true);
            }
            let Some((path, _)) = self.io_ops.demo_export_identity() else {
                self.state
                    .messages
                    .push("Demo export is unavailable.".into());
                return Ok(true);
            };
            let command = format!("/export {}", path.display());
            if prompt != "/export" && prompt != command {
                self.state
                    .messages
                    .push("The demo exports only inside its temporary directory.".into());
                return Ok(true);
            }
            self.seal_or_export_command(&command)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn demo_verify_command(&mut self, prompt: &str) -> bool {
        if prompt != "/verify" || !self.io_ops.demo_mode() {
            return false;
        }
        let Some(root) = self.io_ops.demo_source_root() else {
            self.state
                .messages
                .push("Demo source is unavailable.".into());
            return true;
        };
        let workflow = self.workflow();
        let id = self.id;
        self.start_task("Verify originals", move |cancel| {
            workflow.verify_with_source_root(id, &root, irmind_app::SourceCheckMode::Full, &cancel)
        });
        true
    }

    fn demo_verify_export_command(&mut self, prompt: &str) -> bool {
        if prompt == "/verify-export" && self.io_ops.demo_mode() {
            if self.active.is_some() {
                self.state
                    .messages
                    .push("Waiting for the current task.".into());
                return true;
            }
            let Some((path, fingerprint)) = self.io_ops.demo_export_identity() else {
                self.state
                    .messages
                    .push("Demo export is unavailable.".into());
                return true;
            };
            let io_ops = self.io_ops;
            self.start_task("Verify export", move |cancel| {
                if cancel.is_cancelled() {
                    return Err(irmind_app::AppError::Cancelled);
                }
                let checked = io_ops
                    .verify_export(&path, &fingerprint)
                    .map_err(|error| irmind_app::AppError::Policy(error.to_string()))?;
                if cancel.is_cancelled() {
                    Err(irmind_app::AppError::Cancelled)
                } else {
                    Ok(checked)
                }
            });
            return true;
        }
        false
    }

    fn continue_command(&mut self, prompt: &str) -> bool {
        if prompt != "/continue" {
            return false;
        }
        if self.active.is_some() {
            self.state
                .messages
                .push("Investigation is still running.".into());
        } else {
            self.investigate_prompt("Continue the previous investigation from the signed case history. Focus on pending questions and cite evidence.".into());
        }
        true
    }

    fn workflow(&self) -> CaseWorkflow<'env, 'ports> {
        CaseWorkflow {
            engine: self.engine,
            model: self.model,
            io_ops: self.io_ops,
        }
    }

    fn investigate_prompt(&mut self, prompt: String) {
        if self.model.is_none() {
            self.state.messages.push(
                "No LLM selected. Use /settings model to configure one, then try again.".into(),
            );
            return;
        }
        match self.engine.guard.screen(&prompt) {
            Ok(visible) => self.state.conversation.push(Card::new(
                CardKind::Analyst,
                "Analyst",
                visible.text,
                false,
            )),
            Err(error) => {
                self.state.messages.push(format!("Guard error: {error}"));
                return;
            }
        }
        self.state.live_reply_cutoff_seq =
            Some(self.state.entries.last().map_or(0, |entry| entry.seq));
        self.state.model_preview.clear();
        let workflow = self.workflow();
        let id = self.id;
        let model_tx = self.model_tx.clone();
        self.start_task("IRMind", move |cancel| {
            workflow.investigate_with_progress(id, &prompt, &cancel, &move |progress| {
                let _ = model_tx.send(progress);
            })
        });
    }

    fn long_command(&mut self, prompt: &str) -> Result<bool> {
        if prompt == "/ingest" {
            self.state.picker = Some(PathPicker::open(std::env::current_dir()?)?);
            return Ok(true);
        }
        if let Some(path) = prompt.strip_prefix("/ingest ") {
            let options = irmind_app::IngestOptions::parse(path)?;
            let path = if self.io_ops.demo_mode() {
                anyhow::ensure!(
                    options.path == "events.json",
                    "demo accepts only its bundled source"
                );
                self.io_ops
                    .demo_source_root()
                    .ok_or_else(|| anyhow::anyhow!("demo source unavailable"))?
                    .join("events.json")
            } else {
                PathBuf::from(options.path)
            };
            self.state.folder_queue.clear();
            self.state.folder_current = None;
            self.state.folder_totals = crate::FolderPass::default();
            self.state.pending_ingest = Some(super::state::PendingIngest {
                path,
                copy_original: options.copy_original,
                capture_acknowledged: false,
                forced_parser: options.parser,
                analyst_choices: std::collections::BTreeMap::new(),
                time_contexts: std::collections::BTreeMap::new(),
                default_time_context: options.time_context,
                cluster_contexts: std::collections::BTreeMap::new(),
                default_cluster_context: options.cluster_context,
                folder_output: std::sync::Arc::default(),
                folder_members: None,
                folder_skips: std::collections::BTreeSet::new(),
            });
            self.start_pending_ingest();
            return Ok(true);
        }
        if self.verify_command(prompt)? {
            return Ok(true);
        }
        self.seal_or_export_command(prompt)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Both ingest paths share the background task and completion handling."
    )]
    pub(super) fn start_pending_ingest(&mut self) {
        let Some(pending) = self.state.pending_ingest.clone() else {
            return;
        };
        let workflow = self.workflow();
        let id = self.id;
        let progress = self.progress_tx.clone();
        self.start_task("Ingest", move |cancel| {
            if pending.path.is_dir() {
                let catalog = workflow.io_ops.parser_catalog().ok_or_else(|| {
                    irmind_app::AppError::Policy("parser catalog unavailable".into())
                })?;
                let result = crate::import_folder(
                    workflow.engine,
                    &crate::FolderImport {
                        id,
                        root: &pending.path,
                        io: workflow.io_ops,
                        catalog,
                        copy_original: pending.copy_original,
                        forced_parser: pending.forced_parser.as_deref(),
                        default_time: pending.default_time_context,
                        default_cluster: pending.default_cluster_context.as_ref(),
                        analyst_choices: &pending.analyst_choices,
                        times: &pending.time_contexts,
                        clusters: &pending.cluster_contexts,
                        cancel: &cancel,
                        interactive: true,
                        members: pending.folder_members.as_ref(),
                        skipped: &pending.folder_skips,
                    },
                    |notice| {
                        if pending.capture_acknowledged {
                            Ok(())
                        } else {
                            Err(irmind_app::AppError::CaptureImportConfirmation(notice))
                        }
                    },
                    |committed| {
                        if committed.files == 1
                            || committed.files.is_multiple_of(64)
                            || committed.files == committed.total_files
                        {
                            let _ = progress.send(committed.status());
                        }
                    },
                )?;
                *pending.folder_output.lock().map_err(|_| {
                    irmind_app::AppError::Storage("folder result unavailable".into())
                })? = Some(result);
                return Ok(String::new());
            }
            let first_seq = workflow
                .engine
                .audit_log
                .last_entry(id)?
                .map_or(0, |entry| entry.seq);
            workflow
                .ingest_path_with_selections(
                    crate::workflow::ingest::IngestRequest {
                        id,
                        path: &pending.path,
                        copy_original: pending.copy_original,
                        forced_parser: pending.forced_parser.as_deref(),
                        analyst_choices: &pending.analyst_choices,
                        time_contexts: &pending.time_contexts,
                        default_time_context: pending.default_time_context,
                        cluster_contexts: &pending.cluster_contexts,
                        default_cluster_context: pending.default_cluster_context.as_ref(),
                        cancel: &cancel,
                        confirm_capture: !pending.capture_acknowledged,
                    },
                    |done, count, source| {
                        let _ = progress.send(format!("Processed {done}/{count}: {source}"));
                    },
                )
                .and_then(|summary| {
                    let count = summary.files;
                    let integrity = if summary.integrity_files == 0 {
                        String::new()
                    } else {
                        format!(
                            " · Skipped {} CloudTrail integrity digest file(s)",
                            summary.integrity_files
                        )
                    };
                    let rejected = workflow
                        .engine
                        .audit_log
                        .entries(id)?
                        .iter()
                        .filter(|entry| entry.seq > first_seq)
                        .map(irmind_app::RejectedSource::from_audit)
                        .collect::<std::result::Result<Vec<_>, _>>()?
                        .into_iter()
                        .flatten()
                        .count();
                    let rejected = if rejected == 0 {
                        String::new()
                    } else {
                        format!(" · {rejected} rejected; expand the rejection cards for details")
                    };
                    let aggregate = summary
                        .aggregation_notice
                        .map_or_else(String::new, |notice| format!(" · {notice}"));
                    Ok(format!(
                        "Ingested {count} {}{integrity}{rejected}{aggregate}",
                        if count == 1 { "file" } else { "files" }
                    ))
                })
        });
    }

    fn verify_command(&mut self, prompt: &str) -> Result<bool> {
        if prompt == "/verify" {
            let workflow = self.workflow();
            let id = self.id;
            self.start_task("Verify", move |cancel| workflow.verify_summary(id, &cancel));
            return Ok(true);
        }
        if let Some(args) = prompt.strip_prefix("/verify ") {
            let workflow = self.workflow();
            let id = self.id;
            let (mode, root) = if let Some(sample) = args.strip_prefix("--sample ") {
                let (count, root) = sample
                    .split_once(' ')
                    .ok_or_else(|| anyhow::anyhow!("use /verify --sample <count> <source-root>"))?;
                (irmind_app::SourceCheckMode::Sample(count.parse()?), root)
            } else {
                (irmind_app::SourceCheckMode::Full, args)
            };
            let root = PathBuf::from(root);
            self.start_task("Verify originals", move |cancel| {
                workflow.verify_with_source_root(id, &root, mode, &cancel)
            });
            return Ok(true);
        }
        if prompt == "/verify-graph" {
            let workflow = self.workflow();
            let id = self.id;
            self.start_task("Verify", move |cancel| {
                workflow
                    .verify_graph(id, &cancel)
                    .map(|count| format!("Verified {count} graph records"))
            });
            return Ok(true);
        }
        if let Some(root) = prompt.strip_prefix("/verify-graph ") {
            let workflow = self.workflow();
            let id = self.id;
            let root = PathBuf::from(root);
            self.start_task("Verify Parquet", move |cancel| {
                workflow
                    .verify_parquet_rebuild(id, &root, &cancel)
                    .map(|count| format!("Rebuilt and compared {count} Parquet sources"))
            });
            return Ok(true);
        }
        Ok(false)
    }

    fn sigma_pack_command(&mut self, prompt: &str) -> bool {
        if let Some(source) = prompt.strip_prefix("/sigma install ") {
            self.sigma_package_change(prompt, source.trim(), None);
            return true;
        }
        if let Some(arguments) = prompt.strip_prefix("/sigma update ") {
            let (name, source) = arguments
                .trim()
                .split_once(' ')
                .unwrap_or((arguments.trim(), ""));
            self.sigma_package_change(prompt, source.trim(), Some(name));
            return true;
        }
        if prompt == "/sigma list" {
            let engine = self.engine;
            self.start_task("List Sigma packages", move |_| {
                list_sigma_installations(engine)
            });
            return true;
        }
        if let Some(name) = prompt.strip_prefix("/sigma info ") {
            let (engine, case, io) = (self.engine, self.id, self.io_ops);
            let name = name.trim().to_owned();
            self.start_task("Sigma package information", move |cancel| {
                io.sigma_package_info(engine, case, &name, &cancel)
            });
            return true;
        }
        if let Some(name) = prompt.strip_prefix("/sigma remove ") {
            self.sigma_remove(prompt, name.trim());
            return true;
        }
        if prompt == "/sigma" || prompt == "/sigma inspect" {
            self.state.messages.push(
                "Use /sigma list, /sigma info <name>, /sigma install <file|catalog:name>, /sigma update <name> [file|catalog:name], /sigma remove <name>, /sigma inspect <directory>, /sigma import --license <id> <directory>, or /sigma run <pack SHA-256> <start UTC> <end UTC>."
                    .into(),
            );
            return true;
        }
        if let Some(rest) = prompt.strip_prefix("/sigma run ") {
            self.sigma_run(prompt, rest);
            return true;
        }
        if let Some(rest) = prompt.strip_prefix("/sigma import ") {
            self.sigma_import(prompt, rest);
            return true;
        }
        if let Some(directory) = prompt.strip_prefix("/sigma inspect ") {
            let root = std::path::PathBuf::from(directory.trim());
            let io = self.io_ops;
            self.start_task("Sigma pack", move |cancel| {
                io.inspect_sigma_pack(&root, &cancel)
            });
            return true;
        }
        false
    }

    fn sigma_package_change(&mut self, prompt: &str, source: &str, update: Option<&str>) {
        use super::Confirmation;
        let (engine, io) = (self.engine, self.io_ops);
        if let Some(Confirmation::SigmaPackageChange { command, preview }) =
            self.state.confirmed_action.take()
            && command == prompt
        {
            self.start_task("Apply Sigma package change", move |cancel| {
                io.apply_sigma_package_change(engine, &preview, &cancel)
            });
            return;
        }
        let (command, source, update) = (
            prompt.to_owned(),
            source.to_owned(),
            update.map(str::to_owned),
        );
        let sender = self.confirmation_tx.clone();
        self.start_task("Prepare Sigma package", move |cancel| {
            let preview =
                io.preview_sigma_package_change(engine, &source, update.as_deref(), &cancel)?;
            sender
                .send(Confirmation::SigmaPackageChange {
                    command,
                    preview: Box::new(preview),
                })
                .map_err(|_| irmind_app::AppError::Cancelled)?;
            Ok("Review the exact package before signing".into())
        });
    }

    fn sigma_remove(&mut self, prompt: &str, name: &str) {
        use super::Confirmation;
        let engine = self.engine;
        if let Some(Confirmation::SigmaRemove {
            command,
            name,
            previous,
            ..
        }) = self.state.confirmed_action.take()
            && command == prompt
        {
            self.start_task("Deactivate Sigma package", move |_| {
                engine.deactivate_sigma_package(&name, previous)?;
                Ok(format!("Sigma package {name} is inactive"))
            });
            return;
        }
        let name = name.to_owned();
        let command = prompt.to_owned();
        let sender = self.confirmation_tx.clone();
        self.start_task("Prepare Sigma deactivation", move |_| {
            let (receipt, head) = engine
                .sigma_installations()?
                .remove(&name)
                .filter(|(receipt, _)| receipt.active)
                .ok_or_else(|| {
                    irmind_app::AppError::Policy("No active Sigma package with that name".into())
                })?;
            let detail = format!(
                "Deactivate Sigma package {} {}?\nManifest SHA-256 {}",
                receipt.name,
                receipt.version,
                irmind_app::hex(&receipt.manifest)
            );
            sender
                .send(Confirmation::SigmaRemove {
                    command,
                    name,
                    previous: head.hash,
                    detail,
                })
                .map_err(|_| irmind_app::AppError::Cancelled)?;
            Ok("Review the package deactivation before signing".into())
        });
    }

    fn sigma_run(&mut self, prompt: &str, arguments: &str) {
        use super::Confirmation;
        let (io, engine, id) = (self.io_ops, self.engine, self.id);
        if let Some(Confirmation::SigmaRunInstalled {
            command,
            selection,
            time,
            ..
        }) = self.state.confirmed_action.take()
            && command == prompt
        {
            self.start_task("Run admitted Sigma package", move |cancel| {
                io.run_installed_sigma_package(engine, id, &selection, time, &cancel)
            });
            return;
        }
        let parts = arguments.split_ascii_whitespace().collect::<Vec<_>>();
        let [pack, start_text, end_text] = parts.as_slice() else {
            self.state.messages.push(
                "Use /sigma run <package name or imported pack SHA-256> <start UTC> <end UTC>"
                    .into(),
            );
            return;
        };
        let (Ok(start), Ok(end)) = (
            irmind_app::IndexedTime::from_rfc3339(start_text, false),
            irmind_app::IndexedTime::from_rfc3339(end_text, false),
        ) else {
            self.state
                .messages
                .push("Sigma requires valid UTC start and end times".into());
            return;
        };
        let time = start.instant().unix_micros()..end.instant().unix_micros();
        if time.is_empty() {
            self.state
                .messages
                .push("Sigma requires an increasing UTC time range".into());
            return;
        }
        if let Some(manifest) = irmind_app::v10_proofs::parse_sigma_manifest_digest(pack) {
            self.start_task("Run Sigma", move |cancel| {
                io.run_sigma_pack(engine, id, manifest, time, &cancel)
            });
            return;
        }
        let (command, name) = (prompt.to_owned(), (*pack).to_owned());
        let sender = self.confirmation_tx.clone();
        let (start_text, end_text) = ((*start_text).to_owned(), (*end_text).to_owned());
        self.start_task("Prepare Sigma run", move |cancel| {
            use irmind_app::v10_proofs::InstalledSigmaRunSelection;
            let (receipt, install) = engine.sigma_installations()?.remove(&name)
                .filter(|(receipt, _)| receipt.active)
                .ok_or_else(|| irmind_app::AppError::Policy("No active Sigma package with that name".into()))?;
            let entries = engine.audit_log.entries(id)?;
            let case_head = entries.last().ok_or(irmind_app::AppError::InvalidChain(0))?.hash;
            let overview = io.sigma_package_info(engine, id, &name, &cancel)?;
            let detail = format!("Sign case admission for Sigma package {}?\nUTC range {start_text} to {end_text}\nCase checkpoint {}\n{overview}", receipt.name, irmind_app::hex(&case_head));
            let selection = InstalledSigmaRunSelection { name, installation: install.hash, case_head };
            sender.send(Confirmation::SigmaRunInstalled { command, selection, time, detail })
                .map_err(|_| irmind_app::AppError::Cancelled)?;
            Ok("Review the installed package and scope before signing".into())
        });
    }

    fn sigma_import(&mut self, prompt: &str, rest: &str) {
        use super::Confirmation;
        let io = self.io_ops;
        if let Some(Confirmation::SigmaImport {
            command,
            directory,
            manifest,
            license,
            ..
        }) = self.state.confirmed_action.take()
            && command == prompt
        {
            let engine = self.engine;
            self.start_task("Import Sigma pack", move |cancel| {
                io.admit_sigma_pack(engine, &directory, manifest, &license, &cancel)?;
                Ok(format!(
                    "Sigma pack admitted · SHA-256 {}",
                    irmind_app::hex(&manifest)
                ))
            });
            return;
        }
        let parsed = rest
            .strip_prefix("--license ")
            .and_then(|value| value.split_once(' '));
        let Some((license, directory)) = parsed.filter(|(license, directory)| {
            (1..=128).contains(&license.len())
                && license
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-.+".contains(&byte))
                && !directory.trim().is_empty()
        }) else {
            self.state
                .messages
                .push("Use /sigma import --license <id> <directory>".into());
            return;
        };
        let command = prompt.to_owned();
        let directory = PathBuf::from(directory.trim());
        let license = license.to_owned();
        let sender = self.confirmation_tx.clone();
        self.start_task("Prepare Sigma pack", move |cancel| {
            let (manifest, rules) = io.prepare_sigma_admission(&directory, &cancel)?;
            let detail = format!(
                "Sign Sigma pack admission?\nLocal directory: {}\nRules: {rules}\nLicense: {license}\nManifest SHA-256 {}",
                directory.display(), irmind_app::hex(&manifest)
            );
            sender.send(Confirmation::SigmaImport {
                command, directory, manifest, license, detail,
            }).map_err(|_| irmind_app::AppError::Cancelled)?;
            Ok("Review the rule pack before signing".into())
        });
    }

    fn report_command(&mut self, prompt: &str) -> bool {
        use irmind_app::{
            ReportDocumentFormat::{Markdown, Pdf},
            ReportDocumentLanguage::{English, Spanish},
        };
        let mut words = prompt.split_whitespace();
        if words.next() != Some("/report") {
            return false;
        }
        let action = words.next();
        let first = words.next();
        let second = words.next();
        let io = self.io_ops;
        let engine = self.engine;
        let id = self.id;
        match (action, first, second, words.next()) {
            (None | Some("preview"), None | Some("en" | "es"), None, None) => {
                let language = if first == Some("es") {
                    Spanish
                } else {
                    English
                };
                self.start_task("Report preview", move |cancel| {
                    io.preview_cited_report(engine, id, language, &cancel)
                });
            }
            (Some("save"), Some(format @ ("md" | "pdf")), None | Some("en" | "es"), None) => {
                let language = if second == Some("es") {
                    Spanish
                } else {
                    English
                };
                let format = if format == "pdf" { Pdf } else { Markdown };
                let audit_base = self.state.entries.last().map(|entry| entry.hash);
                self.start_tool_task("Publish report", move |cancel| {
                    io.publish_cited_report(engine, id, language, format, audit_base, &cancel)
                });
            }
            _ => self
                .state
                .messages
                .push("Use /report preview [en|es] or /report save <md|pdf> [en|es]".into()),
        }
        true
    }

    fn case_command(&mut self, prompt: &str) -> Result<bool> {
        if self.source_query_command(prompt) {
            return Ok(true);
        }
        if self.sigma_pack_command(prompt) {
            return Ok(true);
        }
        if self.report_command(prompt) {
            return Ok(true);
        }
        if self.hooks_command(prompt) {
            return Ok(true);
        }
        match prompt {
            "/help" => {
                self.state.overlay_scroll = 0;
                self.state.help = Some(format!(
                    "Help · PgUp/PgDn scroll · Esc back\n{}",
                    command_registry::help_with_skills(&self.state.skill_commands)
                ));
            }
            "/scope" => {
                self.state
                    .messages
                    .push(format!("Scope: {}", self.state.case.scope));
                for source in &self.state.instance_sources {
                    self.state.messages.push(format!(
                        "FULL INSTANCE SCOPE · {} · {}",
                        source.source(),
                        source.resource().unwrap_or("unavailable")
                    ));
                }
                if let Some(guide) = self.state.demo_guide.as_mut() {
                    guide.record(DemoEvent::ScopeViewed);
                }
            }
            "/approvals" => {
                self.state.approvals = self.engine.pending_approvals(self.id)?;
                self.state.approval_sources =
                    super::load_approval_sources(self.engine, self.id, &self.state.approvals)?;
                self.state.tab = 4;
            }
            "/findings" => {
                self.state.findings = self.engine.findings(self.id)?;
                self.state.tab = 8;
            }
            "/iocs" => self.state.tab = 5,
            "/hypotheses" => self.state.tab = 6,
            "/techniques" => self.state.tab = 7,
            "/graph" => match self.engine.graph.graph_summary(self.id) {
                Ok(summary) => self.state.result_cards.push(("Evidence graph", summary)),
                Err(error) => self.state.messages.push(format!("Graph error: {error}")),
            },
            _ => {
                if let Some(scope) = prompt.strip_prefix("/scope ") {
                    self.expand_scope(scope)?;
                } else {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn expand_scope(&mut self, scope: &str) -> Result<()> {
        let changed = scope_expansion(&self.state.case.scope, scope);
        match changed.map_err(str::to_owned).and_then(|value| {
            self.engine
                .change_scope(self.id, &value)
                .map_err(|error| error.to_string())
        }) {
            Ok(()) => {
                self.state.case = self.engine.repo.get_case(self.id)?;
                self.state
                    .messages
                    .push(format!("Scope updated: {}", self.state.case.scope));
                self.state.needs_refresh = true;
            }
            Err(error) => self.state.messages.push(format!("Scope error: {error}")),
        }
        Ok(())
    }

    fn finding_command(&mut self, prompt: &str) -> Result<bool> {
        if let Some(rest) = prompt.strip_prefix("/add ") {
            let parts = rest.splitn(3, ' ').collect::<Vec<_>>();
            if let [kind, evidence_hash, value] = parts.as_slice() {
                match FindingKind::parse(kind)
                    .and_then(|kind| self.engine.add_finding(self.id, kind, value, evidence_hash))
                {
                    Ok(finding_id) => self
                        .state
                        .messages
                        .push(format!("Finding proposed: {finding_id}")),
                    Err(error) => self.state.messages.push(format!("Finding error: {error}")),
                }
                self.refresh_findings()?;
            } else {
                self.state
                    .messages
                    .push("Usage: /add <kind> <evidence_hash> <value>".into());
            }
        } else if let Some(finding_id) = prompt.strip_prefix("/confirm ") {
            match self.engine.confirm_finding(self.id, finding_id) {
                Ok(()) => {
                    self.state.messages.push("Finding confirmed".into());
                    if let Some(guide) = self.state.demo_guide.as_mut() {
                        guide.record(DemoEvent::FindingResolved);
                    }
                }
                Err(error) => self.state.messages.push(format!("Finding error: {error}")),
            }
            self.refresh_findings()?;
        } else if let Some(rest) = prompt.strip_prefix("/dismiss ") {
            if let Some((finding_id, reason)) = rest.split_once(' ') {
                match self.engine.dismiss_finding(self.id, finding_id, reason) {
                    Ok(()) => {
                        self.state.messages.push("Finding dismissed".into());
                        if let Some(guide) = self.state.demo_guide.as_mut() {
                            guide.record(DemoEvent::FindingResolved);
                        }
                    }
                    Err(error) => self.state.messages.push(format!("Finding error: {error}")),
                }
                self.refresh_findings()?;
            } else {
                self.state
                    .messages
                    .push("Usage: /dismiss <id> <reason>".into());
            }
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn refresh_findings(&mut self) -> Result<()> {
        self.state.findings = self.engine.findings(self.id)?;
        self.state.needs_refresh = true;
        self.state.tab = 5;
        Ok(())
    }
}

fn scope_expansion(current: &str, command: &str) -> Result<String, &'static str> {
    if let Some(rest) = command.strip_prefix("add ") {
        let (field, value) = rest
            .split_once(' ')
            .ok_or("use /scope add <field> <value>")?;
        return CaseScope::parse(current)
            .map_err(|_| "invalid current scope")?
            .extend_target(field, value)
            .and_then(|scope| scope.to_current_string())
            .map_err(|_| "invalid scope expansion");
    }
    if let Some(rest) = command.strip_prefix("window ") {
        let (from, to) = rest
            .split_once(' ')
            .ok_or("use /scope window <from> <to>")?;
        return CaseScope::parse(current)
            .map_err(|_| "invalid current scope")?
            .expand_window(from, to)
            .and_then(|scope| scope.to_current_string())
            .map_err(|_| "invalid scope window");
    }
    Ok(command.to_owned())
}
mod approval;
mod graph;
mod objects;
mod siem;

fn retired_keystore_command(input: &str) -> bool {
    matches!(
        input.split_whitespace().next(),
        Some("/cred-add" | "/cred-delete" | "/passphrase" | "/migrate-signer" | "/migrate-secrets")
    )
}

fn command_destination(prompt: &str) -> Option<super::CaseExit> {
    match prompt {
        "/new" => Some(super::CaseExit::New),
        "/settings" => Some(super::CaseExit::Settings(None)),
        "/model" => Some(super::CaseExit::Settings(Some("model".into()))),
        "/modules" | "/edit-param" => Some(super::CaseExit::Settings(Some("connectors".into()))),
        "/config" => Some(super::CaseExit::Settings(Some("preferences".into()))),
        "/keystore" => Some(super::CaseExit::Settings(Some("keystore".into()))),
        "/open" => Some(super::CaseExit::Home),
        _ => prompt
            .strip_prefix("/open ")
            .map(|value| super::CaseExit::Open(value.into())),
    }
}

fn list_sigma_installations(
    engine: &irmind_app::Engine<'_>,
) -> Result<String, irmind_app::AppError> {
    use irmind_app::v10_proofs::SigmaPackageOriginV1;
    let signed = engine.sigma_installations()?;
    if signed.is_empty() {
        return Ok("No signed Sigma package installations".into());
    }
    Ok(signed
        .values()
        .map(|(receipt, _)| {
            let status = if receipt.active { "active" } else { "inactive" };
            let source = match receipt.origin {
                SigmaPackageOriginV1::Local => "local",
                SigmaPackageOriginV1::CatalogAsset(_) => "catalog",
                SigmaPackageOriginV1::SigmaHqArchive(_) => "SigmaHQ reference",
            };
            format!("{} {} · {source} · {status}", receipt.name, receipt.version)
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

#[cfg(test)]
mod tests {
    use super::{retired_keystore_command, scope_expansion};

    #[test]
    fn retired_keystore_inputs_do_not_block_slash_skills() {
        assert!(retired_keystore_command("/cred-add example"));
        assert!(retired_keystore_command("/migrate-secrets"));
        assert!(!retired_keystore_command(
            "/windows-triage Review these events"
        ));
        assert!(!retired_keystore_command("/settings keystore"));
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn scope_command_expands_project_and_rejects_narrower_window() {
        let current = "v2;sources=cloud;accounts=;projects=project-a;hosts=;from=2026-10-23T00:00:00Z;to=2026-10-23T23:59:59Z";
        let expanded = scope_expansion(current, "add project project-b").unwrap();
        assert!(expanded.contains("projects=project-a,project-b"));
        assert!(
            scope_expansion(current, "window 2026-10-24T00:00:00Z 2026-10-24T23:59:59Z").is_err()
        );
    }
}
