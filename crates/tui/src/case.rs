use crate::{WorkspaceIo, workflow::CaseWorkflow};
use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use irmind_app::{
    AppError, AuditEventKind, CancellationToken, CaseId, CaseWorkspaceSnapshot, Engine,
    FindingKind, LlmPort, SourceManifestV2, case_budget_usage,
};
use ratatui::widgets::Paragraph;
use ratatui::{Terminal, backend::CrosstermBackend};
use std::{
    collections::BTreeMap,
    io,
    path::PathBuf,
    sync::mpsc,
    time::{Duration, Instant},
};

pub(crate) mod command_registry;
mod commands;
mod confirmation;
mod conversation;
mod demo_guide;
mod markdown;
mod operation;
mod picker;
mod render;
pub(crate) use render::{approval_panel, entity_panel};
mod cluster_prompt;
mod runtime;
mod state;
mod subagents;
mod time_prompt;
mod view;
pub(crate) use confirmation::escape_display;
use confirmation::{Confirmation, confirmation_summary, seal_confirmation};
use conversation::{Card, CardKind, Conversation};
use operation::{ActiveTask, cancelled_operation, parse_approval_args};
use picker::PathPicker;
use runtime::CaseRuntime;
use state::{CaseState, Focus};
pub(crate) use view::{CaseFrame, draw_case};

#[derive(Clone)]
pub(crate) enum CaseExit {
    Restart,
    Home,
    New,
    Settings(Option<String>),
    Quit,
    Open(String),
    CaseCommand(String),
}

struct MouseCapture(bool);

impl MouseCapture {
    fn start(enabled: bool) -> Result<Self> {
        if enabled {
            crossterm::execute!(io::stdout(), crossterm::event::EnableMouseCapture)?;
        }
        Ok(Self(enabled))
    }
}

impl Drop for MouseCapture {
    fn drop(&mut self) {
        if self.0 {
            let _ = crossterm::execute!(io::stdout(), crossterm::event::DisableMouseCapture);
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CasePresentation<'a> {
    pub subagent_review: Option<&'a irmind_app::subagents::AnalystPlanMailbox>,
    pub modules: &'a [crate::ModuleStatus],
    pub overrides_active: bool,
    pub mouse_capture: bool,
    pub resumed: bool,
    pub demo_speed: u8,
    pub status_bar: Option<&'a irmind_app::StatusBarTemplate>,
    pub data_directory: Option<&'a std::path::Path>,
}

fn initial_demo_guide(io_ops: &dyn WorkspaceIo) -> Result<Option<demo_guide::DemoGuide>> {
    io_ops
        .demo_mode()
        .then(demo_guide::DemoGuide::new)
        .transpose()
}

fn initial_context_hints(
    conversation: &mut Conversation,
    io_ops: &dyn WorkspaceIo,
    no_hashes: bool,
    entries: &[irmind_app::SignedEntry],
    no_model: bool,
    pending_approval: bool,
) {
    add_context_hints(
        conversation,
        io_ops.show_hints() && !io_ops.demo_mode(),
        HintContext {
            no_evidence: no_case_evidence(no_hashes, entries.iter().map(|entry| entry.kind)),
            no_model,
            pending_approval,
        },
    );
}

#[allow(
    clippy::too_many_lines,
    reason = "Initialize all case UI state before running the event loop."
)]
fn initial_state(
    engine: &Engine<'_>,
    snapshot: CaseWorkspaceSnapshot,
    model: Option<&dyn LlmPort>,
    io_ops: &dyn WorkspaceIo,
    resumed: bool,
) -> Result<CaseState> {
    let CaseWorkspaceSnapshot {
        case,
        approvals,
        findings,
        hashes,
        audit: entries,
        audit_base: _,
        operations,
        has_cloudtrail,
    } = snapshot;
    let (mut conversation, keystore_profile) =
        welcome_conversation(engine, &case, model, io_ops, resumed)?;
    let approval_sources = load_approval_sources(engine, &case.id, &approvals)?;
    initial_context_hints(
        &mut conversation,
        io_ops,
        hashes.is_empty(),
        &entries,
        model.is_none(),
        !approvals.is_empty(),
    );
    if has_cloudtrail && let Some(notice) = engine.cloudtrail_aggregate_notice(&case, &entries)? {
        conversation.push(Card::new(CardKind::Welcome, "CloudTrail", notice, false));
    }
    let instance_sources = irmind_app::recorded_instance_sources(&entries)?;
    Ok(CaseState {
        case,
        instance_sources,
        input: String::new(),
        confirm_exit: crate::ExitConfirmation::Inactive,
        input_history: Vec::new(),
        history_index: None,
        messages: Vec::new(),
        result_cards: Vec::new(),
        object_listing: Vec::new(),
        object_listing_source: None,
        object_listing_window: None,
        object_listing_after_seq: 0,
        conversation,
        keystore_profile,
        demo_guide: initial_demo_guide(io_ops)?,
        demo_pending_event: None,
        audit_cursor: 0,
        live_reply_cutoff_seq: None,
        pending_final_reply: None,
        usage_cache_seq: 0,
        usage_cache_tokens: 0,
        budget: crate::budgets::BudgetView::default(),
        turn_detection_count: 0,
        sidebar_visible: false,
        sidebar_scroll: 0,
        overlay_scroll: 0,
        help: None,
        focus: Focus::Composer,
        menu_open: false,
        menu_selected: 0,
        menu_query: None,
        model_preview: String::new(),
        skill_commands: engine.skill_command_metadata().unwrap_or_default(),
        model_round: None,
        approvals,
        approval_sources,
        findings,
        tab: 0,
        selected_approval: 0,
        approval_option: 0,
        confirmation_option: 0,
        selected_finding: 0,
        palette: None,
        picker: None,
        pending_ingest: None,
        capture_import_notice: None,
        folder_queue: std::collections::VecDeque::new(),
        folder_current: None,
        folder_totals: crate::FolderPass::default(),
        parser_prompt: None,
        time_prompt: None,
        cluster_prompt: None,
        confirmation: None,
        confirmed_action: None,
        hashes,
        entries,
        operations,
        timeline: Ok(Vec::new()),
        needs_refresh: false,
        running_since: None,
        progress_status: None,
    })
}

fn welcome_conversation(
    engine: &Engine<'_>,
    case: &irmind_app::Case,
    model: Option<&dyn LlmPort>,
    io_ops: &dyn WorkspaceIo,
    resumed: bool,
) -> Result<(Conversation, String)> {
    let status = io_ops.keystore_status()?;
    let profile = format!("{}/{}", status.signer_backend, status.secrets_backend);
    let backend = status.signer_backend;
    let mut case_summary = welcome_summary(case, model, &backend, resumed, !io_ops.demo_mode());
    if io_ops.demo_mode() {
        case_summary.insert_str(0, "Demo · synthetic data · deleted on exit\n");
    }
    let mut conversation = Conversation::new(std::env::var_os("NO_COLOR").is_none());
    conversation.push(Card::new(
        CardKind::Welcome,
        concat!("IRMind v", env!("CARGO_PKG_VERSION")),
        engine.guard.screen(&case_summary)?.text,
        false,
    ));
    Ok((conversation, profile))
}

#[derive(Clone, Copy)]
struct HintContext {
    no_evidence: bool,
    no_model: bool,
    pending_approval: bool,
}

fn no_case_evidence(
    copied_hashes_empty: bool,
    mut kinds: impl Iterator<Item = AuditEventKind>,
) -> bool {
    copied_hashes_empty && !kinds.any(|kind| kind == AuditEventKind::SourceManifestV2)
}

fn add_context_hints(conversation: &mut Conversation, enabled: bool, context: HintContext) {
    if !enabled {
        return;
    }
    let hints = [
        (
            context.no_evidence,
            "No evidence yet · use /ingest to add a file.",
        ),
        (
            context.no_model,
            "No model selected · use /settings model to configure one.",
        ),
        (
            context.pending_approval,
            "Approval pending · use /approvals, then /approve or /deny.",
        ),
    ];
    for (_, hint) in hints.into_iter().filter(|(show, _)| *show) {
        conversation.push(Card::new(CardKind::Notice, "Hint", hint, false));
    }
}

fn welcome_model_label(descriptor: &str) -> String {
    let (model, provider) = crate::status_bar::model_labels(descriptor);
    provider.map_or_else(|| model.clone(), |provider| format!("{provider} · {model}"))
}

fn welcome_summary(
    case: &irmind_app::Case,
    model: Option<&dyn LlmPort>,
    backend: &str,
    resumed: bool,
    hints: bool,
) -> String {
    format!(
        "{} · {}\nModel: {} · Keystore: {}{}{}",
        case.title,
        case.severity.as_str(),
        model.map_or_else(
            || if hints {
                "no model · /settings model to configure".into()
            } else {
                "no model".into()
            },
            |model| welcome_model_label(&model.descriptor()),
        ),
        backend,
        if hints {
            "\n/ingest adds evidence · /help opens help"
        } else {
            ""
        },
        if resumed {
            "\nResumed · /home to view all cases"
        } else {
            ""
        },
    )
}

fn demo_ingest_result(engine: &Engine<'_>, id: &CaseId, count: usize) -> Result<String, AppError> {
    let entry = engine
        .audit_log
        .entries(id)?
        .into_iter()
        .rev()
        .find(|entry| entry.kind == AuditEventKind::SourceManifestV2)
        .ok_or(AppError::Policy(
            "demo parser selection was not signed".into(),
        ))?;
    let manifest =
        SourceManifestV2::decode(&entry.payload).map_err(|_| AppError::InvalidChain(entry.seq))?;
    Ok(format!(
        "Evidence ready: {count} synthetic file · {} · {}% confidence",
        manifest.parser_id, manifest.confidence
    ))
}

pub(crate) fn run_case(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    engine: &Engine<'_>,
    model: Option<&dyn LlmPort>,
    io_ops: &dyn WorkspaceIo,
    id: &CaseId,
    shutdown: &CancellationToken,
    presentation: CasePresentation<'_>,
) -> Result<CaseExit> {
    let _session = engine.open_case_session(id)?;
    let snapshot = match verify_case_before_open(terminal, engine, id, shutdown)? {
        CaseOpening::Verified(snapshot) => *snapshot,
        CaseOpening::SignedHistory(reason) => {
            return run_signed_history_only(terminal, engine, id, shutdown, &reason);
        }
    };
    let mut state = initial_state(engine, snapshot, model, io_ops, presentation.resumed)?;
    if let Some(notice) = engine.case_head_notice(id) {
        state
            .conversation
            .push(Card::new(CardKind::Notice, "", notice, false));
    }
    if let Some(notice) = engine.orphan_cleanup_notice(id) {
        state
            .conversation
            .push(Card::new(CardKind::Notice, "", &notice, false));
    }
    if io_ops.demo_mode() {
        state.demo_guide = Some(demo_guide::DemoGuide::with_speed(presentation.demo_speed)?);
    }
    if io_ops.remember_last_case(id).is_err() {
        state.conversation.push(Card::new(
            CardKind::Notice,
            "",
            "Recent case could not be saved locally; this case is still verified.",
            false,
        ));
    }
    let (progress_tx, progress_rx) = mpsc::channel::<String>();
    let (model_tx, model_rx) = mpsc::channel::<irmind_app::ModelProgress>();
    let (confirmation_tx, confirmation_rx) = mpsc::channel::<Confirmation>();
    std::thread::scope(|scope| {
        let mut runtime = CaseRuntime {
            terminal,
            engine,
            model,
            io_ops,
            id,
            shutdown,
            scope,
            state,
            active: None,
            subagents: subagents::SubagentUi::new(
                scope,
                engine,
                id,
                shutdown,
                presentation.subagent_review,
            ),
            progress_tx,
            progress_rx,
            model_tx,
            model_rx,
            interrupted_summary: None,
            confirmation_tx,
            confirmation_rx,
            overrides_active: presentation.overrides_active,
            modules: presentation.modules,
            exit_to: CaseExit::Home,
            status_bar: presentation.status_bar.cloned().unwrap_or_default(),
            status_data: crate::status_bar::StatusData::default(),
            hook_footer: runtime::hook_footer::HookFooter::default(),
            timeline_refresh: runtime::timeline::TimelineRefresh::default(),
            last_hook_receipt_warning: None,
            query_status: (None, crate::status_bar::StatusData::default()),
            data_directory: presentation.data_directory.map(std::path::Path::to_owned),
        };
        let _mouse = MouseCapture::start(presentation.mouse_capture)?;
        runtime.run()
    })
}

enum CaseOpening {
    Verified(Box<CaseWorkspaceSnapshot>),
    SignedHistory(String),
}

fn verify_case_before_open(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    engine: &Engine<'_>,
    id: &CaseId,
    shutdown: &CancellationToken,
) -> Result<CaseOpening> {
    let cancel = shutdown.child_token();
    std::thread::scope(|scope| -> Result<CaseOpening> {
        let worker_cancel = cancel.clone();
        let worker = scope.spawn(move || engine.open_case_workspace(id, &worker_cancel));
        let started = Instant::now();
        while !worker.is_finished() {
            terminal.draw(|frame| {
                frame.render_widget(
                    Paragraph::new(format!(
                        "Verifying case before opening · {}s · Esc cancels",
                        started.elapsed().as_secs()
                    )),
                    frame.area(),
                );
            })?;
            if shutdown.is_cancelled() {
                cancel.cancel();
            }
            if event::poll(Duration::from_millis(100))?
                && let Event::Key(key) = event::read()?
                && (key.code == KeyCode::Esc
                    || key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.code == KeyCode::Char('c'))
            {
                cancel.cancel();
            }
        }
        let verified = worker
            .join()
            .map_err(|_| anyhow::anyhow!("case verification worker failed"))?;
        if matches!(verified, Err(irmind_app::AppError::Cancelled)) {
            engine.record_cancellation(id, irmind_app::CancelledOperation::Verify)?;
        }
        if cancel.is_cancelled() && verified.is_ok() {
            engine.record_cancellation(id, irmind_app::CancelledOperation::Verify)?;
            return Err(irmind_app::AppError::Cancelled.into());
        }
        match verified {
            Ok(snapshot) => Ok(CaseOpening::Verified(Box::new(snapshot))),
            Err(error) => {
                engine.inspect_signed_chain_only(id, &cancel)?;
                Ok(CaseOpening::SignedHistory(
                    engine.guard.screen(&error.to_string())?.text,
                ))
            }
        }
    })
}

fn run_signed_history_only(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    engine: &Engine<'_>,
    id: &CaseId,
    shutdown: &CancellationToken,
    reason: &str,
) -> Result<CaseExit> {
    let case = engine.repo.get_case(id)?;
    let title = engine.guard.screen(&case.title)?.text;
    let entries = engine.audit_log.entries(id)?;
    let mut offset = 0usize;
    let mut page_rows = 1;
    let mut confirm_exit = false;
    loop {
        terminal.draw(|frame| {
            let visible = usize::from(frame.area().height).saturating_sub(5);
            page_rows = visible.max(1);
            let mut lines = vec![
                format!("IRMind · Signed history · {title}"),
                format!("Original evidence unavailable or changed: {reason}"),
                "Read-only view. Graph queries and case actions are disabled.".into(),
            ];
            lines.extend(entries.iter().skip(offset).take(visible).map(|entry| {
                let hash = irmind_app::hex(&entry.hash);
                format!(
                    "{:>6}  {:<24}  {}…{}",
                    entry.seq,
                    entry.kind.as_str(),
                    &hash[..8],
                    &hash[57..]
                )
            }));
            lines.push(if confirm_exit {
                "Exit IRMind? Enter confirms · Esc stays".into()
            } else {
                "PgUp/PgDn scroll · Esc returns home · Ctrl+C exits".into()
            });
            frame.render_widget(Paragraph::new(lines.join("\n")), frame.area());
        })?;
        if shutdown.is_cancelled() {
            return Ok(CaseExit::Home);
        }
        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if confirm_exit {
            match key.code {
                KeyCode::Enter => return Ok(CaseExit::Quit),
                KeyCode::Esc => confirm_exit = false,
                _ => {}
            }
            continue;
        }
        match key.code {
            KeyCode::Esc => return Ok(CaseExit::Home),
            KeyCode::PageUp => offset = offset.saturating_sub(page_rows),
            KeyCode::PageDown => offset = (offset + page_rows).min(entries.len().saturating_sub(1)),
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                confirm_exit = true;
            }
            _ => {}
        }
    }
}

fn load_approval_sources(
    engine: &Engine<'_>,
    id: &CaseId,
    approvals: &[irmind_app::ApprovalRequest],
) -> Result<BTreeMap<String, irmind_app::ApprovalSource>> {
    Ok(engine.approval_sources(id, approvals)?)
}

#[cfg(test)]
mod hint_tests {
    use super::{AuditEventKind, no_case_evidence};

    #[test]
    fn welcome_uses_the_full_model_name_without_internal_descriptor_fields() {
        let descriptor = "module=llm-deepseek;model=deepseek-flash;endpoint_sha256=abcdef";
        assert_eq!(
            super::welcome_model_label(descriptor),
            "DeepSeek · deepseek-flash"
        );
        assert_eq!(
            super::welcome_model_label("scripted demo model · no network"),
            "scripted demo model · no network"
        );
    }

    #[test]
    fn an_unconfigured_model_has_an_actionable_settings_hint() -> anyhow::Result<()> {
        let case = irmind_app::Case {
            id: irmind_app::CaseId::parse("00000000-0000-0000-0000-000000000001")
                .map_err(|_| anyhow::anyhow!("invalid synthetic fixture ID"))?,
            title: "Synthetic".into(),
            severity: irmind_app::Severity::Medium,
            scope: "local".into(),
            sealed: false,
        };
        let shown = super::welcome_summary(&case, None, "file", false, true);
        assert!(shown.contains("/settings model to configure"));
        assert!(!super::welcome_summary(&case, None, "file", false, false).contains("/settings"));
        Ok(())
    }

    #[test]
    fn signed_source_manifests_count_as_evidence_without_a_local_copy() {
        assert!(no_case_evidence(true, std::iter::empty()));
        assert!(!no_case_evidence(
            true,
            std::iter::once(AuditEventKind::SourceManifestV2)
        ));
    }
}
