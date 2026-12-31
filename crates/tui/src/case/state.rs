use super::conversation::Conversation;
use super::demo_guide::{DemoEvent, DemoGuide};
use super::{Confirmation, Instant, KeyCode, KeyModifiers, PathPicker};
use irmind_app::{
    ApprovalRequest, ApprovalSource, Case, Finding, FindingKind, SignedEntry, SignedOperation,
    TimelineEvent,
};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Focus {
    Composer,
    Conversation,
    Sidebar,
}

#[derive(Clone)]
pub(super) struct PendingIngest {
    pub path: std::path::PathBuf,
    pub copy_original: bool,
    pub capture_acknowledged: bool,
    pub forced_parser: Option<String>,
    pub analyst_choices: BTreeMap<String, String>,
    pub time_contexts: BTreeMap<String, irmind_app::ParserTimeContext>,
    pub default_time_context: Option<irmind_app::ParserTimeContext>,
    pub cluster_contexts: BTreeMap<String, irmind_app::SourceClusterContext>,
    pub default_cluster_context: Option<irmind_app::SourceClusterContext>,
    pub folder_output: std::sync::Arc<std::sync::Mutex<Option<crate::FolderPass>>>,
    pub folder_members: Option<std::collections::BTreeSet<String>>,
    pub folder_skips: std::collections::BTreeSet<String>,
}

pub(super) struct ParserPrompt {
    pub source: String,
    pub candidates: Vec<(String, u8)>,
    pub descriptions: std::collections::BTreeMap<String, String>,
    pub selected: usize,
    pub typed_option: String,
    pub invalid_number: bool,
}

pub(super) enum ParserPromptAction {
    Keep,
    Select(String),
    Cancel,
}

impl ParserPrompt {
    pub(super) fn new(
        source: String,
        mut candidates: Vec<(String, u8)>,
        descriptions: BTreeMap<String, String>,
    ) -> Self {
        candidates.sort_by_key(|(_, confidence)| std::cmp::Reverse(*confidence));
        if candidates
            .first()
            .is_some_and(|(_, confidence)| *confidence > 0)
        {
            candidates.retain(|(_, confidence)| *confidence > 0);
        }
        Self {
            source,
            candidates,
            descriptions,
            selected: 0,
            typed_option: String::new(),
            invalid_number: false,
        }
    }

    pub(super) fn page_size(body_height: u16) -> usize {
        usize::from(body_height.saturating_sub(5).max(1))
    }

    pub(super) fn update(&mut self, key: KeyCode, page: usize) -> ParserPromptAction {
        let last = self.candidates.len().saturating_sub(1);
        match key {
            KeyCode::Esc => return ParserPromptAction::Cancel,
            KeyCode::Enter if self.invalid_number => return ParserPromptAction::Keep,
            KeyCode::Enter if self.typed_option.is_empty() => {
                return self
                    .candidates
                    .get(self.selected)
                    .map_or(ParserPromptAction::Keep, |(parser, _)| {
                        ParserPromptAction::Select(parser.clone())
                    });
            }
            KeyCode::Enter => {
                let choice = self
                    .typed_option
                    .parse::<usize>()
                    .ok()
                    .and_then(|number| number.checked_sub(1))
                    .and_then(|index| self.candidates.get(index));
                if let Some((parser, _)) = choice {
                    return ParserPromptAction::Select(parser.clone());
                }
                self.invalid_number = true;
                return ParserPromptAction::Keep;
            }
            KeyCode::Backspace => {
                self.typed_option.pop();
                self.invalid_number = false;
                return ParserPromptAction::Keep;
            }
            KeyCode::Char(ch) if ch.is_ascii_digit() => {
                let max_digits = usize::MAX.ilog10() as usize + 1;
                if self.typed_option.len() > max_digits {
                    return ParserPromptAction::Keep;
                }
                if self.invalid_number {
                    self.typed_option.clear();
                }
                self.typed_option.push(ch);
                self.invalid_number = self.typed_option.len() > max_digits;
                return ParserPromptAction::Keep;
            }
            KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::Down => self.selected = self.selected.saturating_add(1).min(last),
            KeyCode::PageUp => self.selected = self.selected.saturating_sub(page),
            KeyCode::PageDown => self.selected = self.selected.saturating_add(page).min(last),
            KeyCode::Home => self.selected = 0,
            KeyCode::End => self.selected = last,
            _ => return ParserPromptAction::Keep,
        }
        self.typed_option.clear();
        self.invalid_number = false;
        ParserPromptAction::Keep
    }
}

pub(super) struct CaseState {
    pub case: Case,
    pub instance_sources: Vec<irmind_app::SiemSourceScope>,
    pub input: String,
    pub confirm_exit: crate::ExitConfirmation,
    pub input_history: Vec<String>,
    pub history_index: Option<usize>,
    pub messages: Vec<String>,
    pub result_cards: Vec<(&'static str, String)>,
    pub object_listing: Vec<irmind_app::ObjectEntry>,
    pub object_listing_source: Option<String>,
    pub object_listing_window: Option<(String, String)>,
    pub object_listing_after_seq: u64,
    pub conversation: Conversation,
    pub keystore_profile: String,
    pub demo_guide: Option<DemoGuide>,
    pub demo_pending_event: Option<DemoEvent>,
    pub audit_cursor: u64,
    pub live_reply_cutoff_seq: Option<u64>,
    pub pending_final_reply: Option<String>,
    pub usage_cache_seq: u64,
    pub usage_cache_tokens: u64,
    pub budget: crate::budgets::BudgetView,
    pub turn_detection_count: usize,
    pub sidebar_visible: bool,
    pub sidebar_scroll: usize,
    pub overlay_scroll: usize,
    pub help: Option<String>,
    pub focus: Focus,
    pub menu_open: bool,
    pub menu_selected: usize,
    pub menu_query: Option<String>,
    pub model_preview: String,
    pub skill_commands: Vec<(String, String)>,
    pub model_round: Option<(usize, usize)>,
    pub approvals: Vec<ApprovalRequest>,
    pub approval_sources: BTreeMap<String, ApprovalSource>,
    pub findings: Vec<Finding>,
    pub tab: usize,
    pub selected_approval: usize,
    pub approval_option: usize,
    pub confirmation_option: usize,
    pub selected_finding: usize,
    pub palette: Option<String>,
    pub picker: Option<PathPicker>,
    pub pending_ingest: Option<PendingIngest>,
    pub capture_import_notice: Option<&'static str>,
    pub folder_queue: std::collections::VecDeque<crate::workflow::folder::PendingFile>,
    pub folder_current: Option<crate::workflow::folder::PendingFile>,
    pub folder_totals: crate::FolderPass,
    pub parser_prompt: Option<ParserPrompt>,
    pub time_prompt: Option<super::time_prompt::TimePrompt>,
    pub cluster_prompt: Option<super::cluster_prompt::ClusterPrompt>,
    pub confirmation: Option<Confirmation>,
    pub confirmed_action: Option<Confirmation>,
    pub hashes: Vec<String>,
    pub entries: Vec<SignedEntry>,
    pub operations: Vec<SignedOperation>,
    pub timeline: Result<Vec<TimelineEvent>, String>,
    pub needs_refresh: bool,
    pub running_since: Option<Instant>,
    pub progress_status: Option<String>,
}

pub(super) enum CaseMessage {
    Key(KeyCode, KeyModifiers, bool),
    Progress(String),
    ModelDelta(String),
    ModelRoundStarted { round: usize, limit: usize },
    TaskFinished(String),
}

pub(super) enum CaseAction {
    None,
    Exit,
    Submit(String),
}

pub(super) const TAB_COUNT: usize = 9;

pub(super) fn panel_findings(state: &CaseState) -> Vec<&Finding> {
    panel_findings_for(&state.findings, state.tab)
}

pub(crate) fn panel_findings_for(findings: &[Finding], tab: usize) -> Vec<&Finding> {
    findings
        .iter()
        .filter(|finding| match tab {
            5 => finding.kind == FindingKind::Ioc,
            6 => finding.kind == FindingKind::Hypothesis,
            7 => finding.kind == FindingKind::Technique,
            8 => true,
            _ => false,
        })
        .collect()
}

/// Only updates screen state. I/O and tool execution follow the returned action.
pub(super) fn update(state: &mut CaseState, message: CaseMessage) -> CaseAction {
    match message {
        CaseMessage::ModelRoundStarted { round, limit } => {
            state.model_round = Some((round, limit));
            state.model_preview.clear();
            state.conversation.begin_preview();
            CaseAction::None
        }
        CaseMessage::ModelDelta(text) => {
            if state.model_preview.len().saturating_add(text.len()) <= 1_000_000 {
                state.model_preview.push_str(&text);
            }
            CaseAction::None
        }
        CaseMessage::Progress(text) => {
            state.progress_status = Some(text);
            CaseAction::None
        }
        CaseMessage::TaskFinished(text) => {
            state.messages.push(text);
            CaseAction::None
        }
        CaseMessage::Key(code, modifiers, busy) => update_key(state, code, modifiers, busy),
    }
}

fn update_key(
    state: &mut CaseState,
    code: KeyCode,
    modifiers: KeyModifiers,
    busy: bool,
) -> CaseAction {
    if super::command_registry::shortcut_name(code, modifiers) == Some("expand") {
        state.conversation.toggle_selected();
        return CaseAction::None;
    }
    if matches!(code, KeyCode::Tab | KeyCode::BackTab)
        && !state.input.starts_with('/')
        && state.focus != Focus::Sidebar
    {
        state.focus = match (state.focus, code, state.sidebar_visible) {
            (Focus::Composer, KeyCode::Tab, _) => Focus::Conversation,
            (Focus::Conversation, KeyCode::Tab, true) => Focus::Sidebar,
            _ => Focus::Composer,
        };
        return CaseAction::None;
    }
    if matches!(code, KeyCode::Tab | KeyCode::BackTab)
        && state.sidebar_visible
        && state.focus == Focus::Sidebar
    {
        state.tab = if code == KeyCode::Tab {
            (state.tab + 1) % TAB_COUNT
        } else {
            (state.tab + TAB_COUNT - 1) % TAB_COUNT
        };
        state.selected_finding = 0;
        return CaseAction::None;
    }
    if state.focus == Focus::Sidebar
        && let Some(action) = sidebar_action(state, code, modifiers, busy)
    {
        return action;
    }
    if code == KeyCode::Esc {
        if state.focus != Focus::Composer {
            state.focus = Focus::Composer;
            return CaseAction::None;
        }
        if !state.input.is_empty() {
            state.input.clear();
            return CaseAction::None;
        }
        return CaseAction::Exit;
    }
    input_action(state, code, modifiers)
}

fn sidebar_action(
    state: &mut CaseState,
    code: KeyCode,
    _modifiers: KeyModifiers,
    _busy: bool,
) -> Option<CaseAction> {
    match code {
        KeyCode::Up if state.tab == 4 => {
            state.selected_approval = state.selected_approval.saturating_sub(1);
        }
        KeyCode::Down if state.tab == 4 => {
            state.selected_approval =
                (state.selected_approval + 1).min(state.approvals.len().saturating_sub(1));
        }
        KeyCode::Up if state.tab >= 5 => {
            state.selected_finding = state.selected_finding.saturating_sub(1);
        }
        KeyCode::Down if state.tab >= 5 => {
            state.selected_finding =
                (state.selected_finding + 1).min(panel_findings(state).len().saturating_sub(1));
        }
        _ => return None,
    }
    Some(CaseAction::None)
}

fn input_action(state: &mut CaseState, code: KeyCode, _modifiers: KeyModifiers) -> CaseAction {
    match code {
        KeyCode::Backspace => {
            state.input.pop();
            state.menu_open = state.input.starts_with('/');
            CaseAction::None
        }
        KeyCode::Up if state.input.is_empty() || !state.input.contains('\n') => {
            if !state.input_history.is_empty() {
                let next = state
                    .history_index
                    .unwrap_or(state.input_history.len())
                    .saturating_sub(1);
                state.history_index = Some(next);
                state.input = state.input_history[next].clone();
            }
            CaseAction::None
        }
        KeyCode::Down if state.history_index.is_some() => {
            let next = state.history_index.unwrap_or(0) + 1;
            if let Some(value) = state.input_history.get(next) {
                state.input = value.clone();
                state.history_index = Some(next);
            } else {
                state.input.clear();
                state.history_index = None;
            }
            CaseAction::None
        }
        KeyCode::Char(ch) if state.input.len() < 20_000 => {
            state.input.push(ch);
            state.history_index = None;
            state.menu_open = state.input.starts_with('/');
            CaseAction::None
        }
        KeyCode::Enter => {
            let input = std::mem::take(&mut state.input);
            if !input.is_empty() && state.input_history.last() != Some(&input) {
                state.input_history.push(input.clone());
            }
            state.history_index = None;
            state.menu_open = false;
            CaseAction::Submit(input)
        }
        _ => CaseAction::None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use irmind_app::CaseId;

    fn synthetic_state() -> CaseState {
        CaseState {
            instance_sources: Vec::new(),
            case: irmind_app::Case {
                id: CaseId::parse("00000000-0000-0000-0000-000000000000").unwrap(),
                title: "Synthetic".into(),
                severity: irmind_app::Severity::Medium,
                scope: "local evidence only".into(),
                sealed: false,
            },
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
            conversation: Conversation::new(false),
            keystore_profile: "file/file".into(),
            demo_guide: None,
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
            skill_commands: Vec::new(),
            model_round: None,
            approvals: Vec::new(),
            approval_sources: BTreeMap::new(),
            findings: Vec::new(),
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
            hashes: Vec::new(),
            entries: Vec::new(),
            operations: Vec::new(),
            timeline: Ok(Vec::new()),
            needs_refresh: false,
            running_since: None,
            progress_status: None,
        }
    }

    #[test]
    fn parser_prompt_uses_arrows_or_number_then_enter_and_escape_cancels() {
        let mut prompt = ParserPrompt::new(
            "events.json".into(),
            vec![("parser-json".into(), 45), ("parser-ecs".into(), 45)],
            BTreeMap::new(),
        );
        assert!(matches!(
            prompt.update(KeyCode::Down, 12),
            ParserPromptAction::Keep
        ));
        assert!(
            matches!(prompt.update(KeyCode::Enter, 12), ParserPromptAction::Select(name) if name == "parser-ecs")
        );
        prompt.update(KeyCode::Char('1'), 12);
        assert!(
            matches!(prompt.update(KeyCode::Enter, 12), ParserPromptAction::Select(name) if name == "parser-json")
        );
        prompt.typed_option = format!("{}1", "0".repeat(usize::MAX.ilog10() as usize));
        prompt.update(KeyCode::Char('9'), 12);
        prompt.update(KeyCode::Char('1'), 12);
        assert!(prompt.invalid_number);
        assert!(matches!(
            prompt.update(KeyCode::Enter, 12),
            ParserPromptAction::Keep
        ));
        assert!(matches!(
            prompt.update(KeyCode::Esc, 12),
            ParserPromptAction::Cancel
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn input_update_is_pure_and_submits_exact_text() {
        let mut state = synthetic_state();
        update(
            &mut state,
            CaseMessage::Key(KeyCode::Char('x'), KeyModifiers::NONE, false),
        );
        assert!(
            matches!(update(&mut state, CaseMessage::Key(KeyCode::Enter, KeyModifiers::NONE, false)), CaseAction::Submit(value) if value == "x")
        );
        assert!(state.input.is_empty());
        update(
            &mut state,
            CaseMessage::Key(KeyCode::Tab, KeyModifiers::NONE, false),
        );
        assert_eq!(state.focus, Focus::Conversation);
        update(
            &mut state,
            CaseMessage::Key(KeyCode::BackTab, KeyModifiers::NONE, false),
        );
        assert_eq!(state.focus, Focus::Composer);
        state.tab = 5;
        state.focus = Focus::Sidebar;
        state.findings = vec![Finding {
            id: "ioc-1".into(),
            kind: FindingKind::Ioc,
            value: "203.0.113.9".into(),
            evidence_hash: "a".repeat(64),
            confirmed: false,
            dismissed: false,
            source_query_limited: false,
            details: None,
        }];
        assert!(matches!(
            update(
                &mut state,
                CaseMessage::Key(KeyCode::Char('c'), KeyModifiers::NONE, false)
            ),
            CaseAction::None
        ));
        assert_eq!(state.input, "c");
        state.findings[0].confirmed = true;
        assert!(matches!(
            update(
                &mut state,
                CaseMessage::Key(KeyCode::Char('c'), KeyModifiers::NONE, false)
            ),
            CaseAction::None
        ));
        assert_eq!(state.input, "cc");
        state.input.clear();
        update(
            &mut state,
            CaseMessage::ModelRoundStarted {
                round: 1,
                limit: 25,
            },
        );
        update(&mut state, CaseMessage::ModelDelta("partial answer".into()));
        assert_eq!(state.model_preview, "partial answer");
        update(
            &mut state,
            CaseMessage::ModelRoundStarted {
                round: 2,
                limit: 25,
            },
        );
        assert!(state.model_preview.is_empty());
        update(&mut state, CaseMessage::ModelDelta("enrichment.".into()));
        update(&mut state, CaseMessage::ModelDelta(" The".into()));
        assert_eq!(state.model_preview, "enrichment. The");
        update(&mut state, CaseMessage::Progress("Ingested 1/1".into()));
        assert_eq!(state.progress_status.as_deref(), Some("Ingested 1/1"));
        assert!(state.messages.is_empty());
        state.focus = Focus::Composer;
        update(
            &mut state,
            CaseMessage::Key(KeyCode::Char('a'), KeyModifiers::NONE, false),
        );
        assert!(matches!(update(
            &mut state,
            CaseMessage::Key(KeyCode::Enter, KeyModifiers::ALT, false),
        ), CaseAction::Submit(value) if value == "a"));
        update(
            &mut state,
            CaseMessage::Key(KeyCode::Char('b'), KeyModifiers::NONE, false),
        );
        assert!(matches!(
            update(&mut state, CaseMessage::Key(KeyCode::Enter, KeyModifiers::NONE, false)),
            CaseAction::Submit(value) if value == "b"
        ));
        update(
            &mut state,
            CaseMessage::Key(KeyCode::Up, KeyModifiers::NONE, false),
        );
        assert_eq!(state.input, "b");
        update(
            &mut state,
            CaseMessage::Key(KeyCode::Down, KeyModifiers::NONE, false),
        );
        assert!(state.input.is_empty());
        update(
            &mut state,
            CaseMessage::Key(KeyCode::Char('/'), KeyModifiers::NONE, false),
        );
        assert!(state.menu_open);
        assert!(crate::case::command_registry::matches(&state.input).len() > 5);
    }

    #[test]
    fn control_o_expands_from_composer_and_preserves_typed_text() {
        use super::super::conversation::{Card, CardKind};
        let mut state = synthetic_state();
        state.input = "keep this draft".into();
        state.conversation.set_viewport(80, 18);
        state.conversation.push(Card::new(
            CardKind::ToolResult,
            "Synthetic tool",
            "Expanded synthetic result detail",
            false,
        ));
        state
            .conversation
            .push(Card::new(CardKind::Notice, "", "Task finished", false));
        for focus in [Focus::Composer, Focus::Sidebar, Focus::Conversation] {
            state.focus = focus;
            let folded = render_expansion_state(&state);
            assert!(!folded.contains("Expanded synthetic result detail"));
            assert!(matches!(
                update(
                    &mut state,
                    CaseMessage::Key(KeyCode::Char('o'), KeyModifiers::CONTROL, false,)
                ),
                CaseAction::None
            ));
            assert!(render_expansion_state(&state).contains("Expanded synthetic result detail"));
            assert_eq!(state.focus, focus);
            assert_eq!(state.input, "keep this draft");
            update(
                &mut state,
                CaseMessage::Key(KeyCode::Char('o'), KeyModifiers::CONTROL, false),
            );
        }
    }

    fn render_expansion_state(state: &CaseState) -> String {
        use ratatui::{Terminal, backend::TestBackend};
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let lines = state.conversation.visible_lines();
        super::super::draw_case(
            &mut terminal,
            &super::super::CaseFrame {
                title: "Synthetic",
                guide: None,
                guide_scroll: 0,
                messages: "",
                visible_lines: Some(&lines),
                input: &state.input,
                input_focused: state.focus == Focus::Composer,
                panel: "",
                overlay: None,
                menu: None,
                tab: 0,
                sidebar_visible: false,
                sidebar_scroll: 0,
                overlay_scroll: 0,
                new_content: false,
                model: "no model",
                tokens: Some(0),
                cost: "",
                pending: 0,
                detections: 0,
                footer: None,
                status: "idle",
            },
        )
        .unwrap();
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect()
    }
}
