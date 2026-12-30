use super::{CaseRuntime, Confirmation, Result};
use crate::case::command_registry;
use crate::case::state::{CaseAction, CaseMessage, Focus, update};
use crate::case::{KeyCode, KeyModifiers};
use crossterm::event::{MouseEvent, MouseEventKind};

impl CaseRuntime<'_, '_, '_> {
    pub(super) fn handle_paste(&mut self, value: &str) {
        if self.subagents.paste(value) {
            return;
        }
        if self
            .state
            .demo_guide
            .as_ref()
            .is_some_and(super::super::demo_guide::DemoGuide::active)
        {
            return;
        }
        if let Some(editor) = self.state.budget.editor.as_mut() {
            editor.paste(value);
            return;
        }
        if let Some(prompt) = self.state.cluster_prompt.as_mut() {
            prompt.paste(value);
            return;
        }
        if let Some(prompt) = self.state.time_prompt.as_mut() {
            prompt.paste(value);
            return;
        }
        if self.state.capture_import_notice.is_some()
            || self.state.picker.is_some()
            || self.state.help.is_some()
            || self.state.confirmation.is_some()
            || self.state.parser_prompt.is_some()
        {
            return;
        }
        let limit = if self.state.palette.is_some() {
            80
        } else {
            20_000
        };
        let target = self.state.palette.as_mut().unwrap_or(&mut self.state.input);
        for ch in value.replace("\r\n", "\n").replace('\r', "\n").chars() {
            if (ch == '\n' || !ch.is_control()) && target.len() + ch.len_utf8() <= limit {
                target.push(ch);
            }
        }
        if self.state.palette.is_none() {
            self.state.menu_open = self.state.input.starts_with('/');
        }
    }

    fn handle_navigation(&mut self, code: KeyCode, modifiers: KeyModifiers) -> bool {
        let page = self.state.conversation.viewport().saturating_sub(2).max(1);
        let page = isize::try_from(page).unwrap_or(isize::MAX);
        let shortcut = command_registry::shortcut_name(code, modifiers);
        let delta = match shortcut {
            Some("scroll-up") => Some(-page),
            Some("scroll-down") => Some(page),
            Some("half-up") => Some(-(page / 2).max(1)),
            Some("half-down") => Some((page / 2).max(1)),
            _ => None,
        };
        if let Some(delta) = delta {
            if self.state.confirmation.is_some()
                || self.state.picker.is_some()
                || self.state.palette.is_some()
            {
                self.state.overlay_scroll = self.state.overlay_scroll.saturating_add_signed(delta);
            } else if self.state.focus == Focus::Sidebar {
                self.state.sidebar_scroll = self.state.sidebar_scroll.saturating_add_signed(delta);
            } else {
                self.state.conversation.scroll_by(delta);
            }
            return true;
        }
        if self.state.focus == Focus::Conversation
            && self.state.palette.is_none()
            && self.state.confirmation.is_none()
        {
            return self.navigate_focused_card(code);
        }
        false
    }

    fn navigate_focused_card(&mut self, code: KeyCode) -> bool {
        if (self.state.input.is_empty()
            || self.state.input.bytes().all(|byte| byte.is_ascii_digit()))
            && let Some(id) = self
                .state
                .conversation
                .selected_approval()
                .map(str::to_owned)
            && self.approval_card_key(&id, code)
        {
            return true;
        }
        match code {
            KeyCode::Up => self.state.conversation.select_by(-1),
            KeyCode::Down => self.state.conversation.select_by(1),
            KeyCode::Enter if self.state.input.is_empty() => {
                self.state.conversation.toggle_selected();
            }
            _ => return false,
        }
        true
    }

    fn approval_card_key(&mut self, id: &str, code: KeyCode) -> bool {
        match code {
            KeyCode::Up => {
                self.state.approval_option = self.state.approval_option.saturating_sub(1);
            }
            KeyCode::Down => self.state.approval_option = (self.state.approval_option + 1).min(2),
            KeyCode::Enter => {
                if let Ok(choice) = self.state.input.parse::<usize>() {
                    self.state.approval_option = choice.saturating_sub(1).min(2);
                    self.state.input.clear();
                }
            }
            _ => return false,
        }
        if matches!(code, KeyCode::Up | KeyCode::Down) {
            return true;
        }
        match self.state.approval_option {
            0 => self.start_approval(id.to_owned()),
            1 | 2 => {
                self.state.input = format!(
                    "/{} {id} ",
                    if self.state.approval_option == 1 {
                        "deny"
                    } else {
                        "edit"
                    }
                );
                self.state.focus = Focus::Composer;
            }
            _ => {}
        }
        true
    }

    fn handle_menu(&mut self, code: KeyCode, modifiers: KeyModifiers) -> Result<Option<bool>> {
        if !self.state.menu_open || self.state.palette.is_some() {
            return Ok(None);
        }
        let source = self
            .state
            .menu_query
            .as_deref()
            .unwrap_or(&self.state.input)
            .to_owned();
        let (command, prefix) = source
            .split_once(' ')
            .map_or((source.as_str(), None), |(command, prefix)| {
                (command, Some(prefix))
            });
        let options = self.menu_options(&source);
        match code {
            KeyCode::Esc => self.state.menu_open = false,
            KeyCode::Tab | KeyCode::BackTab => {
                if !options.is_empty() {
                    let started = self.state.menu_query.is_some();
                    if !started {
                        self.state.menu_query = Some(self.state.input.clone());
                    }
                    let forward = code == KeyCode::Tab && !modifiers.contains(KeyModifiers::SHIFT);
                    self.state.menu_selected = command_registry::cycle(
                        options.len(),
                        self.state.menu_selected,
                        started,
                        forward,
                    );
                    self.state.input = if prefix.is_some() {
                        format!("{command} {}", options[self.state.menu_selected])
                    } else {
                        format!("/{}", options[self.state.menu_selected])
                    };
                }
            }
            KeyCode::Up => self.state.menu_selected = self.state.menu_selected.saturating_sub(1),
            KeyCode::Down => {
                self.state.menu_selected =
                    (self.state.menu_selected + 1).min(options.len().saturating_sub(1));
            }
            KeyCode::Enter if !options.is_empty() => {
                return self.handle_menu_enter(command, prefix, &source, &options);
            }
            _ => return Ok(None),
        }
        Ok(Some(false))
    }

    fn handle_menu_enter(
        &mut self,
        command: &str,
        prefix: Option<&str>,
        source: &str,
        options: &[String],
    ) -> Result<Option<bool>> {
        let selected = &options[self.state.menu_selected.min(options.len() - 1)];
        let exact = prefix.is_none()
            && command_registry::matches_with_skills(source, &self.state.skill_commands)
                .iter()
                .any(|item| source == format!("/{}", item.name));
        let chosen = if exact {
            source.to_owned()
        } else if prefix.is_some() {
            format!("{command} {selected}")
        } else {
            format!("/{selected}")
        };
        if command == "/ingest"
            && (selected == "--parser"
                || (selected.starts_with("--parser ") && selected.split_whitespace().count() == 2))
        {
            self.state.input = format!("{chosen} ");
            self.state.menu_query = None;
            self.state.menu_selected = 0;
            return Ok(Some(false));
        }
        if prefix.is_some()
            && chosen != self.state.input
            && !matches!(
                command,
                "/approve" | "/confirm" | "/evidence" | "/ingest" | "/module"
            )
        {
            self.state.input = chosen;
            self.state.menu_open = false;
            return Ok(Some(false));
        }
        self.state.menu_open = false;
        self.state.input = chosen;
        let action = update(
            &mut self.state,
            CaseMessage::Key(KeyCode::Enter, KeyModifiers::NONE, self.active.is_some()),
        );
        self.apply_action(action).map(Some)
    }

    fn menu_options(&self, source: &str) -> Vec<String> {
        if source.contains(' ') {
            let ids = self
                .modules
                .iter()
                .map(|module| module.id.clone())
                .collect::<Vec<_>>();
            let approvals = self
                .state
                .approvals
                .iter()
                .map(|item| item.id.clone())
                .collect::<Vec<_>>();
            let findings = self
                .state
                .findings
                .iter()
                .map(|item| item.id.clone())
                .collect::<Vec<_>>();
            command_registry::argument_candidates(
                source,
                &approvals,
                &findings,
                &self.state.hashes,
                &ids,
            )
        } else {
            command_registry::matches_with_skills(source, &self.state.skill_commands)
                .iter()
                .map(|item| item.name.clone())
                .collect()
        }
    }

    pub(super) fn handle_mouse(&mut self, mouse: MouseEvent) {
        let delta = match mouse.kind {
            MouseEventKind::ScrollUp => -3,
            MouseEventKind::ScrollDown => 3,
            _ => return,
        };
        if self.state.capture_import_notice.is_some()
            || self.state.picker.is_some()
            || self.state.help.is_some()
            || self.state.confirmation.is_some()
            || self.state.palette.is_some()
            || self.state.time_prompt.is_some()
            || self.state.cluster_prompt.is_some()
        {
            self.state.overlay_scroll = self.state.overlay_scroll.saturating_add_signed(delta);
        } else if self.state.sidebar_visible && self.state.focus == Focus::Sidebar {
            self.state.sidebar_scroll = self.state.sidebar_scroll.saturating_add_signed(delta);
        } else {
            self.state.conversation.scroll_by(delta);
        }
    }

    fn handle_capture_import_key(&mut self, code: KeyCode) {
        match code {
            KeyCode::Enter => {
                self.state.capture_import_notice = None;
                if let Some(pending) = self.state.pending_ingest.as_mut() {
                    pending.capture_acknowledged = true;
                    self.start_pending_ingest();
                }
            }
            KeyCode::Esc => {
                self.state.capture_import_notice = None;
                self.state.pending_ingest = None;
                self.state.folder_queue.clear();
                self.state.folder_current = None;
                self.state
                    .messages
                    .push("Capture import cancelled before importing the capture.".into());
            }
            _ => {}
        }
    }

    pub(super) fn handle_key(&mut self, code: KeyCode, modifiers: KeyModifiers) -> Result<bool> {
        if self.state.capture_import_notice.is_some() {
            self.handle_capture_import_key(code);
            return Ok(false);
        }
        if let Some(exit) = self.handle_session_key(code, modifiers)? {
            return Ok(exit);
        }
        if self.handle_ingest_queue_keys(code, modifiers) {
            return Ok(false);
        }
        let shortcut = command_registry::shortcut_name(code, modifiers);
        if self.handle_help_key(code, shortcut) {
            return Ok(false);
        }
        if shortcut == Some("pause")
            && let Some((cancel, _, _)) = &self.active
        {
            cancel.cancel();
            self.state.menu_open = false;
            return Ok(false);
        }
        if shortcut == Some("expand") {
            update(
                &mut self.state,
                CaseMessage::Key(code, modifiers, self.active.is_some()),
            );
            return Ok(false);
        }
        if shortcut == Some("palette") {
            self.state.budget.editor = None;
        }
        if self.handle_budget_key(code, modifiers) {
            return Ok(false);
        }
        if self.state.cluster_prompt.is_some() {
            self.handle_cluster_prompt_key(code, modifiers)?;
            return Ok(false);
        }
        if self.state.time_prompt.is_some() {
            self.handle_time_prompt_key(code, modifiers)?;
            return Ok(false);
        }
        if self.state.parser_prompt.is_some() {
            self.handle_parser_prompt_key(code)?;
            return Ok(false);
        }
        if shortcut == Some("palette") {
            self.state.palette = Some(String::new());
            self.state.picker = None;
            self.state.confirmation = None;
            return Ok(false);
        }
        if self.handle_navigation(code, modifiers) {
            return Ok(false);
        }
        if let Some(exit) = self.handle_menu(code, modifiers)? {
            return Ok(exit);
        }
        let Some(code) = self.handle_overlay_key(code)? else {
            return Ok(false);
        };
        if shortcut == Some("pause") {
            if let Some((cancel, _, _)) = &self.active {
                cancel.cancel();
                return Ok(false);
            }
            if self.state.focus != Focus::Composer {
                self.state.focus = Focus::Composer;
                return Ok(false);
            }
        }
        let action = update(
            &mut self.state,
            CaseMessage::Key(code, modifiers, self.active.is_some()),
        );
        self.apply_action(action)
    }

    fn handle_help_key(&mut self, code: KeyCode, shortcut: Option<&str>) -> bool {
        if self.state.help.is_none() {
            return false;
        }
        match code {
            KeyCode::Esc | KeyCode::Enter => self.state.help = None,
            KeyCode::PageUp | KeyCode::Up => {
                self.state.overlay_scroll = self.state.overlay_scroll.saturating_sub(8);
            }
            KeyCode::PageDown | KeyCode::Down => {
                self.state.overlay_scroll = self.state.overlay_scroll.saturating_add(8);
            }
            _ if shortcut == Some("palette") => self.state.help = None,
            _ => {}
        }
        shortcut != Some("palette")
    }

    fn handle_session_key(
        &mut self,
        code: KeyCode,
        modifiers: KeyModifiers,
    ) -> Result<Option<bool>> {
        if self.io_ops.demo_mode()
            && command_registry::shortcut_name(code, modifiers) != Some("expand")
            && let Some(exit) = self.presentation_key(code, modifiers)
        {
            return Ok(Some(exit));
        }
        if self.state.confirm_exit == crate::ExitConfirmation::Pending {
            return Ok(Some(self.exit_confirmation_key(code)));
        }

        let shortcut = command_registry::shortcut_name(code, modifiers);
        if shortcut == Some("exit") {
            self.state.confirm_exit = crate::ExitConfirmation::Pending;
            return Ok(Some(false));
        }
        if shortcut == Some("expand") {
            return Ok(None);
        }
        if self.subagents.key(
            code,
            &mut self.state.overlay_scroll,
            self.state.input.is_empty(),
        )? {
            return Ok(Some(false));
        }
        Ok(None)
    }

    fn exit_confirmation_key(&mut self, code: KeyCode) -> bool {
        match code {
            KeyCode::Enter => {
                if let Some((cancel, _, _)) = &self.active {
                    cancel.cancel();
                }
                self.shutdown.cancel();
                true
            }
            KeyCode::Esc => {
                self.state.confirm_exit = crate::ExitConfirmation::Inactive;
                false
            }
            _ => false,
        }
    }

    fn handle_ingest_queue_keys(&mut self, code: KeyCode, modifiers: KeyModifiers) -> bool {
        if !modifiers.contains(KeyModifiers::CONTROL)
            || self.state.pending_ingest.is_none()
            || !(self.state.cluster_prompt.is_some()
                || self.state.time_prompt.is_some()
                || self.state.parser_prompt.is_some())
        {
            return false;
        }
        match code {
            KeyCode::Char('s' | 'o') => self.skip_ingest_sources(code == KeyCode::Char('o')),
            KeyCode::Char('n') if !self.state.folder_queue.is_empty() => {
                if let Some(current) = self.state.folder_current.take() {
                    self.state.folder_queue.push_back(current);
                }
                self.show_next_folder_prompt();
            }
            _ => return false,
        }
        true
    }

    fn skip_ingest_sources(&mut self, all: bool) {
        let source = self
            .state
            .folder_current
            .as_ref()
            .map(|file| file.path.clone())
            .or_else(|| {
                self.state
                    .parser_prompt
                    .as_ref()
                    .map(|prompt| prompt.source.clone())
            })
            .or_else(|| {
                self.state
                    .time_prompt
                    .as_ref()
                    .map(|prompt| prompt.source.clone())
            })
            .or_else(|| {
                self.state
                    .cluster_prompt
                    .as_ref()
                    .map(|prompt| prompt.source.clone())
            });
        let (Some(source), Some(pending)) = (source, self.state.pending_ingest.as_mut()) else {
            return;
        };
        if !pending.path.is_dir() {
            pending.path = pending
                .path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."))
                .to_path_buf();
        }
        let mut selected = std::collections::BTreeSet::from([source]);
        if all {
            selected.extend(self.state.folder_queue.drain(..).map(|file| file.path));
        }
        pending.folder_skips.clone_from(&selected);
        pending.folder_members = Some(selected);
        self.state.parser_prompt = None;
        self.state.time_prompt = None;
        self.state.cluster_prompt = None;
        self.start_pending_ingest();
    }

    fn handle_cluster_prompt_key(&mut self, code: KeyCode, modifiers: KeyModifiers) -> Result<()> {
        if matches!(code, KeyCode::PageUp | KeyCode::PageDown) {
            self.state.overlay_scroll = self
                .state
                .overlay_scroll
                .saturating_add_signed(if code == KeyCode::PageUp { -10 } else { 10 });
            return Ok(());
        }
        let Some(mut prompt) = self.state.cluster_prompt.take() else {
            return Ok(());
        };
        match prompt.update(code, modifiers) {
            crate::case::cluster_prompt::ClusterPromptAction::Cancel => {
                self.state.pending_ingest = None;
                self.engine
                    .record_cancellation(self.id, irmind_app::CancelledOperation::Ingest)?;
                self.state.messages.push(
                    "Cluster confirmation cancelled; unfinished sources were not ingested.".into(),
                );
            }
            crate::case::cluster_prompt::ClusterPromptAction::Confirm { context, all_files } => {
                if let Some(pending) = self.state.pending_ingest.as_mut() {
                    if self.state.folder_current.is_some() {
                        let mut members = std::collections::BTreeSet::from([prompt.source.clone()]);
                        if all_files {
                            self.state.folder_queue.retain(|file| {
                                if matches!(
                                    file.prompt,
                                    irmind_app::AppError::ParserClusterContextRequired { .. }
                                ) {
                                    members.insert(file.path.clone());
                                    false
                                } else {
                                    true
                                }
                            });
                        }
                        pending.folder_members = Some(members);
                        pending.folder_skips.clear();
                    }
                    if all_files {
                        pending.default_cluster_context = Some(context);
                    } else {
                        pending.cluster_contexts.insert(prompt.source, context);
                    }
                    self.start_pending_ingest();
                }
            }
            crate::case::cluster_prompt::ClusterPromptAction::Keep => {
                self.state.cluster_prompt = Some(prompt);
            }
        }
        Ok(())
    }

    fn handle_time_prompt_key(&mut self, code: KeyCode, modifiers: KeyModifiers) -> Result<()> {
        if matches!(code, KeyCode::PageUp | KeyCode::PageDown) {
            self.state.overlay_scroll = self
                .state
                .overlay_scroll
                .saturating_add_signed(if code == KeyCode::PageUp { -10 } else { 10 });
            return Ok(());
        }
        let Some(mut prompt) = self.state.time_prompt.take() else {
            return Ok(());
        };
        match prompt.update(code, modifiers) {
            crate::case::time_prompt::TimePromptAction::Cancel => {
                self.state.pending_ingest = None;
                self.engine
                    .record_cancellation(self.id, irmind_app::CancelledOperation::Ingest)?;
                self.state.messages.push(
                    "Temporal context cancelled; unfinished sources were not ingested.".into(),
                );
            }
            crate::case::time_prompt::TimePromptAction::Confirm { context, all_files } => {
                if let Some(pending) = self.state.pending_ingest.as_mut() {
                    if self.state.folder_current.is_some() {
                        let mut members = std::collections::BTreeSet::from([prompt.source.clone()]);
                        if all_files {
                            self.state.folder_queue.retain(|file| {
                                if matches!(
                                    file.prompt,
                                    irmind_app::AppError::ParserTimeContextRequired { .. }
                                ) {
                                    members.insert(file.path.clone());
                                    false
                                } else {
                                    true
                                }
                            });
                        }
                        pending.folder_members = Some(members);
                        pending.folder_skips.clear();
                    }
                    if all_files {
                        pending.default_time_context = Some(context);
                    } else {
                        pending.time_contexts.insert(prompt.source, context);
                    }
                    self.start_pending_ingest();
                }
            }
            crate::case::time_prompt::TimePromptAction::Keep => {
                self.state.time_prompt = Some(prompt);
            }
        }
        Ok(())
    }

    fn handle_parser_prompt_key(&mut self, code: KeyCode) -> Result<()> {
        let Some(mut prompt) = self.state.parser_prompt.take() else {
            return Ok(());
        };
        let page = if matches!(code, KeyCode::PageUp | KeyCode::PageDown) {
            self.parser_prompt_page()?
        } else {
            1
        };
        match prompt.update(code, page) {
            crate::case::state::ParserPromptAction::Cancel => {
                self.state.pending_ingest = None;
                self.engine
                    .record_cancellation(self.id, irmind_app::CancelledOperation::Ingest)?;
                self.state
                    .messages
                    .push("Parser selection cancelled and audited".into());
            }
            crate::case::state::ParserPromptAction::Select(parser) => {
                if let Some(pending) = self.state.pending_ingest.as_mut() {
                    if self.state.folder_current.is_some() {
                        pending.folder_members =
                            Some(std::collections::BTreeSet::from([prompt.source.clone()]));
                        pending.folder_skips.clear();
                    }
                    pending.analyst_choices.insert(prompt.source, parser);
                    self.start_pending_ingest();
                }
            }
            crate::case::state::ParserPromptAction::Keep => self.state.parser_prompt = Some(prompt),
        }
        Ok(())
    }

    pub(super) fn apply_action(&mut self, action: CaseAction) -> Result<bool> {
        match action {
            CaseAction::None => {
                self.state.menu_open = self.state.input.starts_with('/');
                self.state.menu_selected = 0;
                self.state.menu_query = None;
                Ok(false)
            }
            CaseAction::Exit => Ok(true),
            CaseAction::Submit(prompt) => {
                self.state.menu_open = false;
                self.submit(prompt)
            }
        }
    }

    fn handle_budget_key(&mut self, code: KeyCode, modifiers: KeyModifiers) -> bool {
        if self.state.budget.editor.is_some() && matches!(code, KeyCode::PageUp | KeyCode::PageDown)
        {
            self.state.overlay_scroll = self
                .state
                .overlay_scroll
                .saturating_add_signed(if code == KeyCode::PageUp { -5 } else { 5 });
            return true;
        }
        if let Some(mut editor) = self.state.budget.editor.take() {
            if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('u') {
                editor.clear();
                self.state.budget.editor = Some(editor);
                return true;
            }
            if modifiers.contains(KeyModifiers::CONTROL) {
                self.state.budget.editor = Some(editor);
                return true;
            }
            match editor.update(code) {
                crate::budgets::BudgetAction::Keep => self.state.budget.editor = Some(editor),
                crate::budgets::BudgetAction::Cancel => {}
                crate::budgets::BudgetAction::Save(limits) => {
                    match self.engine.change_case_budget(self.id, limits, true) {
                        Ok(changed) => {
                            self.state.messages.push(
                                if changed {
                                    "Case allocation signed; existing consumption is unchanged."
                                } else {
                                    "Case allocation unchanged."
                                }
                                .into(),
                            );
                            self.state.needs_refresh = changed;
                        }
                        Err(error) => {
                            editor.error = error.to_string();
                            self.state.budget.editor = Some(editor);
                        }
                    }
                }
            }
            return true;
        }
        false
    }

    pub(super) fn handle_overlay_key(&mut self, code: KeyCode) -> Result<Option<KeyCode>> {
        if let Some(mut query) = self.state.palette.take() {
            match code {
                KeyCode::Esc => return Ok(None),
                KeyCode::Backspace => {
                    query.pop();
                    self.state.palette = Some(query);
                    return Ok(None);
                }
                KeyCode::Char(ch) if query.len() < 80 => {
                    query.push(ch);
                    self.state.palette = Some(query);
                    return Ok(None);
                }
                KeyCode::Enter => {
                    self.state.input =
                        command_registry::matches_with_skills(&query, &self.state.skill_commands)
                            .first()
                            .map_or_else(String::new, |command| format!("/{}", command.name));
                    return Ok(Some(KeyCode::Enter));
                }
                _ => {
                    self.state.palette = Some(query);
                    return Ok(None);
                }
            }
        }
        if self.state.picker.is_some() {
            return self.handle_picker_key(code);
        }
        if let Some(pending) = self.state.confirmation.take() {
            match code {
                KeyCode::Esc => return Ok(None),
                KeyCode::Up | KeyCode::Down => {
                    self.state.confirmation_option = 1 - self.state.confirmation_option;
                    self.state.confirmation = Some(pending);
                    return Ok(None);
                }
                KeyCode::Char(ch) if !ch.is_control() => {
                    if self.state.input.len() < 4 {
                        self.state.input.push(ch);
                    }
                    self.state.confirmation = Some(pending);
                    return Ok(None);
                }
                KeyCode::Enter => {}
                _ => {
                    self.state.confirmation = Some(pending);
                    return Ok(None);
                }
            }
            if let Ok(choice) = self.state.input.parse::<usize>()
                && (1..=2).contains(&choice)
            {
                self.state.confirmation_option = choice - 1;
            }
            self.state.input.clear();
            if self.state.confirmation_option == 1 {
                self.state.input = match &pending {
                    Confirmation::Seal(_, _) => "/seal".into(),
                    Confirmation::RecoverSubagents(_) => "/subagents recover".into(),
                    Confirmation::Export(command, _)
                    | Confirmation::ObjectRead(command, _)
                    | Confirmation::HookAdmission { command, .. }
                    | Confirmation::HookRetirement { command, .. }
                    | Confirmation::SigmaImport { command, .. }
                    | Confirmation::SigmaPackageChange { command, .. }
                    | Confirmation::SigmaRunInstalled { command, .. }
                    | Confirmation::SigmaRemove { command, .. } => command.clone(),
                };
                self.state.confirmed_action = Some(pending);
                return Ok(Some(KeyCode::Enter));
            }
            return Ok(None);
        }
        Ok(Some(code))
    }

    fn handle_picker_key(&mut self, code: KeyCode) -> Result<Option<KeyCode>> {
        let Some(mut browser) = self.state.picker.take() else {
            return Ok(Some(code));
        };
        match code {
            KeyCode::Esc => return Ok(None),
            KeyCode::Up => browser.selected = browser.selected.saturating_sub(1),
            KeyCode::Down => {
                browser.selected =
                    (browser.selected + 1).min(browser.entries.len().saturating_sub(1));
            }
            KeyCode::Backspace => {
                if let Some(parent) = browser.current.parent() {
                    browser.current = parent.to_path_buf();
                    browser.refresh()?;
                }
            }
            KeyCode::Enter => {
                let selected = browser.selected_path();
                let metadata = std::fs::symlink_metadata(&selected)?;
                if metadata.file_type().is_symlink() {
                    self.state
                        .messages
                        .push("Symlink selection is not allowed".into());
                } else if metadata.is_dir() {
                    browser.current = selected;
                    browser.refresh()?;
                } else {
                    self.state.input = format!("/ingest {}", selected.to_string_lossy());
                    return Ok(Some(KeyCode::Enter));
                }
            }
            _ => {}
        }
        self.state.picker = Some(browser);
        Ok(None)
    }
}
