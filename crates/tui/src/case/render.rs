mod cards;
mod menu;
mod panels;
mod status;
use super::conversation::{Card, CardKind};
use super::runtime::CaseRuntime;
use super::{CaseFrame, Result, case_budget_usage, draw_case, escape_display};
use cards::audit_card;
use irmind_app::AuditEventKind;
use menu::menu_text;
#[cfg(test)]
pub(super) use panels::parser_prompt_text;
pub(crate) use panels::{approval_panel, entity_panel};
use panels::{overlay_text, panel_text};

impl CaseRuntime<'_, '_, '_> {
    fn demo_guide_text(&self) -> Result<Option<String>> {
        self.state
            .demo_guide
            .as_ref()
            .and_then(|guide| {
                guide.panel(
                    self.state
                        .approvals
                        .first()
                        .map(|approval| approval.id.as_str()),
                    self.state
                        .findings
                        .iter()
                        .find(|finding| !finding.confirmed && !finding.dismissed)
                        .map(|finding| finding.id.as_str()),
                )
            })
            .map(|text| self.engine.guard.screen(&text).map(|safe| safe.text))
            .transpose()
            .map_err(Into::into)
    }
    fn refresh_usage(&mut self) -> Result<()> {
        let last_seq = self.state.entries.last().map_or(0, |entry| entry.seq);
        if last_seq == self.state.usage_cache_seq {
            return Ok(());
        }
        let usage = case_budget_usage(&self.state.entries)?;
        self.state.budget.usage_known = usage.provider_usage_available;
        self.state.usage_cache_tokens = usage.model_tokens;
        self.state.budget.cost = usage.cost_microusd.map_or_else(String::new, |micro| {
            format!(
                "cost ${}.{:04}",
                micro / 1_000_000,
                (micro % 1_000_000) / 100
            )
        });
        self.refresh_budget_warning();
        self.refresh_status_data()?;
        self.state.usage_cache_seq = last_seq;
        self.state.turn_detection_count = self
            .state
            .entries
            .iter()
            .rev()
            .take_while(|entry| entry.kind != AuditEventKind::Prompt)
            .filter(|entry| entry.kind == AuditEventKind::InjectionDetected)
            .count();
        Ok(())
    }

    fn refresh_budget_warning(&mut self) {
        let status = irmind_app::budget_status(&self.state.entries, &self.engine.policy);
        if let Ok(budget) = status {
            let warned = budget.warning() || budget.allocated.is_none();
            if budget.allocated.is_none() && !self.state.budget.warning_issued {
                self.state.messages.push("Approve this case's allocation with /budget before model/tool work. Existing consumption is retained.".into());
            } else if warned && !self.state.budget.warning_issued {
                self.state.messages.push(format!("Budget warning: at least 80% of a case allocation is used. Recorded tokens {}/{}, calls {}/{}, reserved cloud bytes {}/{}. Use /budget to review; the organization ceiling applies.", budget.usage.model_tokens, budget.effective.map_or(0, |limits| limits.model_tokens), budget.usage.tool_calls, budget.effective.map_or(0, |limits| limits.tool_calls), budget.usage.cloud_bytes, budget.effective.map_or(0, |limits| limits.cloud_bytes)));
            }
            self.state.budget.warning_issued = warned;
            self.state.budget.warning = if budget.allocated.is_none() {
                "BUDGET SETUP · /budget".into()
            } else if warned {
                "BUDGET ≥80% · /budget".into()
            } else {
                String::new()
            };
        } else {
            self.state.budget.warning = "budget unavailable · /budget".into();
        }
    }

    fn status_text(&self) -> Result<String> {
        let mut status = self.active.as_ref().map_or_else(
            || "idle".into(),
            |(_, _, label)| {
                let elapsed = self
                    .state
                    .running_since
                    .map_or(0, |since| since.elapsed().as_secs());
                let frame = self
                    .state
                    .running_since
                    .map_or(0, |since| (since.elapsed().as_millis() / 150) as usize % 4);
                let spinner = ["◐", "◓", "◑", "◒"][frame];
                let verb = match *label {
                    "IRMind" => "Thinking",
                    "SIEM alert" => "Consulting SIEM",
                    "Ingest" => "Ingesting evidence",
                    "Verify" => "Verifying custody",
                    other => other,
                };
                let transferred = if *label == "Cloud object" {
                    match self.engine.object_transfer_progress(self.id) {
                        Ok(Some((seen, total))) => format!(" · {seen}/{total} bytes"),
                        Ok(None) => String::new(),
                        Err(_) => " · progress unavailable".into(),
                    }
                } else {
                    String::new()
                };
                let round = self
                    .state
                    .model_round
                    .map_or_else(String::new, |(number, limit)| {
                        format!(" · round {number}/{limit}")
                    });
                format!("{spinner} {verb}… {elapsed}s{round}{transferred} · esc to interrupt")
            },
        );
        if !self.state.budget.warning.is_empty() {
            status.push_str(" · ");
            status.push_str(&self.state.budget.warning);
        }
        if self.overrides_active {
            status = format!("OVR {status}");
        }
        if let Some(progress) = &self.state.progress_status {
            status.push_str(" · ");
            status.push_str(progress);
        }
        if self.engine.case_scope_exceeds_policy(&self.state.case)? {
            status = format!("SCOPE LIMITED {status}");
        }
        if !self.state.instance_sources.is_empty() {
            status = format!("FULL INSTANCE SCOPE · {status}");
        }
        Ok(self.engine.guard.screen(&status)?.text)
    }

    fn sync_conversation(&mut self) -> Result<()> {
        let start = self
            .state
            .entries
            .partition_point(|entry| entry.seq <= self.state.audit_cursor);
        for entry in &self.state.entries[start..] {
            if matches!(
                entry.kind,
                AuditEventKind::Prompt
                    | AuditEventKind::FinalAnswer
                    | AuditEventKind::Proposal
                    | AuditEventKind::ToolDispatch
                    | AuditEventKind::ToolResult
            ) && self
                .state
                .live_reply_cutoff_seq
                .is_some_and(|seq| entry.seq > seq)
            {
                continue;
            }
            if let Some(card) = audit_card(entry, &self.state, self.engine)? {
                let approval_id = matches!(
                    entry.kind,
                    AuditEventKind::NeedsApproval
                        | AuditEventKind::ApprovalGranted
                        | AuditEventKind::ApprovalDenied
                )
                .then(|| serde_json::from_str::<serde_json::Value>(&entry.payload).ok())
                .flatten()
                .and_then(|value| value.get("id")?.as_str().map(str::to_owned));
                if let Some(id) = approval_id {
                    self.state.conversation.show_tool_approval(&id, card);
                } else {
                    self.state.conversation.push(card);
                }
            }
        }
        self.state.audit_cursor = self.state.entries.last().map_or(0, |entry| entry.seq);
        if self.active.is_none() {
            self.state.live_reply_cutoff_seq = None;
        }
        if let Some(reply) = self.state.pending_final_reply.take() {
            self.state
                .conversation
                .push(Card::new(CardKind::Model, "IRMind", reply, true));
        }
        for message in std::mem::take(&mut self.state.messages) {
            let visible = self.engine.guard.screen(&message)?.text;
            self.state
                .conversation
                .push(Card::new(CardKind::Notice, "Activity", visible, false));
        }
        for (title, result) in std::mem::take(&mut self.state.result_cards) {
            let visible = self
                .engine
                .screen_and_audit(self.id, &result, title, None)?
                .text;
            self.state.conversation.push(
                Card::new(CardKind::ToolResult, title, &visible, false)
                    .with_summary(result_summary(&visible)),
            );
        }
        Ok(())
    }

    fn resize_conversation(&mut self, shown_input: &str, guide_visible: bool) -> Result<()> {
        let size = self.terminal.size()?;
        let chat_area = super::view::conversation_area(
            size.into(),
            shown_input,
            self.state.sidebar_visible,
            guide_visible,
        );
        self.state.conversation.set_viewport(
            usize::from(
                chat_area
                    .width
                    .saturating_sub(if guide_visible { 2 } else { 0 }),
            ),
            usize::from(
                chat_area
                    .height
                    .saturating_sub(if guide_visible { 2 } else { 0 }),
            ),
        );
        Ok(())
    }

    pub(super) fn parser_prompt_body(
        &self,
        input: &str,
        guide: bool,
    ) -> Result<ratatui::layout::Rect> {
        Ok(super::view::overlay_body(
            self.terminal.size()?.into(),
            input,
            guide,
            !self.state.instance_sources.is_empty(),
        ))
    }

    pub(super) fn parser_prompt_page(&self) -> Result<usize> {
        let input = self.engine.guard.screen(&self.state.input)?.text;
        let body = self.parser_prompt_body(&input, self.demo_guide_text()?.is_some())?;
        let height = body.height.saturating_sub(
            u16::from(self.state.folder_current.is_some())
                + u16::from(self.state.pending_ingest.is_some()),
        );
        Ok(super::state::ParserPrompt::page_size(height))
    }

    fn active_overlay(&self, input: &str, guide: bool) -> Result<Option<String>> {
        let overlay = if self.state.confirm_exit == crate::ExitConfirmation::Pending {
            Some("Exit IRMind? Enter confirms; Esc cancels.".into())
        } else {
            self.subagents.overlay().or(overlay_text(
                &self.state,
                self.engine,
                if self.state.parser_prompt.is_some() {
                    self.parser_prompt_body(input, guide)?
                } else {
                    ratatui::layout::Rect::ZERO
                },
            )?)
        };
        overlay
            .map(|text| self.engine.guard.screen(&text).map(|safe| safe.text))
            .transpose()
            .map_err(Into::into)
    }

    pub(super) fn render(&mut self) -> Result<()> {
        self.sync_conversation()?;
        self.refresh_usage()?;
        let panel = if self.state.sidebar_visible {
            panel_text(&self.state)
        } else {
            String::new()
        };
        let title = self.engine.guard.screen(&self.state.case.title)?.text;
        let shown_input = self.engine.guard.screen(&self.state.input)?.text;
        let shown_panel = if self.state.tab == 4 {
            escape_display(&panel)
        } else {
            self.engine.guard.screen(&panel)?.text
        };
        let guide = self.demo_guide_text()?;
        let overlay = self.active_overlay(&shown_input, guide.is_some())?;
        let menu = menu_text(&self.state, self.modules)
            .map(|content| {
                self.engine
                    .guard
                    .screen(&content)
                    .map(|visible| visible.text)
            })
            .transpose()?;
        self.resize_conversation(&shown_input, guide.is_some())?;
        self.state
            .conversation
            .set_approval_option(self.state.approval_option);
        let visible_lines = self.state.conversation.visible_lines();
        let status = self.status_text()?;
        let model_name = self
            .engine
            .guard
            .screen(
                &self
                    .model
                    .map_or_else(|| "no model".into(), irmind_app::LlmPort::descriptor),
            )?
            .text;
        let mut view = CaseFrame {
            title: &title,
            guide: guide.as_deref(),
            guide_scroll: self
                .state
                .demo_guide
                .as_ref()
                .map_or(0, super::demo_guide::DemoGuide::scroll),
            messages: "",
            visible_lines: Some(&visible_lines),
            input: &shown_input,
            input_focused: self.state.focus == super::state::Focus::Composer,
            panel: &shown_panel,
            overlay: overlay.as_deref(),
            menu: menu.as_deref(),
            tab: self.state.tab,
            sidebar_visible: self.state.sidebar_visible,
            sidebar_scroll: u16::try_from(self.state.sidebar_scroll).unwrap_or(u16::MAX),
            overlay_scroll: u16::try_from(self.state.overlay_scroll).unwrap_or(u16::MAX),
            new_content: self.state.conversation.has_new_content(),
            model: &model_name,
            tokens: self
                .state
                .budget
                .usage_known
                .then_some(self.state.usage_cache_tokens),
            cost: &self.state.budget.cost,
            pending: self.state.approvals.len(),
            detections: self.state.turn_detection_count,
            status: &status,
            footer: None,
        };
        let footer = self.footer_data(&view);
        view.footer = Some(crate::status_bar::FooterView {
            template: &self.status_bar,
            data: &footer,
        });
        draw_case(self.terminal, &view)?;
        Ok(())
    }
}

fn result_summary(text: &str) -> String {
    let count = serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|value| match value {
            serde_json::Value::Array(items) => Some(items.len()),
            serde_json::Value::Object(fields) => ["results", "events", "items"]
                .iter()
                .find_map(|key| fields.get(*key)?.as_array().map(Vec::len)),
            _ => None,
        });
    count.map_or_else(
        || "approved · result available".into(),
        |count| {
            format!(
                "approved · {count} result{}",
                if count == 1 { "" } else { "s" }
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::result_summary;

    #[test]
    fn result_summary_counts_records_without_showing_json() {
        assert_eq!(
            result_summary(r#"{"results":[{"id":1},{"id":2},{"id":3}]}"#),
            "approved · 3 results"
        );
        assert_eq!(
            result_summary("private raw text"),
            "approved · result available"
        );
    }
}
