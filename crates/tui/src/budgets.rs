//! Shared analyst-only numeric form; no slash command is evaluated here.
use crossterm::event::KeyCode;
use irmind_app::{CaseBudgetLimits, CaseBudgetStatus, CaseBudgetUsage};

#[derive(Default)]
pub(crate) struct BudgetView {
    pub(crate) editor: Option<BudgetEditor>,
    pub(crate) warning: String,
    pub(crate) cost: String,
    pub(crate) usage_known: bool,
    pub(crate) warning_issued: bool,
}

pub(crate) enum BudgetAction {
    Keep,
    Cancel,
    Save(CaseBudgetLimits),
}
pub(crate) struct BudgetEditor {
    fields: [String; 3],
    selected: usize,
    replace: bool,
    review: bool,
    option: usize,
    typed_option: Option<usize>,
    ceiling: CaseBudgetLimits,
    usage: Option<CaseBudgetUsage>,
    initializing: bool,
    observed_question_usage: Option<(u64, u64)>,
    pub(crate) error: String,
}
impl BudgetEditor {
    pub(crate) fn new(
        limits: CaseBudgetLimits,
        ceiling: CaseBudgetLimits,
        usage: Option<CaseBudgetUsage>,
    ) -> Self {
        Self {
            fields: [
                limits.model_tokens.to_string(),
                limits.tool_calls.to_string(),
                limits.cloud_bytes.to_string(),
            ],
            selected: 0,
            replace: true,
            review: false,
            option: 0,
            typed_option: None,
            ceiling,
            usage,
            initializing: false,
            observed_question_usage: None,
            error: String::new(),
        }
    }
    pub(crate) fn for_case(status: CaseBudgetStatus) -> Self {
        let limits = status
            .allocated
            .unwrap_or_else(|| CaseBudgetLimits::default().intersection(status.organization));
        let mut editor = Self::new(limits, status.organization, Some(status.usage));
        editor.initializing = status.allocated.is_none();
        editor
    }
    pub(crate) fn set_observed_question_usage(&mut self, usage: Option<(u64, u64)>) {
        self.observed_question_usage = usage;
    }

    pub(crate) fn clear(&mut self) {
        if !self.review {
            self.fields[self.selected].clear();
            self.replace = false;
        }
    }
    pub(crate) fn paste(&mut self, value: &str) {
        for ch in value.chars().filter(|ch| !ch.is_control()).take(32) {
            let _ = self.update(KeyCode::Char(ch));
        }
    }
    fn validate(&self) -> Result<CaseBudgetLimits, String> {
        let [tokens, calls, bytes] = &self.fields;
        let number = |s: &str| {
            s.parse::<u64>()
                .map_err(|_| "Enter a positive whole number in every field.".to_owned())
        };
        let limits = CaseBudgetLimits {
            model_tokens: number(tokens)?,
            tool_calls: number(calls)?,
            cloud_bytes: number(bytes)?,
        };
        limits.validate().map_err(|e| e.to_string())?;
        if !limits.within(self.ceiling) {
            return Err("An allocation cannot exceed the organization ceiling shown below.".into());
        }
        if self.usage.is_some_and(|used| !used.fits(limits)) {
            return Err("An allocation cannot be reduced below recorded consumption.".into());
        }
        Ok(limits)
    }
    pub(crate) fn update(&mut self, key: KeyCode) -> BudgetAction {
        if self.review {
            return self.review_key(key);
        }
        match key {
            KeyCode::Esc => return BudgetAction::Cancel,
            KeyCode::Tab | KeyCode::Down => {
                self.selected = (self.selected + 1) % 3;
                self.replace = true;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.selected = (self.selected + 2) % 3;
                self.replace = true;
            }
            KeyCode::Backspace => {
                self.fields[self.selected].pop();
                self.replace = false;
            }
            KeyCode::Char(ch) if !ch.is_control() => {
                if self.replace {
                    self.fields[self.selected].clear();
                    self.replace = false;
                }
                if self.fields[self.selected].len() + ch.len_utf8() <= 32 {
                    self.fields[self.selected].push(ch);
                }
            }
            KeyCode::Enter => match self.validate() {
                Ok(_) => {
                    self.review = true;
                    self.option = 0;
                    self.error.clear();
                }
                Err(error) => self.error = error,
            },
            _ => {}
        }
        BudgetAction::Keep
    }
    fn review_key(&mut self, key: KeyCode) -> BudgetAction {
        match key {
            KeyCode::Esc => {
                self.review = false;
                self.typed_option = None;
            }
            KeyCode::Up | KeyCode::BackTab => {
                self.option = 0;
                self.typed_option = None;
            }
            KeyCode::Down | KeyCode::Tab => {
                self.option = 1;
                self.typed_option = None;
            }
            KeyCode::Char('1') => self.typed_option = Some(0),
            KeyCode::Char('2') => self.typed_option = Some(1),
            KeyCode::Enter if self.typed_option.unwrap_or(self.option) == 0 => {
                return BudgetAction::Cancel;
            }
            KeyCode::Enter => match self.validate() {
                Ok(limits) => return BudgetAction::Save(limits),
                Err(error) => {
                    self.error = error;
                    self.review = false;
                }
            },
            _ => {}
        }
        BudgetAction::Keep
    }
    pub(crate) fn text(&self) -> String {
        let title = if self.initializing {
            "No signed case allocation · review and confirm"
        } else if self.usage.is_some() {
            "Case allocation · changes are signed"
        } else {
            "Effective defaults for new cases · signed configuration"
        };
        let mut lines = vec![title.to_owned()];
        if let Some(used) = self.usage {
            append_usage(&mut lines, used);
        }
        for (i, (label, cap)) in [
            ("Model tokens", self.ceiling.model_tokens),
            ("Tool calls", self.ceiling.tool_calls),
            ("Cloud bytes", self.ceiling.cloud_bytes),
        ]
        .iter()
        .enumerate()
        {
            lines.push(format!(
                "{} {label} · organization ceiling {cap}",
                if i == self.selected { ">" } else { " " }
            ));
            lines.push(format!("┌──────────────────────────────────┐\n│ {:<32} │\n└──────────────────────────────────┘", self.fields[i]));
        }
        if let Ok(selected) = self.fields[0].parse::<u64>() {
            if selected > CaseBudgetLimits::default().model_tokens {
                lines.push("A larger allocation can increase provider charges.".into());
            }
            if let Some((typical, long)) = self.observed_question_usage {
                let left =
                    selected.saturating_sub(self.usage.map_or(0, |usage| usage.model_tokens));
                lines.push(format!(
                    "Approx. {} long to {} typical questions remaining, based on this case's recorded usage.",
                    left / long, left / typical,
                ));
            }
        }
        if self.review {
            lines.push("Confirm the allocation with your Analyst signature?".into());
            let selected = self.typed_option.unwrap_or(self.option);
            lines.push(format!(
                "{} 1. Cancel   {} 2. Confirm and sign",
                if selected == 0 { ">" } else { " " },
                if selected == 1 { ">" } else { " " }
            ));
        } else {
            lines.push("Tab / Shift+Tab choose field · Enter review · Esc back".into());
        }
        if !self.error.is_empty() {
            lines.push(self.error.clone());
        }
        crate::case::escape_display(&lines.join("\n"))
    }
}

fn append_usage(lines: &mut Vec<String>, used: CaseBudgetUsage) {
    let has_unconfirmed = used.unconfirmed_model_requests != 0;
    let tokens = if has_unconfirmed {
        format!("{} (includes unconfirmed reservations)", used.model_tokens)
    } else if used.provider_usage_available {
        used.model_tokens.to_string()
    } else {
        format!("unavailable; reported at least {}", used.model_tokens)
    };
    lines.push(format!("Consumed: tokens {tokens}"));
    let coverage = if used.cache_reporting_complete {
        ""
    } else {
        " (reported · partial)"
    };
    if let Some(cache) = used.reported_cache {
        lines.push(format!(
            "Input ordinary {} · cache read {} · write {}{coverage}",
            used.ordinary_input_tokens,
            cache.read_input_tokens(),
            cache.write_input_tokens()
        ));
    } else {
        lines.push("Input breakdown: unavailable".into());
    }
    let output_label = if has_unconfirmed {
        "Charged"
    } else {
        "Reported"
    };
    lines.push(format!(
        "{output_label} output {} · inclusive input {}{}",
        used.output_tokens,
        used.input_tokens,
        if used.provider_usage_available {
            ""
        } else {
            " (partial)"
        }
    ));
    lines.push(format!(
        "Calls {} · reserved cloud bytes {}",
        used.tool_calls, used.cloud_bytes
    ));
    if let Some(cost) = used.cost_microusd {
        let cost_label = if has_unconfirmed {
            "Confirmed usage cost estimate"
        } else {
            "Estimated cost"
        };
        lines.push(format!(
            "{cost_label}: ${}.{:06} USD",
            cost / 1_000_000,
            cost % 1_000_000
        ));
    }
    if has_unconfirmed {
        let amount = used.unconfirmed_cost_upper_microusd.map_or_else(
            || "unavailable".into(),
            |cost| format!("${}.{:06} USD", cost / 1_000_000, cost % 1_000_000),
        );
        lines.push(format!(
            "Unconfirmed: {} requests · {} tokens · cost upper bound {amount}",
            used.unconfirmed_model_requests, used.unconfirmed_model_tokens
        ));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend, widgets::Paragraph};
    fn editor() -> BudgetEditor {
        let limits = CaseBudgetLimits::default();
        BudgetEditor::new(limits, limits, None)
    }
    #[test]
    fn unconfirmed_cost_is_shown_separately_from_confirmed_cost() {
        let mut lines = Vec::new();
        append_usage(
            &mut lines,
            CaseBudgetUsage {
                model_tokens: 40_070,
                unconfirmed_model_requests: 2,
                unconfirmed_model_tokens: 40_000,
                cost_microusd: Some(84),
                unconfirmed_cost_upper_microusd: Some(480),
                ..CaseBudgetUsage::default()
            },
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("Confirmed usage cost estimate: $0.000084"))
        );
        assert!(lines.iter().any(|line| {
            line.contains("Unconfirmed: 2 requests · 40000 tokens · cost upper bound $0.000480")
        }));
    }

    #[test]
    fn cache_breakdown_is_visible_and_partial_reporting_is_explicit() {
        let usage = CaseBudgetUsage {
            input_tokens: 1000,
            output_tokens: 50,
            ordinary_input_tokens: 100,
            model_tokens: 1050,
            provider_usage_available: true,
            reported_cache: Some(
                irmind_app::CacheUsage::new(800, 100, irmind_app::CacheWriteLifetime::FiveMinutes)
                    .unwrap(),
            ),
            cache_reporting_complete: true,
            ..Default::default()
        };
        let mut form = editor();
        form.usage = Some(usage);
        assert!(
            form.text()
                .contains("Input ordinary 100 · cache read 800 · write 100")
        );
        assert!(
            form.text()
                .contains("Reported output 50 · inclusive input 1000")
        );
        form.usage = Some(CaseBudgetUsage {
            cache_reporting_complete: false,
            ..usage
        });
        assert!(form.text().contains("reported · partial"));
        insta::assert_snapshot!("case_budget_cache", form.text());
    }
    #[test]
    fn an_increase_requires_review_and_explicit_number_then_enter() {
        let mut form = editor();
        form.clear();
        form.paste("1000");
        assert!(matches!(form.update(KeyCode::Enter), BudgetAction::Keep));
        assert!(matches!(
            form.update(KeyCode::Char('2')),
            BudgetAction::Keep
        ));
        assert!(
            matches!(form.update(KeyCode::Enter), BudgetAction::Save(limits) if limits.model_tokens == 1000)
        );
    }
    #[test]
    fn pasted_slashes_and_newlines_are_field_data_and_invalid_limits_stay_visible() {
        let mut form = editor();
        form.paste("https://example.invalid/\n/budget");
        assert!(matches!(form.update(KeyCode::Enter), BudgetAction::Keep));
        assert!(!form.error.is_empty());
        assert!(form.text().contains("https://example.invalid//budget"));
        form.clear();
        form.paste("2000001");
        form.update(KeyCode::Enter);
        assert!(form.error.contains("ceiling"));
        assert!(matches!(form.update(KeyCode::Esc), BudgetAction::Cancel));
    }
    #[test]
    fn budget_form_at_80_columns() {
        let status = CaseBudgetStatus {
            allocated: Some(CaseBudgetLimits::default()),
            organization: CaseBudgetLimits::default(),
            effective: Some(CaseBudgetLimits::default()),
            usage: CaseBudgetUsage {
                model_tokens: 1_600_000,
                input_tokens: 1_400_000,
                output_tokens: 200_000,
                tool_calls: 800,
                cloud_bytes: 0,
                cost_microusd: None,
                provider_usage_available: true,
                ..Default::default()
            },
        };
        assert!(status.warning());
        let form = BudgetEditor::for_case(status);
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        terminal
            .draw(|frame| frame.render_widget(Paragraph::new(form.text()), frame.area()))
            .unwrap();
        let rendered = (0..24)
            .map(|y| {
                (0..80)
                    .map(|x| terminal.backend().buffer()[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        insta::assert_snapshot!("case_budget", rendered);
    }
}
