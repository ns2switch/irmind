use crossterm::event::{KeyCode, KeyModifiers};
use std::fmt::Write as _;
pub(crate) struct Command {
    pub(crate) name: &'static str,
    pub(crate) description: &'static str,
    pub(crate) shortcut: &'static str,
    pub(crate) slash: bool,
}

impl Command {
    pub(crate) fn category(&self) -> &'static str {
        match self.name {
            "skills" => "Skills",
            "case" | "subagents" | "budget" | "ingest" | "verify" | "seal" | "export"
            | "report" | "sigma" | "scope" | "home" | "rebuild" => "Case",
            "evidence" | "evidence-save" | "raw" | "graph" | "timeline" | "entity"
            | "neighbors" | "path" | "search" | "entity-timeline" | "siem-alert"
            | "verify-graph" | "objects" | "object-read" => "Evidence",
            "approve" | "deny" | "edit" => "Approvals",
            "findings" | "iocs" | "hypotheses" | "techniques" | "confirm" | "dismiss" | "add" => {
                "Findings"
            }
            _ => "System",
        }
    }

    pub(crate) fn syntax(&self) -> &'static str {
        match self.name {
            "approve" | "deny" | "edit" => " <id>",
            "parsers" => " [test <definition> <file>]",
            "skills" => " [install catalog:<name>[@tag] | update <name>]",
            "settings" => " [model|connectors|keystore|preferences|limits]",
            "subagents" => " [cancel <task>|recover]",
            "report" => " [preview [en|es] | save <md|pdf> [en|es]]",
            "sigma" => " inspect <directory>",
            "open" => " <case title or ID>",
            "case" => " delete [case title or ID]",
            "cases" => " [all|open|sealed|inconsistent|deleted]",
            "demo" => " [check|exit]",
            "evidence" => " [hash]",
            "raw" => " <hash> <index> [--aws-key=<alias>]",
            "ingest" => " [--parser <name>] [--year YYYY --utc-offset ±HH:MM] <path>",
            "objects" => " <source> <scheme> <container> <prefix> <from> <to>",
            "object-read" => " <number> [--copy-original]",
            "search" => " <words>",
            _ => "",
        }
    }
}

pub(super) fn category_rank(category: &str) -> usize {
    match category {
        "Case" => 0,
        "Evidence" => 1,
        "Approvals" => 2,
        "Findings" => 3,
        "Skills" => 4,
        _ => 5,
    }
}

mod skills;
mod specs;
pub(crate) use skills::{help_with_skills, matches_with_skills, skill_help};
use specs::COMMANDS;

pub(crate) fn reserved_names() -> std::collections::BTreeSet<String> {
    COMMANDS
        .iter()
        .map(|command| command.name.to_owned())
        .collect()
}

pub(crate) fn matches(query: &str) -> Vec<&'static Command> {
    let needle = query.trim_start_matches('/').to_ascii_lowercase();
    let mut found = COMMANDS
        .iter()
        .filter(|command| command.slash)
        .filter(|command| {
            let mut chars = needle.chars();
            let mut next = chars.next();
            for ch in command.name.chars() {
                if next == Some(ch) {
                    next = chars.next();
                }
            }
            next.is_none()
        })
        .collect::<Vec<_>>();
    found.sort_by_key(|command| (category_rank(command.category()), command.name));
    found
}

pub(crate) fn help() -> String {
    let mut output = String::from(
        "Enter confirm/send · Esc cancel/back · arrows select · Tab complete · PgUp/PgDn scroll · Ctrl+C confirm exit · Ctrl+K commands · Ctrl+O detail\nCommands:\n",
    );
    for command in COMMANDS
        .iter()
        .filter(|c| c.slash || !c.shortcut.is_empty())
    {
        let suffix = if command.slash && !command.shortcut.is_empty() {
            format!(" ({})", command.shortcut)
        } else {
            String::new()
        };
        let _ = writeln!(
            output,
            "{:<22} {}{}",
            if command.slash {
                format!("/{}", command.name)
            } else {
                command.shortcut.to_owned()
            },
            command.description,
            suffix,
        );
    }
    output
}

pub(crate) fn help_for(name: &str) -> String {
    let name = name.trim().trim_start_matches('/');
    let Some(command) = COMMANDS
        .iter()
        .find(|command| command.slash && command.name == name)
    else {
        return format!("Unknown command /{name}. Use /help to list commands.");
    };
    let example = match name {
        "demo" => "/demo",
        "ingest" => "/ingest examples/cloudtrail-alert.json",
        "search" => "/search 203.0.113.77",
        "neighbors" => "/neighbors ip 203.0.113.77",
        "settings" => "/settings model",
        "subagents" => "/subagents",
        "help" => "/help search",
        _ => "",
    };
    let example = if example.is_empty() {
        format!("/{name}{}", command.syntax())
    } else {
        example.into()
    };
    let related = COMMANDS
        .iter()
        .filter(|other| other.slash && other.name != name && other.category() == command.category())
        .take(3)
        .map(|other| format!("/{}", other.name))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "/{}{}\n{}\nExample: {example}\nRelated: {related}",
        command.name,
        command.syntax(),
        command.description,
    )
}

pub(super) fn shortcut_name(code: KeyCode, modifiers: KeyModifiers) -> Option<&'static str> {
    if modifiers.contains(KeyModifiers::ALT) {
        return None;
    }
    let label = if modifiers.contains(KeyModifiers::CONTROL) {
        match code {
            KeyCode::Char('k') => "Ctrl+K",
            KeyCode::Char('o') => "Ctrl+O",
            KeyCode::Char('c') => "Ctrl+C",
            _ => return None,
        }
    } else {
        match code {
            KeyCode::Esc => "Esc",
            KeyCode::PageUp => "PgUp",
            KeyCode::PageDown => "PgDn",
            _ => return None,
        }
    };
    COMMANDS
        .iter()
        .find(|command| command.shortcut == label)
        .map(|command| command.name)
}

pub(crate) fn argument_candidates(
    input: &str,
    approvals: &[String],
    findings: &[String],
    hashes: &[String],
    modules: &[String],
) -> Vec<String> {
    let Some((command, prefix)) = input.split_once(' ') else {
        return Vec::new();
    };
    if command == "/ingest" {
        if let Some(rest) = prefix.strip_prefix("--parser") {
            let rest = rest.trim_start();
            if let Some((name, path)) = rest.split_once(' ') {
                return super::picker::safe_completions(path)
                    .into_iter()
                    .map(|candidate| format!("--parser {name} {candidate}"))
                    .collect();
            }
            return modules
                .iter()
                .filter(|name| name.starts_with("parser-") && name.starts_with(rest))
                .take(20)
                .map(|name| format!("--parser {name}"))
                .collect();
        }
        let mut candidates = super::picker::safe_completions(prefix);
        if "--parser".starts_with(prefix) {
            candidates.insert(0, "--parser".into());
        }
        return candidates;
    }
    if matches!(command, "/verify" | "/verify-graph") {
        return super::picker::safe_completions(prefix);
    }
    let values: Vec<String> = match command {
        "/demo" => ["check", "exit"]
            .iter()
            .map(|value| (*value).into())
            .collect(),
        "/approve" | "/deny" | "/edit" => approvals.to_vec(),
        "/confirm" | "/dismiss" => findings.to_vec(),
        "/evidence" | "/evidence-save" | "/raw" => hashes.to_vec(),
        "/add" => ["ioc", "hypothesis", "technique"]
            .iter()
            .map(|value| (*value).into())
            .collect(),
        "/skills" => ["install catalog:", "update "]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        "/settings" => ["model", "connectors", "keystore", "preferences"]
            .iter()
            .map(|value| (*value).into())
            .collect(),
        _ => Vec::new(),
    };
    values
        .into_iter()
        .filter(|value| value.starts_with(prefix))
        .take(20)
        .collect()
}

pub(crate) fn cycle(len: usize, selected: usize, started: bool, forward: bool) -> usize {
    if len == 0 {
        return 0;
    }
    if !started {
        return if forward { 0 } else { len - 1 };
    }
    if forward {
        (selected + 1) % len
    } else {
        (selected + len - 1) % len
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slash_menu_filters_prefix_and_fuzzy_and_cycles_both_ways() {
        assert_eq!(matches("/ver")[0].name, "verify");
        assert!(
            matches("/sear")
                .iter()
                .any(|command| command.name == "search")
        );
        assert_eq!(matches("/gra")[0].name, "graph");
        assert!(
            matches("/aprv")
                .iter()
                .any(|command| command.name == "approve")
        );
        assert_eq!(cycle(3, 0, false, true), 0);
        assert_eq!(cycle(3, 0, true, true), 1);
        assert_eq!(cycle(3, 0, true, false), 2);
        assert_eq!(shortcut_name(KeyCode::Char('a'), KeyModifiers::NONE), None);
        assert_eq!(shortcut_name(KeyCode::Char('a'), KeyModifiers::ALT), None);
        assert_eq!(
            shortcut_name(KeyCode::Char('b'), KeyModifiers::CONTROL),
            None
        );
        assert_eq!(matches("/side")[0].name, "sidebar");
        assert!(help().contains("Ctrl+K"));
        assert_eq!(matches("/expand")[0].shortcut, "Ctrl+O");
        let all = matches("/");
        assert!(all.windows(2).all(|pair| {
            (category_rank(pair[0].category()), pair[0].name)
                <= (category_rank(pair[1].category()), pair[1].name)
        }));
    }

    #[test]
    fn completes_known_ids_and_safe_repository_path() {
        let approvals = vec!["approval-123".into()];
        let findings = vec!["finding-42".into()];
        let hashes = vec!["ab".repeat(32)];
        let modules = vec!["llm-openai-compatible".into()];
        assert_eq!(
            argument_candidates("/approve app", &approvals, &findings, &hashes, &modules),
            approvals
        );
        assert_eq!(
            argument_candidates("/confirm fin", &approvals, &findings, &hashes, &modules),
            findings
        );
        assert_eq!(
            argument_candidates("/evidence ab", &approvals, &findings, &hashes, &modules),
            hashes
        );
        assert_eq!(
            argument_candidates("/settings mo", &approvals, &findings, &hashes, &modules),
            vec!["model"]
        );
        assert!(
            argument_candidates("/ingest ../../examples/cloud", &[], &[], &[], &[])
                .iter()
                .any(|path| path.ends_with("cloudtrail-alert.json"))
        );
        let parser_modules = vec!["parser-json".into(), "llm-openai-compatible".into()];
        assert_eq!(
            argument_candidates("/ingest --parser par", &[], &[], &[], &parser_modules),
            vec!["--parser parser-json"]
        );
        assert!(
            argument_candidates(
                "/ingest --parser parser-json ../../examples/cloud",
                &[],
                &[],
                &[],
                &parser_modules
            )
            .iter()
            .any(|path| path.ends_with("cloudtrail-alert.json"))
        );
    }

    #[test]
    fn command_help_includes_example_and_related_actions() {
        let guide = help_for("demo");
        assert!(guide.contains("Example: /demo"));
        assert!(guide.contains("Related:"));
        assert!(help_for("unknown").contains("Unknown command"));
        assert_eq!(
            argument_candidates("/demo ch", &[], &[], &[], &[]),
            vec!["check"]
        );
    }
}
