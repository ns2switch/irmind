use super::{CitationSupport, SECURITY_PROVIDER};
use crate::EvtxFields;

pub(super) struct TaskRegistrationClaim<'a> {
    name: &'a str,
    command: &'a str,
    arguments: &'a str,
}

impl<'a> TaskRegistrationClaim<'a> {
    pub(super) fn parse(text: &'a str) -> Option<Self> {
        let text = text.strip_prefix("Task ")?.strip_suffix('.')?;
        let (name, action) = text.split_once(" was registered with ")?;
        let (command, arguments) = action.split_once(' ')?;
        if [name, command, arguments].iter().any(|value| {
            value.is_empty() || value.trim() != *value || value.chars().any(char::is_control)
        }) {
            return None;
        }
        Some(Self {
            name,
            command,
            arguments,
        })
    }

    pub(super) fn check(&self, evidence: &EvtxFields) -> CitationSupport {
        if evidence.channel() != Some("Security")
            || evidence.provider() != Some(SECURITY_PROVIDER)
            || evidence.event_id() != Some(4698)
        {
            return CitationSupport::Unsupported;
        }
        let Some((name, content)) = evidence
            .data_string("TaskName")
            .zip(evidence.data_string("TaskContent"))
        else {
            return CitationSupport::NotCheckable;
        };
        match commands(content) {
            Some(registered)
                if name.eq_ignore_ascii_case(self.name)
                    && registered.iter().any(|(command, arguments)| {
                        command.eq_ignore_ascii_case(self.command) && *arguments == self.arguments
                    }) =>
            {
                CitationSupport::Supported
            }
            Some(_) => CitationSupport::Unsupported,
            None => CitationSupport::NotCheckable,
        }
    }
}

const TASK_NAMESPACE: &str = "http://schemas.microsoft.com/windows/2004/02/mit/task";
const EXEC_PATH: &[&str] = &["Task", "Actions", "Exec"];

// Read a small, unambiguous subset of Task Scheduler XML as inert text.
// A structure outside this subset returns no verdict, with no entity expansion.
fn commands(xml: &str) -> Option<Vec<(&str, &str)>> {
    if xml.len() > 8 * 1024 || xml.contains('&') || xml.contains('\x1b') {
        return None;
    }
    let mut remaining = xml.trim_start_matches('\u{feff}').trim();
    if remaining.starts_with("<?xml ") {
        let (declaration, tail) = remaining.split_once("?>")?;
        if declaration[1..].contains(['<', '>']) {
            return None;
        }
        remaining = tail;
    }
    let mut stack = Vec::new();
    let mut completed = Vec::new();
    let mut root_seen = false;
    let mut exec = (None, None);
    for _ in 0..256 {
        let Some((text, tag)) = remaining.split_once('<') else {
            return (root_seen && stack.is_empty() && remaining.trim().is_empty())
                .then_some(completed);
        };
        let (tag, tail) = tag.split_once('>')?;
        remaining = tail;
        if let Some(close) = tag.strip_prefix('/') {
            let name = stack.pop()?;
            if name != close.trim_end() {
                return None;
            }
            if stack == EXEC_PATH && matches!(name, "Command" | "Arguments") {
                let slot = if name == "Command" {
                    &mut exec.0
                } else {
                    &mut exec.1
                };
                if slot.replace(text).is_some() {
                    return None;
                }
            } else if name == "Exec" && stack == EXEC_PATH[..2] {
                completed.push((exec.0.take()?, exec.1.take().unwrap_or("")));
            } else if stack.is_empty() && !text.trim().is_empty() {
                return None;
            }
            continue;
        }
        if stack.len() >= 16 || (stack.is_empty() && (!text.trim().is_empty() || root_seen)) {
            return None;
        }
        if stack.starts_with(EXEC_PATH) && stack.len() > EXEC_PATH.len() {
            // In particular, no markup or CDATA in the command or arguments.
            return None;
        }
        let tag = tag.trim_end();
        let empty = tag.ends_with('/');
        let tag = tag.strip_suffix('/').unwrap_or(tag).trim_end();
        let (name, attributes) = tag.split_once(char::is_whitespace).unwrap_or((tag, ""));
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            || !attributes_supported(name, attributes.trim(), stack.is_empty())
        {
            return None;
        }
        if stack.is_empty() {
            if name != "Task" || empty {
                return None;
            }
            root_seen = true;
        }
        if !empty {
            stack.push(name);
        }
    }
    None
}

fn attributes_supported(name: &str, mut attributes: &str, root: bool) -> bool {
    let mut names = std::collections::BTreeSet::new();
    while !attributes.is_empty() {
        let Some((key, value)) = attributes.split_once('=') else {
            return false;
        };
        let mut chars = value.trim_start().chars();
        let Some(quote @ ('\'' | '"')) = chars.next() else {
            return false;
        };
        let Some((value, rest)) = chars.as_str().split_once(quote) else {
            return false;
        };
        let key = key.trim_end();
        let supported = match key {
            "xmlns" => root && value == TASK_NAMESPACE,
            "version" => root && value.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
            "Context" => {
                name == "Actions"
                    && !root
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            }
            _ => false,
        };
        if !supported
            || !names.insert(key)
            || !rest.is_empty() && !rest.starts_with(char::is_whitespace)
        {
            return false;
        }
        attributes = rest.trim_start();
    }
    true
}
