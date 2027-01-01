use std::{collections::BTreeSet, ops::Range};

use crate::{
    citation_support::{AGGREGATE_CITATION_PREFIX, aggregate_citation_hash},
    ports::model::output::utf8_prefix,
};

const EXCERPT: &str =
    "\n[Context excerpt; the complete summary is retained in the signed ModelReply.]";
const REFERENCES: &str = "\n\nReferences retained from the compacted context:";
const RETRIEVE: &str =
    "Review the recorded tool results in the case or rerun the original search to recover them.";

fn record_ranges(text: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
    text.match_indices('#').filter_map(|(separator, _)| {
        let start = separator.checked_sub(64)?;
        let hash = text.get(start..separator)?;
        if !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            || start
                .checked_sub(1)
                .is_some_and(|before| text.as_bytes()[before].is_ascii_hexdigit())
        {
            return None;
        }
        let digits = text.as_bytes()[separator + 1..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        let end = separator + 1 + digits;
        let ordinal = text[separator + 1..end].parse::<u64>().ok()?;
        if ordinal.to_string().len() != digits {
            return None;
        }
        Some((start..end, &text[start..end]))
    })
}

fn aggregate_ranges(text: &str) -> impl Iterator<Item = (Range<usize>, &str)> {
    text.match_indices(AGGREGATE_CITATION_PREFIX)
        .filter_map(|(start, _)| {
            let end = start + AGGREGATE_CITATION_PREFIX.len() + 65;
            let citation = text.get(start..end)?;
            aggregate_citation_hash(citation)?;
            Some((start..end, citation))
        })
}

pub(super) fn in_order(text: &str) -> Vec<String> {
    let mut references = record_ranges(text)
        .map(|(range, citation)| (range.start, format!("[{citation}]")))
        .chain(aggregate_ranges(text).map(|(range, citation)| (range.start, citation.to_owned())))
        .collect::<Vec<_>>();
    references.sort_unstable_by_key(|(start, _)| *start);
    let mut seen = BTreeSet::new();
    references
        .into_iter()
        .filter_map(|(_, citation)| seen.insert(citation.clone()).then_some(citation))
        .collect()
}

pub(super) fn collect(text: &str, references: &mut BTreeSet<String>) {
    references.extend(record_ranges(text).map(|(_, citation)| format!("[{citation}]")));
    references.extend(aggregate_ranges(text).map(|(_, citation)| citation.to_owned()));
}

pub(super) fn prefix(text: &str, limit: usize) -> &str {
    let end = utf8_prefix(text, limit).len();
    if end == text.len() {
        return text;
    }
    // A reference is at most 86 bytes. Only examine the window around the cut.
    let window_start = utf8_prefix(text, end.saturating_sub(96)).len();
    let window = utf8_prefix(&text[window_start..], end - window_start + 96);
    let cut = end - window_start;
    let crossing = record_ranges(window)
        .chain(aggregate_ranges(window))
        .map(|(range, _)| {
            let bracket = range.start.checked_sub(1);
            let start = bracket
                .filter(|&before| window.as_bytes()[before] == b'[')
                .unwrap_or(range.start);
            let end = range.end + usize::from(window.as_bytes().get(range.end) == Some(&b']'));
            start..end
        })
        .find(|range| range.start < cut && cut < range.end);
    &text[..crossing.map_or(end, |range| window_start + range.start)]
}

fn omission(count: usize) -> String {
    format!("\n{count} complete reference(s) omitted for space. {RETRIEVE}")
}

pub(super) fn render(
    summary: &str,
    references: &BTreeSet<String>,
    recent: &[String],
    max: usize,
) -> String {
    if references.is_empty() {
        return excerpt(summary, max);
    }
    let facts = in_order(summary);
    let mut seen = BTreeSet::new();
    let prioritized = facts
        .iter()
        .chain(recent)
        .chain(references)
        .filter(|citation| references.contains(*citation) && seen.insert(citation.as_str()));
    let prose = summary.len().min(max / 2).min(super::SUMMARY_TEXT_BYTES);
    let mut footer = String::new();
    let mut shown = 0;
    for reference in prioritized {
        let added = (if shown == 0 { REFERENCES.len() } else { 0 }) + 1 + reference.len();
        let remaining = references.len() - shown - 1;
        let notice = if remaining == 0 {
            0
        } else {
            omission(references.len()).len()
        };
        if prose + footer.len() + added + notice > max {
            break;
        }
        if shown == 0 {
            footer.push_str(REFERENCES);
        }
        footer.push('\n');
        footer.push_str(reference);
        shown += 1;
    }
    let reserve = if shown < references.len() {
        omission(references.len()).len()
    } else {
        0
    };
    let mut text = excerpt(summary, max.saturating_sub(footer.len() + reserve));
    text.push_str(&footer);
    if shown < references.len() {
        let mut displayed = BTreeSet::new();
        collect(&text, &mut displayed);
        let missing = references.difference(&displayed).count();
        if missing > 0 {
            text.push_str(&omission(missing));
        }
    }
    text
}

pub(super) fn excerpt(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let Some(available) = max.checked_sub(EXCERPT.len()) else {
        return prefix(text, max).to_owned();
    };
    format!("{}{EXCERPT}", prefix(text, available))
}

pub(super) fn complete_items(text: &str, limit: usize) -> &str {
    let prefix = prefix(text, limit);
    let ends_on_line =
        prefix.len() == text.len() || text.as_bytes().get(prefix.len()) == Some(&b'\n');
    let Some((complete, last)) = prefix.rsplit_once('\n') else {
        return if ends_on_line && complete_line(prefix) {
            prefix.trim_end()
        } else {
            ""
        };
    };
    if ends_on_line && complete_line(last) {
        prefix.trim_end()
    } else {
        complete.trim_end()
    }
}

fn complete_line(line: &str) -> bool {
    line.trim_end().ends_with(['.', '!', '?'])
        || in_order(line)
            .last()
            .is_some_and(|cite| line.trim_end().ends_with(cite))
}
