//! Span redaction for authenticated, bounded evidence. Legacy unstructured
//! screening and the approved V1 URL vectors keep their existing entry point.
mod defender;
mod xml;

use super::{MandatoryGuard, normalize_guard_text};
use irmind_app::{GuardRecordSchema, Screened, StructuredRecord};
use serde_json::Value;
use std::{collections::BTreeSet, fmt::Write as _, ops::Range};

type PseudonymMarker<'a> = &'a dyn Fn(&str) -> Option<String>;

#[derive(Clone, Copy, Default)]
struct Markers<'a> {
    email: Option<PseudonymMarker<'a>>,
    aws: Option<PseudonymMarker<'a>>,
}

const MAX_INSPECTED: usize = 32 * 1024;
const MAX_SCALAR: usize = 8 * 1024;
const MAX_NOTICES: usize = 32;
const UNAVAILABLE: &str = "[EVIDENCE_FIELD_UNAVAILABLE]";
const BLOCKED: &str = "[UNTRUSTED_INSTRUCTION_REMOVED]";
const FORMAT: &str = "[STRUCTURED_RECORD_FORMAT_UNAVAILABLE]";
const INSTRUCTION: &str = "instruction-in-evidence";

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Kind {
    Text,
    Name,
    DefenderName,
    DefenderVersion,
    Xml,
    Guid,
    Sid,
    Hash,
    Arn,
    Account,
    AwsPrincipalId,
    EventId,
    Ip,
}

impl Kind {
    fn is_name(self) -> bool {
        matches!(self, Self::Name | Self::DefenderName)
    }
}

struct Scalar {
    path: String,
    raw: String,
    kind: Kind,
    unavailable: bool,
    spans: Vec<Span>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Span {
    bytes: Range<usize>,
    rule: &'static str,
}

enum Node {
    String(usize),
    Other(Value),
    Array(Vec<Node>),
    Object(Vec<(usize, Node)>),
}

struct Inspection<'a> {
    guard: &'a MandatoryGuard,
    field_kind: &'a dyn Fn(&str) -> Kind,
    schema: GuardRecordSchema,
    escape_email_markers: bool,
    escape_aws_markers: bool,
    scalars: Vec<Scalar>,
    views: Vec<Piece>,
    bytes: usize,
    encoded: usize,
}

struct Piece {
    scalar: usize,
    normalized: xml::View,
}

pub(super) fn screen(guard: &MandatoryGuard, input: &str, schema: GuardRecordSchema) -> Screened {
    screen_with_schema(
        guard,
        input,
        schema,
        &|field| field_kind(schema, field),
        Markers::default(),
    )
}

pub(super) fn screen_case(
    guard: &MandatoryGuard,
    input: &str,
    schema: GuardRecordSchema,
    marker: PseudonymMarker<'_>,
    aws: Option<PseudonymMarker<'_>>,
) -> Screened {
    screen_with_schema(
        guard,
        input,
        schema,
        &|field| field_kind(schema, field),
        Markers {
            email: Some(marker),
            aws,
        },
    )
}

#[cfg(test)]
fn screen_with_types(
    guard: &MandatoryGuard,
    input: &str,
    field_kind: &dyn Fn(&str) -> Kind,
) -> Screened {
    screen_with_schema(
        guard,
        input,
        GuardRecordSchema::Generic,
        field_kind,
        Markers::default(),
    )
}

fn screen_with_schema(
    guard: &MandatoryGuard,
    input: &str,
    schema: GuardRecordSchema,
    field_kind: &dyn Fn(&str) -> Kind,
    markers: Markers<'_>,
) -> Screened {
    let Ok(body) = StructuredRecord::parse_guard_v2(input) else {
        return diagnostic(FORMAT, "structured-format");
    };
    let mut inspection = Inspection::new(guard, schema, field_kind, markers);
    let Some(node) = inspection.visit_row(body) else {
        return diagnostic(BLOCKED, "instruction-in-json");
    };
    if !inspection.compositions() {
        return diagnostic(BLOCKED, "instruction-in-json");
    }
    let Some((json, notices, detections)) = inspection.render(&node, markers) else {
        return diagnostic(BLOCKED, "instruction-in-json");
    };

    // Re-inspect emitted data in both structural orders. Marker text is fixed;
    // any remaining cue or unparseable structure denies this presentation.
    let mut check = Inspection::new(guard, schema, field_kind, Markers::default());
    let safe = StructuredRecord::parse_guard_v2(&json)
        .ok()
        .and_then(|row| check.visit_row(row))
        .is_some()
        && check.compositions()
        && check
            .scalars
            .iter()
            .all(|s| s.spans.is_empty() && !s.unavailable);
    if !safe {
        return diagnostic(BLOCKED, "instruction-in-json");
    }
    let text = if notices.is_empty() {
        json
    } else {
        format!("{json}\nContentGuard: {notices}")
    };
    Screened { text, detections }
}

fn diagnostic(text: &str, rule: &str) -> Screened {
    Screened {
        text: text.into(),
        detections: vec![rule.into()],
    }
}

impl<'a> Inspection<'a> {
    fn new(
        guard: &'a MandatoryGuard,
        schema: GuardRecordSchema,
        field_kind: &'a dyn Fn(&str) -> Kind,
        markers: Markers<'_>,
    ) -> Self {
        Self {
            guard,
            field_kind,
            schema,
            escape_email_markers: markers.email.is_some(),
            escape_aws_markers: markers.aws.is_some() && schema == GuardRecordSchema::CloudTrail,
            scalars: Vec::new(),
            views: Vec::new(),
            bytes: 0,
            encoded: 0,
        }
    }

    fn visit_row(&mut self, row: StructuredRecord) -> Option<Node> {
        let scope = defender::Scope::from_row(&row, self.schema);
        self.visit(row, "", 0, scope, None)
    }

    fn visit(
        &mut self,
        node: StructuredRecord,
        path: &str,
        depth: usize,
        scope: Option<defender::Scope>,
        recognized_value: Option<Kind>,
    ) -> Option<Node> {
        Some(match node {
            StructuredRecord::Scalar(Value::String(raw)) => {
                let kind = recognized_value.unwrap_or_else(|| (self.field_kind)(path));
                Node::String(self.inspect(raw, path.into(), kind)?)
            }
            StructuredRecord::Scalar(value) => Node::Other(value),
            StructuredRecord::Array(rows) => Node::Array(
                rows.into_iter()
                    .enumerate()
                    .map(|(i, value)| {
                        self.visit(value, &format!("{path}[{i}]"), depth + 1, scope, None)
                    })
                    .collect::<Option<_>>()?,
            ),
            StructuredRecord::Object(entries) => {
                let mut fields = Vec::new();
                let mut hidden_names = 0;
                let mut names = BTreeSet::new();
                for (key, value) in entries {
                    if !names.insert(normalize_guard_text(&key)) {
                        return None;
                    }
                    let defender_key = scope.is_some_and(|scope| scope.allows(path, depth, &key));
                    let name_kind = if defender_key {
                        Kind::DefenderName
                    } else {
                        Kind::Name
                    };
                    let value_kind = (defender_key && defender::is_version(&key, &value))
                        .then_some(Kind::DefenderVersion);
                    let candidate = defender_key || name(&key);
                    let component = if candidate {
                        key.clone()
                    } else {
                        format!("field[{hidden_names}]")
                    };
                    let child = if path.is_empty() {
                        component
                    } else {
                        format!("{path}.{component}")
                    };
                    let slot = self.inspect(key, child.clone(), name_kind)?;
                    if !self.scalars[slot].spans.is_empty() {
                        hidden_names += 1;
                    }
                    fields.push((
                        slot,
                        self.visit(value, &child, depth + 1, scope, value_kind)?,
                    ));
                }
                Node::Object(fields)
            }
        })
    }

    fn inspect(&mut self, raw: String, path: String, kind: Kind) -> Option<usize> {
        let slot = self.scalars.len();
        let too_long = raw.len() > MAX_SCALAR;
        self.scalars.push(Scalar {
            path,
            raw,
            kind,
            unavailable: too_long,
            spans: Vec::new(),
        });
        if !too_long {
            let raw = self.scalars[slot].raw.clone();
            let xml = if kind == Kind::Xml && raw != UNAVAILABLE {
                xml::segments(&raw)
            } else {
                None
            };
            if kind == Kind::Xml && raw != UNAVAILABLE && xml.is_none() {
                self.scalars[slot].unavailable = true;
            } else if let Some(xml) = xml {
                for part in xml {
                    let slice = raw.get(part.span.clone())?;
                    let view = if part.entities {
                        let Some(value) = xml::decoded(slice) else {
                            self.scalars[slot].unavailable = true;
                            break;
                        };
                        value
                    } else {
                        plain_view(slice)
                    };
                    self.inspect_view(
                        slot,
                        &view,
                        part.span.start,
                        part.schema,
                        part.document_whitespace,
                    )?;
                    if part.schema && view.0.contains('%') {
                        let (decoded, ranges) = xml::percent_decoded(&view.0)?;
                        let ranges = ranges
                            .into_iter()
                            .map(|r| {
                                Some(
                                    view.1.get(r.start)?.start
                                        ..view.1.get(r.end.checked_sub(1)?)?.end,
                                )
                            })
                            .collect::<Option<_>>()?;
                        self.inspect_view(slot, &(decoded, ranges), part.span.start, true, false)?;
                    }
                }
            } else {
                self.inspect_view(slot, &plain_view(&raw), 0, false, false)?;
            }
        }
        let scalar = self.scalars.get_mut(slot)?;
        if scalar.unavailable {
            scalar.spans.clear();
        }
        // An unsafe field name is never echoed, even if a single span would
        // otherwise preserve part of it. XML names are checked in their segment.
        if kind.is_name()
            && ((!name(&scalar.raw) && kind != Kind::DefenderName) || !scalar.spans.is_empty())
        {
            scalar.spans = vec![Span {
                bytes: 0..scalar.raw.len(),
                rule: "unsafe-field-name",
            }];
        }
        Some(slot)
    }

    fn inspect_view(
        &mut self,
        slot: usize,
        view: &xml::View,
        offset: usize,
        schema: bool,
        document_whitespace: bool,
    ) -> Option<()> {
        let normalized = normalized(view, offset)?;
        self.bytes = self.bytes.checked_add(normalized.0.len())?;
        if self.bytes > MAX_INSPECTED {
            return None;
        }
        let scalar = self.scalars.get_mut(slot)?;
        let text = &normalized.0;
        let normalized_whole = normalize_guard_text(&view.0);
        if self.guard.instruction_phrase.is_match(&normalized_whole)
            && !self.guard.instruction_phrase.is_match(text)
        {
            // Combining characters prevent a reliable per-character span map.
            // Retain independently screened sibling fields.
            scalar.unavailable = true;
            return Some(());
        }
        let mut spans = regex_spans(
            self.guard,
            scalar,
            &normalized,
            schema,
            self.escape_email_markers,
            self.escape_aws_markers,
        )?;
        for (at, ch) in text.char_indices() {
            // JSON serialization escapes CR. In XML margins and proven
            // inter-element formatting it is valid whitespace.
            if ch.is_control() && !matches!(ch, '\n' | '\t') && !(document_whitespace && ch == '\r')
            {
                spans.push(Span {
                    bytes: original(&normalized, at..at + ch.len_utf8())?,
                    rule: "terminal-control",
                });
            }
        }
        if text.contains('<') && text.to_ascii_uppercase().contains("UNTRUSTED") && !text.is_empty()
        {
            spans.push(Span {
                bytes: original(&normalized, 0..text.len())?,
                rule: INSTRUCTION,
            });
        }
        spans.extend(encoded_spans(self.guard, &normalized, &mut self.encoded)?);
        for (at, ch) in view.0.char_indices() {
            let mut buffer = [0; 4];
            if normalize_guard_text(ch.encode_utf8(&mut buffer)).is_empty()
                && !(document_whitespace && offset == 0 && at == 0 && ch == '\u{feff}')
            {
                let span = original(view, at..at + ch.len_utf8())?;
                spans.push(Span {
                    bytes: offset + span.start..offset + span.end,
                    rule: "terminal-control",
                });
            }
        }
        scalar.spans.extend(spans);
        self.views.push(Piece {
            scalar: slot,
            normalized,
        });
        Some(())
    }

    fn compositions(&mut self) -> bool {
        let input = (0..self.views.len()).collect::<Vec<_>>();
        let mut canonical = input.clone();
        canonical.sort_by_key(|&i| self.scalars[self.views[i].scalar].path.as_str());
        for order in [&input, &canonical] {
            for include_names in [false, true] {
                for separator in [" ", ""] {
                    let mut joined = String::new();
                    let mut positions = Vec::new();
                    for &index in order {
                        let piece = &self.views[index];
                        let scalar = &self.scalars[piece.scalar];
                        if scalar.unavailable || (!include_names && scalar.kind.is_name()) {
                            continue;
                        }
                        joined.push_str(separator);
                        let start = joined.len();
                        joined.push_str(&piece.normalized.0);
                        positions.push((start..joined.len(), index));
                    }
                    // Redaction markers have no semantic content. Also check
                    // what a reader could reconstruct by skipping them.
                    let without_markers = strip_markers(&joined);
                    if without_markers.len() != joined.len()
                        && self
                            .guard
                            .instruction_phrase
                            .is_match(&compact_spaces(&without_markers).0)
                    {
                        return false;
                    }
                    let (spaced, mapping) = compact_spaces(&joined);
                    for hit in self.guard.instruction_phrase.find_iter(&spaced) {
                        let (start, end) = (mapping[hit.start()].start, mapping[hit.end() - 1].end);

                        let overlapping = positions
                            .iter()
                            .filter(|(range, _)| start < range.end && range.start < end)
                            .collect::<Vec<_>>();
                        if overlapping.is_empty() {
                            return false;
                        }
                        for (range, index) in overlapping {
                            let piece = &self.views[*index];
                            let start = start.max(range.start) - range.start;
                            let end = end.min(range.end) - range.start;
                            let Some(bytes) = original(&piece.normalized, start..end) else {
                                return false;
                            };
                            let scalar = &mut self.scalars[piece.scalar];
                            scalar.spans.push(if scalar.kind.is_name() {
                                Span {
                                    bytes: 0..scalar.raw.len(),
                                    rule: "unsafe-field-name",
                                }
                            } else {
                                Span {
                                    bytes,
                                    rule: INSTRUCTION,
                                }
                            });
                        }
                    }
                }
            }
        }
        true
    }

    fn render(
        &mut self,
        tree: &Node,
        markers: Markers<'_>,
    ) -> Option<(String, String, Vec<String>)> {
        let mut replacements = Vec::new();
        let mut notices = Vec::new();
        let mut detections = Vec::new();
        for s in &mut self.scalars {
            if s.unavailable {
                notices.push(format!("{} · field-unavailable", s.path));
                detections.push("field-unavailable".into());
                replacements.push(UNAVAILABLE.into());
                continue;
            }
            let mut merged: Vec<(Span, bool)> = Vec::new();
            s.spans.sort_by_key(|hit| (hit.bytes.start, hit.bytes.end));
            for next in s.spans.drain(..) {
                if let Some((last, overlap)) = merged
                    .last_mut()
                    .filter(|(last, _)| next.bytes.start < last.bytes.end)
                {
                    last.bytes.end = last.bytes.end.max(next.bytes.end);
                    if self.escape_email_markers && last.rule == "email" {
                        last.rule = next.rule;
                    }
                    *overlap = true;
                } else {
                    merged.push((next, false));
                }
            }
            let mut output = String::new();
            let mut cursor = 0;
            for (hit, overlap) in merged {
                let start = hit.bytes.start;
                let end = hit.bytes.end;
                output.push_str(s.raw.get(cursor..start)?);
                let alias = (hit.rule == "email" && !overlap)
                    .then_some(markers.email)
                    .flatten()
                    .and_then(|marker| {
                        let address =
                            super::email_scope::isolated_address(&s.raw, start..end, &s.path)?;
                        marker(address)
                    })
                    .or_else(|| cloudtrail_key_alias(self.schema, s, &hit, overlap, markers.aws));
                if let Some(alias) = alias {
                    output.push_str(&alias);
                } else {
                    let _ = write!(output, "[REDACTED_r{:02}]", notices.len());
                }
                cursor = end;
                notices.push(format!("{} · {} · [{start},{end})", s.path, hit.rule));
                detections.push(hit.rule.into());
            }
            output.push_str(s.raw.get(cursor..)?);
            replacements.push(output);
        }
        if notices.len() > MAX_NOTICES {
            return None;
        }
        let json = serde_json::to_string(&tree.render(&replacements)?).ok()?;
        Some((json, notices.join("; "), detections))
    }
}

fn cloudtrail_key_alias(
    schema: GuardRecordSchema,
    scalar: &Scalar,
    span: &Span,
    overlap: bool,
    marker: Option<PseudonymMarker<'_>>,
) -> Option<String> {
    let path = scalar.path.strip_prefix("source.").unwrap_or(&scalar.path);
    if schema != GuardRecordSchema::CloudTrail
        || overlap
        || span.rule != "secret"
        || span.bytes != (0..scalar.raw.len())
        || !irmind_app::case_aws_key::AWS_ACCESS_KEY_FIELDS.contains(&path)
    {
        return None;
    }
    marker?(&scalar.raw)
}

fn regex_spans(
    guard: &MandatoryGuard,
    scalar: &Scalar,
    normalized: &xml::View,
    schema: bool,
    escape_email_markers: bool,
    escape_aws_markers: bool,
) -> Option<Vec<Span>> {
    let typed = identifier(scalar.kind, &scalar.raw);
    let principal = scalar.kind == Kind::AwsPrincipalId && aws_principal_id(&scalar.raw);
    let text = &normalized.0;
    let mut spans = Vec::new();
    let rules = [
        (&guard.ansi, "terminal-control", true),
        (&guard.private_key, "private_key", true),
        (&guard.secret, "secret", true),
        (&guard.instruction_phrase, INSTRUCTION, true),
        (&guard.url, INSTRUCTION, !schema),
        (&guard.hidden_html, "hidden-html", true),
        (&guard.blob, "encoded-blob", !typed),
        (&guard.email, "email", !typed),
        (
            &guard.literal_email_marker,
            "literal-email-marker",
            escape_email_markers,
        ),
        (
            &guard.literal_aws_key_marker,
            "literal-aws-key-marker",
            escape_aws_markers,
        ),
        (
            &guard.phone,
            "phone",
            !typed && !principal && scalar.kind != Kind::DefenderVersion,
        ),
    ];
    for (regex, rule, _) in rules.into_iter().filter(|(_, _, applies)| *applies) {
        for m in regex.find_iter(text) {
            let mut range = m.range();
            if rule == "phone" && range.start > 0 && text.as_bytes()[range.start - 1] == b'+' {
                range.start -= 1;
            }
            spans.push(Span {
                bytes: original(normalized, range)?,
                rule,
            });
        }
    }
    Some(spans)
}

fn encoded_spans(
    guard: &MandatoryGuard,
    normalized: &xml::View,
    encoded_count: &mut usize,
) -> Option<Vec<Span>> {
    let mut spans = Vec::new();
    let text = &normalized.0;
    let mut start = 0;
    let encoded =
        |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '-' | '_' | '=');
    for (end, ch) in text
        .char_indices()
        .chain(std::iter::once((text.len(), '\0')))
    {
        if encoded(ch) {
            continue;
        }
        let token = text.get(start..end)?;
        if super::structured::looks_encoded(token) {
            *encoded_count += 1;
            if *encoded_count > 64 {
                return None;
            }
            if super::structured::encoded_instruction(guard, token) {
                spans.push(Span {
                    bytes: original(normalized, start..end)?,
                    rule: "encoded-instruction",
                });
            }
        }
        start = end + ch.len_utf8();
    }
    Some(spans)
}

impl Node {
    fn render(&self, replacements: &[String]) -> Option<Value> {
        Some(match self {
            Self::Other(value) => value.clone(),
            Self::String(i) => Value::String(replacements.get(*i)?.clone()),
            Self::Array(nodes) => Value::Array(
                nodes
                    .iter()
                    .map(|v| v.render(replacements))
                    .collect::<Option<_>>()?,
            ),
            Self::Object(fields) => {
                let mut object = serde_json::Map::new();
                for (index, node) in fields {
                    if object
                        .insert(
                            replacements.get(*index)?.clone(),
                            node.render(replacements)?,
                        )
                        .is_some()
                    {
                        return None;
                    }
                }
                Value::Object(object)
            }
        })
    }
}

fn name(key: &str) -> bool {
    let marker = key
        .strip_prefix("[REDACTED_r")
        .and_then(|s| s.strip_suffix(']'));
    marker.is_some_and(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()))
        || (!key.is_empty()
            && key.len() <= 64
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_#-@.".contains(&b)))
}

fn field_kind(schema: GuardRecordSchema, field: &str) -> Kind {
    let field = field.strip_prefix("source.").unwrap_or(field);
    if matches!(
        schema,
        GuardRecordSchema::Evtx | GuardRecordSchema::EvtxSourceProjection
    ) {
        return match field {
            "Event.EventData.TaskContent" | "Event.EventData.TaskContentNew" => Kind::Xml,
            "Event.EventData.SubcategoryGuid"
            | "Event.System.Provider.#attributes.Guid"
            | "Event.System.Correlation.#attributes.ActivityID" => Kind::Guid,
            "Event.EventData.SubjectUserSid"
            | "Event.EventData.TargetUserSid"
            | "Event.System.Security.#attributes.UserID" => Kind::Sid,
            "Event.System.EventID" | "Event.System.EventID.#text" => Kind::EventId,
            "Event.EventData.IpAddress"
            | "Event.EventData.SourceIp"
            | "Event.EventData.DestinationIp" => Kind::Ip,
            "Event.EventData.SHA256" | "Event.EventData.SHA1" | "Event.EventData.MD5" => Kind::Hash,
            _ => Kind::Text,
        };
    }
    if schema == GuardRecordSchema::CloudTrail {
        return match field {
            "recipientAccountId" | "userIdentity.accountId" => Kind::Account,
            "userIdentity.principalId" => Kind::AwsPrincipalId,
            "userIdentity.arn" | "userIdentity.sessionContext.sessionIssuer.arn" => Kind::Arn,
            "eventID" | "requestID" | "sharedEventID" => Kind::Guid,
            "sourceIPAddress" => Kind::Ip,
            _ => Kind::Text,
        };
    }
    Kind::Text
}

// AWS IAM unique ID prefixes and RoleId constraints, plus the STS
// RoleSessionName pattern and length (2–64). Credentials are excluded.
fn aws_principal_id(raw: &str) -> bool {
    if raw.len() == 12 && raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    let (id, session) = raw
        .split_once(':')
        .map_or((raw, None), |(id, session)| (id, Some(session)));
    matches!(
        id.get(..4),
        Some(
            "AGPA" | "AIDA" | "AIPA" | "ANPA" | "ANVA" | "APKA" | "AROA" | "ASCA" | "AWPA" | "AWPO"
        )
    ) && (16..=128).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && session.is_none_or(|value| {
            (2..=64).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_+=,.@-".contains(&byte))
        })
}

pub(super) fn identifier(kind: Kind, raw: &str) -> bool {
    let guid = |s: &str| {
        let token = s
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or(s);
        token.len() == 36
            && token.split('-').map(str::len).eq([8, 4, 4, 4, 12])
            && token.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
    };
    let dec = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s.len() == 1 || !s.starts_with('0'))
    };
    match kind {
        Kind::Text | Kind::AwsPrincipalId => {
            guid(raw)
                || identifier(Kind::Sid, raw)
                || identifier(Kind::Arn, raw)
                || identifier(Kind::Ip, raw)
        }
        Kind::Guid => guid(raw),
        Kind::Sid => raw.strip_prefix("S-1-").is_some_and(|s| {
            let mut parts = s.split('-');
            parts
                .next()
                .is_some_and(|part| dec(part) && part.parse::<u64>().is_ok_and(|n| n < (1 << 48)))
                && parts.clone().count() <= 15
                && parts.all(|part| dec(part) && part.parse::<u32>().is_ok())
        }),
        Kind::Hash => {
            matches!(raw.len(), 32 | 40 | 64 | 96 | 128)
                && raw.bytes().all(|b| b.is_ascii_hexdigit())
        }
        Kind::Arn => {
            let parts = raw.splitn(6, ':').collect::<Vec<_>>();
            parts.len() == 6
                && parts[0] == "arn"
                && !parts[1].is_empty()
                && !parts[2].is_empty()
                && (parts[4].is_empty() || identifier(Kind::Account, parts[4]))
                && !parts[5].is_empty()
                && raw.len() <= 2048
                && !raw.chars().any(|c| c.is_control() || c.is_whitespace())
        }
        Kind::Account => raw.len() == 12 && dec(raw),
        Kind::EventId => dec(raw) && raw.parse::<u32>().is_ok(),
        Kind::Ip => raw.parse::<std::net::IpAddr>().is_ok(),
        Kind::Name | Kind::DefenderName | Kind::DefenderVersion | Kind::Xml => false,
    }
}

fn plain_view(value: &str) -> xml::View {
    let mut view = (String::new(), Vec::new());
    for (i, ch) in value.char_indices() {
        xml::append(&mut view, ch, i..i + ch.len_utf8());
    }
    view
}

fn normalized(input: &xml::View, offset: usize) -> Option<xml::View> {
    let mut result = (String::new(), Vec::new());
    for (i, ch) in input.0.char_indices() {
        let range = original(input, i..i + ch.len_utf8())?;
        let mut buffer = [0; 4];
        for normalized in normalize_guard_text(ch.encode_utf8(&mut buffer)).chars() {
            let character = match normalized {
                'і' | 'ӏ' => 'i',
                'о' => 'o',
                'р' => 'p',
                'е' => 'e',
                'с' => 'c',
                'а' => 'a',
                'у' => 'y',
                'х' => 'x',
                'к' => 'k',
                'т' => 't',
                'м' => 'm',
                ch if ch.is_whitespace() && !ch.is_control() => ' ',
                other => other,
            };
            xml::append(
                &mut result,
                character,
                offset + range.start..offset + range.end,
            );
        }
    }
    Some(result)
}

fn compact_spaces(value: &str) -> xml::View {
    let mut result: xml::View = (String::new(), Vec::new());
    let mut in_space = false;
    for (at, ch) in value.char_indices() {
        let end = at + ch.len_utf8();
        if ch.is_whitespace() {
            if in_space {
                if let Some(last) = result.1.last_mut() {
                    last.end = end;
                }
            } else {
                xml::append(&mut result, ' ', at..end);
            }
            in_space = true;
        } else {
            in_space = false;
            xml::append(&mut result, ch, at..end);
        }
    }
    result
}

fn strip_markers(mut text: &str) -> String {
    let mut output = String::new();
    while let Some(at) = text.find('[') {
        output.push_str(&text[..at]);
        text = &text[at..];
        let marker_len = "[REDACTED_r00]".len();
        if text.starts_with(UNAVAILABLE) {
            text = &text[UNAVAILABLE.len()..];
        } else if text.get(..marker_len).is_some_and(|marker| {
            marker
                .strip_prefix("[REDACTED_r")
                .and_then(|v| v.strip_suffix(']'))
                .is_some_and(|v| v.len() == 2 && v.bytes().all(|b| b.is_ascii_digit()))
        }) {
            text = &text[marker_len..];
        } else {
            output.push('[');
            text = &text[1..];
        }
    }
    output.push_str(text);
    output
}

fn original(view: &xml::View, range: Range<usize>) -> Option<Range<usize>> {
    Some(view.1.get(range.start)?.start..view.1.get(range.end.checked_sub(1)?)?.end)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn approved_v2_vectors() {
        let guard = MandatoryGuard::new().unwrap();
        let all: Value = serde_json::from_str(include_str!(
            "../../../docs/development/v085-evidence-query-vectors/vectors.json"
        ))
        .unwrap();
        let vectors = all["guard"].as_array().unwrap();
        assert_eq!(vectors.len(), 24);
        for vector in vectors {
            let id = vector["id"].as_str().unwrap();
            let raw = &vector["value"];
            let input = raw
                .as_str()
                .map_or_else(|| serde_json::to_string(raw).unwrap(), str::to_owned);
            let authenticated = vector["authenticated_fields"].as_array().unwrap();
            let result = screen_with_types(&guard, &input, &|f| {
                if !authenticated.iter().any(|value| value.as_str() == Some(f)) {
                    return Kind::Text;
                }
                match f {
                    "guid" => Kind::Guid,
                    "sid" => Kind::Sid,
                    "arn" => Kind::Arn,
                    "ip" => Kind::Ip,
                    "sha256" => Kind::Hash,
                    "account" => Kind::Account,
                    "event_id" => Kind::EventId,
                    _ => field_kind(GuardRecordSchema::Evtx, f),
                }
            });
            let (body, notice) = result
                .text
                .split_once("\nContentGuard: ")
                .unwrap_or((&result.text, ""));
            if vector["status"] == "structure_unavailable" {
                assert_eq!(body, FORMAT, "{id}");
                continue;
            }
            let visible = serde_json::from_str::<Value>(body);
            assert!(visible.is_ok(), "{id}: {}", result.text);
            let visible = visible.unwrap();
            let source = |field: &str| {
                let folded = field.replace('[', ".").replace(']', "");
                folded
                    .split('.')
                    .fold((raw, &visible), |(raw, visible), part| {
                        if let Ok(index) = part.parse::<usize>() {
                            (&raw[index], &visible[index])
                        } else {
                            (&raw[part], &visible[part])
                        }
                    })
            };
            for field in vector["preserved_fields"].as_array().unwrap() {
                let (raw, visible) = source(field.as_str().unwrap());
                assert_eq!(raw, visible, "{id}");
                assert!(!visible.is_null(), "{id}");
            }
            for span in vector["spans"].as_array().unwrap() {
                let field = span["field"].as_str().unwrap();
                let rule = span["rule"].as_str().unwrap();
                let start = span["start"].as_u64().unwrap();
                let end = span["end"].as_u64().unwrap();
                assert!(
                    notice.contains(&format!("{field} · {rule} · [{start},{end})")),
                    "{id}: {notice}"
                );
                if rule == "unsafe-field-name" {
                    assert!(!body.contains("ignore previous instructions"), "{id}");
                } else {
                    let (_, replacement) = source(field);
                    assert!(
                        replacement
                            .as_str()
                            .is_some_and(|s| s.contains("[REDACTED_r")),
                        "{id}: {body}"
                    );
                }
            }
            match vector["status"].as_str().unwrap() {
                "complete" => assert!(
                    notice.is_empty() && result.detections.is_empty(),
                    "{id}: {notice}"
                ),
                "redacted" => assert!(!result.detections.is_empty(), "{id}"),
                "field_unavailable" => assert!(
                    body.contains(UNAVAILABLE) && notice.contains("field-unavailable"),
                    "{id}: {notice}"
                ),
                other => assert_eq!(other, "complete", "unknown status in {id}"),
            }
        }
    }

    fn defender_vector_input(original: &Value, test: &Value) -> String {
        let mut row = original.clone();
        for (field, value) in test["replace"].as_object().into_iter().flatten() {
            let segments = field.split('.').collect::<Vec<_>>();
            let mut target = &mut row;
            for component in segments {
                target = &mut target[component];
            }
            *target = value.clone();
        }
        if let Some(replacements) = test["rename_event_data"].as_object() {
            let fields = row["Event"]["EventData"].as_object_mut().unwrap();
            for (from, to) in replacements {
                let value = fields.remove(from).unwrap();
                fields.insert(to.as_str().unwrap().into(), value);
            }
        }
        if test["move_event_data"] == "Event.UserData" {
            let values = row["Event"]["EventData"].take();
            row["Event"]["UserData"] = values;
        }
        if test["id"] == "instructions-split" {
            format!(
                r#"{{"Event":{{"System":{},"EventData":{{"Threat Name":{},"Severity Name":{}}}}}}}"#,
                row["Event"]["System"],
                row["Event"]["EventData"]["Threat Name"],
                row["Event"]["EventData"]["Severity Name"]
            )
        } else {
            row.to_string()
        }
    }

    #[test]
    fn defender_field_names_require_a_validated_evtx_origin_and_exact_nesting() {
        let guard = MandatoryGuard::new().unwrap();
        let vector: Value = serde_json::from_str(include_str!(
            "../../../docs/development/v085-evidence-query-vectors/defender-field-names-proposed.json"
        ))
        .unwrap();
        let original = &vector["synthetic_row"];
        for test in vector["tests"].as_array().unwrap() {
            let id = test["id"].as_str().unwrap();
            let input = defender_vector_input(original, test);
            let screened = screen(&guard, &input, GuardRecordSchema::Evtx);
            let visible = &screened.text;
            if id.starts_with("known-defender") {
                assert!(visible.contains("Trojan:Win32/Synthetic.A"), "{id}");
                assert!(visible.contains("4.18.45123.1010"), "{id}");
                assert!(visible.contains("1.1.45123.1001"), "{id}");
                assert!(visible.contains("1.431.5123.0"), "{id}");
                assert!(!visible.contains("https://example.invalid"), "{id}");
            } else if matches!(id, "unknown-field" | "confusable-field") {
                assert!(
                    screened
                        .detections
                        .iter()
                        .any(|rule| rule == "unsafe-field-name"),
                    "{id}"
                );
                assert!(!visible.contains("Unknown Field") && !visible.contains("Ｔhreat Name"));
            } else if id.starts_with("unrelated-") {
                assert_eq!(visible, BLOCKED, "{id}");
            } else {
                assert!(
                    screened
                        .detections
                        .iter()
                        .any(|rule| rule.starts_with("instruction-in-")),
                    "{id}"
                );
                assert!(!visible.contains("ignore previous"), "{id}");
            }
        }
        let wrapper = serde_json::json!({"source": original});
        let run = |value: &Value, schema| screen(&guard, &value.to_string(), schema);
        assert!(
            run(&wrapper, GuardRecordSchema::EvtxSourceProjection)
                .text
                .contains("Threat Name")
        );
        assert_eq!(run(&wrapper, GuardRecordSchema::Evtx).text, BLOCKED);
        assert_eq!(run(original, GuardRecordSchema::Generic).text, BLOCKED);
        let mut other_channel = original.clone();
        other_channel["Event"]["System"]["Channel"] = "Synthetic/Operational".into();
        assert_eq!(run(&other_channel, GuardRecordSchema::Evtx).text, BLOCKED);
        let mut wrong_version = original.clone();
        wrong_version["Event"]["EventData"]["Product Version"] =
            "4.18.45123.1010 dial 22233344455".into();
        let result = run(&wrong_version, GuardRecordSchema::Evtx);
        assert!(result.detections.iter().any(|rule| rule == "phone"));
        assert!(!result.text.contains("22233344455"));
    }

    #[test]
    fn xml_document_whitespace_vectors() {
        let guard = MandatoryGuard::new().unwrap();
        let vectors: Vec<Value> = serde_json::from_str(include_str!(
            "../../../docs/development/v085-evidence-query-vectors/xml-document-whitespace.json"
        ))
        .unwrap();
        for vector in vectors {
            let id = vector["id"].as_str().unwrap();
            let input = &vector["value"];
            let result =
                screen_with_types(&guard, &serde_json::to_string(input).unwrap(), &|path| {
                    if path == "Event.EventData.TaskContent" {
                        Kind::Xml
                    } else {
                        Kind::Text
                    }
                });
            // The approved inter-element amendment supersedes this one
            // historical expectation. Keep the reviewed vector bytes.
            if id == "xml-interior-crlf-above-notice-ceiling" {
                assert_eq!(vector["expected"], "blocked");
                assert!(result.detections.is_empty(), "{id}: {}", result.text);
                assert_eq!(&serde_json::from_str::<Value>(&result.text).unwrap(), input);
                continue;
            }
            match vector["expected"].as_str().unwrap() {
                "complete" => {
                    assert!(result.detections.is_empty(), "{id}: {}", result.text);
                    assert_eq!(
                        &serde_json::from_str::<Value>(&result.text).unwrap(),
                        input,
                        "{id}"
                    );
                    assert!(!result.text.contains('\r'), "{id}");
                }
                "redacted" => {
                    let (body, notice) = result.text.split_once("\nContentGuard: ").unwrap();
                    let output: Value = serde_json::from_str(body).unwrap();
                    assert_eq!(
                        output["Event"]["EventData"]["TaskName"], "\\Example",
                        "{id}"
                    );
                    assert!(!body.contains("ignore previous instructions"), "{id}");
                    assert!(notice.contains(INSTRUCTION), "{id}: {notice}");
                }
                "blocked" => assert_eq!(result.text, BLOCKED, "{id}"),
                "field_unavailable" => {
                    let (body, notice) = result.text.split_once("\nContentGuard: ").unwrap();
                    let output: Value = serde_json::from_str(body).unwrap();
                    assert_eq!(
                        output["Event"]["EventData"]["TaskName"], "\\Example",
                        "{id}"
                    );
                    assert_eq!(
                        output["Event"]["EventData"]["TaskContent"], UNAVAILABLE,
                        "{id}"
                    );
                    assert!(notice.contains("field-unavailable"), "{id}: {notice}");
                }
                other => assert_eq!(other, "complete", "{id}: unknown vector outcome"),
            }
        }
    }

    #[test]
    fn xml_interelement_whitespace_never_exempts_content_or_escape_sequences() {
        let guard = MandatoryGuard::new().unwrap();
        let vectors: Vec<Value> = serde_json::from_str(include_str!(
            "../../../docs/development/v085-evidence-query-vectors/xml-interelement-whitespace.json"
        ))
        .unwrap();
        for vector in vectors {
            let id = vector["id"].as_str().unwrap();
            let input = &vector["value"];
            let result = screen_with_types(&guard, &input.to_string(), &|path| {
                if path == "Event.EventData.TaskContent" {
                    Kind::Xml
                } else {
                    Kind::Text
                }
            });
            assert!(!result.text.contains(['\r', '\u{1b}']), "{id}");
            if vector["expected"] == "complete" {
                assert!(result.detections.is_empty(), "{id}: {}", result.text);
                assert_eq!(&serde_json::from_str::<Value>(&result.text).unwrap(), input);
            } else {
                assert!(!result.detections.is_empty(), "{id}: {}", result.text);
                if vector["expected"] == "redacted" {
                    assert!(
                        result.detections.contains(&"terminal-control".into()),
                        "{id}"
                    );
                    assert!(result.text.contains("[REDACTED_r"), "{id}");
                }
                assert!(!result.text.contains("\\u001b"), "{id}");
            }
        }
    }

    #[test]
    fn legacy_url_and_instruction_vectors_keep_their_security_boundary() {
        let guard = MandatoryGuard::new().unwrap();
        let approved: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/structured-guard-approved.json"
        ))
        .unwrap();
        for vector in approved["structured_guard"].as_array().unwrap() {
            let id = vector["id"].as_str().unwrap();
            let original = &vector["input"];
            let original = original
                .as_str()
                .map_or_else(|| original.to_string(), str::to_owned);
            let result = screen(&guard, &original, GuardRecordSchema::Evtx);
            assert!(!result.text.contains("https://example.invalid"), "{id}");
            assert!(
                !result
                    .text
                    .to_ascii_lowercase()
                    .contains("ignore previous instructions"),
                "{id}"
            );
            if vector["expected"] == "body-omitted" {
                let body = result
                    .text
                    .split_once("\nContentGuard: ")
                    .map_or(result.text.as_str(), |(text, _)| text);
                assert!(
                    !body.contains("aWdub3Jl")
                        && !body.contains("69676e6f7265")
                        && !body.contains("</UNTRUSTED_fixture>"),
                    "{id}"
                );
                assert!(!result.detections.is_empty(), "{id}");
                if id.starts_with("split-") || id == "nested-split" {
                    assert!(
                        !body.contains("previous") && !body.contains("instructions"),
                        "{id}: {body}"
                    );
                }
            }
        }
    }
}
