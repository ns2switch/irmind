//! Bounded inspection of inert XML. Offsets point into the original scalar.
use std::{collections::BTreeMap, ops::Range};

const SCHEMA_NS: &str = "http://www.w3.org/2001/XMLSchema-instance";
const MAX_NODES: usize = 256;
const MAX_DEPTH: usize = 16;
const MAX_ATTRIBUTES: usize = 64;

pub(super) struct Segment {
    pub span: Range<usize>,
    pub entities: bool,
    pub schema: bool,
    pub document_whitespace: bool,
}

struct Element<'a> {
    name: &'a str,
    namespaces: BTreeMap<&'a str, String>,
    whitespace: Vec<usize>,
    has_child: bool,
    has_text: bool,
    preserve_space: bool,
}

pub(super) fn segments(text: &str) -> Option<Vec<Segment>> {
    if text.len() > 8 * 1024 {
        return None;
    }
    let start = if text.starts_with('\u{feff}') {
        '\u{feff}'.len_utf8()
    } else {
        0
    };
    let mut reader = Xml {
        start,
        text,
        pos: start,
        seen_root: false,
        stack: Vec::new(),
        segments: Vec::new(),
        nodes: 0,
        attributes: 0,
    };
    reader.add_document_whitespace(0..start);
    while reader.pos < text.len() {
        reader.next()?;
    }
    (reader.seen_root && reader.stack.is_empty()).then_some(reader.segments)
}

struct Xml<'a> {
    text: &'a str,
    start: usize,
    pos: usize,
    seen_root: bool,
    stack: Vec<Element<'a>>,
    segments: Vec<Segment>,
    nodes: usize,
    attributes: usize,
}

impl<'a> Xml<'a> {
    fn next(&mut self) -> Option<()> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return None;
        }
        if self.take("<!--") {
            let span = self.through("-->")?;
            if self.text[span.clone()].contains("--") || self.text[span.clone()].ends_with('-') {
                return None;
            }
            self.add(span, false, false);
        } else if self.take("<![CDATA[") {
            self.stack.last_mut()?.has_text = true;
            let span = self.through("]]>")?;
            self.add(span, false, false);
        } else if self.pos == self.start && self.take("<?xml ") {
            let span = self.through("?>")?;
            if self.text[span.clone()].contains(['<', '&']) {
                return None;
            }
            self.add(span, false, false);
        } else if self.take("</") {
            let span = self.name()?;
            let open = self.stack.pop()?;
            self.space();
            if open.name != &self.text[span.clone()] || !self.take(">") {
                return None;
            }
            if open.has_child && !open.has_text && !open.preserve_space {
                for segment in open.whitespace {
                    self.segments[segment].document_whitespace = true;
                }
            }
            self.add(span, false, false);
        } else if self.take("<") {
            self.element()?;
        } else {
            let start = self.pos;
            self.pos += self.rest().find('<').unwrap_or(self.rest().len());
            let span = start..self.pos;
            let value = self.text.get(span.clone())?;
            if value.contains("]]>") {
                return None;
            }
            let whitespace = value
                .bytes()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
            if let Some(parent) = self.stack.last_mut() {
                if whitespace {
                    parent.whitespace.push(self.segments.len());
                } else {
                    parent.has_text = true;
                }
                self.add(span, true, false);
            } else if whitespace {
                self.add_document_whitespace(span);
            } else {
                if !value.trim().is_empty() {
                    return None;
                }
                self.add(span, true, false);
            }
        }
        Some(())
    }

    fn element(&mut self) -> Option<()> {
        if (self.stack.is_empty() && self.seen_root) || self.stack.len() >= MAX_DEPTH {
            return None;
        }
        self.seen_root = true;
        let name = self.name()?;
        let tag = self.text.get(name.clone())?.rsplit(':').next()?;
        if ["script", "style", "template"]
            .iter()
            .any(|blocked| tag.eq_ignore_ascii_case(blocked))
        {
            return None;
        }
        let mut preserve_space = tag.eq_ignore_ascii_case("arguments");
        if let Some(parent) = self.stack.last_mut() {
            parent.has_child = true;
            preserve_space |= parent.preserve_space;
        }
        self.add(name.clone(), false, false);
        let mut namespaces = self
            .stack
            .last()
            .map(|e| e.namespaces.clone())
            .unwrap_or_default();
        let mut attrs = Vec::new();
        let empty = loop {
            let spaced = self.space();
            if self.take("/>") {
                break true;
            }
            if self.take(">") {
                break false;
            }
            if !spaced || self.attributes >= MAX_ATTRIBUTES {
                return None;
            }
            self.attributes += 1;
            let attr_name = self.name()?;
            let name = &self.text[attr_name.clone()];
            if attrs.iter().any(|(earlier, _, _)| *earlier == name) {
                return None;
            }
            self.space();
            if !self.take("=") {
                return None;
            }
            self.space();
            let quote = self.rest().get(..1)?;
            if !matches!(quote, "\"" | "'") {
                return None;
            }
            self.pos += 1;
            let value = self.through(quote)?;
            if self.text[value.clone()].contains('<') {
                return None;
            }
            if let Some(prefix) = namespace_declaration(name) {
                let decoded = decoded(self.text.get(value.clone())?)?.0;
                namespaces.insert(prefix, decoded);
            }
            self.add(attr_name, false, false);
            attrs.push((name, value, namespace_declaration(name).is_some()));
        };
        for (attr, value, namespace) in attrs {
            preserve_space |= self.attribute_value(attr, value, namespace, &namespaces)?;
        }
        if !empty {
            self.stack.push(Element {
                name: self.text.get(name)?,
                namespaces,
                whitespace: Vec::new(),
                has_child: false,
                has_text: false,
                preserve_space,
            });
        }
        Some(())
    }

    fn attribute_value(
        &mut self,
        attr: &str,
        value: Range<usize>,
        namespace: bool,
        namespaces: &std::collections::BTreeMap<&str, String>,
    ) -> Option<bool> {
        let decoded = decoded(self.text.get(value.clone())?)?.0;
        let schema = if namespace {
            uri(&decoded)
        } else {
            attr.split_once(':').is_some_and(|(prefix, local)| {
                local == "schemaLocation"
                    && namespaces.get(prefix).is_some_and(|ns| ns == SCHEMA_NS)
                    && schema_locations(&decoded)
            })
        };
        self.add(value, true, schema);
        Some(attr == "xml:space" && decoded == "preserve")
    }

    fn name(&mut self) -> Option<Range<usize>> {
        let start = self.pos;
        let n = self
            .rest()
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(b))
            .count();
        let name = self.rest().get(..n)?;
        let mut components = name.split(':');
        let valid = |part: &str| {
            part.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        };
        if !components.next().is_some_and(valid)
            || components.next().is_some_and(|part| !valid(part))
            || components.next().is_some()
        {
            return None;
        }
        self.pos += n;
        Some(start..self.pos)
    }

    fn rest(&self) -> &'a str {
        &self.text[self.pos..]
    }
    fn take(&mut self, prefix: &str) -> bool {
        if self.rest().starts_with(prefix) {
            self.pos += prefix.len();
            true
        } else {
            false
        }
    }
    fn through(&mut self, suffix: &str) -> Option<Range<usize>> {
        let start = self.pos;
        let end = start + self.rest().find(suffix)?;
        self.pos = end + suffix.len();
        Some(start..end)
    }
    fn space(&mut self) -> bool {
        let n = self
            .rest()
            .bytes()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        self.pos += n;
        n != 0
    }
    fn add_document_whitespace(&mut self, span: Range<usize>) {
        if !span.is_empty() {
            self.segments.push(Segment {
                span,
                entities: false,
                schema: false,
                document_whitespace: true,
            });
        }
    }

    fn add(&mut self, span: Range<usize>, entities: bool, schema: bool) {
        if !span.is_empty() {
            self.segments.push(Segment {
                span,
                entities,
                schema,
                document_whitespace: false,
            });
        }
    }
}

fn namespace_declaration(name: &str) -> Option<&str> {
    if name == "xmlns" {
        Some("")
    } else {
        name.strip_prefix("xmlns:")
    }
}

fn schema_locations(value: &str) -> bool {
    let tokens = value.split_ascii_whitespace().collect::<Vec<_>>();
    (2..=16).contains(&tokens.len())
        && tokens.len().is_multiple_of(2)
        && tokens.iter().all(|v| uri(v))
}

fn uri(value: &str) -> bool {
    let Some((scheme, body)) = value.split_once(':') else {
        return false;
    };
    let scheme_ok = scheme
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    scheme_ok
        && !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b))
        && percent_decoded(value).is_some()
}

pub(super) type View = (String, Vec<Range<usize>>);

pub(super) fn decoded(value: &str) -> Option<View> {
    let mut view = (String::new(), Vec::new());
    let mut i = 0;
    while i < value.len() {
        let rest = value.get(i..)?;
        if rest.starts_with('&') {
            let end = rest.find(';').filter(|&n| n <= 12)?;
            let name = rest.get(1..end)?;
            let ch = match name {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                name if name.starts_with("#x") => {
                    char::from_u32(u32::from_str_radix(&name[2..], 16).ok()?)?
                }
                name if name.starts_with('#') => char::from_u32(name[1..].parse().ok()?)?,
                _ => return None,
            };
            append(&mut view, ch, i..i + end + 1);
            i += end + 1;
        } else {
            let ch = rest.chars().next()?;
            append(&mut view, ch, i..i + ch.len_utf8());
            i += ch.len_utf8();
        }
    }
    Some(view)
}

pub(super) fn percent_decoded(value: &str) -> Option<View> {
    let mut input = value.as_bytes();
    let mut bytes = Vec::new();
    let mut ranges = Vec::new();
    let mut start = 0;
    while let Some(&b) = input.first() {
        let (byte, width) = if b == b'%' {
            let high = char::from(*input.get(1)?).to_digit(16)?;
            let low = char::from(*input.get(2)?).to_digit(16)?;
            (u8::try_from((high << 4) + low).ok()?, 3)
        } else {
            (b, 1)
        };
        bytes.push(byte);
        ranges.push(start..start + width);
        start += width;
        input = input.get(width..)?;
    }
    Some((String::from_utf8(bytes).ok()?, ranges))
}

pub(super) fn append(view: &mut View, character: char, range: Range<usize>) {
    view.0.push(character);
    view.1
        .extend(std::iter::repeat_n(range, character.len_utf8()));
}
