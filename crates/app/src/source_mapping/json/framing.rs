//! Streaming record boundaries. An oversized first line is never consumed as a sample.
use crate::{AppError, CancellationToken};
use std::{
    collections::BTreeSet,
    io::{BufRead, BufReader, Read},
};

const MAX_RECORD: usize = 4 * 1024 * 1024;
const CANCEL_INTERVAL: u64 = 4096;

pub struct JsonFrame {
    bytes: Vec<u8>,
    offset: u64,
    oversized: bool,
}
/// Framed bytes remain untrusted; decoding and source provenance are separate.
impl JsonFrame {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub const fn offset(&self) -> u64 {
        self.offset
    }
    pub const fn oversized(&self) -> bool {
        self.oversized
    }
}
struct Capture(Vec<u8>, bool);
impl Capture {
    fn push(&mut self, byte: u8) {
        if self.0.len() <= MAX_RECORD {
            self.0.push(byte);
        } else {
            self.1 = true;
        }
    }

    fn extend(&mut self, bytes: &[u8]) {
        let keep = bytes.len().min(MAX_RECORD + 1 - self.0.len());
        self.0.extend_from_slice(&bytes[..keep]);
        self.1 |= keep != bytes.len();
    }
}
#[derive(Clone, Copy)]
enum Mode {
    Roots,
    Array { wrapped: bool, comma: bool },
}

pub struct JsonFrames<'a> {
    input: BufReader<&'a mut dyn Read>,
    cancel: &'a CancellationToken,
    position: u64,
    mode: Mode,
    wrapper_keys: BTreeSet<String>,
    record_wrappers: &'static [&'static str],
    wrapper_seen: bool,
}
impl<'a> JsonFrames<'a> {
    pub fn new(reader: &'a mut dyn Read, cancel: &'a CancellationToken) -> Self {
        Self {
            input: BufReader::new(reader),
            cancel,
            position: 0,
            mode: Mode::Roots,
            wrapper_keys: BTreeSet::new(),
            record_wrappers: &["Records", "records", "events"],
            wrapper_seen: false,
        }
    }
    /// Formats with flat event objects must retain fields named `events` as data.
    #[must_use]
    pub fn without_record_wrappers(mut self) -> Self {
        self.record_wrappers = &[];
        self
    }
    /// Source-specific outer arrays; bounded static keys are selected by a decoder,
    /// never supplied by evidence or a model. Nested arrays remain original data.
    pub fn with_record_array_keys(
        mut self,
        keys: &'static [&'static str],
    ) -> Result<Self, AppError> {
        if keys.len() > 8
            || keys.iter().any(|key| {
                key.is_empty()
                    || key.len() > 64
                    || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        {
            return Err(invalid());
        }
        self.record_wrappers = keys;
        Ok(self)
    }
    /// Content-only probe: a root record-array wrapper was structurally recognized.
    /// Inspecting a separate bounded sample never consumes the real input reader.
    pub const fn record_wrapper_seen(&self) -> bool {
        self.wrapper_seen
    }
    pub fn next_frame(&mut self) -> Result<Option<JsonFrame>, AppError> {
        loop {
            self.whitespace(&mut None)?;
            match self.mode {
                Mode::Roots => match self.peek()? {
                    None => return Ok(None),
                    Some(b'[') => {
                        self.byte()?;
                        self.mode = Mode::Array {
                            wrapped: false,
                            comma: false,
                        };
                    }
                    Some(b'{') => {
                        if let Some(frame) = self.object()? {
                            return Ok(Some(frame));
                        }
                    }
                    _ => return self.value_frame(),
                },
                Mode::Array { wrapped, comma } => {
                    if self.array_separator(wrapped, comma)? {
                        continue;
                    }
                    self.mode = Mode::Array {
                        wrapped,
                        comma: true,
                    };
                    return self.value_frame();
                }
            }
        }
    }
    fn array_separator(&mut self, wrapped: bool, comma: bool) -> Result<bool, AppError> {
        if self.peek()? == Some(b']') {
            self.byte()?;
            if wrapped {
                self.finish_wrapper()?;
            }
            self.mode = Mode::Roots;
            return Ok(true);
        }
        if comma {
            if self.byte()? != b',' {
                return Err(invalid());
            }
            self.whitespace(&mut None)?;
            if self.peek()? == Some(b']') {
                return Err(invalid());
            }
        }
        Ok(false)
    }
    fn value_frame(&mut self) -> Result<Option<JsonFrame>, AppError> {
        let offset = self.position;
        let mut bytes = Capture(Vec::new(), false);
        self.value(&mut bytes)?;
        Ok(Some(JsonFrame {
            oversized: bytes.1 || bytes.0.len() > MAX_RECORD,
            bytes: bytes.0,
            offset,
        }))
    }
    fn object(&mut self) -> Result<Option<JsonFrame>, AppError> {
        let offset = self.position;
        let mut bytes = Capture(Vec::new(), false);
        bytes.push(self.byte()?);
        let mut keys = BTreeSet::new();
        let mut duplicates = false;
        self.whitespace(&mut Some(&mut bytes))?;
        while self.peek()? != Some(b'}') {
            let metadata_end = bytes.0.len();
            let key = self.key(&mut bytes)?;
            duplicates |= !keys.insert(key.clone());
            if keys.len() > 1024 {
                return Err(invalid());
            }
            if self.record_wrappers.contains(&key.as_str()) && self.peek()? == Some(b'[') {
                if duplicates || bytes.1 || !valid_prefix(&bytes.0[..metadata_end]) {
                    return Err(invalid());
                }
                self.byte()?;
                self.wrapper_keys = keys;
                self.wrapper_seen = true;
                self.mode = Mode::Array {
                    wrapped: true,
                    comma: false,
                };
                return Ok(None);
            }
            self.value(&mut bytes)?;
            self.whitespace(&mut Some(&mut bytes))?;
            if self.peek()? != Some(b',') {
                break;
            }
            bytes.push(self.byte()?);
            self.whitespace(&mut Some(&mut bytes))?;
            if self.peek()? == Some(b'}') {
                return Err(invalid());
            }
        }
        if self.byte()? != b'}' {
            return Err(invalid());
        }
        bytes.push(b'}');
        Ok(Some(JsonFrame {
            oversized: bytes.1 || bytes.0.len() > MAX_RECORD,
            bytes: bytes.0,
            offset,
        }))
    }
    fn finish_wrapper(&mut self) -> Result<(), AppError> {
        let mut bytes = Capture(Vec::new(), false);
        self.whitespace(&mut Some(&mut bytes))?;
        while self.peek()? == Some(b',') {
            bytes.push(self.byte()?);
            let key = self.key(&mut bytes)?;
            if self.wrapper_keys.len() >= 1024
                || !self.wrapper_keys.insert(key.clone())
                || self.record_wrappers.contains(&key.as_str())
            {
                return Err(invalid());
            }
            self.value(&mut bytes)?;
            self.whitespace(&mut Some(&mut bytes))?;
            if bytes.1 {
                return Err(invalid());
            }
        }
        if self.byte()? != b'}' {
            return Err(invalid());
        }
        self.wrapper_keys.clear();
        if !valid_tail(&bytes.0) {
            return Err(invalid());
        }
        Ok(())
    }
    fn key(&mut self, bytes: &mut Capture) -> Result<String, AppError> {
        self.whitespace(&mut Some(bytes))?;
        let mut key = Capture(Vec::new(), false);
        self.value(&mut key)?;
        if key.0.len() > 1538 {
            return Err(invalid());
        }
        let decoded: String = serde_json::from_slice(&key.0).map_err(|_| invalid())?;
        if decoded.is_empty() || decoded.len() > 256 {
            return Err(invalid());
        }
        for byte in key.0 {
            bytes.push(byte);
        }
        self.whitespace(&mut Some(bytes))?;
        if self.byte()? != b':' {
            return Err(invalid());
        }
        bytes.push(b':');
        self.whitespace(&mut Some(bytes))?;
        Ok(decoded)
    }
    fn value(&mut self, output: &mut Capture) -> Result<(), AppError> {
        let first = self.byte()?;
        output.push(first);
        let mut depth = usize::from(matches!(first, b'{' | b'['));
        let mut quoted = first == b'"';
        let mut escaped = false;
        if depth == 0 && !quoted {
            while self
                .peek()?
                .is_some_and(|b| !matches!(b, b' ' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}'))
            {
                output.push(self.byte()?);
            }
            return Ok(());
        }
        loop {
            self.check_cancel()?;
            let until_check = usize::try_from(CANCEL_INTERVAL - self.position % CANCEL_INTERVAL)
                .map_err(|_| invalid())?;
            let available = self.input.fill_buf().map_err(|_| invalid())?;
            if available.is_empty() {
                return Err(invalid());
            }
            let bytes = &available[..available.len().min(until_check)];
            let mut used = 0;
            for &byte in bytes {
                used += 1;
                if quoted {
                    if escaped {
                        escaped = false;
                    } else if byte == b'\\' {
                        escaped = true;
                    } else if byte == b'"' {
                        quoted = false;
                    }
                } else {
                    match byte {
                        b'"' => quoted = true,
                        b'{' | b'[' => depth = depth.checked_add(1).ok_or_else(invalid)?,
                        b'}' | b']' => depth = depth.checked_sub(1).ok_or_else(invalid)?,
                        _ => {}
                    }
                }
                if depth == 0 && !quoted {
                    break;
                }
            }
            output.extend(&bytes[..used]);
            self.input.consume(used);
            self.position = self.position.checked_add(used as u64).ok_or_else(invalid)?;
            if depth == 0 && !quoted {
                return Ok(());
            }
        }
    }
    fn whitespace(&mut self, output: &mut Option<&mut Capture>) -> Result<(), AppError> {
        while matches!(self.peek()?, Some(b' ' | b'\n' | b'\r' | b'\t')) {
            let byte = self.byte()?;
            if let Some(output) = output {
                output.push(byte);
            }
        }
        Ok(())
    }
    fn peek(&mut self) -> Result<Option<u8>, AppError> {
        self.check_cancel()?;
        self.input
            .fill_buf()
            .map(|v| v.first().copied())
            .map_err(|_| invalid())
    }
    fn check_cancel(&self) -> Result<(), AppError> {
        if self.position.is_multiple_of(CANCEL_INTERVAL) && self.cancel.is_cancelled() {
            return Err(AppError::Cancelled);
        }
        Ok(())
    }
    fn byte(&mut self) -> Result<u8, AppError> {
        let byte = self.peek()?.ok_or_else(invalid)?;
        self.input.consume(1);
        self.position = self.position.checked_add(1).ok_or_else(invalid)?;
        Ok(byte)
    }
}
fn invalid() -> AppError {
    AppError::Fixed(crate::FixedAppError::SourceFormat)
}

fn valid_prefix(prefix: &[u8]) -> bool {
    let prefix = trim(prefix);
    let prefix = prefix.strip_suffix(b",").unwrap_or(prefix);
    let mut document = prefix.to_vec();
    document.push(b'}');
    valid_metadata(&document)
}
fn valid_tail(tail: &[u8]) -> bool {
    let tail = trim(tail);
    let tail = tail.strip_prefix(b",").unwrap_or(tail);
    let mut document = vec![b'{'];
    document.extend_from_slice(tail);
    document.push(b'}');
    valid_metadata(&document)
}
fn trim(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}
fn valid_metadata(bytes: &[u8]) -> bool {
    crate::source_mapping::json::validate_json_value(
        bytes,
        crate::source_mapping::json::SourceJsonLimits::default(),
    )
    .is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
