#![forbid(unsafe_code)]
mod source_frames;
pub use source_frames::{LinuxSourceDecoder, source_log_parser};

use irmind_app::{
    AppError, CancellationToken, LogParser, ParserConfidence, ParserTimeContext,
    ParserTimeRequirement, StreamingEventParser,
    modules::{Module, ModuleConfig, ModuleManifest, ModulePort, ModuleRegistry},
};
use std::sync::Arc;

mod audit;
mod auth;
mod bounds;
mod journal;
mod time;
mod web;

#[derive(Default)]
pub struct LinuxParser;

pub static MANIFEST: ModuleManifest = ModuleManifest {
    id: "parser-linux",
    version: "0.1.0",
    ports: &[ModulePort::EventParser, ModulePort::SourceDecoder],
    tools: &[],
    config: &[],
};
impl Module for LinuxParser {
    fn manifest(&self) -> &'static ModuleManifest {
        &MANIFEST
    }
    fn register(
        self: Box<Self>,
        registry: &mut ModuleRegistry,
        _: &ModuleConfig,
    ) -> Result<(), AppError> {
        registry.add_source_decoder(Arc::new(LinuxSourceDecoder))?;
        registry.add_parser(self)
    }
}
impl LogParser for LinuxParser {
    fn indexed_event_fields(&self, line: &str) -> Option<irmind_app::source_mapping::SourceValue> {
        let header = auth::header(line)?;
        source_frames::auth::project(&header).ok()
    }

    fn description(&self) -> &'static str {
        "Linux auth, auditd, journald and HTTP access logs"
    }
    fn detect(&self, source: &str, sample: &[u8]) -> Option<ParserConfidence> {
        let mut lines = sample[..sample.len().min(65_536)].split(|byte| *byte == b'\n');
        let line = lines.next()?;
        let line = std::str::from_utf8(line).ok()?.trim_end_matches('\r');
        let recognized = auth::detect(line)
            || audit::detect(line)
            || journal::detect(line)
            || web::detect(line)
            || (auth_log_name(source)
                && auth::file_header(line)
                && lines.take(31).any(|line| {
                    std::str::from_utf8(line)
                        .is_ok_and(|text| auth::file_header(text) && auth::detect(text))
                }));
        recognized.then(|| ParserConfidence::new(95).ok()).flatten()
    }
    fn time_context_requirement(
        &self,
        source: &str,
        sample: &[u8],
    ) -> Result<Option<ParserTimeRequirement>, AppError> {
        time::requirement(self, source, sample)
    }
    fn with_time_context(
        &self,
        context: &ParserTimeContext,
    ) -> Result<Arc<dyn LogParser>, AppError> {
        source_log_parser().with_time_context(context)
    }
}

fn auth_log_name(source: &str) -> bool {
    let basename = source.rsplit(['/', '\\']).next().unwrap_or(source);
    let basename = basename.strip_suffix(".gz").unwrap_or(basename);
    let basename = basename
        .rsplit_once('.')
        .map_or(basename, |(stem, suffix)| {
            if !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_digit()) {
                stem
            } else {
                basename
            }
        });
    matches!(basename, "auth.log" | "secure")
}

impl StreamingEventParser for LinuxParser {
    fn parser_name(&self) -> &'static str {
        "parser-linux"
    }
    fn streaming_version(&self) -> &'static str {
        "linux-source-v1"
    }
}
fn bad(message: &'static str) -> AppError {
    AppError::Policy(message.into())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod completeness_tests;
