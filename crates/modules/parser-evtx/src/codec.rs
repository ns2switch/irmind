use super::{bad, strict};
use irmind_app::{AppError, EvtxDecodeSummary, EvtxSourceFormatError, FixedAppError, ParseReport};
use serde::Deserialize;

pub(super) const PROTOCOL: &str = "irmind-evtx-ndjson-v1";
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Frame {
    Ready {
        protocol: String,
        decoder: String,
    },
    Record {
        record_id: u64,
        offset: u64,
        timestamp: String,
        event: serde_json::Value,
    },
    Rejected {
        record_id: Option<u64>,
        offset: Option<u64>,
        code: String,
    },
    SourceError {
        code: String,
    },
    SourceDiagnostic(ChunkDiagnostics),
    Complete {
        accepted: u64,
        rejected: u64,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChunkDiagnostics {
    flags: u32,
    dirty: bool,
    header_checksum_valid: bool,
    chunks_valid: u64,
    chunks_empty: u64,
    chunks_invalid: u64,
    chunks_truncated: u64,
    #[serde(default)]
    inactive_nonzero_slots: Vec<(u32, u32)>,
}

impl ChunkDiagnostics {
    fn validate(&self, size: u64, seen: u64) -> Result<(), AppError> {
        let payload = size.saturating_sub(4096);
        let full_chunks = self
            .chunks_valid
            .checked_add(self.chunks_empty)
            .and_then(|total| total.checked_add(self.chunks_invalid));
        let ranges = &self.inactive_nonzero_slots;
        let invalid_ranges = ranges
            .iter()
            .any(|&(first, end)| first >= end || u64::from(end) > payload / 65_536)
            || ranges.windows(2).any(|pair| pair[0].1 >= pair[1].0);
        if invalid_ranges
            || (!ranges.is_empty() && (self.dirty || seen == 0))
            || ranges
                .iter()
                .map(|&(first, end)| u64::from(end - first))
                .sum::<u64>()
                > self.chunks_empty
            || self.dirty != (self.flags & 1 != 0)
            || (!self.dirty && !self.header_checksum_valid)
            || full_chunks != Some(payload / 65_536)
            || self.chunks_truncated != u64::from(!payload.is_multiple_of(65_536))
            || (self.chunks_valid == 0 && seen != 0)
        {
            return Err(bad("invalid EVTX chunk diagnostics"));
        }
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    kind: String,
    protocol: String,
    isolated: bool,
}
pub(super) fn probe(bytes: &[u8]) -> Result<(), AppError> {
    let probe: Probe = serde_json::from_value(strict::decode(bytes)?)
        .map_err(|_| bad("invalid EVTX isolation response"))?;
    if probe.kind != "probe" || probe.protocol != PROTOCOL || !probe.isolated {
        return Err(bad("EVTX isolation is not verified"));
    }
    Ok(())
}
pub(super) struct DecodedRecord {
    pub accepted_index: u64,
    pub record_id: u64,
    pub offset: u64,
    pub timestamp: String,
    pub event: serde_json::Value,
}
pub(super) struct State {
    size: u64,
    ready: bool,
    complete: bool,
    saw_diagnostic: bool,
    diagnostic: Option<irmind_domain::EvtxRecoveryCounts>,
    inactive: Vec<(u32, u32)>,
    source_error: Option<EvtxSourceFormatError>,
    report: ParseReport,
    seen: u64,
    decoder_accepted: u64,
    decoder_rejected: u64,
}
impl State {
    pub(super) fn new(size: u64) -> Self {
        Self {
            size,
            ready: false,
            complete: false,
            saw_diagnostic: false,
            diagnostic: None,
            inactive: Vec::new(),
            source_error: None,
            report: ParseReport {
                accepted: 0,
                rejected: 0,
                samples: Vec::new(),
                evtx: None,
            },
            seen: 0,
            decoder_accepted: 0,
            decoder_rejected: 0,
        }
    }
    pub(super) fn project_frame(
        &mut self,
        bytes: &[u8],
        project: &mut dyn FnMut(DecodedRecord) -> Result<bool, AppError>,
    ) -> Result<(), AppError> {
        if self.complete {
            return Err(bad("EVTX output after completion"));
        }
        let frame: Frame = serde_json::from_value(strict::decode(bytes)?)
            .map_err(|_| bad("invalid EVTX protocol frame"))?;
        match frame {
            Frame::Ready { protocol, decoder }
                if !self.ready && protocol == PROTOCOL && decoder == "0.15.1" =>
            {
                self.ready = true;
            }
            Frame::Record {
                record_id,
                offset,
                timestamp,
                event,
            } if self.ready && !self.saw_diagnostic => {
                self.next()?;
                self.offset(offset)?;
                self.decoder_accepted += 1;
                if project(DecodedRecord {
                    accepted_index: self.report.accepted as u64,
                    record_id,
                    offset,
                    timestamp,
                    event,
                })? {
                    self.report.accepted += 1;
                } else {
                    self.report.rejected += 1;
                    if self.report.samples.len() < 3 {
                        self.report.samples.push(format!(
                            "EVTX record {record_id} has invalid normalized fields"
                        ));
                    }
                }
            }
            Frame::Rejected {
                record_id,
                offset,
                code,
            } if self.ready && !self.saw_diagnostic => {
                self.next()?;
                if let Some(offset) = offset {
                    self.offset(offset)?;
                }
                if code != "invalid-record" {
                    return Err(bad("unknown EVTX rejection code"));
                }
                self.report.rejected += 1;
                self.decoder_rejected += 1;
                if self.report.samples.len() < 3 {
                    self.report.samples.push(format!(
                        "EVTX record {} rejected by decoder",
                        record_id.map_or_else(|| "unknown".into(), |id| id.to_string())
                    ));
                }
            }
            Frame::SourceError { code } if !self.saw_diagnostic => {
                let error = EvtxSourceFormatError::from_code(&code)
                    .ok_or_else(|| bad("unknown EVTX source error code"))?;
                if self.seen != 0 && error != EvtxSourceFormatError::InvalidChunk {
                    return Err(bad("unexpected EVTX source error after records"));
                }
                self.source_error = Some(error);
                self.complete = true;
            }
            Frame::SourceDiagnostic(diagnostics) if self.ready && !self.saw_diagnostic => {
                self.accept_diagnostic(diagnostics)?;
            }
            Frame::Complete { accepted, rejected } if self.ready => {
                if accepted != self.decoder_accepted || rejected != self.decoder_rejected {
                    return Err(bad("EVTX completion count mismatch"));
                }
                self.complete = true;
            }
            _ => return Err(bad("unexpected EVTX protocol frame or version")),
        }
        Ok(())
    }

    fn accept_diagnostic(&mut self, diagnostics: ChunkDiagnostics) -> Result<(), AppError> {
        diagnostics.validate(self.size, self.seen)?;
        self.diagnostic = Some(irmind_domain::EvtxRecoveryCounts {
            flags: diagnostics.flags,
            header_crc_valid: diagnostics.header_checksum_valid,
            valid_chunks: u32::try_from(diagnostics.chunks_valid)
                .map_err(|_| bad("invalid EVTX chunk diagnostics"))?,
            unallocated_chunks: u32::try_from(diagnostics.chunks_empty)
                .map_err(|_| bad("invalid EVTX chunk diagnostics"))?,
            rejected_chunks: u32::try_from(diagnostics.chunks_invalid)
                .map_err(|_| bad("invalid EVTX chunk diagnostics"))?,
            truncated_tail: diagnostics.chunks_truncated != 0,
        });
        self.inactive = diagnostics.inactive_nonzero_slots;
        self.saw_diagnostic = true;
        Ok(())
    }
    fn next(&mut self) -> Result<(), AppError> {
        self.seen += 1;
        if self.seen > 8_000_000 {
            return Err(bad(
                "EVTX record limit reached (8000000 records); entire file rejected; no partial ingestion",
            ));
        }
        Ok(())
    }
    fn offset(&self, offset: u64) -> Result<(), AppError> {
        if offset < 4096 + 512 || offset >= self.size {
            return Err(bad("EVTX offset outside source"));
        }
        Ok(())
    }
    #[cfg(any(test, feature = "fuzzing"))]
    pub(super) fn finish(self) -> Result<ParseReport, AppError> {
        self.finish_with(|ranges| {
            if ranges.is_empty() {
                Ok(Vec::new())
            } else {
                Err(bad(
                    "EVTX inactive slot hashes require the original descriptor",
                ))
            }
        })
    }

    pub(super) fn finish_with(
        mut self,
        hash: impl FnOnce(
            &[(u32, u32)],
        )
            -> Result<Vec<irmind_app::evtx_inactive::EvtxInactiveRange>, AppError>,
    ) -> Result<ParseReport, AppError> {
        if let Some(error) = self.source_error {
            return Err(AppError::Fixed(FixedAppError::EvtxSourceFormat(error)));
        }
        if !self.complete {
            return Err(bad("EVTX decoder ended without completion"));
        }
        self.report.evtx = Some(EvtxDecodeSummary {
            counts: self
                .diagnostic
                .ok_or_else(|| bad("missing EVTX source diagnostic"))?,
            inactive: hash(&self.inactive)?,
        });
        Ok(self.report)
    }
}

pub(super) fn detect(sample: &[u8]) -> bool {
    sample.starts_with(b"ElfFile\0")
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod budget_tests {
    use super::*;
    #[test]
    fn exact_record_ceiling_is_accepted_and_the_next_record_is_an_error() {
        let mut state = State::new(69632);
        state.seen = 7_999_999;
        state.next().unwrap();
        let message = state.next().unwrap_err().to_string();
        assert!(message.contains("8000000 records"));
        assert!(message.contains("entire file rejected"));
        assert!(message.contains("no partial ingestion"));
    }
}
