#![forbid(unsafe_code)]
mod output;
mod parallel;
mod source;
use evtx::ParserSettings;
use std::{
    io::{self, Read, Seek, Write},
    sync::Arc,
};

pub const PROTOCOL: &str = "irmind-evtx-ndjson-v1";
pub const MAX_SOURCE: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_RECORD: usize = 4 * 1024 * 1024;
pub const MAX_RECORDS: u64 = 8_000_000;

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "EVTX source or decoder output is invalid",
    )
}

/// Decode only an already-authorized, seekable source. The executable establishes
/// its OS containment before calling this function. Fuzzing exercises it directly.
pub fn decode<R: Read + Seek + Send>(input: R, output: &mut dyn Write) -> io::Result<()> {
    decode_with_workers(input, output, 1)
}

/// Decode independent chunks while retaining their physical offsets and order.
pub fn decode_with_workers<R: Read + Seek + Send>(
    input: R,
    output: &mut dyn Write,
    workers: usize,
) -> io::Result<()> {
    decode_slots(input, output, workers, false)
}

fn decode_slots<R: Read + Seek + Send>(
    input: R,
    output: &mut dyn Write,
    workers: usize,
    historical: bool,
) -> io::Result<()> {
    if !(1..=64).contains(&workers) {
        return Err(invalid());
    }

    let mut source = source::Source::open(input, historical)?;
    let size = source.size();
    let settings = Arc::new(ParserSettings::new().indent(false));
    let mut writer = output::Output::new(output, size);
    writer.frame(&serde_json::json!({"kind":"ready","protocol":PROTOCOL,"decoder":"0.15.1"}))?;
    let (accepted, rejected, unavailable) =
        parallel::chunks(&mut source, &settings, workers, &mut writer)?;
    source.finish(unavailable)?;
    if let Some(diagnostic) = source.diagnostic(unavailable)? {
        writer.frame(&diagnostic)?;
    }
    writer
        .frame(&serde_json::json!({"kind":"complete","accepted":accepted,"rejected":rejected}))?;
    writer.flush()
}

/// Report a bad source as a bounded protocol frame, distinct from an I/O or
/// containment failure. This does not turn a partial result into a success.
pub fn decode_protocol<R: Read + Seek + Send>(
    input: R,
    output: &mut dyn Write,
    workers: usize,
) -> io::Result<()> {
    decode_protocol_slots(input, output, workers, false)
}

/// Reproduce a signed receipt written before inactive slot receipts existed.
pub fn decode_historical_protocol<R: Read + Seek + Send>(
    input: R,
    output: &mut dyn Write,
    workers: usize,
) -> io::Result<()> {
    decode_protocol_slots(input, output, workers, true)
}

fn decode_protocol_slots<R: Read + Seek + Send>(
    input: R,
    output: &mut dyn Write,
    workers: usize,
    historical: bool,
) -> io::Result<()> {
    match decode_slots(input, output, workers, historical) {
        Err(error) => {
            let Some(source) = error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<source::InvalidSource>())
            else {
                return Err(error);
            };
            let frame = serde_json::json!({"kind":"source_error","code":source.code()});
            output.write_all(&output::encode(&frame)?)?;
            output.flush()
        }
        Ok(()) => Ok(()),
    }
}
