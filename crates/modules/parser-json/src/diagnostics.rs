use crate::JsonSourceDecoder;
use irmind_app::{
    AppError, CancellationToken, SourceDecoder,
    source_mapping::{SourceInput, SourceMetadata},
};
use irmind_domain::SourceReferenceV1;
use std::{
    io::{self, Write},
    time::{Duration, Instant},
};

pub struct CloudTrailDecodingMeasurement {
    pub compressed_bytes: u64,
    pub decoded_bytes: u64,
    pub gzip: Duration,
    pub json: Duration,
}

/// Time the production gzip admission and uncompressed JSON source decoder on
/// the same synthetic bytes. Compression and input construction are untimed.
pub fn measure_cloudtrail_decoding(
    cancel: &CancellationToken,
    checkpoint: &dyn Fn() -> io::Result<()>,
) -> io::Result<CloudTrailDecodingMeasurement> {
    let (plain, rows) = synthetic_cloudtrail(checkpoint)?;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    for chunk in plain.chunks(64 * 1024) {
        checkpoint()?;
        encoder.write_all(chunk)?;
    }
    let compressed = encoder.finish()?;
    let compressed_bytes = compressed.len() as u64;
    checkpoint()?;
    let started = Instant::now();
    let budget = crate::gzip::preflight_reader(compressed.as_slice(), compressed_bytes, cancel)
        .map_err(io::Error::other)?;
    let gzip = started.elapsed();
    let decoded_bytes = plain.len() as u64;
    if budget.is_none_or(|budget| budget.decoded_bytes() != decoded_bytes) {
        return Err(io::Error::other("synthetic CloudTrail gzip size differs"));
    }

    checkpoint()?;
    let started = Instant::now();
    let report = JsonSourceDecoder
        .decode_reader(
            SourceInput {
                metadata: SourceMetadata {
                    source: &SourceReferenceV1::file("diagnostic.json")
                        .map_err(io::Error::other)?,
                    evidence_hash: [0; 32],
                    time_context: None,
                    cluster_context: None,
                    cancel,
                },
                reader: &mut plain.as_slice(),
            },
            &mut |_| checkpoint().map_err(|_| AppError::Cancelled),
        )
        .map_err(io::Error::other)?;
    let json = started.elapsed();
    checkpoint()?;
    if report.accepted != rows || report.rejected != 0 {
        return Err(io::Error::other("synthetic CloudTrail rows did not decode"));
    }
    Ok(CloudTrailDecodingMeasurement {
        compressed_bytes,
        decoded_bytes,
        gzip,
        json,
    })
}

fn synthetic_cloudtrail(checkpoint: &dyn Fn() -> io::Result<()>) -> io::Result<(Vec<u8>, usize)> {
    const SIZE: usize = 32 * 1024 * 1024;
    let mut plain = Vec::with_capacity(SIZE + 1024);
    plain.extend_from_slice(br#"{"Records":["#);
    let mut rows = 0usize;
    let key = "synthetic-object-name/".repeat(12);
    let mut pattern = 0x7a19_d73e_5bc4_8011_u64;
    while plain.len() < SIZE {
        if rows > 0 {
            plain.push(b',');
        }
        if rows.is_multiple_of(256) {
            checkpoint()?;
        }
        let mut suffix = [0; 3];
        for value in &mut suffix {
            pattern ^= pattern << 13;
            pattern ^= pattern >> 7;
            pattern ^= pattern << 17;
            *value = pattern;
        }
        write!(
            plain,
            r#"{{"eventVersion":"1.08","eventTime":"2026-01-01T00:00:00.123Z","eventName":"PutObject","eventSource":"s3.amazonaws.com","sourceIPAddress":"192.0.2.1","requestParameters":{{"bucketName":"diagnostic.example","key":"{rows}-{key}{:016x}{:016x}{:016x}"}}}}"#,
            suffix[0], suffix[1], suffix[2],
        )?;
        rows += 1;
    }
    plain.extend_from_slice(b"]}");
    Ok((plain, rows))
}
