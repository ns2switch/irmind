use flate2::read::MultiGzDecoder;
use irmind_app::{
    AppError, CancellationToken, FixedAppError,
    source_mapping::{BoundedSourceReader, NormalizedSourceBudget},
};
use std::io::{Cursor, Read};

const LIMIT: u64 = NormalizedSourceBudget::MAX_DECODED_BYTES;
const SAMPLE_BYTES: usize = 64 * 1024;

pub(super) fn is_gzip(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x1f, 0x8b])
}

pub(super) fn prefix(mut input: impl Read) -> Result<(bool, impl Read), AppError> {
    let mut prefix = Vec::with_capacity(2);
    (&mut input)
        .take(2)
        .read_to_end(&mut prefix)
        .map_err(|_| AppError::Fixed(FixedAppError::SourceFormat))?;
    Ok((is_gzip(&prefix), Cursor::new(prefix).chain(input)))
}

pub(super) fn sample(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    // Detection can use a prefix. Admission checks every member in the full stream.
    let _ = MultiGzDecoder::new(&input[..input.len().min(SAMPLE_BYTES)])
        .take(SAMPLE_BYTES as u64)
        .read_to_end(&mut output);
    output
}

pub(super) type Reader<'a, R> = BoundedSourceReader<'a, MultiGzDecoder<BoundedSourceReader<'a, R>>>;

pub(super) fn reader<R: Read>(input: R, cancel: &CancellationToken, ceiling: u64) -> Reader<'_, R> {
    let compressed = BoundedSourceReader::new(input, cancel, LIMIT);
    BoundedSourceReader::new(MultiGzDecoder::new(compressed), cancel, ceiling.min(LIMIT))
}

pub(super) fn check<R: Read, T>(
    input: &Reader<'_, R>,
    cancel: &CancellationToken,
    result: Result<T, AppError>,
) -> Result<T, AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    if input.exceeded() || input.inner().get_ref().exceeded() {
        return Err(AppError::Fixed(FixedAppError::SourceLimit));
    }
    result
}
