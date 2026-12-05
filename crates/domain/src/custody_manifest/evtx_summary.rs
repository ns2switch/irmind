use super::{DomainError, EvidenceHash, SourceManifestV2};

const TAG: &[u8] = b"irmind-evtx-ingest-summary-v1\0";
const BODY_LEN: usize = TAG.len() + 32 + 4 + 1 + 4 + 4 + 4 + 1 + 8 + 8;
const HEADER_BYTES: u64 = 4096;
const CHUNK_BYTES: u64 = 65_536;
const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_RECORDS: u64 = 8_000_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvtxRecoveryCounts {
    pub flags: u32,
    pub header_crc_valid: bool,
    pub valid_chunks: u32,
    pub unallocated_chunks: u32,
    pub rejected_chunks: u32,
    pub truncated_tail: bool,
}

/// A fixed-size signed receipt for an EVTX source, including a zero-event log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvtxIngestSummaryV1 {
    pub manifest: EvidenceHash,
    pub flags: u32,
    pub header_crc_valid: bool,
    pub valid_chunks: u32,
    pub unallocated_chunks: u32,
    pub rejected_chunks: u32,
    pub truncated_tail: bool,
    pub retained_records: u64,
    pub rejected_records: u64,
}

impl EvtxIngestSummaryV1 {
    pub fn from_manifest(
        manifest: &SourceManifestV2,
        counts: EvtxRecoveryCounts,
        retained_records: u64,
    ) -> Result<Self, DomainError> {
        let value = Self {
            manifest: manifest.identity()?,
            flags: counts.flags,
            header_crc_valid: counts.header_crc_valid,
            valid_chunks: counts.valid_chunks,
            unallocated_chunks: counts.unallocated_chunks,
            rejected_chunks: counts.rejected_chunks,
            truncated_tail: counts.truncated_tail,
            retained_records,
            rejected_records: manifest.rejected_records,
        };
        value.validate_manifest(manifest, None)?;
        Ok(value)
    }

    /// Validate the receipt against signed source metadata and an optional
    /// authenticated row set. The caller must enforce uniqueness and order.
    pub fn validate_manifest(
        &self,
        manifest: &SourceManifestV2,
        row_set: Option<&crate::SourceRecordSetV1>,
    ) -> Result<(), DomainError> {
        let invalid = || DomainError::InvalidManifest;
        manifest.validate()?;
        let size = manifest.source.size;
        let content = size.checked_sub(HEADER_BYTES).ok_or_else(invalid)?;
        let full = u64::from(self.valid_chunks)
            .checked_add(u64::from(self.unallocated_chunks))
            .and_then(|n| n.checked_add(u64::from(self.rejected_chunks)))
            .ok_or_else(invalid)?;
        if manifest.parser_id != "parser-evtx"
            || manifest.parser_version != "evtx-source-v1"
            || size > MAX_SOURCE_BYTES
            || self.manifest != manifest.identity()?
            || self.rejected_records != manifest.rejected_records
            || self
                .retained_records
                .checked_add(self.rejected_records)
                .ok_or_else(invalid)?
                > MAX_RECORDS
            || full != content / CHUNK_BYTES
            || self.truncated_tail != (content % CHUNK_BYTES != 0)
            || (self.flags & 1 == 0
                && (!self.header_crc_valid || (self.rejected_chunks != 0 && !self.truncated_tail)))
            || (self.valid_chunks == 0
                && (self.unallocated_chunks == 0
                    || !self.header_crc_valid
                    || self.rejected_chunks != 0
                    || self.truncated_tail
                    || self.retained_records != 0
                    || self.rejected_records != 0))
            || (self.retained_records > 0 && self.valid_chunks == 0)
        {
            return Err(invalid());
        }
        if let Some(set) = row_set {
            set.validate_manifest(manifest)?;
            if self.retained_records == 0
                || set.manifest_identity() != &self.manifest
                || set.records() != self.retained_records
            {
                return Err(invalid());
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<String, DomainError> {
        let mut bytes = Vec::with_capacity(BODY_LEN);
        bytes.extend_from_slice(TAG);
        let hash = self.manifest.as_str().as_bytes();
        for pair in hash.chunks_exact(2) {
            let high = hex_digit(pair[0]).ok_or(DomainError::InvalidManifest)?;
            let low = hex_digit(pair[1]).ok_or(DomainError::InvalidManifest)?;
            bytes.push((high << 4) | low);
        }
        bytes.extend_from_slice(&self.flags.to_be_bytes());
        bytes.push(u8::from(self.header_crc_valid));
        bytes.extend_from_slice(&self.valid_chunks.to_be_bytes());
        bytes.extend_from_slice(&self.unallocated_chunks.to_be_bytes());
        bytes.extend_from_slice(&self.rejected_chunks.to_be_bytes());
        bytes.push(u8::from(self.truncated_tail));
        bytes.extend_from_slice(&self.retained_records.to_be_bytes());
        bytes.extend_from_slice(&self.rejected_records.to_be_bytes());
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            out.push(char::from(super::HEX_DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(super::HEX_DIGITS[usize::from(byte & 15)]));
        }
        Ok(out)
    }

    pub fn decode(payload: &str) -> Result<Self, DomainError> {
        let invalid = || DomainError::InvalidManifest;
        if payload.len() != BODY_LEN * 2 {
            return Err(invalid());
        }
        let mut bytes = Vec::with_capacity(BODY_LEN);
        for pair in payload.as_bytes().chunks_exact(2) {
            bytes.push(
                (hex_digit(pair[0]).ok_or_else(invalid)? << 4)
                    | hex_digit(pair[1]).ok_or_else(invalid)?,
            );
        }
        if !bytes.starts_with(TAG) {
            return Err(invalid());
        }
        let mut rest = &bytes[TAG.len()..];
        let manifest = EvidenceHash::from_bytes(take::<32>(&mut rest)?);
        let flags = u32::from_be_bytes(take::<4>(&mut rest)?);
        let header_crc_valid = boolean(take::<1>(&mut rest)?[0])?;
        let valid_chunks = u32::from_be_bytes(take::<4>(&mut rest)?);
        let unallocated_chunks = u32::from_be_bytes(take::<4>(&mut rest)?);
        let rejected_chunks = u32::from_be_bytes(take::<4>(&mut rest)?);
        let truncated_tail = boolean(take::<1>(&mut rest)?[0])?;
        let retained_records = u64::from_be_bytes(take::<8>(&mut rest)?);
        let rejected_records = u64::from_be_bytes(take::<8>(&mut rest)?);
        if !rest.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            manifest,
            flags,
            header_crc_valid,
            valid_chunks,
            unallocated_chunks,
            rejected_chunks,
            truncated_tail,
            retained_records,
            rejected_records,
        })
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn boolean(value: u8) -> Result<bool, DomainError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(DomainError::InvalidManifest),
    }
}

fn take<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], DomainError> {
    let (front, tail) = rest
        .split_at_checked(N)
        .ok_or(DomainError::InvalidManifest)?;
    *rest = tail;
    front.try_into().map_err(|_| DomainError::InvalidManifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn approved_empty_vector_is_byte_exact() -> Result<(), DomainError> {
        let payload = "69726d696e642d657674782d696e676573742d73756d6d6172792d763100010101010101010101010101010101010101010101010101010101010101010100000000010000000000000001000000000000000000000000000000000000000000";
        let receipt = EvtxIngestSummaryV1::decode(payload)?;
        assert_eq!(receipt.encode()?, payload);
        let bytes = payload
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                Ok(
                    (hex_digit(pair[0]).ok_or(DomainError::InvalidManifest)? << 4)
                        | hex_digit(pair[1]).ok_or(DomainError::InvalidManifest)?,
                )
            })
            .collect::<Result<Vec<_>, DomainError>>()?;
        assert_eq!(
            EvidenceHash::from_bytes(Sha256::digest(bytes).into()).as_str(),
            "47e211b809beb0b413d8c475df696607f35ecc412f28d2d1d11ab9b2d3e6affb"
        );
        Ok(())
    }

    #[test]
    fn boolean_and_trailing_bytes_are_rejected() {
        let payload = "69726d696e642d657674782d696e676573742d73756d6d6172792d763100060606060606060606060606060606060606060606060606060606060606060600000001020000000100000000000000000000000000000000020000000000000000";
        assert!(EvtxIngestSummaryV1::decode(payload).is_err());
        assert!(EvtxIngestSummaryV1::decode(&format!("{payload}00")).is_err());
    }
}
