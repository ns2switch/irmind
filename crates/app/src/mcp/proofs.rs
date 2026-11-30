//! V12 admission proofs, addressed by the signed global operation hash.
use super::{AuthenticatedMcpAdmission, McpAdmission, McpError};
use crate::{AppError, CancellationToken, SignedOperation, Verifier};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
};

const MCP_KIND: u8 = 1;
pub(super) const MAX_PROOFS: usize = 512;
const MAX_PROOF_BYTES: usize = 256 * 1024;
const MAX_SECTION_BYTES: u64 = 32 * 1024 * 1024;
const FRAME_HEADER_BYTES: u64 = 1 + 32 + 8;

pub fn write_mcp_proofs(
    output: &mut impl Write,
    required: &BTreeSet<[u8; 32]>,
    operations: &[SignedOperation],
    verifier: &dyn Verifier,
    analyst: &[u8],
    cancel: &CancellationToken,
) -> Result<(), AppError> {
    check_count(required.len())?;
    check_cancel(cancel)?;
    let mut proofs = BTreeMap::new();
    for operation in operations {
        check_cancel(cancel)?;
        if required.contains(&operation.hash) && proofs.insert(operation.hash, operation).is_some()
        {
            return Err(McpError::Proof.into());
        }
    }
    if proofs.len() != required.len() {
        return Err(McpError::Proof.into());
    }
    output
        .write_all(&(proofs.len() as u64).to_be_bytes())
        .map_err(io_error)?;
    let mut section_bytes = 8;
    for (hash, operation) in proofs {
        check_cancel(cancel)?;
        McpAdmission::authenticate(operation, verifier, analyst)?;
        let bytes = serde_json::to_vec(operation).map_err(io_error)?;
        account(&mut section_bytes, bytes.len() as u64)?;
        output.write_all(&[MCP_KIND]).map_err(io_error)?;
        output.write_all(&hash).map_err(io_error)?;
        output
            .write_all(&(bytes.len() as u64).to_be_bytes())
            .map_err(io_error)?;
        output.write_all(&bytes).map_err(io_error)?;
    }
    check_cancel(cancel)
}

pub fn read_mcp_proofs(
    input: &mut impl Read,
    required: &BTreeSet<[u8; 32]>,
    verifier: &dyn Verifier,
    analyst: &[u8],
    cancel: &CancellationToken,
) -> Result<BTreeMap<[u8; 32], AuthenticatedMcpAdmission>, AppError> {
    check_count(required.len())?;
    check_cancel(cancel)?;
    if u64::from_be_bytes(read_fixed(input)?) != required.len() as u64 {
        return Err(AppError::InvalidChain(0));
    }
    let mut admissions = BTreeMap::new();
    let mut section_bytes = 8;
    for expected in required {
        check_cancel(cancel)?;
        if read_fixed::<1>(input)? != [MCP_KIND] || read_fixed::<32>(input)? != *expected {
            return Err(McpError::Proof.into());
        }
        let length = u64::from_be_bytes(read_fixed(input)?);
        account(&mut section_bytes, length)?;
        let mut bytes = vec![0; usize::try_from(length).map_err(|_| McpError::Proof)?];
        input.read_exact(&mut bytes).map_err(io_error)?;
        let signed: SignedOperation =
            serde_json::from_slice(&bytes).map_err(|_| McpError::Proof)?;
        if signed.hash != *expected || serde_json::to_vec(&signed).map_err(io_error)? != bytes {
            return Err(McpError::Proof.into());
        }
        let admission = McpAdmission::authenticate(&signed, verifier, analyst)?;
        admissions.insert(*expected, admission);
    }
    check_cancel(cancel)?;
    Ok(admissions)
}

fn check_count(count: usize) -> Result<(), McpError> {
    if count > MAX_PROOFS {
        return Err(McpError::Proof);
    }
    Ok(())
}

fn account(total: &mut u64, length: u64) -> Result<(), McpError> {
    if length == 0 || length > MAX_PROOF_BYTES as u64 {
        return Err(McpError::Proof);
    }
    *total = total
        .checked_add(FRAME_HEADER_BYTES + length)
        .filter(|size| *size <= MAX_SECTION_BYTES)
        .ok_or(McpError::Proof)?;
    Ok(())
}

fn check_cancel(cancel: &CancellationToken) -> Result<(), AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::Cancelled);
    }
    Ok(())
}

fn read_fixed<const N: usize>(input: &mut impl Read) -> Result<[u8; N], AppError> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes).map_err(io_error)?;
    Ok(bytes)
}

fn io_error(_: impl std::fmt::Display) -> AppError {
    McpError::Proof.into()
}
