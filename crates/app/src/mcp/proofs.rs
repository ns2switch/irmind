//! V12 local runtime proofs, ordered by kind and signed operation hash.
use super::{AuthenticatedMcpAdmission, McpAdmission, McpError};
use crate::{AppError, CancellationToken, SignedOperation, Verifier, hooks::HookAdmission};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
};

const HOOK_KIND: u8 = 0;
const MCP_KIND: u8 = 1;
pub(super) const MAX_PROOFS: usize = 512;
const MAX_PROOF_BYTES: usize = 256 * 1024;
const MAX_SECTION_BYTES: u64 = 32 * 1024 * 1024;
const FRAME_HEADER_BYTES: u64 = 1 + 32 + 8;

pub struct RuntimeAdmissionProofs {
    pub hooks: BTreeMap<[u8; 32], HookAdmission>,
    pub mcp: BTreeMap<[u8; 32], AuthenticatedMcpAdmission>,
}

pub fn write_runtime_proofs(
    output: &mut impl Write,
    hooks: &BTreeSet<[u8; 32]>,
    mcp: &BTreeSet<[u8; 32]>,
    operations: &[SignedOperation],
    verifier: &dyn Verifier,
    analyst: &[u8],
    cancel: &CancellationToken,
) -> Result<(), AppError> {
    let count = validate_requirements(hooks, mcp)?;
    check_cancel(cancel)?;
    let mut proofs = BTreeMap::new();
    if count != 0 {
        for operation in operations {
            check_cancel(cancel)?;
            if (hooks.contains(&operation.hash) || mcp.contains(&operation.hash))
                && proofs.insert(operation.hash, operation).is_some()
            {
                return Err(McpError::Proof.into());
            }
        }
    }
    if proofs.len() != count {
        return Err(McpError::Proof.into());
    }
    output
        .write_all(&(count as u64).to_be_bytes())
        .map_err(io_error)?;
    let mut section_bytes = 8;
    for (kind, hash) in proof_order(hooks, mcp) {
        check_cancel(cancel)?;
        let operation = proofs.get(hash).ok_or(McpError::Proof)?;
        if kind == HOOK_KIND {
            authenticate_hook(operation, verifier, analyst)?;
        } else {
            McpAdmission::authenticate(operation, verifier, analyst)?;
        }
        let bytes = serde_json::to_vec(operation).map_err(io_error)?;
        account(&mut section_bytes, bytes.len() as u64)?;
        output.write_all(&[kind]).map_err(io_error)?;
        output.write_all(hash).map_err(io_error)?;
        output
            .write_all(&(bytes.len() as u64).to_be_bytes())
            .map_err(io_error)?;
        output.write_all(&bytes).map_err(io_error)?;
    }
    check_cancel(cancel)
}

pub fn read_runtime_proofs(
    input: &mut impl Read,
    hooks: &BTreeSet<[u8; 32]>,
    mcp: &BTreeSet<[u8; 32]>,
    verifier: &dyn Verifier,
    analyst: &[u8],
    cancel: &CancellationToken,
) -> Result<RuntimeAdmissionProofs, AppError> {
    let count = validate_requirements(hooks, mcp)?;
    check_cancel(cancel)?;
    if u64::from_be_bytes(read_fixed(input)?) != count as u64 {
        return Err(AppError::InvalidChain(0));
    }
    let mut admissions = RuntimeAdmissionProofs {
        hooks: BTreeMap::new(),
        mcp: BTreeMap::new(),
    };
    let mut section_bytes = 8;
    for (kind, expected) in proof_order(hooks, mcp) {
        check_cancel(cancel)?;
        if read_fixed::<1>(input)? != [kind] || read_fixed::<32>(input)? != *expected {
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
        if kind == HOOK_KIND {
            let admission = authenticate_hook(&signed, verifier, analyst)?;
            admissions.hooks.insert(*expected, admission);
        } else {
            let admission = McpAdmission::authenticate(&signed, verifier, analyst)?;
            admissions.mcp.insert(*expected, admission);
        }
    }
    check_cancel(cancel)?;
    Ok(admissions)
}

fn authenticate_hook(
    operation: &SignedOperation,
    verifier: &dyn Verifier,
    analyst: &[u8],
) -> Result<HookAdmission, AppError> {
    HookAdmission::authenticate(operation, verifier, analyst).map_err(|_| AppError::InvalidChain(0))
}

fn validate_requirements(
    hooks: &BTreeSet<[u8; 32]>,
    mcp: &BTreeSet<[u8; 32]>,
) -> Result<usize, McpError> {
    let count = hooks.len().checked_add(mcp.len()).ok_or(McpError::Proof)?;
    check_count(count)?;
    if !hooks.is_disjoint(mcp) {
        return Err(McpError::Proof);
    }
    Ok(count)
}

fn proof_order<'a>(
    hooks: &'a BTreeSet<[u8; 32]>,
    mcp: &'a BTreeSet<[u8; 32]>,
) -> impl Iterator<Item = (u8, &'a [u8; 32])> {
    hooks
        .iter()
        .map(|hash| (HOOK_KIND, hash))
        .chain(mcp.iter().map(|hash| (MCP_KIND, hash)))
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
