#![forbid(unsafe_code)]

use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=IRMIND_MCP_POLICY_BRIDGE");
    println!("cargo:rerun-if-env-changed=IRMIND_MCP_POLICY_ENTRY");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return Ok(());
    }
    let output = PathBuf::from(env::var_os("OUT_DIR").ok_or("Missing Cargo output directory")?);
    match (
        env::var_os("IRMIND_MCP_POLICY_BRIDGE"),
        env::var("IRMIND_MCP_POLICY_ENTRY").ok(),
    ) {
        (Some(path), Some(entry)) => {
            let path = PathBuf::from(path);
            println!("cargo:rerun-if-changed={}", path.display());
            if entry.len() > 128
                || !entry.starts_with("_R")
                || !entry.ends_with("IRMIND_MCP_POLICY_ENTRY_V1")
                || !entry
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err("Unrecognized MCP policy entry".into());
            }
            fs::copy(path, output.join("mcp-policy.so"))?;
            println!("cargo:rustc-env=IRMIND_MCP_EMBEDDED_ENTRY={entry}");
        }
        (None, None) => fs::write(output.join("mcp-policy.so"), [])?,
        _ => return Err("The MCP policy bridge and entry must be supplied together".into()),
    }
    Ok(())
}
