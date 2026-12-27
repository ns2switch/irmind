#![forbid(unsafe_code)]
mod policy_fingerprint;
use policy_fingerprint::{INPUTS, policy_sources};
use std::{env, fs, io, path::Path};

fn main() -> io::Result<()> {
    let manifest = env::var("CARGO_MANIFEST_DIR").map_err(io::Error::other)?;
    let out = env::var("OUT_DIR").map_err(io::Error::other)?;
    let root = Path::new(&manifest).join("../..");
    for input in INPUTS {
        println!("cargo:rerun-if-changed={}", root.join(input).display());
    }
    let target = env::var("TARGET").map_err(io::Error::other)?;
    let features = env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    let mut identity = policy_sources(&root)?.to_vec();
    identity.extend(target.bytes());
    identity.push(0);
    identity.extend(features.bytes());
    fs::write(Path::new(&out).join("policy-sources"), identity)
}
