#![forbid(unsafe_code)]
mod policy_fingerprint;
use policy_fingerprint::{app_api, policy_sources, watched_paths};
use std::{env, fs, io, path::Path};

fn main() -> io::Result<()> {
    let manifest = env::var("CARGO_MANIFEST_DIR").map_err(io::Error::other)?;
    let out = env::var("OUT_DIR").map_err(io::Error::other)?;
    let root = Path::new(&manifest).join("../..");
    let out = Path::new(&out);
    for input in watched_paths(&root) {
        println!("cargo:rerun-if-changed={}", input.display());
    }
    fs::write(out.join("policy-app-api.rs"), app_api())?;
    fs::write(out.join("policy-sources"), policy_sources(&root)?)
}
