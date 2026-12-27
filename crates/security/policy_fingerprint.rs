use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};

pub(crate) const INPUTS: [&str; 4] = ["Cargo.toml", "Cargo.lock", "crates", "vendor"];

fn add_path(root: &Path, path: &Path, hash: &mut Sha256) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.is_dir() {
        let mut entries = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(fs::DirEntry::file_name);
        for entry in entries {
            add_path(root, &entry.path(), hash)?;
        }
    } else if metadata.is_file() {
        let name = path
            .strip_prefix(root)
            .map_err(io::Error::other)?
            .components()
            .map(|part| part.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let contents = fs::read(path)?;
        hash.update((name.len() as u64).to_be_bytes());
        hash.update(name);
        hash.update((contents.len() as u64).to_be_bytes());
        hash.update(contents);
    } else {
        return Err(io::Error::other(
            "non-regular input in evidence policy fingerprint",
        ));
    }
    Ok(())
}

pub(crate) fn policy_sources(root: &Path) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    for input in INPUTS {
        add_path(root, &root.join(input), &mut hash)?;
    }
    Ok(hash.finalize().into())
}
