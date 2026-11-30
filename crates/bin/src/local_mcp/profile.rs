use super::stdlib;
use irmind_app::{hex, sha256};
use irmind_process_containment::{CpythonRuntime, seal_mcp_bytes, seal_mcp_system_input};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read as _},
    num::NonZeroU64,
    path::{Path, PathBuf},
};

const LIBRARIES: &[&str] = &[
    "libc.so.6",
    "libcrypt.so.1",
    "libdl.so.2",
    "libexpat.so.1",
    "libffi.so.8",
    "libgcc_s.so.1",
    "libm.so.6",
    "libpthread.so.0",
    "libpython3.11.so.1.0",
    "libpython3.12.so.1.0",
    "librt.so.1",
    "libutil.so.1",
    "libz.so.1",
];
const MAX_IMAGE: NonZeroU64 = NonZeroU64::new(16 << 20).unwrap();
const SYSTEM_ABI: &str = if cfg!(target_arch = "aarch64") {
    "aarch64-linux-gnu"
} else {
    "x86_64-linux-gnu"
};
const SYSTEM_LOADER: &str = if cfg!(target_arch = "aarch64") {
    "ld-linux-aarch64.so.1"
} else {
    "ld-linux-x86-64.so.2"
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    minor: u8,
    interpreter: String,
    loader: String,
    ctypes: String,
    stdlib: String,
    bridge: String,
    libraries: BTreeMap<String, String>,
}

pub(super) struct Files {
    loader: File,
    interpreter: File,
    ctypes: File,
    stdlib: File,
    bridge: File,
    libraries: Vec<File>,
}

impl Files {
    pub(super) fn runtime(&self, entry: &'static str) -> CpythonRuntime<'_> {
        CpythonRuntime {
            loader: &self.loader,
            interpreter: &self.interpreter,
            ctypes: &self.ctypes,
            stdlib: &self.stdlib,
            policy_bridge: &self.bridge,
            libraries: &self.libraries,
            policy_entry: entry,
        }
    }
}

impl Profile {
    pub(super) fn capture(minor: u8, libraries: &[String], bridge: &[u8]) -> io::Result<Self> {
        let (actual, _) = Self::load(minor, libraries.iter().map(String::as_str), bridge)?;
        Ok(actual)
    }

    pub(super) fn authenticate(&self, bridge: &[u8]) -> io::Result<Files> {
        let (actual, files) = Self::load(
            self.minor,
            self.libraries.keys().map(String::as_str),
            bridge,
        )?;
        if self.interpreter != actual.interpreter
            || self.loader != actual.loader
            || self.ctypes != actual.ctypes
            || self.stdlib != actual.stdlib
            || self.bridge != actual.bridge
            || self.libraries != actual.libraries
        {
            return Err(invalid());
        }
        Ok(files)
    }

    fn load<'a>(
        minor: u8,
        libraries: impl Iterator<Item = &'a str>,
        bridge: &[u8],
    ) -> io::Result<(Self, Files)> {
        if !matches!(minor, 11 | 12) || !cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
        {
            return Err(invalid());
        }
        let stdlib_root = PathBuf::from(format!("/usr/lib/python3.{minor}"));
        let system = Path::new("/usr/lib").join(SYSTEM_ABI);
        let (interpreter, interpreter_file) =
            system_file(&PathBuf::from(format!("/usr/bin/python3.{minor}")))?;
        let (loader, loader_file) = system_file(&system.join(SYSTEM_LOADER))?;
        let (ctypes, ctypes_file) = system_file(
            &stdlib_root
                .join("lib-dynload")
                .join(format!("_ctypes.cpython-3{minor}-{SYSTEM_ABI}.so")),
        )?;
        let archive = stdlib::archive(&stdlib_root)?;
        let mut library_hashes = BTreeMap::new();
        let mut library_files = Vec::new();
        for name in libraries {
            if !LIBRARIES.contains(&name) || library_hashes.contains_key(name) {
                return Err(invalid());
            }
            let (hash, file) = system_file(&system.join(name))?;
            library_hashes.insert(name.to_owned(), hash);
            library_files.push(file);
        }
        if library_files.is_empty() {
            return Err(invalid());
        }
        let profile = Self {
            minor,
            interpreter,
            loader,
            ctypes,
            stdlib: hex(&sha256(&archive)),
            bridge: hex(&sha256(bridge)),
            libraries: library_hashes,
        };
        Ok((
            profile,
            Files {
                loader: loader_file,
                interpreter: interpreter_file,
                ctypes: ctypes_file,
                stdlib: seal_mcp_bytes(&archive)?,
                bridge: seal_mcp_bytes(bridge)?,
                libraries: library_files,
            },
        ))
    }
}

fn system_file(path: &Path) -> io::Result<(String, File)> {
    let resolved = path.canonicalize()?;
    if !resolved.starts_with("/usr/lib") && !resolved.starts_with("/usr/bin") {
        return Err(invalid());
    }
    let mut file = seal_mcp_system_input(&resolved, MAX_IMAGE)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok((hex(&sha256(&bytes)), file))
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "exact system CPython MCP profile is unavailable",
    )
}
