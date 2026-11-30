//! Build a stored ZIP from a closed set of system-owned `CPython` modules.
use irmind_process_containment::seal_mcp_system_input;
use std::{
    fs,
    io::{self, Read as _},
    num::NonZeroU64,
    path::Path,
};

const PACKAGES: &[&str] = &[
    "collections",
    "ctypes",
    "encodings",
    "importlib",
    "json",
    "re",
];
const MAX_MODULE: NonZeroU64 = NonZeroU64::new(1 << 20).unwrap();
const MAX_ARCHIVE: usize = 8 << 20;
const MAX_ENTRIES: usize = 512;

pub(super) fn archive(root: &Path) -> io::Result<Vec<u8>> {
    let mut files = Vec::new();
    for package in std::iter::once("").chain(PACKAGES.iter().copied()) {
        for entry in fs::read_dir(root.join(package))? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let name = entry.file_name();
            if let Some(name) = name.to_str()
                && Path::new(name)
                    .extension()
                    .and_then(std::ffi::OsStr::to_str)
                    == Some("py")
                && !matches!(name, "site.py" | "sitecustomize.py" | "usercustomize.py")
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.'))
            {
                files.push(if package.is_empty() {
                    name.to_owned()
                } else {
                    format!("{package}/{name}")
                });
                if files.len() > MAX_ENTRIES {
                    return Err(invalid());
                }
            }
        }
    }
    files.sort_unstable();
    let mut archive = Vec::new();
    let mut directory = Vec::new();
    for name in &files {
        let mut source = seal_mcp_system_input(&root.join(name), MAX_MODULE)?;
        let mut bytes = Vec::new();
        source.read_to_end(&mut bytes)?;
        if archive.len() + bytes.len() > MAX_ARCHIVE {
            return Err(invalid());
        }
        append_entry(&mut archive, &mut directory, name, &bytes)?;
    }
    let offset = position(&archive)?;
    let size = position(&directory)?;
    let count = u16::try_from(files.len()).map_err(io::Error::other)?;
    archive.extend(directory);
    u32_le(&mut archive, 0x0605_4b50);
    for value in [0, 0, count, count] {
        u16_le(&mut archive, value);
    }
    u32_le(&mut archive, size);
    u32_le(&mut archive, offset);
    u16_le(&mut archive, 0);
    Ok(archive)
}

fn append_entry(
    archive: &mut Vec<u8>,
    directory: &mut Vec<u8>,
    name: &str,
    body: &[u8],
) -> io::Result<()> {
    let offset = position(archive)?;
    let size = position(body)?;
    let crc = crc32(body);
    let length = u16::try_from(name.len()).map_err(io::Error::other)?;
    u32_le(archive, 0x0403_4b50);
    u32_le(directory, 0x0201_4b50);
    u16_le(directory, 20);
    for header in [&mut *archive, &mut *directory] {
        // Version, flags, stored method, DOS time and date.
        for value in [20, 0, 0, 0, 33] {
            u16_le(header, value);
        }
        for value in [crc, size, size] {
            u32_le(header, value);
        }
        u16_le(header, length);
        u16_le(header, 0);
    }
    for value in [0, 0, 0] {
        u16_le(directory, value);
    }
    u32_le(directory, 0);
    u32_le(directory, offset);
    directory.extend(name.as_bytes());
    archive.extend(name.as_bytes());
    archive.extend(body);
    Ok(())
}

fn crc32(body: &[u8]) -> u32 {
    let mut crc = !0u32;
    for byte in body {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let polynomial = if crc & 1 == 0 { 0 } else { 0xedb8_8320 };
            crc = (crc >> 1) ^ polynomial;
        }
    }
    !crc
}

fn position(bytes: &[u8]) -> io::Result<u32> {
    u32::try_from(bytes.len()).map_err(io::Error::other)
}

fn u16_le(output: &mut Vec<u8>, value: u16) {
    output.extend(value.to_le_bytes());
}

fn u32_le(output: &mut Vec<u8>, value: u32) {
    output.extend(value.to_le_bytes());
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "CPython standard library exceeds the MCP profile",
    )
}
