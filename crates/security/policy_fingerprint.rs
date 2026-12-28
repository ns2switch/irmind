use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};
use toml::{Table, Value};

const SECURITY_SRC: &str = "crates/security/src";
const APP_API: &str = "crates/security/src/app_api.rs";
const SECURITY_MANIFEST: &str = "crates/security/Cargo.toml";
const LOCK: &str = "Cargo.lock";

// The app API is checked against the same inventory as the hash. Types used
// only to pass a failure through the app port have no screening implementation.
const ERROR_BINDINGS: &[&str] = &["AdapterGuardError", "AppError", "FixedAppError"];
const APP_BINDINGS: &[(&str, &str)] = &[
    (
        "crates/app/src/ports/content_guard.rs",
        "ContentGuard, GuardRecordSchema, Screened",
    ),
    (
        "crates/app/src/dispatch/structured_json.rs",
        "StructuredRecord, StructuredRecordError",
    ),
    (
        "crates/app/src/case_email.rs",
        "case_email::{CaseEmailPseudonyms, provision_case_email_key}",
    ),
    (
        "crates/app/src/case_aws_key.rs",
        "case_aws_key::{AWS_ACCESS_KEY_FIELDS, CaseAwsKeyPseudonyms, provision_case_aws_key}",
    ),
    ("crates/app/src/keystore.rs", "SecretBackend"),
    ("crates/domain/src/ids.rs", "CaseId"),
    ("crates/mapping-contracts/src/lib.rs", "hex"),
];
const KEY_INPUTS: &[&str] = &[
    "crates/app/src/mapped_ingest/native_guard.rs",
    "crates/domain/src/source_record/value.rs",
    "crates/infra/src/parquet_store/native_index.rs",
    "crates/infra/src/parquet_store/native_index",
    "crates/infra/src/parquet_store/scan/native_keys.rs",
];

fn check_app_api(contents: &[u8]) -> io::Result<()> {
    let compact = |source: &str| {
        source
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
    };
    let source = compact(std::str::from_utf8(contents).map_err(io::Error::other)?);
    let prefix = "#[cfg(test)]pub(super)useirmind_app::startup_check;pub(super)useirmind_app::{";
    let Some(bindings) = source
        .strip_prefix(prefix)
        .and_then(|s| s.strip_suffix("};"))
    else {
        return Err(io::Error::other(
            "unexpected structure of the policy app API",
        ));
    };
    let entries = |bindings: &str| {
        // The allowlist contains individual imports or nested groups. Compare
        // their exact paths regardless of order or rustfmt's trailing commas.
        let mut depth = 0;
        let mut entries = bindings
            .split(|c| match c {
                '{' => {
                    depth += 1;
                    false
                }
                '}' => {
                    depth -= 1;
                    false
                }
                ',' => depth == 0,
                _ => false,
            })
            .filter(|item| !item.is_empty())
            .map(|item| item.replace(",}", "}"))
            .collect::<Vec<_>>();
        entries.sort_unstable();
        entries
    };
    let expected = ERROR_BINDINGS
        .iter()
        .copied()
        .chain(APP_BINDINGS.iter().map(|(_, binding)| *binding))
        .collect::<Vec<_>>()
        .join(",");
    if entries(bindings) != entries(&compact(&expected)) {
        return Err(io::Error::other(
            "policy app API imports must match the fingerprint inventory",
        ));
    }
    Ok(())
}

fn input_paths() -> impl Iterator<Item = &'static str> {
    std::iter::once(SECURITY_SRC)
        .chain(APP_BINDINGS.iter().map(|(path, _)| *path))
        .chain(KEY_INPUTS.iter().copied())
}

pub(crate) fn watched_paths(root: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    input_paths()
        .chain([SECURITY_MANIFEST, LOCK])
        .map(|path| root.join(path))
}

fn add_bytes(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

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
        if path == root.join(APP_API) {
            check_app_api(&contents)?;
        } else if path.starts_with(root.join(SECURITY_SRC))
            && path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        {
            check_app_boundary(&contents)?;
        }
        add_bytes(hash, name.as_bytes());
        add_bytes(hash, &contents);
    } else {
        return Err(io::Error::other(
            "non-regular input in evidence policy fingerprint",
        ));
    }
    Ok(())
}

pub(crate) fn check_app_boundary(contents: &[u8]) -> io::Result<()> {
    let source = std::str::from_utf8(contents).map_err(io::Error::other)?;
    if source
        .split(|c: char| c != '_' && !c.is_alphanumeric())
        .any(|token| token == "irmind_app")
    {
        return Err(io::Error::other(
            "security source must import app bindings through the fingerprinted policy API",
        ));
    }
    Ok(())
}

fn read_toml(root: &Path, path: &str) -> io::Result<Table> {
    fs::read_to_string(root.join(path))?
        .parse::<Table>()
        .map_err(io::Error::other)
}

fn package_field<'a>(package: &'a Value, key: &str) -> Option<&'a str> {
    package.get(key).and_then(Value::as_str)
}

fn dependencies(package: &Value) -> impl Iterator<Item = &str> {
    package
        .get("dependencies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

fn resolve<'a>(packages: &'a [Value], reference: &str) -> io::Result<(usize, &'a Value)> {
    let (identity, source) = reference
        .split_once(" (")
        .map_or((reference, None), |(identity, source)| {
            (identity, source.strip_suffix(')'))
        });
    let (name, version) = identity
        .split_once(' ')
        .map_or((identity, None), |(name, version)| (name, Some(version)));
    let mut matches = packages.iter().enumerate().filter(|(_, package)| {
        package_field(package, "name") == Some(name)
            && version.is_none_or(|v| package_field(package, "version") == Some(v))
            && source.is_none_or(|s| package_field(package, "source") == Some(s))
    });
    let found = matches.next().filter(|_| matches.next().is_none());
    found.ok_or_else(|| io::Error::other(format!("unresolved policy dependency {reference}")))
}

fn declared_dependency<'a>(package: &'a Value, name: &str) -> io::Result<&'a str> {
    dependencies(package)
        .find(|reference| reference.split(' ').next() == Some(name))
        .ok_or_else(|| io::Error::other(format!("missing policy dependency {name}")))
}

fn add_dependencies(root: &Path, hash: &mut Sha256) -> io::Result<()> {
    let lock = read_toml(root, LOCK)?;
    let packages = lock
        .get("package")
        .and_then(Value::as_array)
        .ok_or_else(|| io::Error::other("missing Cargo lock packages"))?;
    let (_, security) = resolve(packages, "irmind-security")?;
    let (_, app) = resolve(packages, "irmind-app")?;
    let manifest = read_toml(root, SECURITY_MANIFEST)?;
    let declared = manifest
        .get("dependencies")
        .and_then(Value::as_table)
        .ok_or_else(|| io::Error::other("missing guard dependencies"))?;
    let mut pending = Vec::new();
    for (name, spec) in declared {
        if name != "irmind-app" {
            add_bytes(hash, name.as_bytes());
            add_bytes(hash, spec.to_string().as_bytes());
            let package = spec.get("package").and_then(Value::as_str).unwrap_or(name);
            pending.push(declared_dependency(security, package)?);
        }
    }
    // External dependencies of the app bindings for typed JSON and case pseudonyms.
    for name in ["hex", "secrecy", "serde", "serde_json", "sha2", "uuid"] {
        pending.push(declared_dependency(app, name)?);
    }
    let mut visited = BTreeSet::new();
    let mut identities = BTreeSet::new();
    while let Some(reference) = pending.pop() {
        let (position, package) = resolve(packages, reference)?;
        if visited.insert(position) {
            let field = |key| {
                package_field(package, key).ok_or_else(|| {
                    io::Error::other(format!("missing {key} for policy dependency {reference}"))
                })
            };
            // A future local patch needs an explicit source binding. It must not
            // inherit a registry identity or silently escape the inventory.
            identities.insert((
                field("name")?,
                field("version")?,
                field("source")?,
                field("checksum")?,
            ));
            pending.extend(dependencies(package));
        }
    }
    for (name, version, source, checksum) in identities {
        for component in [name, version, source, checksum] {
            add_bytes(hash, component.as_bytes());
        }
    }
    Ok(())
}

pub(crate) fn policy_sources(root: &Path) -> io::Result<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"irmind-evidence-policy-sources-v3\0");
    for input in input_paths() {
        add_path(root, &root.join(input), &mut hash)?;
    }
    add_dependencies(root, &mut hash)?;
    Ok(hash.finalize().into())
}
