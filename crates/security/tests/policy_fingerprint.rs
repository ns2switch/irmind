#![allow(clippy::unwrap_used)]
#[path = "../policy_fingerprint.rs"]
mod fingerprint;

use std::{fs, path::Path};

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn copy_input(source: &Path, target: &Path) {
    if source.is_dir() {
        fs::create_dir_all(target).unwrap();
        for entry in source.read_dir().unwrap() {
            let entry = entry.unwrap();
            copy_input(&entry.path(), &target.join(entry.file_name()));
        }
    } else {
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::copy(source, target).unwrap();
    }
}

struct Remove(std::path::PathBuf);
impl Drop for Remove {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn with_test_version(lock: &str, name: &str, newline: &str) -> String {
    let header = format!("name = \"{name}\"{newline}version = \"");
    let (before, after) = lock.split_once(&header).unwrap();
    format!("{before}{header}99.{after}")
}

#[test]
fn build_identity_matches_the_policy_inventory() {
    let source = root();
    let expected = fingerprint::policy_sources(source).unwrap();
    let built = include_bytes!(concat!(env!("OUT_DIR"), "/policy-sources"));
    assert_eq!(built, &expected);
}

#[test]
fn fingerprint_changes_with_screening_bytes_and_versions_only() {
    let source = root();
    let target =
        std::env::temp_dir().join(format!("irmind-policy-fingerprint-{}", std::process::id()));
    fs::create_dir(&target).unwrap();
    let _remove = Remove(target.clone());
    for path in fingerprint::watched_paths(source) {
        copy_input(&path, &target.join(path.strip_prefix(source).unwrap()));
    }
    let initial = fingerprint::policy_sources(&target).unwrap();
    let lock = target.join("Cargo.lock");
    let original_lock = fs::read_to_string(&lock).unwrap();
    let parser = target.join("crates/modules/parser-evtx/src/lib.rs");
    fs::create_dir_all(parser.parent().unwrap()).unwrap();
    fs::write(parser, "// Unrelated parser change\n").unwrap();
    let new_parser = target.join("crates/modules/parser-packet-example/src/lib.rs");
    fs::create_dir_all(new_parser.parent().unwrap()).unwrap();
    fs::write(
        new_parser,
        "// New source that is independent of existing key policy\n",
    )
    .unwrap();
    let unrelated_package = format!(
        "{original_lock}\n[[package]]\nname = \"irmind-mod-parser-packet-example\"\nversion = \"0.1.0\"\n"
    );
    fs::write(&lock, unrelated_package).unwrap();
    assert_eq!(fingerprint::policy_sources(&target).unwrap(), initial);
    let lf_lock = original_lock.replace("\r\n", "\n");
    for (lock_contents, newline) in [
        (lf_lock.clone(), "\n"),
        (lf_lock.replace('\n', "\r\n"), "\r\n"),
    ] {
        fs::write(&lock, with_test_version(&lock_contents, "irmind", newline)).unwrap();
        assert_eq!(fingerprint::policy_sources(&target).unwrap(), initial);
        fs::write(&lock, with_test_version(&lock_contents, "regex", newline)).unwrap();
        assert_ne!(fingerprint::policy_sources(&target).unwrap(), initial);
    }
    fs::write(lock, original_lock).unwrap();
    for file in [
        "crates/security/src/structured.rs",
        "crates/security/src/structured_v2/xml.rs",
        "crates/app/src/dispatch/structured_json.rs",
        "crates/app/src/case_email.rs",
        "crates/app/src/case_aws_key.rs",
        "crates/app/src/mapped_ingest/native_guard.rs",
    ] {
        let path = target.join(file);
        let original = fs::read(&path).unwrap();
        fs::write(&path, b"// Different guarded policy\n").unwrap();
        assert_ne!(
            fingerprint::policy_sources(&target).unwrap(),
            initial,
            "{file}"
        );
        fs::write(path, original).unwrap();
    }
    let api = target.join("crates/security/src/app_api.rs");
    let original_api = fs::read_to_string(&api).unwrap();
    fs::write(
        &api,
        original_api.replace(
            "AdapterGuardError,",
            "AdapterGuardError, UntrackedApplicationDependency,",
        ),
    )
    .unwrap();
    assert!(fingerprint::policy_sources(&target).is_err());
    fs::write(api, original_api).unwrap();

    fs::write(
        target.join("crates/security/src/new_dependency.rs"),
        "use irmind_app::UntrackedApplicationDependency;",
    )
    .unwrap();
    assert!(fingerprint::policy_sources(&target).is_err());
}
