#![allow(clippy::unwrap_used)]
#[path = "../policy_fingerprint.rs"]
mod fingerprint;

#[test]
fn build_identity_matches_the_entire_source_inventory() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let expected = fingerprint::policy_sources(&source).unwrap();
    let built = include_bytes!(concat!(env!("OUT_DIR"), "/policy-sources"));
    assert_eq!(&built[..32], &expected);
}

#[test]
fn policy_fingerprint_follows_new_sources_and_changes_to_dependencies() {
    use std::{fs, path::PathBuf};
    let root =
        std::env::temp_dir().join(format!("irmind-policy-fingerprint-{}", std::process::id()));
    struct Remove(PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fs::create_dir(&root).unwrap();
    let _remove = Remove(root.clone());
    fs::create_dir_all(root.join("crates/security/src/nested")).unwrap();
    fs::create_dir_all(root.join("vendor/dependency/src")).unwrap();
    fs::write(root.join("Cargo.toml"), b"workspace").unwrap();
    fs::write(root.join("Cargo.lock"), b"locked").unwrap();
    let initial = fingerprint::policy_sources(&root).unwrap();
    let mut previous = initial;
    for file in [
        "crates/security/src/structured.rs",
        "crates/security/src/nested/new_rule.rs",
        "vendor/dependency/src/lib.rs",
        "Cargo.lock",
    ] {
        fs::write(root.join(file), b"changed").unwrap();
        let next = fingerprint::policy_sources(&root).unwrap();
        assert_ne!(previous, next, "{file}");
        previous = next;
    }
}
