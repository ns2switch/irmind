#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use irmind_domain::{DecodeAnnotationsV1, EventOrigin, EventOutcome, EvidenceHash, SourceFormatV1};
use irmind_mapping_contracts::source_mapping::{SourceMapper, SourceRecordV1, SourceValue};
use irmind_mapping_tables::TableMapping;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

fn definitions(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(definitions(&path));
        } else if path.extension().is_some_and(|ext| ext == "toml") {
            files.push(path);
        }
    }
    files.sort_unstable();
    files
}

fn fields(table: &toml::Value) -> impl Iterator<Item = &toml::Value> {
    let tables = std::iter::once(table).chain(
        table
            .get("rules")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten(),
    );
    tables.flat_map(|table| {
        table
            .get("fields")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
    })
}

fn source(fields: BTreeMap<String, SourceValue>) -> SourceRecordV1 {
    SourceRecordV1::try_new(
        EventOrigin::try_new(
            EvidenceHash::from_bytes([7; 32]),
            0,
            Some(4096),
            "parser-test",
            "test-v1",
        )
        .unwrap(),
        "synthetic",
        None,
        SourceFormatV1::try_new("test", "test-v1", BTreeMap::new()).unwrap(),
        SourceValue::Object(fields),
        DecodeAnnotationsV1::default(),
    )
    .unwrap()
}

// Test the field specification independently of source scope, parser
// discriminators and a classification rule. The mapper tests exercise those
// parts with fixtures for their own sources.
fn probe_field(field: &toml::Value) -> TableMapping {
    let mut field = field.as_table().unwrap().clone();
    let synthetic_source = vec![toml::Value::String("optional".into())];
    field.insert("source".into(), toml::Value::Array(synthetic_source));
    for name in ["source_index", "observation", "observations", "when"] {
        field.remove(name);
    }
    let table = toml::to_string(&field).unwrap();
    let definition = format!(
        r#"
interpreter = "irmind-mapping-tables-v2"
id = "mapper-test"
version = "test-v1"
target_schema = "irmind-common-event-v1"
source_contract = "irmind-source-record-v1"
parser = "parser-test"
parser_versions = ["test-v1"]
format = "test"
format_version = "test-v1"

[[fields]]
{table}
[[rules]]
categories = ["configuration"]
types = ["change"]
outcome = "success"
"#
    );
    let manifest = TableMapping::review(&definition).unwrap();
    TableMapping::bundled(&definition, manifest.identity().implementation()).unwrap()
}

fn needs_blank_policy(field: &toml::Value) -> bool {
    if field.get("conversion").and_then(toml::Value::as_str)
        == Some("kubernetes_service_account_name")
    {
        return false;
    }
    let scopes = field.get("observation").into_iter().chain(
        field
            .get("observations")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten(),
    );
    !scopes
        .into_iter()
        .any(|observation| observation["scope"]["kind"].as_str() == Some("provider_process"))
}

#[test]
fn bundled_tables_omit_declared_placeholders_from_the_projection_only() {
    let modules = Path::new(env!("CARGO_MANIFEST_DIR")).join("../modules");
    for module in fs::read_dir(modules).unwrap() {
        let module = module.unwrap();
        if !module.file_name().to_string_lossy().starts_with("mapping-") {
            continue;
        }
        for path in definitions(&module.path().join("src")) {
            let text = fs::read_to_string(&path).unwrap();
            let table: toml::Value = toml::from_str(&text).unwrap();
            if table.get("interpreter").and_then(toml::Value::as_str)
                != Some("irmind-mapping-tables-v2")
            {
                continue;
            }
            let reviewed = TableMapping::review(&text);
            assert!(reviewed.is_ok(), "{path:?}: {reviewed:?}");
            let cluster = module.file_name() == "mapping-kubernetes"
                || (module.file_name() == "mapping-gcp-audit"
                    && path.file_name().is_some_and(|name| name == "gke.toml"));
            for field in fields(&table) {
                let markers = field.get("omit_text").and_then(toml::Value::as_array);
                if !cluster && needs_blank_policy(field) {
                    assert!(
                        markers.is_some_and(|markers| {
                            markers.iter().any(|marker| marker.as_str() == Some(""))
                        }),
                        "{path:?}: {} must explicitly handle blank optional input",
                        field["target"]
                    );
                }
                let Some(markers) = markers else {
                    continue;
                };
                let mapper = probe_field(field);
                let absent = mapper.map(&source(BTreeMap::new())).unwrap();
                for marker in markers {
                    let marker = marker.as_str().unwrap();
                    let row = source(BTreeMap::from([(
                        "optional".into(),
                        SourceValue::Text(marker.into()),
                    )]));
                    let result = mapper.map(&row);
                    assert!(result.is_ok(), "{path:?}: {:?}", result.as_ref().err());
                    let output = result.unwrap();
                    assert_eq!(
                        output.record().common,
                        absent.record().common,
                        "{path:?}: {marker:?}"
                    );
                    assert_eq!(
                        output.record().common.event().outcome(),
                        EventOutcome::Success
                    );
                    assert!(output.record().indexed.record.text.contains("optional"));
                    assert_eq!(output.record().indexed.source_offset, Some(4096));
                }
            }
        }
    }
}

#[test]
fn sigma_binds_current_bundled_mapping_versions() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut bundled = BTreeMap::<String, Vec<String>>::new();
    for module in fs::read_dir(crates.join("modules")).unwrap() {
        let module = module.unwrap();
        if !module.file_name().to_string_lossy().starts_with("mapping-") {
            continue;
        }
        for path in definitions(&module.path().join("src")) {
            let text = fs::read_to_string(path).unwrap();
            let table: toml::Value = toml::from_str(&text).unwrap();
            if table.get("interpreter").and_then(toml::Value::as_str)
                != Some("irmind-mapping-tables-v2")
            {
                continue;
            }
            bundled
                .entry(table["id"].as_str().unwrap().into())
                .or_default()
                .push(table["version"].as_str().unwrap().into());
        }
    }
    for path in definitions(&crates.join("infra/src/sigma_pack")) {
        let text = fs::read_to_string(&path).unwrap();
        let table: toml::Value = toml::from_str(&text).unwrap();
        for variant in table
            .get("variants")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
        {
            let version = variant["mapping_version"].as_str().unwrap();
            let id = variant["mapping_id"].as_str().unwrap();
            if version.starts_with('@') {
                continue;
            }
            if let Some(versions) = bundled.get(id) {
                assert!(
                    versions.iter().any(|current| current == version),
                    "{path:?}: Sigma binds retired mapping {id} {version}"
                );
            }
        }
    }
}
