use super::*;
use irmind_app::{
    PersistentConfig,
    modules::{ModuleConfig, ModuleRegistry, ParserSelectionRequest},
};

fn registry() -> ModuleRegistry {
    let mut registry = ModuleRegistry::new();
    registry
        .register(Box::new(JsonParser), &ModuleConfig::new())
        .unwrap();
    registry
        .register(
            Box::new(irmind_mod_parser_linux::LinuxParser),
            &ModuleConfig::new(),
        )
        .unwrap();
    registry
        .register(
            Box::new(
                irmind_mod_mapping_json_compat::JsonCompatibilityMapping::generic_only().unwrap(),
            ),
            &ModuleConfig::new(),
        )
        .unwrap();
    registry
        .register(
            Box::new(
                irmind_mod_mapping_journald_compat::JournaldCompatibilityMapping::new().unwrap(),
            ),
            &ModuleConfig::new(),
        )
        .unwrap();
    #[cfg(feature = "mapping-ecs")]
    {
        registry
            .register(
                Box::new(irmind_mod_parser_ecs::EcsParser),
                &ModuleConfig::new(),
            )
            .unwrap();
        registry
            .register(
                Box::new(irmind_mod_mapping_ecs::EcsMapping::new().unwrap()),
                &ModuleConfig::new(),
            )
            .unwrap();
    }
    #[cfg(feature = "mapping-ocsf")]
    {
        registry
            .register(
                Box::new(irmind_mod_parser_ocsf::OcsfParser),
                &ModuleConfig::new(),
            )
            .unwrap();
        registry
            .register(
                Box::new(irmind_mod_mapping_ocsf::OcsfMapping::new().unwrap()),
                &ModuleConfig::new(),
            )
            .unwrap();
    }
    #[cfg(feature = "mapping-cloudtrail")]
    registry
        .register(
            Box::new(irmind_mod_mapping_cloudtrail::CloudTrailMapping::new().unwrap()),
            &ModuleConfig::new(),
        )
        .unwrap();
    registry
}

#[test]
fn default_source_ingestion_is_mapped_and_exports_v12() {
    let root = tempfile::tempdir().unwrap();
    let (_, engine) = setup(root.path(), false);
    let registry = registry();
    let config = PersistentConfig::default();
    let catalog =
        super::super::experimental_parsers(registry.parser_catalog(), &config, &registry).unwrap();
    let bytes = br#"{"Records":[{"eventTime":"2026-11-01T00:00:00Z","eventName":"synthetic"}]}"#;
    let selected = catalog
        .select_source(ParserSelectionRequest {
            source: "events.json",
            sample: bytes,
            parser_override: None,
            forced: false,
            time_context: None,
            cluster_context: None,
        })
        .unwrap();
    assert_eq!(selected.selection.parser_version, "json-source-v1");
    assert!(
        catalog
            .available()
            .contains(&("parser-json".into(), "json-source-v1".into()))
    );
    assert_journal_selection(&catalog);
    let store = super::super::experimental(root.path(), &config, &registry)
        .unwrap()
        .unwrap();
    let case = engine.create_case("Experimental", "local only").unwrap();
    std::fs::write(root.path().join("events.json"), bytes).unwrap();
    LargeCaseUseCases {
        engine: &engine,
        store: &store,
        parser: selected.parser.as_ref(),
    }
    .ingest_local_batch_selected(
        &case.id,
        root.path(),
        &["events.json".into()],
        false,
        &BTreeMap::from([("events.json".into(), selected.selection)]),
        &CancellationToken::new(),
    )
    .unwrap();
    let entries = store.entries(&case.id).unwrap();
    assert!(
        irmind_app::artifact_catalog(&entries)
            .unwrap()
            .active
            .iter()
            .all(|a| matches!(a, ParquetArtifact::V3(_)))
    );
    engine.verify(&case.id).unwrap();
    engine.seal(&case.id).unwrap();
    let path = root.path().join("mapped.irmind");
    let key =
        irmind_app::CaseExporter::export_case(&store, &case.id, &path, &CancellationToken::new())
            .unwrap();
    assert_eq!(
        irmind_app::verify_export_details(&LocalExportVerifier, &path, Some(&key))
            .unwrap()
            .format_version,
        12
    );
}

fn assert_journal_selection(catalog: &irmind_app::modules::ParserCatalog) {
    let journal =
        br#"{"__REALTIME_TIMESTAMP":"1793491200000001","_HOSTNAME":"synthetic","MESSAGE":"test"}"#;
    let journal_selected = catalog
        .select_source(ParserSelectionRequest {
            source: "journal.json",
            sample: journal,
            parser_override: None,
            forced: false,
            time_context: None,
            cluster_context: None,
        })
        .unwrap();
    assert_eq!(journal_selected.selection.parser_version, "linux-source-v1");
}

#[cfg(feature = "mapping-linux")]
#[test]
fn linux_auth_context_is_confirmed_signed_and_reproducible_through_the_mapped_writer() {
    let root = tempfile::tempdir().unwrap();
    let (_, engine) = setup(root.path(), false);
    let mut registry = registry();
    registry
        .register(
            Box::new(irmind_mod_mapping_linux::SshdMapping::new().unwrap()),
            &ModuleConfig::new(),
        )
        .unwrap();
    let config = PersistentConfig::default();
    let catalog =
        super::super::experimental_parsers(registry.parser_catalog(), &config, &registry).unwrap();
    let bytes = b"Dec 31 23:59:59 host-a sshd[42]: Failed password for alice from 203.0.113.77 port 22 ssh2\nJan  1 00:00:00 host-a sshd[42]: Accepted password for alice from 203.0.113.77 port 22 ssh2\n";
    let mut request = ParserSelectionRequest {
        source: "auth.log",
        sample: bytes,
        parser_override: None,
        forced: false,
        time_context: None,
        cluster_context: None,
    };
    assert!(matches!(
        catalog.select_source(request),
        Err(AppError::ParserTimeContextRequired { .. })
    ));
    request.time_context = Some(
        irmind_app::ParserTimeContext::new(2026, 0, true, irmind_app::ParserTimeBasis::Analyst)
            .unwrap(),
    );
    let selected = catalog.select_source(request).unwrap();
    assert_eq!(selected.selection.parser_version, "linux-source-v1");
    assert!(selected.selection.timestamp_context.is_some());
    let store = super::super::experimental(root.path(), &config, &registry)
        .unwrap()
        .unwrap();
    let case = engine
        .create_case("Synthetic Linux authentication", "local only")
        .unwrap();
    std::fs::write(root.path().join("auth.log"), bytes).unwrap();
    let use_cases = LargeCaseUseCases {
        engine: &engine,
        store: &store,
        parser: selected.parser.as_ref(),
    };
    use_cases
        .ingest_local_batch_selected(
            &case.id,
            root.path(),
            &["auth.log".into()],
            false,
            &BTreeMap::from([("auth.log".into(), selected.selection)]),
            &CancellationToken::new(),
        )
        .unwrap();
    assert!(
        use_cases
            .verify_parquet(&case.id, &CancellationToken::new())
            .unwrap()
            > 0
    );
    assert_eq!(
        use_cases
            .verify_parquet_rebuild(&case.id, root.path(), &CancellationToken::new())
            .unwrap(),
        1
    );
    engine.verify(&case.id).unwrap();
}

#[cfg(feature = "mapping-ecs")]
mod ecs;

#[cfg(all(
    feature = "mapping-evtx",
    feature = "mapping-linux",
    feature = "mapping-cloudtrail"
))]
mod evtx;

#[cfg(feature = "mapping-dfir")]
mod dfir;
#[cfg(feature = "mapping-ocsf")]
mod ocsf;

#[cfg(feature = "mapping-syslog")]
mod syslog;

#[cfg(feature = "mapping-network")]
mod network;

#[cfg(feature = "mapping-linux")]
#[test]
fn structured_linux_query_returns_verified_ssh_password_logins_in_time_order() {
    use irmind_app::{
        EvidenceGraph,
        event_query::{EventQuery, EventReadContext},
    };
    let root = tempfile::tempdir().unwrap();
    let sources = tempfile::tempdir().unwrap();
    let mut registry = registry();
    registry
        .register(
            Box::new(irmind_mod_mapping_linux::SshdMapping::new().unwrap()),
            &ModuleConfig::new(),
        )
        .unwrap();
    let config = PersistentConfig::default();
    let catalog =
        super::super::experimental_parsers(registry.parser_catalog(), &config, &registry).unwrap();
    let (_, engine) = setup(root.path(), false);
    let store = super::super::experimental(root.path(), &config, &registry)
        .unwrap()
        .unwrap();
    let case = engine
        .create_case("Synthetic SSH authentication test", "local")
        .unwrap();
    let data = SSH_PASSWORD_FIXTURE;
    let name = "auth.log";
    std::fs::write(sources.path().join(name), data).unwrap();
    let selected = catalog
        .select_source(ParserSelectionRequest {
            source: name,
            sample: data,
            parser_override: Some("parser-linux"),
            forced: false,
            time_context: None,
            cluster_context: None,
        })
        .unwrap();
    let cancel = CancellationToken::new();
    LargeCaseUseCases {
        engine: &engine,
        store: &store,
        parser: selected.parser.as_ref(),
    }
    .ingest_local_batch_selected(
        &case.id,
        sources.path(),
        &[name.into()],
        false,
        &BTreeMap::from([(name.into(), selected.selection)]),
        &cancel,
    )
    .unwrap();
    let query = |args: &BTreeMap<String, String>| {
        store
            .query_indexed_events(
                &case.id,
                &EventQuery::parse(args).unwrap(),
                EventReadContext {
                    guard: engine.guard.as_ref(),
                    decoders: Some(&catalog),
                    organization_scope: None,
                },
                &cancel,
            )
            .unwrap()
    };
    assert_ssh_query_results(query);
    engine.verify(&case.id).unwrap();
}

#[cfg(feature = "mapping-linux")]
fn assert_ssh_query_results(
    query: impl Fn(&BTreeMap<String, String>) -> irmind_app::event_query::EventQueryAnswer,
) {
    use irmind_app::event_query::{EventQuery, EventQueryLimit};

    let mut args = ssh_password_args();
    let result = query(&args);
    assert!(result.reasons.is_empty(), "{:?}", result.reasons);
    assert_eq!(
        result
            .rows
            .iter()
            .map(|r| r.record_index)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    let expected_hash = irmind_app::hex(&irmind_app::sha256(SSH_PASSWORD_FIXTURE));
    assert!(
        result
            .rows
            .iter()
            .all(|row| row.source_sha256 == expected_hash
                && row.fields["source.sshd.user"] == "fixture-user")
    );
    args.insert("observation".into(), "first_last".into());
    let endpoints = query(&args);
    assert!(endpoints.reasons.is_empty());
    assert_eq!(
        endpoints
            .rows
            .iter()
            .map(|row| row.record_index)
            .collect::<Vec<_>>(),
        vec![0, 3]
    );
    let rendered = endpoints
        .render_for_model(&EventQuery::parse(&args).unwrap(), 10_000)
        .unwrap();
    assert!(rendered.contains("Coverage verified"));

    args.insert("source_sha256".into(), "9".repeat(64));
    let partial = query(&args);
    assert!(partial.reasons.contains(&EventQueryLimit::IndexIncomplete));
    let rendered = partial
        .render_for_model(&EventQuery::parse(&args).unwrap(), 10_000)
        .unwrap();
    assert!(rendered.contains("First and last occurrence are unverified"));
    args.remove("source_sha256");
    args.remove("observation");

    args.insert("category".into(), "malware".into());
    let absent = query(&args);
    assert!(absent.rows.is_empty());
    assert_eq!(
        absent.alternative_categories,
        vec![("authentication".into(), 4)]
    );
    let rendered = absent
        .render_for_model(&EventQuery::parse(&args).unwrap(), 10_000)
        .unwrap();
    assert!(rendered.contains("authentication (4)"));
    args.insert("category".into(), "authentication".into());
    args.insert("limit".into(), "1".into());
    args.remove("fields");
    let limited = query(&args);
    assert!(limited.reasons.contains(&EventQueryLimit::RowLimit));
    let fields = &limited.rows[0].fields;
    assert_eq!(fields["source.sshd.user"], "fixture-user");
    assert_eq!(fields["source.sshd.from"], "203.0.113.12");
    assert_eq!(fields["source.sshd.method"], "password");
    assert_eq!(fields["common.event.outcome"], "success");
}

#[cfg(feature = "mapping-linux")]
const SSH_PASSWORD_FIXTURE: &[u8] = b"2026-01-03T02:00:00Z fixture sshd[101]: Accepted password for fixture-user from 203.0.113.12 port 40000 ssh2\n\
2026-01-03T02:01:00Z fixture sshd[102]: Accepted publickey for fixture-user from 203.0.113.12 port 40001 ssh2\n\
2026-01-03T02:02:00Z fixture sshd[103]: Failed password for fixture-user from 203.0.113.12 port 40002 ssh2\n\
2026-01-03T02:03:00Z fixture sshd[104]: Accepted password for fixture-user from 203.0.113.12 port 40003 ssh2\n";

#[cfg(feature = "mapping-linux")]
fn ssh_password_args() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("from".into(), "2026-01-03T00:00:00Z".into()),
        ("to".into(), "2026-01-04T00:00:00Z".into()),
        ("parser".into(), "parser-linux".into()),
        ("outcome".into(), "success".into()),
        ("entity_kind".into(), "user".into()),
        ("entity_role".into(), "actor".into()),
        ("entity_value".into(), "fixture-user".into()),
        (
            "predicates".into(),
            r#"[{"field":"source.sshd.method","op":"eq","value":"password"}]"#.into(),
        ),
        (
            "fields".into(),
            r#"["source.sshd.user","source.syslog.appname"]"#.into(),
        ),
    ])
}
