use super::*;
use ed25519_dalek::{Signer as _, SigningKey};
use irmind_app::{
    AppError, CancellationToken, CryptoPorts, Engine, EnginePorts, EvidenceGraph,
    LargeCaseUseCases, ParseReport, ParserIdentity, ParserSelection, Signer, SourceDecoder,
    event_query::{EventQuery, EventReadContext},
    sha256,
    source_mapping::SourceInput,
};
use irmind_domain::{Actor, ExecutionMode, ParserSelectionMode, Provenance, SourceKind, Tainted};
use irmind_infra::{LocalStore, LocalVerifier, SystemClock};

struct FixtureDecoder;

impl SourceDecoder for FixtureDecoder {
    fn identity(&self) -> ParserIdentity<'_> {
        ParserIdentity {
            name: "parser-evtx",
            version: "evtx-source-v1",
        }
    }

    fn decode_reader(
        &self,
        input: SourceInput<'_>,
        emit: &mut dyn FnMut(Tainted<SourceRecordV1>) -> Result<(), AppError>,
    ) -> Result<ParseReport, AppError> {
        let hash = input.metadata.evidence_hash;
        let mut accepted = 0;
        for (index, (id, provider, channel, payload)) in records().into_iter().enumerate() {
            let origin = FixtureOrigin {
                evidence: hash,
                index: index as u64,
                file: input.metadata.source.reference(),
            };
            let record = fixture(id, provider, channel, &payload, &origin);
            emit(Tainted::from_external(
                record,
                Provenance::new(hash, Some(origin.index), SourceKind::File),
            ))?;
            accepted += 1;
        }
        Ok(ParseReport {
            accepted,
            rejected: 0,
            samples: vec![],
            evtx: Some(irmind_app::EvtxDecodeSummary {
                counts: irmind_domain::EvtxRecoveryCounts {
                    flags: 0,
                    header_crc_valid: true,
                    valid_chunks: 1,
                    unallocated_chunks: 0,
                    rejected_chunks: 0,
                    truncated_tail: false,
                },
                inactive: vec![],
            }),
        })
    }
}

fn records() -> Vec<(&'static str, &'static str, &'static str, Value)> {
    let sid = "S-1-5-21-101-202-303-1042";
    vec![
        (
            "4624",
            SECURITY,
            "Security",
            json!({"EventData":{"TargetUserName":"operator","TargetDomainName":"EXAMPLE","TargetUserSid":sid,"TargetLogonId":"0x2a","IpAddress":"192.0.2.19","LogonType":"10"}}),
        ),
        (
            "4634",
            SECURITY,
            "Security",
            json!({"EventData":{"TargetUserName":"operator","TargetDomainName":"EXAMPLE","TargetUserSid":sid,"TargetLogonId":"0x2a","LogonType":"10"}}),
        ),
        (
            "4647",
            SECURITY,
            "Security",
            json!({"EventData":{"TargetUserName":"operator","TargetDomainName":"EXAMPLE","TargetUserSid":sid,"SubjectLogonId":"0x2a"}}),
        ),
        (
            "4778",
            SECURITY,
            "Security",
            json!({"EventData":{"AccountName":"operator","AccountDomain":"EXAMPLE","LogonID":"0x2a","ClientAddress":"192.0.2.19"}}),
        ),
        (
            "4779",
            SECURITY,
            "Security",
            json!({"EventData":{"AccountName":"operator","AccountDomain":"EXAMPLE","LogonID":"0x2a","ClientAddress":"LOCAL"}}),
        ),
        (
            "4723",
            SECURITY,
            "Security",
            json!({"EventData":{"SubjectUserName":"operator","SubjectDomainName":"EXAMPLE","TargetUserName":"employee","TargetSid":sid,"TargetDomainName":"EXAMPLE"}}),
        ),
        (
            "4769",
            SECURITY,
            "Security",
            json!({"EventData":{"TargetUserName":"operator","TargetDomainName":"EXAMPLE","IpAddress":"192.0.2.19","Status":"0x0"}}),
        ),
        (
            "4698",
            SECURITY,
            "Security",
            json!({"EventData":{"SubjectUserName":"EXAMPLE\\operator","TaskName":"Synthetic task"}}),
        ),
        (
            "1102",
            "Microsoft-Windows-Eventlog",
            "Security",
            json!({"UserData":{"LogFileCleared":{"SubjectUserName":"operator","SubjectDomainName":"EXAMPLE","SubjectUserSid":sid}}}),
        ),
        (
            "5140",
            SECURITY,
            "Security",
            json!({"EventData":{"SubjectUserName":"operator","SubjectDomainName":"EXAMPLE","SubjectUserSid":sid,"IpAddress":"192.0.2.19"}}),
        ),
        (
            "1116",
            "Microsoft-Windows-Windows Defender",
            "Microsoft-Windows-Windows Defender/Operational",
            json!({"EventData":{"Detection User":"EXAMPLE\\operator"}}),
        ),
    ]
}

struct FixtureSigner(SigningKey);

impl Signer for FixtureSigner {
    fn actor(&self) -> Actor {
        Actor::Analyst
    }
    fn public_key(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }
    fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>, AppError> {
        Ok(self.0.sign(bytes).to_bytes().to_vec())
    }
}

fn open(
    root: &std::path::Path,
) -> (
    Arc<LocalStore>,
    Engine<'static>,
    irmind_app::source_mapping::MappingCatalog,
) {
    let mut registry = ModuleRegistry::new();
    registry
        .add_source_decoder(Arc::new(FixtureDecoder))
        .unwrap();
    super::super::super::register_evtx(&mut registry).unwrap();
    let catalog = registry.mapping_catalog().unwrap();
    let store = Arc::new(
        LocalStore::open_mapped(root, Arc::new(registry.mapping_catalog().unwrap())).unwrap(),
    );
    let signer = Arc::new(FixtureSigner(SigningKey::from_bytes(&[65; 32])));
    let engine = Engine::new(
        EnginePorts::new(
            store.clone(),
            store.clone(),
            store.clone(),
            store.clone(),
            CryptoPorts::new(
                signer.clone(),
                Arc::new(LocalVerifier::from_signer(signer.as_ref())),
            ),
            Arc::new(irmind_security::MandatoryGuard::new().unwrap()),
        ),
        ExecutionMode::Attended,
        Arc::new(SystemClock),
    )
    .unwrap();
    (store, engine, catalog)
}

#[test]
fn signed_windows_rows_can_be_queried_by_entity_and_followed_by_logon_id() {
    let root = tempfile::tempdir().unwrap();
    let (store, engine, catalog) = open(&root.path().join("store"));
    let case = engine
        .create_case("Synthetic Windows activity", "local only")
        .unwrap();
    let source = "synthetic.evtx";
    // The decoder fixture represents one complete chunk after the EVTX header.
    let raw = vec![0_u8; 4096 + 65_536];
    std::fs::write(root.path().join(source), &raw).unwrap();
    let parser = catalog
        .decoder_selection("parser-evtx", "evtx-source-v1")
        .unwrap();
    let cancel = CancellationToken::new();
    LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    }
    .ingest_local_batch_selected(
        &case.id,
        root.path(),
        &[source.into()],
        false,
        &BTreeMap::from([(
            source.into(),
            ParserSelection {
                parser_id: "parser-evtx".into(),
                parser_version: "evtx-source-v1".into(),
                confidence: 90,
                mode: ParserSelectionMode::Analyst,
                timestamp_context: None,
                cluster_context: None,
                format_sample_sha256: sha256(&raw[..65_536]),
            },
        )]),
        &cancel,
    )
    .unwrap();
    for (kind, value) in [
        ("user", "operator"),
        ("user", "employee"),
        ("user", "S-1-5-21-101-202-303-1042"),
        ("host", "observer.example.invalid"),
        ("ip", "192.0.2.19"),
    ] {
        let result = store.entity_timeline(&case.id, kind, value, 20).unwrap();
        assert!(
            result.contains(&irmind_app::hex(&sha256(&raw))),
            "{kind} {value}: {result}"
        );
    }
    let session_filter = json!([
        {"field":"common.host.name","op":"eq","value":"observer.example.invalid"},
        {"field":"common.winlog.logon.id","op":"eq","value":"0x2a"},
    ]);
    let result = run_query(&store, &engine, &case.id, &cancel, &session_filter);
    let codes = result
        .rows
        .iter()
        .map(|row| row.fields["common.event.code"].as_str().unwrap())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(codes, ["4624", "4634", "4647", "4778", "4779"].into());
    let result = run_query(
        &store,
        &engine,
        &case.id,
        &cancel,
        &json!([{"field":"common.event.code","op":"eq","value":"1116"}]),
    );
    assert_eq!(result.rows.len(), 1);
}

fn run_query(
    store: &LocalStore,
    engine: &Engine<'_>,
    case_id: &irmind_domain::CaseId,
    cancel: &CancellationToken,
    predicates: &Value,
) -> irmind_app::event_query::EventQueryAnswer {
    let query = EventQuery::parse(&BTreeMap::from([
        ("from".into(), "2026-01-02T03:04:00Z".into()),
        ("to".into(), "2026-01-02T03:05:00Z".into()),
        ("predicates".into(), predicates.to_string()),
        ("fields".into(), json!(["common.event.code"]).to_string()),
    ]))
    .unwrap();
    store
        .query_indexed_events(
            case_id,
            &query,
            EventReadContext {
                guard: engine.guard.as_ref(),
                decoders: None,
                organization_scope: None,
            },
            cancel,
        )
        .unwrap()
}
