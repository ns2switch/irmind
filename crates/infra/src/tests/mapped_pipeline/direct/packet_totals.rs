use super::*;
use irmind_app::LargeCaseStore;
use irmind_domain::{ArtifactSchemaV2, EvidenceHash};

#[test]
fn original_capture_detects_a_resigned_change_to_network_totals() {
    let root = tempfile::tempdir().unwrap();
    let catalog = capture_catalog();
    let (store, engine, catalog) = fixture_catalog(root.path(), catalog);
    let case = engine
        .create_capture_case("Synthetic volumes", Severity::Medium, "local only")
        .unwrap();
    let decoder = irmind_mod_parser_pcap::PcapSourceDecoder;
    let parser = catalog
        .decoder_selection("parser-pcap", decoder.identity().version)
        .unwrap();
    let large = LargeCaseUseCases {
        engine: &engine,
        store: store.as_ref(),
        parser: &parser,
    };
    let cancel = CancellationToken::new();
    write_capture(&root.path().join("packets.pcap"), 270_000);
    large
        .ingest_local_batch(
            &case.id,
            root.path(),
            &["packets.pcap".into()],
            false,
            &cancel,
        )
        .unwrap();
    let originals = store.entries(&case.id).unwrap();
    let catalog = irmind_app::artifact_catalog(&originals).unwrap();
    let ParquetArtifact::V3(events) = catalog
        .active
        .iter()
        .find(|artifact| {
            artifact.precise_metadata().unwrap().schema == ArtifactSchemaV2::CommonEvents
        })
        .unwrap();
    assert_eq!(
        events.core().builder_version,
        irmind_domain::PCAP_TOTALS_BUILDER
    );
    store
        .parquet
        .rebuild_mapped_history(
            &case.id,
            root.path(),
            &originals,
            engine.guard.as_ref(),
            &cancel,
        )
        .unwrap();
    let path = store
        .parquet
        .case_dir(&case.id)
        .unwrap()
        .join(&events.core().path);
    let clean = fs::read(&path).unwrap();
    let dirty = replace_byte_totals(&clean);
    fs::write(path, &dirty).unwrap();
    let mut core = events.core().clone();
    core.sha256 = EvidenceHash::from_bytes(sha256(&dirty));
    core.size = dirty.len() as u64;
    let replacement =
        irmind_domain::ParquetArtifactV3::try_new(core, events.pipeline().clone()).unwrap();
    let revised = resign_native_artifact(&originals, events, &replacement);
    store
        .verify_artifact(&case.id, &ParquetArtifact::V3(replacement), &cancel)
        .unwrap();
    assert!(
        store
            .parquet
            .rebuild_mapped_history(
                &case.id,
                root.path(),
                &revised,
                engine.guard.as_ref(),
                &cancel
            )
            .is_err()
    );
}

fn capture_catalog() -> Arc<MappingCatalog> {
    Arc::new(
        MappingCatalog::freeze(
            vec![Arc::new(irmind_mod_parser_pcap::PcapSourceDecoder)],
            vec![Arc::new(
                irmind_mod_mapping_pcap::PcapMapping::new().unwrap(),
            )],
        )
        .unwrap(),
    )
}

fn write_capture(path: &Path, packets: u32) {
    let mut out = std::io::BufWriter::new(fs::File::create(path).unwrap());
    // Little-endian PCAP with Ethernet, IPv4 and zero-payload UDP frames.
    out.write_all(&[
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
    ])
    .unwrap();
    let frame = [
        2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0, 0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192,
        168, 10, 4, 203, 0, 113, 9, 0xb0, 0x17, 0x23, 0x28, 0, 8, 0, 0,
    ];
    let length = u32::try_from(frame.len()).unwrap().to_le_bytes();
    for index in 0..packets {
        out.write_all(&1_769_999_000_u32.to_le_bytes()).unwrap();
        out.write_all(&index.to_le_bytes()).unwrap();
        out.write_all(&length).unwrap();
        out.write_all(&length).unwrap();
        out.write_all(&frame).unwrap();
    }
    out.flush().unwrap();
}

fn replace_byte_totals(clean: &[u8]) -> Vec<u8> {
    use parquet::file::metadata::{
        FileMetaData, ParquetMetaData, ParquetMetaDataReader, ParquetMetaDataWriter,
    };

    let original = ParquetMetaDataReader::new()
        .parse_and_finish(&bytes::Bytes::copy_from_slice(clean))
        .unwrap();
    let file = original.file_metadata();
    let mut properties = file.key_value_metadata().unwrap().clone();
    let summary = properties
        .iter_mut()
        .find(|field| field.key == "irmind.pcap.transfer-totals.v1")
        .unwrap();
    let bytes = hex::decode(summary.value.as_ref().unwrap()).unwrap();
    let mut expanded = Vec::new();
    flate2::read::GzDecoder::new(&bytes[..])
        .read_to_end(&mut expanded)
        .unwrap();
    let mut data: serde_json::Value = serde_json::from_slice(&expanded).unwrap();
    data["overall"]["wire"] = (data["overall"]["wire"].as_u64().unwrap() + 1).into();
    data["groups"][0][1]["wire"] = (data["groups"][0][1]["wire"].as_u64().unwrap() + 1).into();
    let mut compressed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    serde_json::to_writer(&mut compressed, &data).unwrap();
    summary.value = Some(hex::encode(compressed.finish().unwrap()));
    let file = FileMetaData::new(
        file.version(),
        file.num_rows(),
        file.created_by().map(str::to_owned),
        Some(properties),
        file.schema_descr_ptr(),
        file.column_orders().cloned(),
    );
    let length =
        u32::from_le_bytes(clean[clean.len() - 8..clean.len() - 4].try_into().unwrap()) as usize;
    let mut bytes = clean[..clean.len() - 8 - length].to_vec();
    let metadata = ParquetMetaData::new(file, original.row_groups().to_vec());
    ParquetMetaDataWriter::new(&mut bytes, &metadata)
        .finish()
        .unwrap();
    bytes
}
