//! Shared contracts exercise the decoder/mapping boundary, not a parser bridge.
use irmind_app::source_mapping::{
    MappingCatalog, MappingOutput, SourceInput, SourceMetadata, SourceRecordAccumulator,
    SourceReferenceV1,
};
use irmind_app::{AppError, CancellationToken, SourceDecoder, SourceMapper};
use std::{io::Cursor, sync::Arc};

pub fn run_source_mapping_contract(
    decoder: Arc<dyn SourceDecoder>,
    mapper: Arc<dyn SourceMapper>,
    source: &str,
    fixture: &[u8],
    expected: usize,
) -> Result<(), AppError> {
    run_cluster_source_mapping_contract(decoder, mapper, source, fixture, expected, None)
}
/// Same deterministic, cancellation and commitment checks with explicit acquisition context.
pub fn run_cluster_source_mapping_contract(
    decoder: Arc<dyn SourceDecoder>,
    mapper: Arc<dyn SourceMapper>,
    source: &str,
    fixture: &[u8],
    expected: usize,
    cluster_context: Option<&irmind_domain::SourceClusterContext>,
) -> Result<(), AppError> {
    if fixture.len() > 64 * 1024 || expected == 0 || expected > 100 {
        return Err(invalid());
    }
    let identity = decoder.identity();
    let key = (identity.name.to_owned(), identity.version.to_owned());
    let catalog = MappingCatalog::freeze(vec![decoder], vec![mapper]).map_err(|_| invalid())?;
    let decoder = catalog.decoder(&key.0, &key.1).map_err(|_| invalid())?;
    let first = projection(
        &catalog,
        decoder,
        source,
        fixture,
        expected,
        cluster_context,
    )?;
    if first
        != projection(
            &catalog,
            decoder,
            source,
            fixture,
            expected,
            cluster_context,
        )?
    {
        return Err(invalid());
    }
    std::thread::scope(|scope| {
        let workers = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    projection(
                        &catalog,
                        decoder,
                        source,
                        fixture,
                        expected,
                        cluster_context,
                    )
                })
            })
            .collect::<Vec<_>>();
        for worker in workers {
            if worker.join().map_err(|_| invalid())?? != first {
                return Err(invalid());
            }
        }
        Ok(())
    })?;
    let cancel = CancellationToken::new();
    cancel.cancel();
    let reference = SourceReferenceV1::file(source).map_err(|_| invalid())?;
    let mut emitted = false;
    let result = decoder.decode_reader(
        SourceInput {
            metadata: SourceMetadata {
                source: &reference,
                evidence_hash: irmind_app::sha256(fixture),
                time_context: None,
                cluster_context,
                cancel: &cancel,
            },
            reader: &mut Cursor::new(fixture),
        },
        &mut |_| {
            emitted = true;
            Ok(())
        },
    );
    if !matches!(result, Err(AppError::Cancelled)) || emitted {
        return Err(invalid());
    }
    Ok(())
}
fn projection(
    catalog: &MappingCatalog,
    decoder: &dyn SourceDecoder,
    source: &str,
    fixture: &[u8],
    expected: usize,
    cluster_context: Option<&irmind_domain::SourceClusterContext>,
) -> Result<Vec<MappingOutput>, AppError> {
    let cancel = CancellationToken::new();
    let reference = SourceReferenceV1::file(source).map_err(|_| invalid())?;
    let metadata = SourceMetadata {
        source: &reference,
        evidence_hash: irmind_app::sha256(fixture),
        time_context: None,
        cluster_context,
        cancel: &cancel,
    };
    let mut accumulator =
        SourceRecordAccumulator::new(metadata, decoder.identity(), fixture.len() as u64, catalog)?;
    let mut tuples = Cursor::new(Vec::new());
    let mut outputs = Vec::new();
    let report = decoder.decode_reader(
        SourceInput {
            metadata,
            reader: &mut Cursor::new(fixture),
        },
        &mut |record| {
            if outputs.len() == expected {
                return Err(invalid());
            }
            let mapped = accumulator.accept(&record, &mut tuples)?;
            if mapped.identity.is_none() || mapped.output.provenance() != record.provenance() {
                return Err(invalid());
            }
            mapped.output.inspect(|output| outputs.push(output.clone()));
            Ok(())
        },
    )?;
    accumulator.finish(&mut tuples, &report)?;
    if report.accepted != expected || report.rejected != 0 || outputs.len() != expected {
        return Err(invalid());
    }
    Ok(outputs)
}
fn invalid() -> AppError {
    AppError::Policy("source mapping contract failed".into())
}

/// Mutate one optional source field while preserving selector and custody input.
pub fn assert_optional_mapping_field_preserves_projection(
    mapper: &dyn SourceMapper,
    decoder: &dyn SourceDecoder,
    fixture: (&str, &[u8]),
    time_context: Option<&irmind_app::ParserTimeContext>,
    source_field: &str,
    common_field: &str,
) -> Result<(), String> {
    use irmind_domain::CommonField;

    let omitted = CommonField::parse(common_field).map_err(|error| error.to_string())?;
    let (name, bytes) = fixture;
    let mut baseline = None;
    crate::decode_source(
        decoder,
        name,
        &mut Cursor::new(bytes),
        irmind_app::sha256(bytes),
        &CancellationToken::new(),
        time_context,
        &mut |record| {
            if baseline.is_none() {
                record.inspect(|row| match mapper.map(row) {
                    Ok(output) if output.record().common.context().get(omitted).is_some() => {
                        baseline = Some(Ok((row.clone(), output)));
                    }
                    Err(error) => baseline = Some(Err(error.to_string())),
                    Ok(_) => {}
                });
            }
            Ok(())
        },
    )
    .map_err(|error| error.to_string())?;
    let (baseline, expected) =
        baseline.ok_or_else(|| format!("fixture has no projected {source_field}"))??;
    check_optional_mapping_field(mapper, &baseline, &[source_field], omitted, &expected)
}

pub fn check_optional_mapping_field(
    mapper: &dyn SourceMapper,
    baseline: &irmind_domain::SourceRecordV1,
    path: &[&str],
    omitted: irmind_domain::CommonField,
    expected: &irmind_app::source_mapping::MappingOutput,
) -> Result<(), String> {
    use irmind_domain::{CommonField, SourceNumber, SourceValue};

    let (key, parents) = path.split_last().ok_or("missing source field path")?;
    let source_field = path.join(".");
    for value in [
        SourceValue::Text("x".repeat(9000)),
        SourceValue::Text("invalid\0value".into()),
        SourceValue::Number(SourceNumber::try_new("-1").map_err(|error| error.to_string())?),
        SourceValue::object(vec![("value".into(), SourceValue::Null)])
            .map_err(|error| error.to_string())?,
        SourceValue::Array(vec![SourceValue::Null]),
        SourceValue::Null,
    ] {
        let mut fields = baseline.fields().clone();
        let mut parent = &mut fields;
        for segment in parents {
            let SourceValue::Object(entries) = parent else {
                return Err(format!("invalid parent of {source_field}"));
            };
            parent = entries
                .get_mut(*segment)
                .ok_or_else(|| format!("missing parent of {source_field}"))?;
        }
        let SourceValue::Object(entries) = parent else {
            return Err(format!("invalid parent of {source_field}"));
        };
        entries.insert((*key).into(), value);
        let source = irmind_domain::SourceRecordV1::try_from_source(
            baseline.origin().clone(),
            baseline.reference().clone(),
            baseline.timestamp(),
            baseline.format().clone(),
            fields,
            baseline.annotations().clone(),
        )
        .map_err(|error| error.to_string())?;
        let actual = mapper.map(&source).map_err(|error| error.to_string())?;
        let common = &actual.record().common;
        let expected = &expected.record().common;
        if common.event() != expected.event() || common.context().get(omitted).is_some() {
            return Err(format!(
                "projection changed beyond omission of {source_field}"
            ));
        }
        for field in CommonField::all().filter(|field| *field != omitted) {
            if common.context().get(field) != expected.context().get(field) {
                return Err(format!("omitting {source_field} erased {field:?}"));
            }
        }
        if common.observations().values().iter().ne(expected
            .observations()
            .values()
            .iter()
            .filter(|value| value.field() != omitted))
        {
            return Err(format!(
                "omitting {source_field} changed unrelated observations"
            ));
        }
    }
    Ok(())
}
