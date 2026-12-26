use super::{CommonRow, ObservationRow};
use crate::parquet_store::native_index;
use crate::parquet_store::{AppError, RecordBatch, RecordRow, invalid_source, storage};
use arrow_array::{ArrayRef, StringArray, UInt8Array, UInt16Array, UInt32Array, UInt64Array};
use arrow_schema::{Field, Schema};
use std::sync::Arc;

type Pair<'a> = (usize, &'a RecordRow, &'a ObservationRow);
fn pairs(rows: &[RecordRow]) -> Result<Vec<Pair<'_>>, AppError> {
    let mut pairs = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let common = row.common.as_ref().ok_or_else(invalid_source)?;
        pairs.extend(
            common
                .observations
                .iter()
                .map(|observation| (index, row, observation)),
        );
    }
    pairs.sort_by(|a, b| {
        let (ar, ao) = (a.1, a.2);
        let (br, bo) = (b.1, b.2);
        (
            &ao.kind, &ao.value, &ao.scope, ao.role, ao.field, &ar.hash, ar.index,
        )
            .cmp(&(
                &bo.kind, &bo.value, &bo.scope, bo.role, bo.field, &br.hash, br.index,
            ))
    });
    Ok(pairs)
}

pub(in crate::parquet_store::writer) fn events(
    rows: &[RecordRow],
) -> Result<RecordBatch, AppError> {
    let indices = (0..rows.len()).collect::<Vec<_>>();
    let base = base_events(rows)?;
    let base = super::super::precise::columns(&base, rows, &indices)?;
    let common = selected(rows, &indices)?;
    let mut columns = classification(&common);
    columns.extend([
        (
            "common_payload",
            Arc::new(StringArray::from(
                common
                    .iter()
                    .map(|r| r.payload.as_str())
                    .collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
        (
            "event_role_bits",
            Arc::new(UInt16Array::from(
                common.iter().map(|r| r.role_bits).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
    ]);
    let has_native_keys = rows.first().is_some_and(|row| row.native_keys.is_some());
    if rows
        .iter()
        .any(|row| row.native_keys.is_some() != has_native_keys)
    {
        return Err(invalid_source());
    }
    if has_native_keys {
        for (index, name) in native_index::COLUMNS.into_iter().enumerate() {
            let values = rows
                .iter()
                .map(|row| row.native_keys.unwrap_or_default().column(index));
            columns.push((name, Arc::new(UInt64Array::from_iter_values(values))));
        }
    }
    extend(&base, columns, rows)
}

pub(in crate::parquet_store::writer) fn entity_tables(
    rows: &[RecordRow],
) -> Result<(RecordBatch, RecordBatch), AppError> {
    let pairs = pairs(rows)?;
    Ok((
        entities_for_pairs(rows, &pairs, false)?,
        entities_for_pairs(rows, &pairs, true)?,
    ))
}

#[cfg(test)]
pub(in crate::parquet_store::writer) fn entities(
    rows: &[RecordRow],
    coobservations: bool,
) -> Result<RecordBatch, AppError> {
    entities_for_pairs(rows, &pairs(rows)?, coobservations)
}

fn entities_for_pairs(
    rows: &[RecordRow],
    pairs: &[Pair<'_>],
    coobservations: bool,
) -> Result<RecordBatch, AppError> {
    let indices = pairs.iter().map(|p| p.0).collect::<Vec<_>>();
    let common = selected(rows, &indices)?;
    let columns = entity_base(pairs, coobservations);
    let base = RecordBatch::try_from_iter(columns).map_err(storage)?;
    let base = super::super::precise::columns(&base, rows, &indices)?;
    let mut columns = classification(&common);
    columns.extend(association(pairs));
    if coobservations {
        columns.push((
            "co_observations",
            Arc::new(StringArray::from(
                common
                    .iter()
                    .map(|r| r.co_observations.as_str())
                    .collect::<Vec<_>>(),
            )) as ArrayRef,
        ));
    }
    extend(&base, columns, rows)
}
fn selected<'a>(rows: &'a [RecordRow], indices: &[usize]) -> Result<Vec<&'a CommonRow>, AppError> {
    indices
        .iter()
        .map(|index| {
            rows.get(*index)
                .and_then(|r| r.common.as_ref())
                .ok_or_else(invalid_source)
        })
        .collect()
}
fn classification(rows: &[&CommonRow]) -> Vec<(&'static str, ArrayRef)> {
    vec![
        (
            "event_category_bits",
            Arc::new(UInt32Array::from(
                rows.iter().map(|r| r.categories).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
        (
            "event_type_bits",
            Arc::new(UInt32Array::from(
                rows.iter().map(|r| r.types).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
        (
            "event_outcome",
            Arc::new(UInt8Array::from(
                rows.iter().map(|r| r.outcome).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
        (
            "event_kind",
            Arc::new(UInt8Array::from(
                rows.iter().map(|r| r.kind).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
    ]
}
fn extend(
    batch: &RecordBatch,
    extra: Vec<(&str, ArrayRef)>,
    rows: &[RecordRow],
) -> Result<RecordBatch, AppError> {
    let mut fields = batch.schema().fields().iter().cloned().collect::<Vec<_>>();
    let mut columns = batch.columns().to_vec();
    for (name, array) in extra {
        fields.push(Arc::new(Field::new(name, array.data_type().clone(), false)));
        columns.push(array);
    }
    let uses_v2 = rows
        .first()
        .and_then(|row| row.common.as_ref())
        .is_some_and(|row| row.schema_v2);
    if rows.iter().any(|row| {
        row.common
            .as_ref()
            .is_none_or(|row| row.schema_v2 != uses_v2)
    }) {
        return Err(invalid_source());
    }
    let schema = if uses_v2 {
        irmind_domain::COMMON_EVENT_V2
    } else {
        irmind_domain::COMMON_EVENT_V1
    };
    let mut metadata =
        std::collections::HashMap::from([("irmind.common.schema".into(), schema.into())]);
    if fields
        .iter()
        .any(|field| field.name() == native_index::COLUMNS[0])
    {
        metadata.insert(native_index::METADATA.into(), native_index::VERSION.into());
        if let Some(identity) = rows.first().and_then(|row| row.native_guard.as_ref())
            && rows
                .iter()
                .all(|row| row.native_guard.as_ref() == Some(identity))
        {
            metadata.insert(native_index::GUARD_METADATA.into(), identity.clone());
        }
    }
    if batch.column_by_name("scope_cluster").is_some() {
        metadata.insert("irmind.cluster.context".into(), "source-cluster-v1".into());
    }
    RecordBatch::try_new(
        Arc::new(Schema::new(fields).with_metadata(metadata)),
        columns,
    )
    .map_err(storage)
}

fn strings<'a>(pairs: &[Pair<'a>], select: impl Fn(&Pair<'a>) -> &'a str) -> ArrayRef {
    Arc::new(StringArray::from_iter_values(pairs.iter().map(select)))
}
fn entity_base(pairs: &[Pair<'_>], coobservations: bool) -> Vec<(&'static str, ArrayRef)> {
    let mut columns = vec![
        ("source_hash", strings(pairs, |p| p.1.hash.as_str())),
        (
            "record_index",
            Arc::new(UInt64Array::from_iter_values(
                pairs.iter().map(|p| p.1.index),
            )) as ArrayRef,
        ),
        ("event_time", strings(pairs, |p| p.1.at.as_str())),
        ("entity_kind", strings(pairs, |p| p.2.kind.as_str())),
        ("entity_value", strings(pairs, |p| p.2.value.as_str())),
    ];
    columns.push(if coobservations {
        ("co_entities", strings(pairs, |p| p.1.entities.as_str()))
    } else {
        ("event", strings(pairs, |p| p.1.event.as_str()))
    });
    columns
}
fn association(pairs: &[Pair<'_>]) -> Vec<(&'static str, ArrayRef)> {
    vec![
        (
            "entity_role",
            Arc::new(UInt8Array::from_iter_values(pairs.iter().map(|p| p.2.role))) as ArrayRef,
        ),
        (
            "entity_field",
            Arc::new(UInt16Array::from_iter_values(
                pairs.iter().map(|p| p.2.field),
            )) as ArrayRef,
        ),
        ("identity_scope", strings(pairs, |p| p.2.scope.as_str())),
    ]
}

fn base_events(rows: &[RecordRow]) -> Result<RecordBatch, AppError> {
    RecordBatch::try_from_iter(vec![
        (
            "source_hash",
            Arc::new(StringArray::from(
                rows.iter().map(|r| r.hash.as_str()).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
        (
            "record_index",
            Arc::new(UInt64Array::from(
                rows.iter().map(|r| r.index).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
        (
            "event_time",
            Arc::new(StringArray::from(
                rows.iter().map(|r| r.at.as_str()).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
        (
            "event",
            Arc::new(StringArray::from(
                rows.iter().map(|r| r.event.as_str()).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
        (
            "text",
            Arc::new(StringArray::from(
                rows.iter().map(|r| r.text.as_str()).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
        (
            "entities",
            Arc::new(StringArray::from(
                rows.iter().map(|r| r.entities.as_str()).collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
        (
            "relations",
            Arc::new(StringArray::from(
                rows.iter()
                    .map(|r| r.relations.as_str())
                    .collect::<Vec<_>>(),
            )) as ArrayRef,
        ),
    ])
    .map_err(storage)
}
