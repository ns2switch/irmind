use super::{fields::identifier, nested};
use irmind_domain::{
    BoundedObservations, CommonEventV1, CommonField as F, CommonValue, ContentHash,
    EntityIdentityScope, EntityObservation, EntityRole, EventText, HashAlgorithm as A,
    ObservedEntity, ObservedEntityKind, SourceDiscriminator,
};
use irmind_mapping_contracts::source_mapping::{
    MappingError, MappingOutput, SourceRecordV1, SourceValue,
};

pub(crate) fn enrich(
    source: &SourceRecordV1,
    mapped: MappingOutput,
) -> Result<MappingOutput, MappingError> {
    let ids = source.format().discriminators();
    let id = ids
        .get(&SourceDiscriminator::RecordType)
        .map(String::as_str);
    let Some(event) = source.fields().field("Event") else {
        return Ok(mapped);
    };
    let (path, path_field, algorithms) = match id {
        Some("1") => (
            "Image",
            F::ProcessExecutable,
            [F::ProcessHashMd5, F::ProcessHashSha1, F::ProcessHashSha256],
        ),
        Some("6" | "7") => (
            "ImageLoaded",
            F::FilePath,
            [F::FileHashMd5, F::FileHashSha1, F::FileHashSha256],
        ),
        _ => return Ok(mapped),
    };
    let Some(image) = identifier(nested(event, &["EventData", path])) else {
        return Ok(mapped);
    };
    let Some(known_hashes) = nested(event, &["EventData", "Hashes"])
        .and_then(SourceValue::as_text)
        .and_then(hashes)
    else {
        return Ok(mapped);
    };
    let common = &mapped.record().common;
    let mut context = common.context().clone();
    let mut observations = common.observations().values().to_vec();
    if context.get(path_field).is_none() {
        let path = EventText::new(image).map_err(invalid)?;
        context
            .try_insert(path_field, CommonValue::Text(path))
            .map_err(invalid)?;
    }
    for (field, hash) in algorithms.into_iter().zip(known_hashes) {
        let Some(hash) = hash else { continue };
        let entity = ObservedEntity::try_new(
            ObservedEntityKind::Hash,
            hash.value(),
            EntityIdentityScope::Global,
        )
        .map_err(invalid)?;
        let observation =
            EntityObservation::try_new(entity, EntityRole::Subject, field).map_err(invalid)?;
        context
            .try_insert(field, CommonValue::Hash(hash))
            .map_err(invalid)?;
        observations.push(observation);
    }
    let common = CommonEventV1::try_new(
        source.origin().clone(),
        source.timestamp(),
        common.event().clone(),
        context,
        BoundedObservations::try_new(observations).map_err(invalid)?,
    )
    .map_err(invalid)?;
    let partition = mapped.partition().clone();
    let diagnostics = mapped.diagnostics().to_vec();
    MappingOutput::try_new(
        source,
        mapped.into_record().indexed,
        common,
        partition,
        diagnostics,
    )
}

fn hashes(text: &str) -> Option<[Option<ContentHash>; 3]> {
    if text.len() > 1024 || text.split(',').count() > 16 {
        return None;
    }
    let mut values: [Option<ContentHash>; 3] = [None, None, None];
    let mut conflicting = [false; 3];
    for pair in text.split(',') {
        let Some((id, value)) = pair.split_once('=') else {
            continue;
        };
        let (index, algorithm) = match id {
            "MD5" => (0, A::Md5),
            "SHA1" => (1, A::Sha1),
            "SHA256" => (2, A::Sha256),
            _ => continue,
        };
        let Ok(value) = ContentHash::new(algorithm, value) else {
            continue;
        };
        if let Some(existing) = &values[index]
            && existing != &value
        {
            conflicting[index] = true;
        }
        values[index] = Some(value);
    }
    for (value, duplicate) in values.iter_mut().zip(conflicting) {
        if duplicate {
            *value = None;
        }
    }
    values.iter().any(Option::is_some).then_some(values)
}

fn invalid<E>(_: E) -> MappingError {
    MappingError::InvalidOutput
}
