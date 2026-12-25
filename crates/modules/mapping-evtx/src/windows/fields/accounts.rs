//! Normalize Windows account names in the common projection only.
use irmind_domain::{
    CommonEventV1, CommonField, CommonValue, EntityIdentityScope, EntityObservation, EntityRole,
    EventContextV1, EventText, ObservedEntity, ObservedEntityKind,
};
use irmind_mapping_contracts::source_mapping::{MappingError, SourceRecordV1};
use std::collections::BTreeMap;

const ACCOUNTS: [(CommonField, CommonField, CommonField); 5] = [
    (
        CommonField::UserName,
        CommonField::UserDomain,
        CommonField::UserId,
    ),
    (
        CommonField::UserTargetName,
        CommonField::UserTargetDomain,
        CommonField::UserTargetId,
    ),
    (
        CommonField::SourceUserName,
        CommonField::SourceUserDomain,
        CommonField::SourceUserId,
    ),
    (
        CommonField::DestinationUserName,
        CommonField::DestinationUserDomain,
        CommonField::DestinationUserId,
    ),
    (
        CommonField::UserEffectiveName,
        CommonField::UserEffectiveDomain,
        CommonField::UserEffectiveId,
    ),
];

pub(super) fn project(
    source: &SourceRecordV1,
    common: &CommonEventV1,
    proposed: bool,
) -> Result<(EventContextV1, Vec<EntityObservation>), MappingError> {
    let original = common.context();
    let mut updates = BTreeMap::new();
    let mut scopes = BTreeMap::new();
    for (name, domain, id) in ACCOUNTS {
        for field in [id, name, domain] {
            if text(original, field).is_some_and(missing) {
                updates.insert(field, None);
            }
        }
        let Some(value) = text(original, name).filter(|value| !missing(value)) else {
            continue;
        };
        let joined = split_account(value);
        if let Some((namespace, principal)) = joined.as_ref() {
            updates.insert(name, Some(CommonValue::Text(principal.clone())));
            updates.insert(domain, Some(CommonValue::Text(namespace.clone())));
        }
        if proposed || joined.is_some() {
            let namespace = match joined {
                Some((namespace, _)) => Some(namespace),
                None => text(original, domain)
                    .filter(|value| !missing(value))
                    .and_then(|value| EventText::identifier(value).ok()),
            };
            let scope = namespace.map_or_else(
                || EntityIdentityScope::SourceRecord {
                    source: source.origin().source().clone(),
                    record: source.origin().record(),
                },
                EntityIdentityScope::Account,
            );
            scopes.insert(name, scope);
        }
    }
    let context = project_context(original, updates)?;
    let mut observations = common
        .observations()
        .values()
        .iter()
        .filter(|observation| context.get(observation.field()).is_some())
        .map(|observation| {
            let field = observation.field();
            let Some(scope) = scopes.get(&field) else {
                return Ok(observation.clone());
            };
            let value = text(&context, field).ok_or(MappingError::InvalidOutput)?;
            let entity = ObservedEntity::try_new(observation.entity().kind(), value, scope.clone())
                .map_err(|_| MappingError::InvalidOutput)?;
            EntityObservation::try_new(entity, observation.role(), field)
                .map_err(|_| MappingError::InvalidOutput)
        })
        .collect::<Result<Vec<_>, _>>()?;
    if !proposed {
        // A published table may have omitted the observation because the
        // namespace was embedded in the account name rather than a separate field.
        for (field, scope) in scopes {
            if observations
                .iter()
                .any(|observation| observation.field() == field)
            {
                continue;
            }
            let role = match field {
                CommonField::UserTargetName => EntityRole::Target,
                CommonField::SourceUserName => EntityRole::Source,
                CommonField::DestinationUserName => EntityRole::Destination,
                _ => EntityRole::Actor,
            };
            let value = text(&context, field).ok_or(MappingError::InvalidOutput)?;
            let entity = ObservedEntity::try_new(ObservedEntityKind::User, value, scope)
                .map_err(|_| MappingError::InvalidOutput)?;
            observations.push(
                EntityObservation::try_new(entity, role, field)
                    .map_err(|_| MappingError::InvalidOutput)?,
            );
        }
    }
    Ok((context, observations))
}

fn project_context(
    original: &EventContextV1,
    updates: BTreeMap<CommonField, Option<CommonValue>>,
) -> Result<EventContextV1, MappingError> {
    if updates.is_empty() {
        return Ok(original.clone());
    }
    let mut context = EventContextV1::default();
    for (field, value) in original
        .fields()
        .filter(|(field, _)| !updates.contains_key(field))
    {
        context
            .try_insert(field, value.clone())
            .map_err(|_| MappingError::InvalidOutput)?;
    }
    for (field, value) in updates {
        if let Some(value) = value {
            context
                .try_insert(field, value)
                .map_err(|_| MappingError::InvalidOutput)?;
        }
    }
    Ok(context)
}

fn text(context: &EventContextV1, field: CommonField) -> Option<&str> {
    match context.get(field)? {
        CommonValue::Text(value) => Some(value.as_str()),
        _ => None,
    }
}

fn missing(value: &str) -> bool {
    super::super::super::optional::missing_identifier(value)
        || value.eq_ignore_ascii_case("S-1-0-0")
        || value.eq_ignore_ascii_case("NULL SID")
}

fn split_account(value: &str) -> Option<(EventText, EventText)> {
    let (domain, name) = value.split_once('\\')?;
    if name.contains('\\') || [name, domain].into_iter().any(missing) {
        return None;
    }
    Some((
        EventText::identifier(domain).ok()?,
        EventText::identifier(name).ok()?,
    ))
}
