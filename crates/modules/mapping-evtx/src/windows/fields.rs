mod accounts;

use irmind_domain::{
    BoundedObservations, CommonEventSchema, CommonEventV1, CommonField, CommonValue,
    EntityIdentityScope, EntityObservation, EntityRole, EventText, ObservedEntity,
    ObservedEntityKind, SourceDiscriminator,
};
use irmind_mapping_contracts::source_mapping::{
    MappingError, MappingOutput, SourceRecordV1, SourceValue, insert_optional_field,
    optional_projection,
};

pub(super) fn project(
    source: &SourceRecordV1,
    output: MappingOutput,
    schema: CommonEventSchema,
    proposed: bool,
) -> Result<MappingOutput, MappingError> {
    let extra = schema == CommonEventSchema::V2;
    let partition = output.partition().clone();
    let mut diagnostics = output.diagnostics().to_vec();
    let mut record = output.into_record();
    let mut header = record.common.event().clone();
    let native = source.format().discriminators();
    if let Some(code) = native.get(&SourceDiscriminator::RecordType) {
        header = header
            .with_code(code)
            .map_err(|_| MappingError::InvalidOutput)?;
    }
    if proposed && let Some(action) = session_action(source) {
        header = header
            .with_action(action)
            .map_err(|_| MappingError::InvalidOutput)?;
        record.indexed.record.event = action.into();
    }
    let (mut context, mut observations) = accounts::project(source, &record.common, proposed)?;
    if extra {
        project_metadata(source, &mut context, &mut observations, &mut diagnostics)?;
    }
    record.common = CommonEventV1::try_new_versioned(
        schema,
        source.origin().clone(),
        source.timestamp(),
        header,
        context,
        BoundedObservations::try_new(observations).map_err(|_| MappingError::InvalidOutput)?,
    )
    .map_err(|_| MappingError::InvalidOutput)?;
    MappingOutput::try_new(
        source,
        record.indexed,
        record.common,
        partition,
        diagnostics,
    )
}

fn session_action(source: &SourceRecordV1) -> Option<&'static str> {
    let id = source
        .format()
        .discriminators()
        .get(&SourceDiscriminator::RecordType)?;
    match id.as_str() {
        "23" => Some("session-logoff"),
        "4647" => Some("session-logoff-request"),
        "24" | "39" | "4779" => Some("session-disconnect"),
        "25" | "4778" => Some("session-reconnect"),
        "40" => {
            let reason = source
                .fields()
                .field("Event")?
                .field("UserData")?
                .field("EventXML")?
                .field("Reason")?;
            let reason = match reason {
                SourceValue::Number(number) => number.as_str(),
                value => value.as_text()?,
            };
            // Explicit disconnect or timeout. Replacement, logoff and
            // unidentified reasons don't establish a standalone disconnect.
            matches!(reason, "1" | "3" | "4" | "11").then_some("session-disconnect")
        }
        _ => None,
    }
}

fn project_metadata(
    source: &SourceRecordV1,
    context: &mut irmind_domain::EventContextV1,
    observations: &mut Vec<EntityObservation>,
    diagnostics: &mut Vec<irmind_mapping_contracts::source_mapping::MappingDiagnostic>,
) -> Result<(), MappingError> {
    let native = source.format().discriminators();
    for (discriminator, field) in [
        (SourceDiscriminator::Provider, CommonField::EventProvider),
        (SourceDiscriminator::Channel, CommonField::WinlogChannel),
    ] {
        if let Some(text) = native.get(&discriminator) {
            let text = EventText::new(text).map_err(|_| MappingError::InvalidOutput)?;
            context
                .try_insert(field, CommonValue::Text(text))
                .map_err(|_| MappingError::InvalidOutput)?;
        }
    }
    let event = source
        .fields()
        .field("Event")
        .ok_or(MappingError::InvalidOutput)?;
    let data = event.field("EventData");
    let discriminator = |key| native.get(&key).map(String::as_str);
    let channel = discriminator(SourceDiscriminator::Channel);
    let provider = discriminator(SourceDiscriminator::Provider);
    let id = discriminator(SourceDiscriminator::RecordType);
    let security =
        channel == Some("Security") && provider == Some("Microsoft-Windows-Security-Auditing");
    if let Some(value) = data.and_then(|data| data.field("LogonType"))
        && security
        && matches!(id, Some("4624" | "4625" | "4634"))
        && !matches!(value, SourceValue::Null)
    {
        let name = match value {
            SourceValue::Text(value) => logon_type(value),
            SourceValue::Number(value) => logon_type(value.as_str()),
            _ => None,
        };
        let parsed = name
            .and_then(|name| EventText::new(name).ok())
            .ok_or(MappingError::UnsupportedSourceValue);
        if let Some(name) = optional_projection(parsed, diagnostics)? {
            insert_optional_field(
                context,
                CommonField::WinlogLogonType,
                CommonValue::Text(name),
                diagnostics,
            )?;
        }
    }
    if security && let Some(observation) = project_logon_id(data, id, context, diagnostics)? {
        observations.push(observation);
    }
    for (key, field) in metadata_fields(channel, provider, id) {
        let Some(value) = data.and_then(|data| data.field(key)) else {
            continue;
        };
        let parsed = match value {
            SourceValue::Null => continue,
            value => value
                .as_text()
                .filter(|value| !super::super::optional::missing_identifier(value))
                .and_then(|value| EventText::new(value).ok())
                .ok_or(MappingError::UnsupportedSourceValue),
        };
        if let Some(value) = optional_projection(parsed, diagnostics)? {
            insert_optional_field(context, *field, CommonValue::Text(value), diagnostics)?;
        }
    }
    Ok(())
}

fn project_logon_id(
    data: Option<&SourceValue>,
    id: Option<&str>,
    context: &mut irmind_domain::EventContextV1,
    diagnostics: &mut Vec<irmind_mapping_contracts::source_mapping::MappingDiagnostic>,
) -> Result<Option<EntityObservation>, MappingError> {
    let Some(key) = (match id {
        Some("4624" | "4634") => Some("TargetLogonId"),
        Some("4647" | "4648") => Some("SubjectLogonId"),
        Some("4778" | "4779") => Some("LogonID"),
        _ => None,
    }) else {
        return Ok(None);
    };
    let Some(value) = data.and_then(|data| data.field(key)) else {
        return Ok(None);
    };
    let candidate = match value {
        SourceValue::Null => return Ok(None),
        SourceValue::Text(value) if super::super::optional::missing_identifier(value) => {
            return Ok(None);
        }
        SourceValue::Text(value) if matches!(value.as_str(), "0x0" | "0X0") => return Ok(None),
        SourceValue::Text(value) => {
            let digits = value
                .strip_prefix("0x")
                .or_else(|| value.strip_prefix("0X"));
            digits
                .filter(|digits| (1..=16).contains(&digits.len()))
                .and_then(|digits| u64::from_str_radix(digits, 16).ok())
                .filter(|value| *value != 0)
                .and_then(|value| EventText::identifier(&format!("0x{value:x}")).ok())
        }
        _ => None,
    }
    .ok_or(MappingError::UnsupportedSourceValue);
    let Some(logon_id) = optional_projection(candidate, diagnostics)? else {
        return Ok(None);
    };
    let field = CommonField::WinlogLogonId;
    insert_optional_field(
        context,
        field,
        CommonValue::Text(logon_id.clone()),
        diagnostics,
    )?;
    let observed = match context.get(CommonField::HostName) {
        Some(CommonValue::Text(host)) => ObservedEntity::try_new(
            ObservedEntityKind::Session,
            logon_id.as_str(),
            EntityIdentityScope::Host(host.clone()),
        )
        .and_then(|entity| EntityObservation::try_new(entity, EntityRole::Subject, field))
        .map_err(|_| MappingError::UnsupportedSourceValue),
        _ => Err(MappingError::UnsupportedSourceValue),
    };
    optional_projection(observed, diagnostics)
}

fn metadata_fields(
    channel: Option<&str>,
    provider: Option<&str>,
    id: Option<&str>,
) -> &'static [(&'static str, CommonField)] {
    use CommonField as F;
    match (channel, provider, id) {
        (
            Some("Security"),
            Some("Microsoft-Windows-Security-Auditing"),
            Some("4698" | "4699" | "4700" | "4701" | "4702"),
        )
        | (
            Some("Microsoft-Windows-TaskScheduler/Operational"),
            Some("Microsoft-Windows-TaskScheduler"),
            Some("106" | "140" | "141"),
        ) => &[("TaskName", F::WinlogTaskName)],
        (Some("Security"), Some("Microsoft-Windows-Security-Auditing"), Some("4697")) => &[
            ("ServiceName", F::WinlogServiceName),
            ("ServiceFileName", F::WinlogServiceFileName),
        ],
        (Some("System"), Some("Service Control Manager"), Some("7034" | "7036")) => {
            &[("param1", F::WinlogServiceName)]
        }
        (Some("System"), Some("Service Control Manager"), Some("7040")) => {
            &[("param4", F::WinlogServiceName)]
        }
        (Some("System"), Some("Service Control Manager"), Some("7045")) => &[
            ("ServiceName", F::WinlogServiceName),
            ("ImagePath", F::WinlogServiceFileName),
        ],
        (
            Some("Microsoft-Windows-TaskScheduler/Operational"),
            Some("Microsoft-Windows-TaskScheduler"),
            Some("200" | "201"),
        ) => &[
            ("TaskName", F::WinlogTaskName),
            ("ActionName", F::WinlogActionName),
        ],
        _ => &[],
    }
}

// Microsoft Windows audit logon ordinals. Winlogbeat uses the descriptive name.
fn logon_type(ordinal: &str) -> Option<&'static str> {
    Some(match ordinal {
        "0" => "System",
        "2" => "Interactive",
        "3" => "Network",
        "4" => "Batch",
        "5" => "Service",
        "7" => "Unlock",
        "8" => "NetworkCleartext",
        "9" => "NewCredentials",
        "10" => "RemoteInteractive",
        "11" => "CachedInteractive",
        "12" => "CachedRemoteInteractive",
        "13" => "CachedUnlock",
        _ => return None,
    })
}
