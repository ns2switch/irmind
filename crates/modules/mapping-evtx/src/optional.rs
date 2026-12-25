//! Versioned Windows scope handling for bundled EVTX tables.
use irmind_mapping_contracts::{
    SourceMapper,
    source_mapping::{MappingError, MappingOutput, SourceRecordV1, SourceValue, json},
};
use irmind_mapping_tables::TableMapping;

pub(super) fn missing_identifier(value: &str) -> bool {
    value.trim().is_empty() || matches!(value, "-" | "N/A" | "%%1793")
}

fn unavailable(value: Option<&SourceValue>) -> bool {
    match value {
        None | Some(SourceValue::Null) => true,
        Some(SourceValue::Text(value)) => missing_identifier(value),
        _ => false,
    }
}

pub(super) fn windows_table(
    table: &TableMapping,
    source: &SourceRecordV1,
    retired: bool,
) -> Result<MappingOutput, MappingError> {
    let Some(fields) = projection_fields(source, retired) else {
        return table.map(source);
    };
    let projected = SourceRecordV1::try_from_source(
        source.origin().clone(),
        source.reference().clone(),
        source.timestamp(),
        source.format().clone(),
        fields,
        source.annotations().clone(),
    )
    .map_err(|_| MappingError::UnsupportedSourceValue)?;
    let projected = if let Some(cluster) = source.cluster_identity() {
        projected
            .with_cluster_identity(cluster.clone())
            .map_err(|_| MappingError::UnsupportedSourceValue)?
    } else {
        projected
    };
    let projected = table.map(&projected)?;
    if source.cluster_identity().is_some() {
        return Ok(projected);
    }
    let partition = projected.partition().clone();
    let diagnostics = projected.diagnostics().to_vec();
    let mut record = projected.into_record();
    record.indexed.record.text =
        json::render_source_fields(source.fields()).map_err(|_| MappingError::InvalidOutput)?;
    MappingOutput::try_new(
        source,
        record.indexed,
        record.common,
        partition,
        diagnostics,
    )
}

// An unscoped identity remains available in the original event. Do not
// manufacture a scope or drop the remaining observations.
fn projection_fields(source: &SourceRecordV1, retired: bool) -> Option<SourceValue> {
    let event = source.fields().field("Event")?;
    let computer = event
        .field("System")
        .and_then(|system| system.field("Computer"));
    let missing_computer = unavailable(computer);
    let discriminators = source.format().discriminators();
    let channel = discriminators
        .get(&irmind_domain::SourceDiscriminator::Channel)
        .map_or("", String::as_str);
    let id = discriminators
        .get(&irmind_domain::SourceDiscriminator::RecordType)
        .map_or("", String::as_str);
    let data = event.field("EventData");
    let unscoped_accounts = [
        ("SubjectUserName", "SubjectDomainName", id != "4634"),
        (
            "TargetUserName",
            "TargetDomainName",
            !matches!(id, "4728" | "4732" | "4756" | "4771" | "4776"),
        ),
    ]
    .map(|(name, domain, account_scope)| {
        let missing = channel == "Security"
            && account_scope
            && data
                .and_then(|data| data.field(name))
                .and_then(SourceValue::as_text)
                .is_some_and(|value| !missing_identifier(value))
            && unavailable(data.and_then(|data| data.field(domain)));
        (name, missing)
    });
    let missing_sysmon_scope = channel == "Microsoft-Windows-Sysmon/Operational"
        && unavailable(computer)
        && data.is_some_and(|data| {
            data.field("ProcessGuid").is_some() || data.field("ParentProcessGuid").is_some()
        });
    let missing_host_account = channel == "Security"
        && matches!(id, "4771" | "4776")
        && missing_computer
        && data.is_some_and(|data| data.field("TargetUserName").is_some());
    let needs_projection = (computer.is_some() && missing_computer)
        || missing_host_account
        || unscoped_accounts.iter().any(|(_, missing)| *missing)
        || missing_sysmon_scope;
    if !needs_projection {
        return None;
    }

    let mut fields = source.fields().clone();
    if let SourceValue::Object(root) = &mut fields
        && let Some(SourceValue::Object(event)) = root.get_mut("Event")
    {
        if missing_computer && let Some(SourceValue::Object(system)) = event.get_mut("System") {
            system.remove("Computer");
        }
        if let Some(SourceValue::Object(data)) = event.get_mut("EventData") {
            for (name, missing) in unscoped_accounts {
                if missing {
                    if retired {
                        data.remove(name);
                    } else {
                        // Placeholder domains are not account namespaces.
                        let domain = if name == "SubjectUserName" {
                            "SubjectDomainName"
                        } else {
                            "TargetDomainName"
                        };
                        data.remove(domain);
                    }
                }
            }
            if missing_host_account && retired {
                data.remove("TargetUserName");
            }
            if missing_sysmon_scope {
                for key in ["ProcessGuid", "ParentProcessGuid"] {
                    data.remove(key);
                }
            }
        }
    }
    Some(fields)
}
