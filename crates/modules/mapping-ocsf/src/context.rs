use super::view::{View, missing_projection_text};
use irmind_domain::{CommonField as F, EventContextV1};
use irmind_mapping_contracts::source_mapping::{
    MappingDiagnostic, MappingError, SourceValue, insert_optional_field, optional_projection,
};
const FIELDS: &[(F, &str)] = &[
    (F::HostName, "device.hostname"),
    (F::HostId, "device.uid"),
    (F::UserName, "actor.user.name"),
    (F::UserId, "actor.user.uid"),
    (F::UserDomain, "actor.user.domain"),
    (F::UserTargetName, "user.name"),
    (F::UserTargetId, "user.uid"),
    (F::UserTargetDomain, "user.domain"),
    (F::SourceIp, "src_endpoint.ip"),
    (F::SourcePort, "src_endpoint.port"),
    (F::SourceDomain, "src_endpoint.domain"),
    (F::DestinationIp, "dst_endpoint.ip"),
    (F::DestinationPort, "dst_endpoint.port"),
    (F::DestinationDomain, "dst_endpoint.domain"),
    (F::ProcessPid, "process.pid"),
    (F::ProcessName, "process.name"),
    (F::ProcessCommandLine, "process.cmd_line"),
    (F::ProcessEntityId, "process.uid"),
    (F::ProcessParentPid, "process.parent_process.pid"),
    (F::ProcessParentName, "process.parent_process.name"),
    (
        F::ProcessParentCommandLine,
        "process.parent_process.cmd_line",
    ),
    (F::FilePath, "file.path"),
    (F::FileName, "file.name"),
    (F::FileSize, "file.size"),
    (F::CloudAccountId, "cloud.account.uid"),
    (F::CloudRegion, "cloud.region"),
    (F::CloudProvider, "cloud.provider"),
    (F::HttpRequestMethod, "http_request.http_method"),
    (F::HttpResponseStatusCode, "http_response.code"),
    (F::UrlFull, "http_request.url.url_string"),
];
pub(super) fn project(
    view: &View<'_>,
    supported: bool,
    diagnostics: &mut Vec<MappingDiagnostic>,
) -> Result<EventContextV1, MappingError> {
    let mut context = EventContextV1::default();
    if !supported {
        return Ok(context);
    }
    let authentication = view.uint("class_uid")? == Some(3002);
    let process_activity = view.uint("class_uid")? == Some(1007);
    for &(field, path) in FIELDS {
        // Root `user` is the authentication subject, not a universal target alias.
        if matches!(
            field,
            F::UserTargetName | F::UserTargetId | F::UserTargetDomain
        ) && !authentication
        {
            continue;
        }
        if field.as_str().starts_with("process.") && !process_activity {
            continue;
        }
        let Some(value) = view.get(path) else {
            continue;
        };
        if matches!(value, SourceValue::Null)
            || matches!(value,SourceValue::Text(t) if missing_projection_text(path, t))
        {
            continue;
        }
        let typed = irmind_mapping_tables::copy_common_value(field, value);
        if let Some(typed) = optional_projection(typed, diagnostics)? {
            insert_optional_field(&mut context, field, typed, diagnostics)?;
        }
    }
    Ok(context)
}
