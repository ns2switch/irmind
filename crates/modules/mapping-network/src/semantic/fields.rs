use super::{View, bad};
use irmind_domain::{
    CommonField as F, CommonFieldType, CommonValue, EntityIdentityScope, EntityObservation,
    EntityRole as R, EventContextV1, EventText, ObservedEntity, ObservedEntityKind as K,
};
use irmind_mapping_contracts::source_mapping::{
    MappingDiagnostic, MappingError, SourceRecordV1, insert_optional_field, optional_projection,
};
type Field = (&'static str, F, Option<(K, R)>);
const ZEEK: &[Field] = &[
    ("id.orig_h", F::SourceIp, Some((K::Ip, R::Source))),
    ("id.resp_h", F::DestinationIp, Some((K::Ip, R::Destination))),
    ("id.orig_p", F::SourcePort, None),
    ("id.resp_p", F::DestinationPort, None),
    ("sensor_host", F::HostName, Some((K::Host, R::Observer))),
    ("uid", F::IrmindFlowRef, Some((K::Flow, R::Subject))),
    ("query", F::DnsQuestionName, Some((K::Domain, R::Subject))),
    ("qtype_name", F::DnsQuestionType, None),
    ("qclass_name", F::DnsQuestionClass, None),
    ("rcode_name", F::DnsResponseCode, None),
    ("method", F::HttpRequestMethod, None),
    ("uri", F::UrlOriginal, None),
    ("user_agent", F::UserAgentOriginal, None),
    ("status_code", F::HttpResponseStatusCode, None),
    (
        "server_name",
        F::DestinationDomain,
        Some((K::Domain, R::Destination)),
    ),
    ("filename", F::FileName, Some((K::File, R::Subject))),
    ("note", F::RuleName, Some((K::Rule, R::Subject))),
    ("name", F::RuleName, Some((K::Rule, R::Subject))),
];
const SURICATA: &[Field] = &[
    ("src_ip", F::SourceIp, Some((K::Ip, R::Source))),
    ("dest_ip", F::DestinationIp, Some((K::Ip, R::Destination))),
    ("src_port", F::SourcePort, None),
    ("dest_port", F::DestinationPort, None),
    ("host", F::HostName, Some((K::Host, R::Observer))),
    ("flow_id", F::IrmindFlowRef, Some((K::Flow, R::Subject))),
    ("alert.signature", F::RuleName, Some((K::Rule, R::Subject))),
    ("alert.signature_id", F::RuleId, Some((K::Rule, R::Subject))),
    (
        "dns.rrname",
        F::DnsQuestionName,
        Some((K::Domain, R::Subject)),
    ),
    ("dns.rrtype", F::DnsQuestionType, None),
    ("dns.rcode", F::DnsResponseCode, None),
    (
        "http.hostname",
        F::UrlDomain,
        Some((K::Domain, R::Destination)),
    ),
    ("http.url", F::UrlOriginal, None),
    ("http.http_method", F::HttpRequestMethod, None),
    ("http.http_user_agent", F::UserAgentOriginal, None),
    ("http.status", F::HttpResponseStatusCode, None),
    (
        "tls.sni",
        F::DestinationDomain,
        Some((K::Domain, R::Destination)),
    ),
    (
        "fileinfo.filename",
        F::FilePath,
        Some((K::File, R::Subject)),
    ),
];
fn protocol_field(kind: &str, field: F) -> bool {
    match field {
        F::RuleName | F::RuleId => matches!(kind, "notice" | "weird" | "alert"),
        F::DnsQuestionName | F::DnsQuestionType | F::DnsQuestionClass | F::DnsResponseCode => {
            kind == "dns"
        }
        F::HttpRequestMethod
        | F::HttpResponseStatusCode
        | F::UrlOriginal
        | F::UrlDomain
        | F::UserAgentOriginal => kind == "http",
        F::DestinationDomain => matches!(kind, "ssl" | "tls"),
        F::FileName | F::FilePath => matches!(kind, "files" | "fileinfo"),
        _ => true,
    }
}
pub(super) fn project(
    source: &SourceRecordV1,
    view: &View<'_>,
    zeek: bool,
    kind: &str,
    context: &mut EventContextV1,
    observations: &mut Vec<EntityObservation>,
    diagnostics: &mut Vec<MappingDiagnostic>,
) -> Result<(), MappingError> {
    for &(path, field, observation) in if zeek { ZEEK } else { SURICATA } {
        if !protocol_field(kind, field) {
            continue;
        }
        if (path == "note" && kind != "notice") || (path == "name" && kind != "weird") {
            continue;
        }
        let Some(text) = view.get(path) else {
            continue;
        };
        insert(
            source,
            text,
            field,
            observation,
            context,
            observations,
            diagnostics,
        )?;
    }
    if !zeek && kind == "dns" {
        dns_questions(source, view, context, observations, diagnostics)?;
    }
    if zeek
        && kind == "http"
        && let Some(text) = view.get("host")
    {
        insert(
            source,
            text,
            F::UrlDomain,
            Some((K::Domain, R::Destination)),
            context,
            observations,
            diagnostics,
        )?;
    }
    Ok(())
}
fn insert(
    source: &SourceRecordV1,
    text: &str,
    field: F,
    observation: Option<(K, R)>,
    context: &mut EventContextV1,
    observations: &mut Vec<EntityObservation>,
    diagnostics: &mut Vec<MappingDiagnostic>,
) -> Result<(), MappingError> {
    let converted = match field.value_type() {
        CommonFieldType::Ip => text.parse().map(CommonValue::Ip).map_err(bad),
        CommonFieldType::Port | CommonFieldType::HttpStatus => {
            text.parse().map(CommonValue::Unsigned).map_err(bad)
        }
        _ => EventText::new(text).map(CommonValue::Text).map_err(bad),
    };
    let Some(value) = optional_projection(converted, diagnostics)? else {
        return Ok(());
    };
    let entity_text = match &value {
        CommonValue::Ip(ip) => ip.to_string(),
        _ => text.into(),
    };
    if insert_optional_field(context, field, value, diagnostics)?
        && let Some((kind, role)) = observation
    {
        let scope = if matches!(kind, K::Ip | K::Domain) {
            EntityIdentityScope::Global
        } else {
            EntityIdentityScope::SourceRecord {
                source: source.origin().source().clone(),
                record: source.origin().record(),
            }
        };
        let entity = ObservedEntity::try_new(kind, &entity_text, scope)
            .and_then(|entity| EntityObservation::try_new(entity, role, field))
            .map_err(bad);
        observations.extend(optional_projection(entity, diagnostics)?);
    }
    Ok(())
}

fn dns_questions(
    source: &SourceRecordV1,
    view: &View<'_>,
    context: &mut EventContextV1,
    observations: &mut Vec<EntityObservation>,
    diagnostics: &mut Vec<MappingDiagnostic>,
) -> Result<(), MappingError> {
    if context.get(F::DnsQuestionName).is_some() {
        return Ok(());
    }
    let Some(irmind_mapping_contracts::source_mapping::SourceValue::Array(questions)) =
        view.raw("dns.queries")
    else {
        return Ok(());
    };
    // The common schema has one question slot. Preserve all other questions in
    // the original projection, with explicit coverage instead of fabricating fields.
    if questions.len() > 1 {
        diagnostics.push(MappingDiagnostic::UnsupportedValue);
    }
    let Some(question) = questions.first() else {
        return Ok(());
    };
    if let Some(name) = question
        .field("rrname")
        .and_then(irmind_mapping_contracts::source_mapping::SourceValue::as_text)
    {
        insert(
            source,
            name,
            F::DnsQuestionName,
            Some((K::Domain, R::Subject)),
            context,
            observations,
            diagnostics,
        )?;
    }
    if let Some(kind) = question
        .field("rrtype")
        .and_then(irmind_mapping_contracts::source_mapping::SourceValue::as_text)
    {
        insert(
            source,
            kind,
            F::DnsQuestionType,
            None,
            context,
            observations,
            diagnostics,
        )?;
    }
    Ok(())
}
