use super::{
    Classification, Family,
    fields::{Fields, decimal, hex, identifier, scalar},
    nested,
};
use irmind_domain::{
    CommonField as F, EntityIdentityScope as Scope, EntityRole as R, EventCategory as C,
    EventOutcome as O, EventText, EventType as T, ObservedEntityKind as K,
};
use irmind_mapping_contracts::source_mapping::SourceValue;

const LSM: &str = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
const RCM: &str = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational";
const WINRM: &str = "Microsoft-Windows-WinRM/Operational";
const DIRECTORY: &str = "Directory Service";
const DEFENDER: &str = "Microsoft-Windows-Windows Defender/Operational";
const WMI: &str = "Microsoft-Windows-WMI-Activity/Operational";
const BITS: &str = "Microsoft-Windows-Bits-Client/Operational";
pub(super) const FAMILIES: &[Family] = &[
    (
        LSM,
        "Microsoft-Windows-TerminalServices-LocalSessionManager",
        &["21", "22", "23", "24", "25"],
    ),
    (
        RCM,
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager",
        &["1149"],
    ),
    (
        WINRM,
        "Microsoft-Windows-WinRM",
        &["91", "132", "142", "145", "161", "169", "193"],
    ),
    (
        DIRECTORY,
        "Microsoft-Windows-ActiveDirectory_DomainService",
        &["2087"],
    ),
    (
        DEFENDER,
        "Microsoft-Windows-Windows Defender",
        &["1116", "1117", "5001", "5007"],
    ),
    (
        WMI,
        "Microsoft-Windows-WMI-Activity",
        &["5857", "5858", "5859", "5860", "5861"],
    ),
    (
        BITS,
        "Microsoft-Windows-Bits-Client",
        &["3", "4", "5", "59", "60", "61", "209", "310"],
    ),
];

pub(super) fn project(
    fields: &mut Fields<'_>,
    event: &SourceValue,
    channel: &str,
    id: &str,
) -> Option<Classification> {
    let classification = match channel {
        LSM => local_session(fields, event, id),
        RCM => remote_connection(fields, event),
        WINRM => winrm(fields, event, id),
        DIRECTORY => Classification(C::Configuration, T::Error, O::Failure),
        DEFENDER => defender(fields, event, id),
        WMI => wmi(fields, event, id),
        BITS => bits(fields, event, id),
        _ => return None,
    };
    Some(classification)
}

fn local_session(fields: &mut Fields<'_>, event: &SourceValue, id: &str) -> Classification {
    let payload = nested(event, &["UserData", "EventXML"]);
    let value = |key| payload.and_then(|payload| payload.field(key));
    let user = identifier(value("User"));
    let scope = user
        .and_then(|user| user.split_once('\\'))
        .and_then(|(domain, _)| EventText::identifier(domain).ok())
        .map(Scope::Account)
        .or_else(|| fields.host_scope());
    fields.identity(F::UserName, user, K::User, R::Actor, scope);
    fields.identity(
        F::IrmindSessionId,
        scalar(value("SessionID")).filter(|value| value.parse::<u32>().is_ok()),
        K::Session,
        R::Related,
        fields.host_scope(),
    );
    fields.ip(identifier(value("Address")));
    match id {
        "21" => Classification(C::Session, T::Start, O::Success),
        "23" => Classification(C::Session, T::End, O::Success),
        "25" => Classification(C::Session, T::Connection, O::Success),
        "24" => Classification(C::Session, T::End, O::Unknown),
        _ => Classification(C::Session, T::Info, O::Unknown),
    }
}

fn remote_connection(fields: &mut Fields<'_>, event: &SourceValue) -> Classification {
    let payload = nested(event, &["UserData", "EventXML"]);
    let text = |key| identifier(payload.and_then(|payload| payload.field(key)));
    let domain = text("Param2");
    let scope = domain
        .and_then(|domain| EventText::identifier(domain).ok())
        .map_or_else(|| fields.source_scope(), Scope::Account);
    fields.identity(F::UserName, text("Param1"), K::User, R::Actor, Some(scope));
    fields.context(F::UserDomain, domain);
    fields.ip(text("Param3"));
    Classification(C::Authentication, T::Connection, O::Success)
}

fn winrm(fields: &mut Fields<'_>, event: &SourceValue, id: &str) -> Classification {
    let data = event.field("EventData");
    let value = |key| data.and_then(|data| data.field(key));
    match id {
        "169" => {
            fields.identity(
                F::UserName,
                identifier(value("username")),
                K::User,
                R::Actor,
                Some(fields.source_scope()),
            );
            Classification(C::Authentication, T::Start, O::Success)
        }
        "161" => Classification(C::Authentication, T::Error, O::Failure),
        "142" => Classification(C::Session, T::End, hresult(value("errorCode"))),
        _ => Classification(C::Session, T::Info, O::Unknown),
    }
}

fn defender(fields: &mut Fields<'_>, event: &SourceValue, id: &str) -> Classification {
    let data = event.field("EventData");
    let value = |key| data.and_then(|data| data.field(key));
    match id {
        "1116" => {
            let path = identifier(value("Path")).and_then(single_file_path);
            fields.identity(
                F::FilePath,
                path,
                K::File,
                R::Target,
                Some(fields.source_scope()),
            );
            Classification(C::Malware, T::Indicator, O::Unknown)
        }
        // A no-action or unresolved action does not establish remediation.
        "1117" => Classification(C::Malware, T::Change, O::Unknown),
        _ => Classification(C::Configuration, T::Change, O::Success),
    }
}

fn single_file_path(value: &str) -> Option<&str> {
    let path = value.strip_prefix("file:_").unwrap_or(value);
    let bytes = path.as_bytes();
    if bytes.len() < 4
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
        || path.contains([';', '|', '<', '>', '"'])
    {
        return None;
    }
    Some(path)
}

fn wmi(fields: &mut Fields<'_>, event: &SourceValue, id: &str) -> Classification {
    let (name, pid, path, result) = match id {
        "5857" => (
            "Operation_StartedOperational",
            "ProcessID",
            "ProviderPath",
            "Code",
        ),
        "5858" => (
            "Operation_ClientFailure",
            "ClientProcessId",
            "",
            "ResultCode",
        ),
        "5859" => ("Operation_EssStarted", "Processid", "", ""),
        "5860" => ("Operation_TemporaryEssStarted", "Processid", "", ""),
        _ => ("Operation_ESStoConsumerBinding", "", "", ""),
    };
    let data = nested(event, &["UserData", name]);
    let value = |key| data.and_then(|data| data.field(key));
    let caller = matches!(id, "5858" | "5860")
        .then(|| identifier(value("ClientMachine")))
        .flatten();
    let scope = caller
        .and_then(|value| EventText::identifier(value).ok())
        .map(Scope::Host);
    fields.identity(F::HostHostname, caller, K::Host, R::Source, scope);
    fields.identity(
        F::UserName,
        matches!(id, "5858" | "5859" | "5860")
            .then(|| identifier(value("User")))
            .flatten(),
        K::User,
        R::Actor,
        Some(fields.source_scope()),
    );
    if !pid.is_empty() {
        fields.process(
            decimal(value(pid)),
            (!path.is_empty())
                .then(|| identifier(value(path)))
                .flatten(),
        );
    }
    match id {
        "5857" => Classification(C::Process, T::Start, hresult(value(result))),
        "5858" if status(value(result)) == Some(0x8004_1032) => {
            Classification(C::Configuration, T::End, O::Failure)
        }
        "5858" => Classification(
            C::Configuration,
            T::Error,
            if hresult(value(result)) == O::Failure {
                O::Failure
            } else {
                O::Unknown
            },
        ),
        "5861" => Classification(C::Configuration, T::Change, O::Unknown),
        _ => Classification(C::Configuration, T::Info, O::Unknown),
    }
}

fn bits(fields: &mut Fields<'_>, event: &SourceValue, id: &str) -> Classification {
    let data = event.field("EventData");
    let value = |key| data.and_then(|data| data.field(key));
    let text = |key| identifier(value(key));
    if matches!(id, "59" | "60" | "61") {
        fields.identity(
            F::IrmindResourceId,
            text("transferId"),
            K::Resource,
            R::Target,
            fields.host_scope(),
        );
        fields.identity(
            F::FilePath,
            text("name").and_then(single_file_path),
            K::File,
            R::Target,
            Some(fields.source_scope()),
        );
        fields.context(F::UrlOriginal, text("url"));
    } else {
        fields.identity(
            F::IrmindResourceId,
            text("jobId"),
            K::Resource,
            R::Target,
            fields.host_scope(),
        );
        if id == "3" {
            fields.process(decimal(value("processId")), text("processPath"));
        }
    }
    match id {
        "3" => Classification(C::Configuration, T::Creation, O::Success),
        "4" => Classification(C::Configuration, T::End, O::Success),
        "5" => Classification(C::Configuration, T::End, O::Unknown),
        "59" => Classification(C::File, T::Start, O::Unknown),
        "60" | "61" => Classification(C::File, T::End, hresult(value("hr"))),
        "310" => Classification(C::Configuration, T::Error, O::Unknown),
        _ => Classification(C::Configuration, T::Info, O::Unknown),
    }
}

fn status(value: Option<&SourceValue>) -> Option<u32> {
    hex(value).or_else(|| decimal(value)).or_else(|| {
        let signed: i32 = scalar(value)?.parse().ok()?;
        u32::try_from(signed)
            .ok()
            .or_else(|| Some(u32::from_ne_bytes(signed.to_ne_bytes())))
    })
}

fn hresult(value: Option<&SourceValue>) -> O {
    match status(value) {
        Some(0) => O::Success,
        Some(code) if code & 0x8000_0000 != 0 => O::Failure,
        _ => O::Unknown,
    }
}
