use super::{
    Classification,
    fields::{Fields, decimal, hex, identifier, scalar},
    nested,
};
use irmind_domain::{
    CommonField as F, EntityIdentityScope as Scope, EntityRole as R, EventCategory as C,
    EventOutcome as O, EventText, EventType as T, ObservedEntityKind as K,
};
use irmind_mapping_contracts::source_mapping::SourceValue;

pub(super) const EVENTS: &[&str] = &[
    "5379", "4798", "4799", "5058", "5059", "5061", "4647", "4723", "4725", "4726", "4740", "4662",
    "5136", "5137", "5141", "4698", "4699", "4700", "4701", "4702",
];

pub(super) fn project(fields: &mut Fields<'_>, event: &SourceValue, id: &str) -> Classification {
    let data = event.field("EventData");
    let value = |key| data.and_then(|data| data.field(key));
    let text = |key| identifier(value(key));
    let record_scope = fields.source_scope();
    if id == "1102" {
        project_account(
            fields,
            nested(event, &["UserData", "LogFileCleared"]),
            Account::Subject,
            false,
        );
        return Classification(C::Configuration, T::Deletion, O::Success);
    }
    let actor = if id == "4647" {
        Account::Logoff
    } else {
        Account::Subject
    };
    project_account(fields, data, actor, false);
    match id {
        "5379" | "5058" | "5059" => {
            fields.process(decimal(value("ClientProcessId")), None);
            if id == "5058" {
                fields.identity(
                    F::FilePath,
                    text("KeyFilePath"),
                    K::File,
                    R::Target,
                    Some(record_scope.clone()),
                );
            }
        }
        "4798" | "4799" => {
            fields.process(
                hex(value("CallerProcessId")).or_else(|| decimal(value("CallerProcessId"))),
                text("CallerProcessName"),
            );
            if id == "4799" {
                fields.identity(
                    F::IrmindResourceId,
                    text("TargetSid").filter(|value| super::super::operations::windows_sid(value)),
                    K::Resource,
                    R::Target,
                    fields.host_scope(),
                );
            } else {
                project_account(fields, data, Account::Target, false);
            }
        }
        "4723" | "4725" | "4726" | "4740" => {
            project_account(fields, data, Account::Target, id == "4740");
            if id == "4740" && scalar(nested(event, &["System", "Version"])) == Some("0") {
                let caller = text("TargetDomainName");
                let scope = caller
                    .and_then(|caller| EventText::identifier(caller).ok())
                    .map(Scope::Host);
                fields.identity(F::HostHostname, caller, K::Host, R::Source, scope);
            }
        }
        "4662" | "5136" | "5137" | "5141" => project_directory_target(fields, data, id),
        "4698" | "4699" | "4700" | "4701" | "4702" => {
            fields.identity(
                F::IrmindResourceId,
                text("TaskName"),
                K::Resource,
                R::Target,
                fields.host_scope(),
            );
        }
        _ => {}
    }
    classification(id, event, data)
}

fn project_directory_target(fields: &mut Fields<'_>, data: Option<&SourceValue>, id: &str) {
    let text = |key| identifier(data.and_then(|data| data.field(key)));
    let (value, scope) = if id == "4662" {
        (
            text("ObjectName").filter(|value| !matches!(*value, "0x0" | "0")),
            Some(fields.source_scope()),
        )
    } else {
        let scope = text("DSName")
            .and_then(|value| EventText::identifier(value).ok())
            .map(Scope::Account);
        (text("ObjectGUID").filter(|value| guid(value)), scope)
    };
    fields.identity(F::IrmindResourceId, value, K::Resource, R::Target, scope);
}

fn classification(id: &str, event: &SourceValue, data: Option<&SourceValue>) -> Classification {
    let code = data.and_then(|data| data.field("ReturnCode"));
    match id {
        "5379" => Classification(
            C::Iam,
            T::Access,
            match decimal(code) {
                Some(0) => O::Success,
                Some(0xc000_0022 | 0xc000_0225) => O::Failure,
                _ => O::Unknown,
            },
        ),
        "5058" | "5059" | "5061" => Classification(
            C::Configuration,
            T::Info,
            match hex(code) {
                Some(0) => O::Success,
                Some(0x8009_0016 | 0x8009_0010 | 0x8009_000b) => O::Failure,
                _ => O::Unknown,
            },
        ),
        "4798" | "4799" => Classification(C::Iam, T::Group, O::Success),
        "4647" => Classification(C::Session, T::End, O::Unknown),
        "4723" => Classification(C::Iam, T::Change, audit_outcome(event)),
        "4725" | "4740" => Classification(C::Iam, T::Change, O::Success),
        "4726" => Classification(C::Iam, T::Deletion, O::Success),
        "4662" => Classification(C::Iam, T::Access, audit_outcome(event)),
        "5136" | "4700" | "4701" | "4702" => {
            Classification(C::Configuration, T::Change, O::Success)
        }
        "5137" | "4698" => Classification(C::Configuration, T::Creation, O::Success),
        "5141" | "4699" => Classification(C::Configuration, T::Deletion, O::Success),
        _ => Classification(C::Configuration, T::Info, O::Unknown),
    }
}

fn audit_outcome(event: &SourceValue) -> O {
    let keywords = scalar(nested(event, &["System", "Keywords"]));
    let flags = keywords
        .and_then(|value| {
            if let Some(value) = value.strip_prefix("0x") {
                u64::from_str_radix(value, 16).ok()
            } else {
                value.parse().ok()
            }
        })
        .unwrap_or(0);
    match flags & 0x0030_0000_0000_0000 {
        0x0020_0000_0000_0000 => O::Success,
        0x0010_0000_0000_0000 => O::Failure,
        _ => O::Unknown,
    }
}

#[derive(Clone, Copy)]
enum Account {
    Subject,
    Target,
    Logoff,
}
fn project_account(
    fields: &mut Fields<'_>,
    data: Option<&SourceValue>,
    account: Account,
    caller_is_host: bool,
) {
    let text = |key| identifier(data.and_then(|data| data.field(key)));
    let (keys, target) = match account {
        Account::Subject => (
            ["SubjectUserName", "SubjectUserSid", "SubjectDomainName"],
            false,
        ),
        Account::Target => (["TargetUserName", "TargetSid", "TargetDomainName"], true),
        Account::Logoff => (
            ["TargetUserName", "TargetUserSid", "TargetDomainName"],
            false,
        ),
    };
    let (name, sid, domain, role) = if target {
        (
            F::UserTargetName,
            F::UserTargetId,
            F::UserTargetDomain,
            R::Target,
        )
    } else {
        (F::UserName, F::UserId, F::UserDomain, R::Actor)
    };
    let domain_name = if caller_is_host { None } else { text(keys[2]) };
    let named_scope = domain_name
        .and_then(|value| EventText::identifier(value).ok())
        .map_or_else(|| fields.source_scope(), Scope::Account);
    fields.identity(name, text(keys[0]), K::User, role, Some(named_scope));
    fields.identity(
        sid,
        text(keys[1]).filter(|value| super::super::operations::windows_sid(value)),
        K::User,
        role,
        Some(fields.source_scope()),
    );
    fields.context(domain, domain_name);
}

fn guid(value: &str) -> bool {
    let value = value
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .unwrap_or(value);
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}
