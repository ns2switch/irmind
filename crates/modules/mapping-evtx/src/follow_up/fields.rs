use irmind_domain::{
    CommonField as F, CommonValue, EntityIdentityScope as Scope, EntityObservation,
    EntityRole as R, EventContextV1, EventText, ObservedEntity, ObservedEntityKind as K,
};
use irmind_mapping_contracts::source_mapping::{SourceRecordV1, SourceValue};

pub(super) struct Fields<'a> {
    pub context: EventContextV1,
    pub observations: Vec<EntityObservation>,
    pub host: Option<&'a str>,
    source: &'a SourceRecordV1,
}

impl<'a> Fields<'a> {
    pub(super) fn new(source: &'a SourceRecordV1, system: Option<&'a SourceValue>) -> Self {
        let host = identifier(system.and_then(|system| system.field("Computer")));
        let mut fields = Self {
            context: EventContextV1::default(),
            observations: Vec::new(),
            host,
            source,
        };
        fields.identity(F::HostName, host, K::Host, R::Observer, fields.host_scope());
        fields
    }

    pub(super) fn source_scope(&self) -> Scope {
        Scope::SourceRecord {
            source: self.source.origin().source().clone(),
            record: self.source.origin().record(),
        }
    }

    pub(super) fn host_scope(&self) -> Option<Scope> {
        self.host
            .and_then(|value| EventText::identifier(value).ok())
            .map(Scope::Host)
    }

    pub(super) fn context(&mut self, field: F, value: Option<&str>) {
        if let Some(value) = value.and_then(|value| EventText::new(value).ok()) {
            let _ = self.context.try_insert(field, CommonValue::Text(value));
        }
    }

    pub(super) fn identity(
        &mut self,
        field: F,
        value: Option<&str>,
        kind: K,
        role: R,
        scope: Option<Scope>,
    ) {
        if let (Some(value), Some(scope)) = (value, scope)
            && let Ok(text) = EventText::identifier(value)
        {
            self.observe(field, CommonValue::Text(text), value, kind, role, scope);
        }
    }

    fn observe(
        &mut self,
        field: F,
        value: CommonValue,
        identity: &str,
        kind: K,
        role: R,
        scope: Scope,
    ) {
        if let Ok(entity) = ObservedEntity::try_new(kind, identity, scope)
            && let Ok(observation) = EntityObservation::try_new(entity, role, field)
            && self.context.try_insert(field, value).is_ok()
        {
            self.observations.push(observation);
        }
    }

    pub(super) fn ip(&mut self, value: Option<&str>) {
        if let Some(address) = value.and_then(|value| value.parse::<std::net::IpAddr>().ok()) {
            self.observe(
                F::SourceIp,
                CommonValue::Ip(address),
                &address.to_string(),
                K::Ip,
                R::Source,
                Scope::Global,
            );
        }
    }

    pub(super) fn process(&mut self, pid: Option<u32>, path: Option<&str>) {
        if let Some(pid) = pid.filter(|pid| *pid != 0) {
            self.observe(
                F::ProcessPid,
                CommonValue::Unsigned(u64::from(pid)),
                &pid.to_string(),
                K::Process,
                R::Subject,
                self.source_scope(),
            );
        }
        self.context(F::ProcessExecutable, path);
    }
}

pub(super) fn identifier(value: Option<&SourceValue>) -> Option<&str> {
    value.and_then(SourceValue::as_text).filter(|value| {
        !crate::optional::missing_identifier(value)
            && !matches!(*value, "NULL SID" | "S-1-0-0")
            && EventText::identifier(value).is_ok()
    })
}

pub(super) fn scalar(value: Option<&SourceValue>) -> Option<&str> {
    match value? {
        SourceValue::Number(n) => Some(n.as_str()),
        SourceValue::Text(s) => Some(s),
        _ => None,
    }
}

pub(super) fn decimal(value: Option<&SourceValue>) -> Option<u32> {
    let value = scalar(value)?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

pub(super) fn hex(value: Option<&SourceValue>) -> Option<u32> {
    let value = scalar(value)?.strip_prefix("0x")?;
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(value, 16).ok()
}
