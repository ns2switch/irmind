//! Cross-member auditd decoding requires bounded joins, beyond finite table rules.
use super::{
    EvidenceHash, MappingError, MappingManifest, MappingModule, MappingOutput, ModuleManifest,
    ModulePort, SourceMapper, SourceRecordV1,
};
use irmind_domain::{
    BoundedObservations, CategorySet, CommonEventV1, CommonField as F, CommonValue,
    EntityIdentityScope, EntityObservation, EntityRole as R, EventCategory, EventContextV1,
    EventHeaderV1, EventKind, EventOutcome, EventText, EventType, EventTypeSet, ObservedEntity,
    ObservedEntityKind,
};
use irmind_mapping_contracts::{
    IndexedGraphRecord, PartitionProfile,
    source_mapping::{
        MappingDiagnostic, MappingPartition, MappingProvenance, SourceDiscriminator,
        SourceSelector, SourceValue, insert_optional_field, optional_projection,
    },
};
use std::collections::{BTreeMap, BTreeSet};
const BUILD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/native-mapping-manifest.bin"));
pub struct AuditMapping {
    manifest: MappingManifest,
}
impl AuditMapping {
    pub fn new() -> Result<Self, MappingError> {
        let digest = EvidenceHash::from_bytes(irmind_mapping_contracts::sha256(BUILD));
        let identity = irmind_domain::MappingIdentityV1::try_new(
            "mapping-linux-auditd",
            &format!("linux-auditd-v1-{}", digest.as_str()),
            irmind_domain::COMMON_EVENT_V1,
            digest,
        )
        .map_err(|_| MappingError::InvalidManifest)?;
        let selector = SourceSelector::try_new(
            "parser-linux",
            BTreeSet::from(["linux-source-v1".into()]),
            Some(("linux".into(), "linux-source-v1".into())),
            BTreeMap::from([(SourceDiscriminator::Dataset, "auditd".into())]),
            vec![],
        )?;
        Ok(Self {
            manifest: MappingManifest::try_new(
                identity,
                vec![selector],
                MappingProvenance::NativeBuild {
                    manifest: BUILD.to_vec(),
                },
                false,
            )?,
        })
    }
}
impl SourceMapper for AuditMapping {
    fn manifest(&self) -> &MappingManifest {
        &self.manifest
    }
    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        if !self.manifest.selectors().iter().any(|s| s.matches(source)) {
            return Err(MappingError::UnsupportedSourceValue);
        }
        let SourceValue::Array(rows) = source.fields().field("records").ok_or_else(invalid)? else {
            return Err(invalid());
        };
        if rows.len() > 128 {
            return Err(invalid());
        }
        let mut calls = rows.iter().filter(|r| text(r, "type") == Some("SYSCALL"));
        let syscall = calls.next();
        if calls.next().is_some() {
            return Err(invalid());
        }
        let exec = rows.iter().any(|r| text(r, "type") == Some("EXECVE"));
        let mut mapped = Context::new(source);
        let header = header(source, syscall, exec, &mut mapped.diagnostics)?;
        if let Some(row) = syscall {
            mapped.syscall(row)?;
        }
        let host = match source.fields().field("node") {
            None | Some(SourceValue::Null) => "",
            Some(value) => value.as_text().ok_or_else(invalid)?,
        };
        mapped.text(
            F::HostName,
            source.fields().field("node"),
            Some((ObservedEntityKind::Host, R::Observer)),
        )?;
        let common = CommonEventV1::try_new(
            source.origin().clone(),
            source.timestamp(),
            header,
            mapped.fields,
            BoundedObservations::try_new(mapped.observations).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let unclassified = MappingOutput::unclassified(source, MappingDiagnostic::Unclassified)?;
        let indexed: IndexedGraphRecord = unclassified.record().indexed.clone();
        let output = MappingOutput::try_new(
            source,
            indexed,
            common,
            MappingPartition::try_new(PartitionProfile::EndpointHost, "", "", host)?,
            mapped.diagnostics,
        )?;
        Ok(output)
    }
}
fn header(
    source: &SourceRecordV1,
    syscall: Option<&SourceValue>,
    exec: bool,
    diagnostics: &mut Vec<MappingDiagnostic>,
) -> Result<EventHeaderV1, MappingError> {
    if syscall.is_none() && !exec {
        return Ok(EventHeaderV1::default());
    }
    let outcome = if source.annotations().partial() {
        EventOutcome::Unknown
    } else {
        match syscall.and_then(|s| text(s, "success")) {
            Some("yes") => EventOutcome::Success,
            Some("no") => EventOutcome::Failure,
            _ => EventOutcome::Unknown,
        }
    };
    let mut header = EventHeaderV1::new(
        CategorySet::new([if exec {
            EventCategory::Process
        } else {
            EventCategory::Api
        }]),
        EventTypeSet::new([if exec {
            EventType::Start
        } else {
            EventType::Info
        }]),
        outcome,
        EventKind::Event,
    );
    let action = optional_text(syscall.and_then(|row| row.field("syscall")), diagnostics)?;
    if let Some(action) = action {
        let projected = header.clone().with_action(action).map_err(|_| invalid());
        if let Some(projected) = optional_projection(projected, diagnostics)? {
            header = projected;
        }
    }
    Ok(header)
}
struct Context<'a> {
    source: &'a SourceRecordV1,
    fields: EventContextV1,
    observations: Vec<EntityObservation>,
    diagnostics: Vec<MappingDiagnostic>,
}
impl<'a> Context<'a> {
    fn new(source: &'a SourceRecordV1) -> Self {
        Self {
            source,
            fields: EventContextV1::default(),
            observations: vec![],
            diagnostics: vec![],
        }
    }
    fn syscall(&mut self, row: &SourceValue) -> Result<(), MappingError> {
        self.text(
            F::UserId,
            row.field("uid"),
            Some((ObservedEntityKind::User, R::Actor)),
        )?;
        self.text(
            F::UserEffectiveId,
            row.field("euid"),
            Some((ObservedEntityKind::User, R::Actor)),
        )?;
        self.text(
            F::UserTargetId,
            row.field("obj_uid"),
            Some((ObservedEntityKind::User, R::Target)),
        )?;
        self.text(
            F::ProcessName,
            row.field("comm"),
            Some((ObservedEntityKind::Process, R::Subject)),
        )?;
        self.text(F::ProcessExecutable, row.field("exe"), None)?;
        for (name, field, role) in [
            ("pid", F::ProcessPid, R::Subject),
            ("ppid", F::ProcessParentPid, R::Parent),
        ] {
            let raw = optional_text(row.field(name), &mut self.diagnostics)?;
            if let Some(raw) = raw
                && let Some(pid) =
                    optional_projection(raw.parse().map_err(|_| invalid()), &mut self.diagnostics)?
            {
                self.value(
                    field,
                    CommonValue::Unsigned(pid),
                    Some((ObservedEntityKind::Process, role)),
                )?;
            }
        }
        Ok(())
    }
    fn text(
        &mut self,
        field: F,
        value: Option<&SourceValue>,
        observation: Option<(ObservedEntityKind, R)>,
    ) -> Result<(), MappingError> {
        let raw = optional_text(value, &mut self.diagnostics)?;
        if let Some(raw) = raw.filter(|value| !matches!(*value, "" | "-" | "(null)"))
            && let Some(value) = optional_projection(
                EventText::new(raw).map_err(|_| invalid()),
                &mut self.diagnostics,
            )?
        {
            self.value(field, CommonValue::Text(value), observation)?;
        }
        Ok(())
    }
    fn value(
        &mut self,
        field: F,
        value: CommonValue,
        observation: Option<(ObservedEntityKind, R)>,
    ) -> Result<(), MappingError> {
        let field_value = match &value {
            CommonValue::Text(text) => text.as_str().to_owned(),
            CommonValue::Unsigned(value) => value.to_string(),
            _ => return Err(MappingError::InvalidOutput),
        };
        if !insert_optional_field(&mut self.fields, field, value, &mut self.diagnostics)? {
            return Ok(());
        }
        if let Some((kind, role)) = observation {
            let scope = EntityIdentityScope::SourceRecord {
                source: self.source.origin().source().clone(),
                record: self.source.origin().record(),
            };
            let projected = ObservedEntity::try_new(kind, &field_value, scope)
                .and_then(|entity| EntityObservation::try_new(entity, role, field))
                .map_err(|_| invalid());
            self.observations
                .extend(optional_projection(projected, &mut self.diagnostics)?);
        }
        Ok(())
    }
}
fn optional_text<'a>(
    value: Option<&'a SourceValue>,
    diagnostics: &mut Vec<MappingDiagnostic>,
) -> Result<Option<&'a str>, MappingError> {
    match value {
        None | Some(SourceValue::Null) => Ok(None),
        Some(value) => optional_projection(value.as_text().ok_or_else(invalid), diagnostics),
    }
}
fn text<'a>(row: &'a SourceValue, key: &str) -> Option<&'a str> {
    row.field(key).and_then(SourceValue::as_text)
}
fn invalid() -> MappingError {
    MappingError::UnsupportedSourceValue
}
impl MappingModule for AuditMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        const MODULE: ModuleManifest = ModuleManifest {
            id: "mapping-linux-auditd",
            version: "0.1.0",
            ports: &[ModulePort::SourceMapper],
            tools: &[],
            config: &[],
        };
        &MODULE
    }
}
