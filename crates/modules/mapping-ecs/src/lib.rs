#![forbid(unsafe_code)]
//! Native ECS validation: closed arrays, typed values and explicit occurrence roles.
mod context;
mod header;
mod projection;
mod view;
use irmind_domain::{COMMON_EVENT_V1, CommonEventV1, EvidenceHash};
use irmind_mapping_contracts::source_mapping::{StructuredUserNamespace, structured_observations};
use irmind_mapping_contracts::{
    IndexedGraphRecord, PartitionProfile, SourceMapper,
    modules::{MappingModule, ModuleManifest, ModulePort},
    source_mapping::{
        MappingDiagnostic, MappingError, MappingIdentityV1, MappingManifest, MappingOutput,
        MappingPartition, MappingProvenance, SourceRecordV1, SourceSelector,
    },
};
use std::collections::{BTreeMap, BTreeSet};
const BUILD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/native-mapping-manifest.bin"));
pub struct EcsMapping {
    manifest: MappingManifest,
}
impl EcsMapping {
    pub fn new() -> Result<Self, MappingError> {
        Self::for_source("mapping-ecs", "parser-ecs", "ecs-source-v1", "ecs")
    }
    pub fn for_elastic() -> Result<Self, MappingError> {
        Self::for_source(
            "mapping-elastic-ecs",
            "siem-elastic",
            "elastic-source-v1",
            "elastic-search",
        )
    }
    fn for_source(
        id: &str,
        parser: &str,
        version: &str,
        format: &str,
    ) -> Result<Self, MappingError> {
        let digest = EvidenceHash::from_bytes(irmind_mapping_contracts::sha256(BUILD));
        let identity = MappingIdentityV1::try_new(
            id,
            &format!("ecs-9.5-v1-{}", digest.as_str()),
            COMMON_EVENT_V1,
            digest,
        )
        .map_err(|_| MappingError::InvalidManifest)?;
        let selector = SourceSelector::try_new(
            parser,
            BTreeSet::from([version.into()]),
            Some((format.into(), version.into())),
            BTreeMap::new(),
            Vec::new(),
        )?;
        Ok(Self {
            manifest: MappingManifest::try_new(
                identity,
                vec![selector],
                MappingProvenance::NativeBuild {
                    manifest: BUILD.to_vec(),
                },
                true,
            )?,
        })
    }
}
impl SourceMapper for EcsMapping {
    fn manifest(&self) -> &MappingManifest {
        &self.manifest
    }
    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        if !self
            .manifest
            .selectors()
            .iter()
            .any(|selector| selector.matches(source))
        {
            return Err(MappingError::UnsupportedSourceValue);
        }
        let view = view::View::for_source(source)?;
        let (header, mut diagnostics) = header::project(&view)?;
        let context = context::project(&view, &mut diagnostics)?;
        let observations = structured_observations(
            StructuredUserNamespace::Ecs,
            source,
            &context,
            &mut diagnostics,
        )?;
        let common = CommonEventV1::try_new(
            source.origin().clone(),
            source.timestamp(),
            header,
            context,
            observations,
        )
        .map_err(|_| MappingError::UnsupportedSourceValue)?;
        let host = view
            .text("host.name")?
            .filter(|value| !view::missing_projection_text("host.name", value))
            .unwrap_or("");
        let record = projection::project(source, &view)?;
        if record.text.len() > irmind_domain::SOURCE_MAX_BYTES {
            return Err(MappingError::UnsupportedSourceValue);
        }
        if common.event().categories().bits() == 0 && common.event().types().bits() == 0 {
            diagnostics.push(MappingDiagnostic::Unclassified);
        }
        MappingOutput::try_new(
            source,
            IndexedGraphRecord {
                record,
                time: source.timestamp(),
                source_offset: source.origin().offset(),
            },
            common,
            MappingPartition::try_new(PartitionProfile::EndpointHost, "", "", host)?,
            diagnostics,
        )
    }
}
static MODULE: ModuleManifest = ModuleManifest {
    id: "mapping-ecs",
    version: "0.1.0",
    ports: &[ModulePort::SourceMapper],
    tools: &[],
    config: &[],
};
static ELASTIC_MODULE: ModuleManifest = ModuleManifest {
    id: "mapping-elastic-ecs",
    version: "0.1.0",
    ports: &[ModulePort::SourceMapper],
    tools: &[],
    config: &[],
};
impl MappingModule for EcsMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        if self.manifest.identity().id() == "mapping-elastic-ecs" {
            &ELASTIC_MODULE
        } else {
            &MODULE
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
