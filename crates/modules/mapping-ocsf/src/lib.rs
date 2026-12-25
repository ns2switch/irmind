#![forbid(unsafe_code)]
//! Native OCSF 1.4 validation and explicit occurrence roles; original fields stay in the decoder.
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
pub struct OcsfMapping {
    manifest: MappingManifest,
}
impl OcsfMapping {
    pub fn new() -> Result<Self, MappingError> {
        let digest = EvidenceHash::from_bytes(irmind_mapping_contracts::sha256(BUILD));
        let identity = MappingIdentityV1::try_new(
            "mapping-ocsf",
            &format!("ocsf-1.4-v1-{}", digest.as_str()),
            COMMON_EVENT_V1,
            digest,
        )
        .map_err(|_| MappingError::InvalidManifest)?;
        let selectors = ["ocsf-json", "ocsf-parquet"]
            .into_iter()
            .map(|format| {
                SourceSelector::try_new(
                    "parser-ocsf",
                    BTreeSet::from(["ocsf-source-v1".into()]),
                    Some((format.into(), "ocsf-source-v1".into())),
                    BTreeMap::new(),
                    Vec::new(),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            manifest: MappingManifest::try_new(
                identity,
                selectors,
                MappingProvenance::NativeBuild {
                    manifest: BUILD.to_vec(),
                },
                true,
            )?,
        })
    }
}
impl SourceMapper for OcsfMapping {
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
        let view = view::View(source.fields());
        let (header, mut diagnostics) = header::project(&view)?;
        let context = context::project(&view, header.categories().bits() != 0, &mut diagnostics)?;
        let observations = structured_observations(
            StructuredUserNamespace::Ocsf,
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
            .text("device.hostname")?
            .filter(|value| !view::missing_projection_text("device.hostname", value))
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
    id: "mapping-ocsf",
    version: "0.1.0",
    ports: &[ModulePort::SourceMapper],
    tools: &[],
    config: &[],
};
impl MappingModule for OcsfMapping {
    fn module_manifest(&self) -> &'static ModuleManifest {
        &MODULE
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
