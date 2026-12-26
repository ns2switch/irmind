//! Exact event rules grouped under one identity per channel and provider.

mod fields;

use super::{
    EvidenceHash, MappingError, MappingManifest, MappingOutput, SourceMapper, SourceRecordV1,
    TableMapping,
};
use irmind_domain::{CommonEventSchema, SourceDiscriminator};
use irmind_mapping_contracts::source_mapping::{
    MappingIdentityV1, MappingProvenance, SourceSelector,
};
use std::collections::BTreeMap;
use std::sync::Arc;

const BUILD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/native-mapping-manifest.bin"));

type Rule = (SourceSelector, Arc<dyn SourceMapper>, bool);
type ChannelRules = BTreeMap<Option<String>, Rule>;

pub struct WindowsChannelMapping {
    manifest: MappingManifest,
    rules: ChannelRules,
    schema: CommonEventSchema,
}

impl WindowsChannelMapping {
    #[cfg(test)]
    pub(crate) fn all() -> Result<Vec<Self>, MappingError> {
        Self::group(&[], CommonEventSchema::V1)
    }

    pub fn group(
        existing: &[Arc<dyn SourceMapper>],
        schema: CommonEventSchema,
    ) -> Result<Vec<Self>, MappingError> {
        let mut groups = BTreeMap::<(String, String), ChannelRules>::new();
        let reviewed = DEFINITIONS.iter().map(|definition| {
            let reviewed = TableMapping::review(definition)?;
            let table = TableMapping::bundled(definition, reviewed.identity().implementation())?;
            Ok::<Arc<dyn SourceMapper>, MappingError>(Arc::new(table))
        });
        for (mapper, proposed) in existing
            .iter()
            .cloned()
            .map(|mapper| (Ok(mapper), false))
            .chain(reviewed.map(|mapper| (mapper, true)))
        {
            let mapper = mapper?;
            if mapper.manifest().compatibility_projection() {
                return Err(MappingError::InvalidDefinition);
            }
            for selector in mapper.manifest().selectors() {
                if selector.parser() != "parser-evtx" {
                    return Err(MappingError::InvalidDefinition);
                }
                let keys = selector.discriminators();
                let channel = keys.get(&SourceDiscriminator::Channel);
                let provider = keys.get(&SourceDiscriminator::Provider);
                // Existing channel tables select exact event rules internally
                // and retain their reviewed fallback for other IDs.
                let native_event = keys.get(&SourceDiscriminator::RecordType).cloned();
                let (Some(channel), Some(provider)) = (channel, provider) else {
                    return Err(MappingError::InvalidDefinition);
                };
                if groups
                    .entry((channel.clone(), provider.clone()))
                    .or_default()
                    .insert(
                        native_event,
                        (selector.clone(), Arc::clone(&mapper), proposed),
                    )
                    .is_some()
                {
                    return Err(MappingError::DuplicateIdentity);
                }
            }
        }
        groups
            .into_iter()
            .map(|((channel, provider), rules)| Self::new(&channel, &provider, rules, schema))
            .collect()
    }

    fn new(
        channel: &str,
        provider: &str,
        rules: ChannelRules,
        schema: CommonEventSchema,
    ) -> Result<Self, MappingError> {
        let group = EvidenceHash::from_bytes(irmind_mapping_contracts::sha256(
            format!("{channel}\0{provider}").as_bytes(),
        ));
        let hash = EvidenceHash::from_bytes(irmind_mapping_contracts::sha256(BUILD));
        // Also bind definitions supplied by the executable, outside this crate.
        let mut dependencies = hash.as_str().as_bytes().to_vec();
        for (_, mapper, _) in rules.values() {
            let identity = mapper.manifest().identity();
            for component in [
                identity.id(),
                identity.version(),
                identity.implementation().as_str(),
            ] {
                dependencies.push(0);
                dependencies.extend_from_slice(component.as_bytes());
            }
        }
        let version = EvidenceHash::from_bytes(irmind_mapping_contracts::sha256(&dependencies));
        let identity = MappingIdentityV1::try_new(
            &format!("mapping-evtx-windows-{}", &group.as_str()[..24]),
            &format!("evtx-windows-v1-{}", version.as_str()),
            schema.as_str(),
            hash,
        )
        .map_err(|_| MappingError::InvalidManifest)?;
        let manifest = MappingManifest::try_new(
            identity,
            rules
                .values()
                .map(|(selector, _, _)| selector.clone())
                .collect(),
            MappingProvenance::NativeBuild {
                manifest: BUILD.to_vec(),
            },
            false,
        )?;
        Ok(Self {
            manifest,
            rules,
            schema,
        })
    }
}

impl SourceMapper for WindowsChannelMapping {
    fn manifest(&self) -> &MappingManifest {
        &self.manifest
    }

    fn map(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        let event_id = source
            .format()
            .discriminators()
            .get(&SourceDiscriminator::RecordType);
        let (_, mapper, proposed) = self
            .rules
            .get(&event_id.cloned())
            .filter(|(selector, _, _)| selector.matches(source))
            .or_else(|| {
                self.rules
                    .get(&None)
                    .filter(|(selector, _, _)| selector.matches(source))
            })
            .ok_or(MappingError::UnsupportedSourceValue)?;
        let output = match mapper.map(source) {
            Ok(output) => output,
            Err(MappingError::UnsupportedSourceValue) => MappingOutput::unclassified(
                source,
                irmind_mapping_contracts::source_mapping::MappingDiagnostic::UnsupportedValue,
            )?,
            Err(error) => return Err(error),
        };
        fields::project(source, output, self.schema, *proposed)
    }
}

const DEFINITIONS: &[&str] = &[
    include_str!("tables/windows/21.toml"),
    include_str!("tables/windows/22.toml"),
    include_str!("tables/windows/23.toml"),
    include_str!("tables/windows/24.toml"),
    include_str!("tables/windows/25.toml"),
    include_str!("tables/windows/39.toml"),
    include_str!("tables/windows/40.toml"),
    include_str!("tables/windows/104.toml"),
    include_str!("tables/windows/1102.toml"),
    include_str!("tables/windows/1116.toml"),
    include_str!("tables/windows/1117.toml"),
    include_str!("tables/windows/5001.toml"),
    include_str!("tables/windows/5007.toml"),
    include_str!("tables/windows/1149.toml"),
    include_str!("tables/windows/4647.toml"),
    include_str!("tables/windows/4698.toml"),
    include_str!("tables/windows/4699.toml"),
    include_str!("tables/windows/4700.toml"),
    include_str!("tables/windows/4701.toml"),
    include_str!("tables/windows/4702.toml"),
    include_str!("tables/windows/4719.toml"),
    include_str!("tables/windows/4723.toml"),
    include_str!("tables/windows/4725.toml"),
    include_str!("tables/windows/4726.toml"),
    include_str!("tables/windows/4738.toml"),
    include_str!("tables/windows/4740.toml"),
    include_str!("tables/windows/4767.toml"),
    include_str!("tables/windows/4778.toml"),
    include_str!("tables/windows/4779.toml"),
    include_str!("tables/windows/4781.toml"),
    include_str!("tables/windows/5140.toml"),
    include_str!("tables/windows/5145.toml"),
    include_str!("tables/windows/5857.toml"),
    include_str!("tables/windows/5859.toml"),
    include_str!("tables/windows/5860.toml"),
    include_str!("tables/windows/5861.toml"),
    include_str!("tables/windows/7034.toml"),
    include_str!("tables/windows/7040.toml"),
    include_str!("tables/windows-additional/3.toml"),
    include_str!("tables/windows-additional/6.toml"),
    include_str!("tables/windows-additional/59.toml"),
    include_str!("tables/windows-additional/60.toml"),
    include_str!("tables/windows-additional/91.toml"),
    include_str!("tables/windows-additional/400.toml"),
    include_str!("tables/windows-additional/403.toml"),
    include_str!("tables/windows-additional/600.toml"),
    include_str!("tables/windows-additional/800.toml"),
    include_str!("tables/windows-additional/1006.toml"),
    include_str!("tables/windows-additional/1007.toml"),
    include_str!("tables/windows-additional/1008.toml"),
    include_str!("tables/windows-additional/1024.toml"),
    include_str!("tables/windows-additional/1033.toml"),
    include_str!("tables/windows-additional/1034.toml"),
    include_str!("tables/windows-additional/1074.toml"),
    include_str!("tables/windows-additional/rdp-client-1102.toml"),
    include_str!("tables/windows-additional/4616.toml"),
    include_str!("tables/windows-additional/4656.toml"),
    include_str!("tables/windows-additional/4657.toml"),
    include_str!("tables/windows-additional/4660.toml"),
    include_str!("tables/windows-additional/4663.toml"),
    include_str!("tables/windows-additional/4673.toml"),
    include_str!("tables/windows-additional/4674.toml"),
    include_str!("tables/windows-additional/4727.toml"),
    include_str!("tables/windows-additional/4729.toml"),
    include_str!("tables/windows-additional/4731.toml"),
    include_str!("tables/windows-additional/4733.toml"),
    include_str!("tables/windows-additional/4735.toml"),
    include_str!("tables/windows-additional/4737.toml"),
    include_str!("tables/windows-additional/4741.toml"),
    include_str!("tables/windows-additional/4742.toml"),
    include_str!("tables/windows-additional/4743.toml"),
    include_str!("tables/windows-additional/4770.toml"),
    include_str!("tables/windows-additional/4798.toml"),
    include_str!("tables/windows-additional/4799.toml"),
    include_str!("tables/windows-additional/5010.toml"),
    include_str!("tables/windows-additional/5012.toml"),
    include_str!("tables/windows-additional/5156.toml"),
    include_str!("tables/windows-additional/5158.toml"),
    include_str!("tables/windows-additional/6005.toml"),
    include_str!("tables/windows-additional/6006.toml"),
    include_str!("tables/windows-additional/6008.toml"),
    include_str!("tables/windows-additional/8003.toml"),
    include_str!("tables/windows-additional/8004.toml"),
    include_str!("tables/windows-additional/8006.toml"),
    include_str!("tables/windows-additional/8007.toml"),
    include_str!("tables/windows-additional/11707.toml"),
    include_str!("tables/windows-additional/11724.toml"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_reviewed_table_has_a_valid_definition() {
        for definition in DEFINITIONS {
            assert!(TableMapping::review(definition).is_ok(), "{definition}");
        }
    }
}
