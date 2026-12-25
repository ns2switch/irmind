use super::{AppError, ArtifactCatalogBuilder, SignedEntry};
use irmind_domain::{
    AuditEventKind as K, MappingProfileRecordV1, MappingRunV1, ParquetArtifactV3, ParquetLayoutV1,
    SourceRecordSetV1,
};

impl ArtifactCatalogBuilder {
    pub(super) fn accept_mapped(&mut self, entry: &SignedEntry) -> Result<(), AppError> {
        let bad = || AppError::InvalidChain(entry.seq);
        if entry.evidence.is_some() {
            return Err(bad());
        }
        let admits_schema =
            |schema: &str| schema != irmind_domain::COMMON_EVENT_V2 || self.windows_common_v2;
        let result = match entry.kind {
            K::SourceRecordSetV1 => {
                let set = SourceRecordSetV1::decode(&entry.payload)
                    .map_err(|e| decode_error(&e, entry.seq))?;
                if self.evtx_manifests.contains_key(set.manifest_identity())
                    && self
                        .evtx_sets
                        .insert(set.manifest_identity().clone(), set.clone())
                        .is_some()
                {
                    return Err(bad());
                }
                let limit = crate::source_mapping::record_ordinal_limit(&set).ok_or_else(bad)?;
                self.input_record_limits
                    .insert(set.identity().map_err(|_| bad())?, limit);
                self.mapped.input(set)
            }
            K::MappingProfileV1 => {
                match MappingProfileRecordV1::decode(&entry.payload)
                    .map_err(|e| decode_error(&e, entry.seq))?
                {
                    MappingProfileRecordV1::Snapshot(snapshot) => {
                        if !admits_schema(snapshot.mapping().target()) {
                            return Err(bad());
                        }
                        // Metadata interpretation is bounded and never executes a native mapper.
                        crate::source_mapping::MappingManifest::from_snapshot(&snapshot)
                            .map_err(|_| bad())?;
                        self.mapped.snapshot(snapshot)
                    }
                    MappingProfileRecordV1::Profile(profile) => {
                        if !admits_schema(profile.common_schema()) {
                            return Err(bad());
                        }
                        self.mapped.profile(profile)
                    }
                }
            }
            K::ParquetArtifactV3 => {
                let artifact = ParquetArtifactV3::decode(&entry.payload)
                    .map_err(|e| decode_error(&e, entry.seq))?;
                if !admits_schema(artifact.common_schema()) {
                    return Err(bad());
                }
                let path = artifact.core().path.clone();
                self.mapped.artifact(artifact).map_err(|_| bad())?;
                self.artifact_order.push(path);
                Ok(())
            }
            K::MappingRunV1 => self.mapped.mapping_run(
                &MappingRunV1::decode(&entry.payload).map_err(|e| decode_error(&e, entry.seq))?,
            ),
            K::ParquetLayoutV1 => self.mapped.layout(
                &ParquetLayoutV1::decode(&entry.payload)
                    .map_err(|e| decode_error(&e, entry.seq))?,
            ),
            _ => return Err(bad()),
        };
        result.map_err(|_| bad())
    }
}

fn decode_error(error: &irmind_domain::DomainError, seq: u64) -> AppError {
    if error == &irmind_domain::DomainError::UnsupportedContract {
        AppError::Fixed(crate::FixedAppError::CaseFormat(
            crate::case_format::CaseFormatError::Case(None),
        ))
    } else {
        AppError::InvalidChain(seq)
    }
}
