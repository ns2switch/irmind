use super::ModuleRegistry;
use crate::{
    AppError, SourceDecoder, SourceMapper,
    source_mapping::{MappingCatalog, MappingError},
};
use std::sync::Arc;

impl ModuleRegistry {
    pub(super) fn validate_mapping_registration(
        &self,
        manifest: &super::ModuleManifest,
        staged: &Self,
    ) -> Result<(), AppError> {
        if staged.source_decoders.iter().any(|decoder| {
            decoder.identity().name != manifest.id
                || self
                    .source_decoders
                    .iter()
                    .any(|old| old.identity() == decoder.identity())
        }) || staged.source_mappers.iter().any(|mapper| {
            mapper.manifest().identity().id() != manifest.id
                || self
                    .source_mappers
                    .iter()
                    .any(|old| old.manifest().identity().id() == mapper.manifest().identity().id())
        }) {
            return Err(AppError::from(MappingError::DuplicateIdentity));
        }
        Ok(())
    }
    pub fn add_source_decoder(&mut self, decoder: Arc<dyn SourceDecoder>) -> Result<(), AppError> {
        let identity = decoder.identity();
        if self
            .source_decoders
            .iter()
            .any(|d| d.identity() == identity)
        {
            return Err(AppError::from(MappingError::DuplicateIdentity));
        }
        self.source_decoders.push(decoder);
        Ok(())
    }

    pub fn add_source_mapper(&mut self, mapper: Arc<dyn SourceMapper>) -> Result<(), AppError> {
        if self
            .source_mappers
            .iter()
            .any(|m| m.manifest().identity().id() == mapper.manifest().identity().id())
        {
            return Err(AppError::from(MappingError::DuplicateIdentity));
        }
        self.source_mappers.push(mapper);
        Ok(())
    }

    pub fn replace_evtx_mappers(
        &mut self,
        group: impl FnOnce(
            &[Arc<dyn SourceMapper>],
        ) -> Result<
            (Vec<Arc<dyn SourceMapper>>, Vec<Arc<dyn SourceMapper>>),
            MappingError,
        >,
    ) -> Result<(), AppError> {
        use crate::source_mapping::MappingProvenance;

        let (windows, mut others): (Vec<_>, Vec<_>) =
            self.source_mappers.iter().cloned().partition(|mapper| {
                mapper
                    .manifest()
                    .selectors()
                    .iter()
                    .all(|selector| selector.parser() == "parser-evtx")
            });
        let (v1, v2) = group(&windows)?;
        // A bundled table already used by a release remains resolvable by an
        // exact signed profile after grouping. Native implementations do not.
        for mapper in windows {
            let manifest = mapper.manifest();
            if matches!(
                manifest.provenance(),
                MappingProvenance::BundledDefinition { .. }
            ) && !self
                .retired_bundled_mappers
                .iter()
                .any(|retired| retired.manifest().identity().id() == manifest.identity().id())
            {
                self.retired_bundled_mappers.push(mapper);
            }
        }
        others.extend(v1);
        self.source_mappers = others;
        self.windows_v2_mappers = v2;
        Ok(())
    }

    /// Register trusted bundled code for historical profiles, outside module selection.
    pub fn add_retired_bundled_mapper(&mut self, mapper: Arc<dyn SourceMapper>) {
        self.retired_bundled_mappers.push(mapper);
    }

    /// Retain authenticated definition snapshots for exact-profile reconstruction only.
    #[must_use]
    pub fn with_definition_history(
        mut self,
        approved: crate::ApprovedDefinitions,
        compiler: Arc<dyn crate::DefinitionCompiler>,
    ) -> Self {
        self.definition_history = Some(Arc::new(
            crate::definitions::history::DefinitionHistory::new(approved, compiler),
        ));
        self
    }

    pub fn mapping_catalog(&self) -> Result<MappingCatalog, AppError> {
        let mut catalog =
            MappingCatalog::freeze(self.source_decoders.clone(), self.source_mappers.clone())
                .map_err(AppError::from)?;
        catalog
            .definition_history
            .clone_from(&self.definition_history);
        for mapper in &self.windows_v2_mappers {
            catalog.add_windows_v2_mapper(Arc::clone(mapper))?;
        }
        for mapper in &self.retired_bundled_mappers {
            catalog.add_retired_bundled_mapper(Arc::clone(mapper))?;
        }
        Ok(catalog)
    }
}
