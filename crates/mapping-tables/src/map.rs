use super::TableMapping;
use irmind_domain::{BoundedObservations, CommonEventV1, EventContextV1};
use irmind_mapping_contracts::source_mapping::{
    MappingDiagnostic, MappingError, MappingOutput, SourceRecordV1, SourceValue,
};
#[derive(Clone, Copy, PartialEq, Eq)]
enum Projection {
    Definition,
    LegacyClusterAudit,
    Native,
}

impl TableMapping {
    pub(super) fn project(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        self.project_with_optional_fields(source, Projection::Definition)
    }

    /// Cluster audit attributes can be supplied by the client. Discard an
    /// invalid optional derivation while retaining the authenticated row.
    pub fn project_cluster_audit(
        &self,
        source: &SourceRecordV1,
    ) -> Result<MappingOutput, MappingError> {
        self.project_with_optional_fields(source, Projection::LegacyClusterAudit)
    }

    /// Optional values in a native mapper can be omitted without changing
    /// selector, partition or provider-process checks.
    pub fn project_native(&self, source: &SourceRecordV1) -> Result<MappingOutput, MappingError> {
        self.project_with_optional_fields(source, Projection::Native)
    }

    fn project_with_optional_fields(
        &self,
        source: &SourceRecordV1,
        projection: Projection,
    ) -> Result<MappingOutput, MappingError> {
        let mut rule = self.selected_rule(source)?;
        let mut diagnostics = Vec::new();
        let header = match self.header(source, rule) {
            Err(MappingError::UnsupportedSourceValue) if self.omit_invalid_action => {
                add_diagnostic(&mut diagnostics, MappingDiagnostic::UnsupportedValue);
                rule = None;
                irmind_domain::EventHeaderV1::default()
            }
            Err(MappingError::UnsupportedSourceValue) if projection != Projection::Definition => {
                if projection == Projection::Native {
                    add_diagnostic(&mut diagnostics, MappingDiagnostic::UnsupportedValue);
                }
                rule.map(|rule| rule.header.clone()).unwrap_or_default()
            }
            result => result?,
        };
        let (context, observations) =
            self.project_fields(source, rule, projection, &mut diagnostics)?;
        let common = CommonEventV1::try_new(
            source.origin().clone(),
            source.timestamp(),
            header,
            context,
            observations,
        )
        .map_err(|_| MappingError::UnsupportedSourceValue)?;
        let unmapped = MappingOutput::unclassified(source, MappingDiagnostic::Unclassified)?;
        let mut indexed = unmapped.into_record().indexed;
        indexed.record.event = common.event().action().unwrap_or_default().into();
        if source.cluster_identity().is_some() {
            indexed.record.text = irmind_mapping_contracts::encode_common_event(&common)
                .map_err(|_| MappingError::InvalidOutput)?;
        }
        MappingOutput::try_new(
            source,
            indexed,
            common,
            self.partition.project(source)?,
            diagnostics,
        )
    }
    /// Evaluate only finite classification/action rules, without serializing a projection.
    /// Native source validators use this with their own validated field representation.
    pub fn event_header(
        &self,
        source: &SourceRecordV1,
    ) -> Result<irmind_domain::EventHeaderV1, MappingError> {
        let selected = self.selected_rule(source)?;
        match self.header(source, selected) {
            Err(MappingError::UnsupportedSourceValue) if self.omit_invalid_action => {
                Ok(irmind_domain::EventHeaderV1::default())
            }
            result => result,
        }
    }
    fn selected_rule(
        &self,
        source: &SourceRecordV1,
    ) -> Result<Option<&super::CompiledRule>, MappingError> {
        if !self
            .manifest
            .selectors()
            .iter()
            .any(|selector| selector.matches(source))
        {
            return Err(MappingError::UnsupportedSourceValue);
        }
        let mut selected = self.rules.iter().filter(|r| r.selector.matches(source));
        let rule = selected.next();
        if selected.next().is_some() {
            return Err(MappingError::InvalidDefinition);
        }
        Ok(rule)
    }
    fn header(
        &self,
        source: &SourceRecordV1,
        rule: Option<&super::CompiledRule>,
    ) -> Result<irmind_domain::EventHeaderV1, MappingError> {
        let mut header = rule.map(|rule| rule.header.clone()).unwrap_or_default();
        if let Some(path) = &self.action {
            match path.resolve(source.fields()) {
                Some(value) => {
                    header = header
                        .with_action(
                            value
                                .as_text()
                                .ok_or(MappingError::UnsupportedSourceValue)?,
                        )
                        .map_err(|_| MappingError::UnsupportedSourceValue)?;
                }
                None if self.omit_invalid_action => {
                    return Err(MappingError::UnsupportedSourceValue);
                }
                None => {}
            }
        }
        Ok(header)
    }
    fn project_fields(
        &self,
        source: &SourceRecordV1,
        rule: Option<&super::CompiledRule>,
        projection: Projection,
        diagnostics: &mut Vec<MappingDiagnostic>,
    ) -> Result<(EventContextV1, BoundedObservations), MappingError> {
        let mut context = acquisition_context(source)?;
        let mut observations = Vec::new();
        'field: for field in self
            .fields
            .iter()
            .chain(rule.into_iter().flat_map(|r| &r.fields))
        {
            if !field.applies(source) {
                continue;
            }
            let Some(original) = field.path.resolve(source.fields()) else {
                if field.requires_provider_identity {
                    return Err(MappingError::UnsupportedSourceValue);
                }
                continue;
            };
            if matches!(original, SourceValue::Null) || field.omits(original) {
                if field.requires_provider_identity {
                    return Err(MappingError::UnsupportedSourceValue);
                }
                continue;
            }
            let omit_invalid =
                projection == Projection::LegacyClusterAudit && !field.requires_provider_identity;
            let preserve = field.omit_invalid
                || (projection == Projection::Native && !field.requires_provider_identity);
            let value = match field.convert(original) {
                Err(MappingError::UnsupportedSourceValue) if preserve => {
                    add_diagnostic(diagnostics, MappingDiagnostic::UnsupportedValue);
                    continue;
                }
                Err(MappingError::UnsupportedSourceValue) if omit_invalid => continue,
                result => result?,
            };
            let checkpoint = observations.len();
            for observation in field
                .observation
                .iter()
                .chain(&field.observations)
                .filter(|o| o.applies(source))
            {
                if observations.len() >= 32 {
                    return Err(MappingError::UnsupportedSourceValue);
                }
                if let Some(code) = observation.omitted_scope(source) {
                    add_diagnostic(diagnostics, code);
                    continue;
                }
                match observation.project(source, field.target, &value) {
                    Err(MappingError::UnsupportedSourceValue) if preserve => {
                        add_diagnostic(diagnostics, MappingDiagnostic::UnsupportedValue);
                    }
                    Err(MappingError::UnsupportedSourceValue) if omit_invalid => {
                        observations.truncate(checkpoint);
                        continue 'field;
                    }
                    projected => observations.push(projected?),
                }
            }
            if let Err(error) = context.try_insert(field.target, value) {
                if !omit_insert_error(error, preserve, omit_invalid, diagnostics) {
                    return Err(MappingError::UnsupportedSourceValue);
                }
                observations.truncate(checkpoint);
            }
        }
        Ok((
            context,
            BoundedObservations::try_new(observations)
                .map_err(|_| MappingError::UnsupportedSourceValue)?,
        ))
    }
}

fn omit_insert_error(
    error: irmind_domain::EventSchemaError,
    preserve: bool,
    legacy_omission: bool,
    diagnostics: &mut Vec<MappingDiagnostic>,
) -> bool {
    use irmind_domain::EventSchemaError;
    if preserve
        && matches!(
            error,
            EventSchemaError::InvalidFieldType | EventSchemaError::InvalidValue
        )
    {
        add_diagnostic(diagnostics, MappingDiagnostic::UnsupportedValue);
        true
    } else {
        legacy_omission
    }
}

fn add_diagnostic(diagnostics: &mut Vec<MappingDiagnostic>, code: MappingDiagnostic) {
    if !diagnostics.contains(&code) {
        diagnostics.push(code);
    }
}

fn acquisition_context(source: &SourceRecordV1) -> Result<EventContextV1, MappingError> {
    let mut context = EventContextV1::default();
    if let Some(cluster) = source.cluster_identity() {
        context
            .try_insert(
                irmind_domain::CommonField::IrmindClusterIdentity,
                irmind_domain::CommonValue::Text(
                    irmind_domain::EventText::new(&cluster.qualified())
                        .map_err(|_| MappingError::InvalidOutput)?,
                ),
            )
            .map_err(|_| MappingError::InvalidOutput)?;
    }
    Ok(context)
}
