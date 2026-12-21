use super::{
    AggregateAnswer, AggregateError, Coordinate, Coverage, CoverageStatus, Descriptor, Interval,
    aws_key_alias,
};
use serde::{Deserialize, Serialize};

/// What an independent V12 verifier is allowed to check for a key claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyExportCheck<'a> {
    RecomputeFromWitness(&'a Coordinate),
    LocalCaseOnly,
}

impl KeyExportCheck<'_> {
    pub const fn limitation(self) -> Option<&'static str> {
        match self {
            Self::RecomputeFromWitness(_) => None,
            Self::LocalCaseOnly => Some("Verifiable only in the local case"),
        }
    }
}

/// A report claim uses a case pseudonym. The real identifier is read from the
/// authenticated witness by the verifier and is never part of this envelope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessKeyClaim {
    pub alias: String,
    pub interval: Interval,
    pub count: u64,
    pub coverage: Coverage,
    pub witness: Option<Coordinate>,
}

impl AccessKeyClaim {
    /// Check the claim against its authenticated derivation before using a
    /// matching row as an export witness.
    pub fn export_check(
        &self,
        descriptor: &Descriptor,
    ) -> Result<KeyExportCheck<'_>, AggregateError> {
        descriptor.validate_shape()?;
        if !aws_key_alias(&self.alias)
            || !descriptor.dimensions.contains(&super::Dimension::AccessKey)
            || !self.interval.valid()
            || self.interval.start < descriptor.coverage.requested.start
            || self.interval.end > descriptor.coverage.requested.end
        {
            return Err(AggregateError::Input);
        }
        let mut expected = descriptor.coverage.clone();
        expected.requested = self.interval;
        if self.coverage != expected {
            return Err(AggregateError::Coverage);
        }
        match (&self.witness, self.count) {
            (Some(row), count)
                if count > 0
                    && descriptor.parquet_sha256.contains(&row.parquet_sha256)
                    && self.coverage.sources.contains_key(&row.original_sha256) =>
            {
                Ok(KeyExportCheck::RecomputeFromWitness(row))
            }
            (None, 0)
                if self.coverage.unavailable_files == 0
                    && self.coverage.sources.values().all(|source| {
                        source.rejected_records == 0
                            && !source
                                .known_limitations
                                .contains(&super::SourceLimitation::RecordsRejected)
                    }) =>
            {
                Ok(KeyExportCheck::LocalCaseOnly)
            }
            _ => Err(AggregateError::Input),
        }
    }

    /// Check a local absence against a run using the case keystore's
    /// pseudonym. The independent verifier does not call this method.
    pub fn verify_local_absence(&self, answer: &AggregateAnswer<'_>) -> Result<(), AggregateError> {
        if self.export_check(answer.descriptor)? != KeyExportCheck::LocalCaseOnly
            || answer.query
                != (super::InvestigationQuery::Absence {
                    dimension: super::Dimension::AccessKey,
                    value: self.alias.clone(),
                })
            || !answer.absence_in_acquired_sources
            || answer.status != CoverageStatus::CompleteAcquiredSources
            || answer.coverage != self.coverage
        {
            return Err(AggregateError::Discrepancy);
        }
        Ok(())
    }
}
