mod attempt;
mod direct;
mod normalize;
mod ordered;
mod sorting;
mod staging;
pub(in crate::parquet_store) mod temporary;
#[cfg(test)]
mod tests;
pub(super) use normalize::normalize;

use super::{AppError, ParquetArtifact, invalid_source};
use irmind_app::{PartitionLimits, PartitionProfile};
use irmind_domain::{
    ARTIFACT_V2_MAX_DATE_TUPLES, ARTIFACT_V2_SCOPE_KEYS, ArtifactPartitionV2,
    PartitionOverflowReason as Reason, ScopePartitionKey as Key, ScopePartitionV2,
    ScopePartitionValue as Value,
};
use std::collections::{BTreeMap, BTreeSet};

/// Constructed afresh for each locked batch. Nothing unsigned is persisted.
#[derive(Clone)]
pub(super) struct Allocator {
    limits: PartitionLimits,
    keys: BTreeMap<String, (u16, BTreeSet<String>)>,
    tuples: BTreeMap<String, BTreeSet<String>>,
}

impl Allocator {
    pub(in crate::parquet_store) fn from_signed(
        artifacts: &[ParquetArtifact],
        limits: PartitionLimits,
    ) -> Result<Self, AppError> {
        Self::from_signed_iter(artifacts.iter(), limits)
    }
    pub(in crate::parquet_store) fn from_signed_iter<'a>(
        artifacts: impl Iterator<Item = &'a ParquetArtifact>,
        limits: PartitionLimits,
    ) -> Result<Self, AppError> {
        limits.validate()?;
        if normalize::policy_id() != irmind_domain::ARTIFACT_V2_PARTITION_POLICY {
            return Err(invalid_source());
        }
        let mut out = Self {
            limits,
            keys: BTreeMap::new(),
            tuples: BTreeMap::new(),
        };
        for artifact in artifacts {
            artifact.validate().map_err(|_| invalid_source())?;
            if let Some(v) = artifact.precise_metadata() {
                if !supported_builder(&v.builder_version) {
                    return Err(invalid_source());
                }
                out.observe(&v.partition)?;
            }
        }
        Ok(out)
    }

    fn observe(&mut self, partition: &ArtifactPartitionV2) -> Result<(), AppError> {
        for scope in &partition.scopes {
            let state = self
                .keys
                .entry(scope.key.as_str().into())
                .or_insert_with(|| (scope.cap, BTreeSet::new()));
            if state.0 != scope.cap {
                return Err(invalid_source());
            }
            if let Value::Ordinary(value) = &scope.value {
                state.1.insert(value.clone());
            }
            if state.1.len() > usize::from(state.0) {
                return Err(invalid_source());
            }
        }
        if !partition.all_scope_overflow {
            let tuples = self.tuples.entry(partition.date.clone()).or_default();
            tuples.insert(partition.path_prefix().map_err(|_| invalid_source())?);
            if tuples.len() > 4096 {
                return Err(invalid_source());
            }
        }
        Ok(())
    }

    pub(in crate::parquet_store) fn assign_with_cluster(
        &mut self,
        date: &str,
        profile: PartitionProfile,
        values: [&str; 3],
        cluster: &str,
    ) -> Result<ArtifactPartitionV2, AppError> {
        if profile == PartitionProfile::KubernetesCluster && cluster.is_empty() {
            return Err(invalid_source());
        }
        let encoded_cluster = if profile == PartitionProfile::KubernetesCluster {
            let checked = irmind_domain::ClusterIdentity::parse_qualified(cluster)
                .map_err(|_| invalid_source())?;
            cluster_partition_value(&checked)
        } else {
            String::new()
        };
        let mut partition = ArtifactPartitionV2 {
            date: date.into(),
            key_set: ARTIFACT_V2_SCOPE_KEYS.into(),
            policy: normalize::policy_id(),
            tuple_cap: ARTIFACT_V2_MAX_DATE_TUPLES,
            all_scope_overflow: false,
            scopes: Vec::new(),
        };
        let wanted: &[(Key, &str)] = match profile {
            PartitionProfile::Unpartitioned => &[],
            PartitionProfile::CloudAccountRegion => {
                &[(Key::Account, values[0]), (Key::Region, values[1])]
            }
            PartitionProfile::EndpointHost => &[(Key::Host, values[2])],
            PartitionProfile::KubernetesCluster => &[(Key::Cluster, &encoded_cluster)],
        };
        // Do not consume values for an all-scope overflow tuple.
        let mut additions = Vec::new();
        for &(key, raw) in wanted {
            if raw.is_empty() {
                continue;
            }
            let cap = self.cap(key);
            let value = match normalize(raw) {
                None => Value::Overflow(Reason::UnrepresentableValue),
                Some(value) => self.slot(key, value, cap, &mut additions),
            };
            partition.scopes.push(ScopePartitionV2 { key, cap, value });
        }
        let path = partition.path_prefix().map_err(|_| invalid_source())?;
        let tuples = self.tuples.entry(date.into()).or_default();
        if !tuples.contains(&path) && tuples.len() >= 4096 && !partition.scopes.is_empty() {
            partition.all_scope_overflow = true;
            for scope in &mut partition.scopes {
                scope.value = Value::Overflow(Reason::TupleBudget);
            }
        } else {
            tuples.insert(path);
            for (key, value, cap) in additions {
                self.keys
                    .entry(key)
                    .or_insert_with(|| (cap, BTreeSet::new()))
                    .1
                    .insert(value);
            }
        }
        partition.validate().map_err(|_| invalid_source())?;
        Ok(partition)
    }

    fn cap(&self, key: Key) -> u16 {
        self.keys.get(key.as_str()).map_or_else(
            || match key {
                Key::Account => self.limits.account,
                Key::Region => self.limits.region,
                Key::Cluster => self.limits.cluster,
                _ => self.limits.host,
            },
            |state| state.0,
        )
    }

    fn slot(
        &self,
        key: Key,
        value: String,
        cap: u16,
        additions: &mut Vec<(String, String, u16)>,
    ) -> Value {
        let allocated = self.keys.get(key.as_str());
        if allocated.is_some_and(|s| s.1.contains(&value)) {
            return Value::Ordinary(value);
        }
        if allocated.is_some_and(|s| s.1.len() >= usize::from(cap)) {
            return Value::Overflow(Reason::Cardinality);
        }
        additions.push((key.as_str().into(), value.clone(), cap));
        Value::Ordinary(value)
    }
}

pub(super) fn replay_limits(artifacts: &[ParquetArtifact]) -> Result<PartitionLimits, AppError> {
    let allocation = Allocator::from_signed(artifacts, PartitionLimits::default())?;
    Ok(PartitionLimits {
        account: allocation.cap(Key::Account),
        region: allocation.cap(Key::Region),
        host: allocation.cap(Key::Host),
        cluster: allocation.cap(Key::Cluster),
    })
}

pub(super) fn supported_builder(version: &str) -> bool {
    matches!(
        version,
        irmind_domain::COMMON_EVENT_DIRECT_BUILDER
            | irmind_domain::PCAP_TOTALS_BUILDER
            | irmind_domain::PARQUET_LAYOUT_BUILDER_V1
    )
}

pub(in crate::parquet_store) fn cluster_partition_value(
    identity: &irmind_domain::ClusterIdentity,
) -> String {
    use sha2::{Digest as _, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"irmind-cluster-partition-value-v1\0");
    digest.update(identity.provider().as_str().as_bytes());
    digest.update(b":");
    digest.update(identity.id().as_bytes());
    format!("cluster-{}", irmind_app::hex(&digest.finalize()))
}
