//! Reduces only the guarded view of authenticated `CloudTrail` rows.
use super::{EventQuery, Predicate, parse_predicates};
use crate::{AppError, IndexedTime, event_query::invalid};
use irmind_domain::{CommonEventV1, EvidenceHash, GraphQueryFilter};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const MAX_GROUP_BYTES: usize = 8 * 1024 * 1024;
const MAX_GROUP_VALUE: usize = 512;
const BYTES_IN: &str = "/source/additionalEventData/bytesTransferredIn";
const BYTES_OUT: &str = "/source/additionalEventData/bytesTransferredOut";
const OBJECT: &str = "/source/requestParameters/key";

#[derive(Clone, Copy, Debug)]
pub enum TransferGroup {
    All,
    Identity,
    AccessKey,
    Address,
    Bucket,
    Object,
}

impl TransferGroup {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "all" => Self::All,
            "identity" => Self::Identity,
            "access_key" => Self::AccessKey,
            "address" => Self::Address,
            "bucket" => Self::Bucket,
            "object" => Self::Object,
            _ => return None,
        })
    }

    fn pointer(self) -> Option<&'static str> {
        Some(match self {
            Self::All => return None,
            Self::Identity => "/source/userIdentity/arn",
            Self::AccessKey => "/source/userIdentity/accessKeyId",
            Self::Address => "/source/sourceIPAddress",
            Self::Bucket => "/source/requestParameters/bucketName",
            Self::Object => OBJECT,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub enum TransferGrain {
    Hour,
    Day,
}

impl TransferGrain {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "hour" => Self::Hour,
            "day" => Self::Day,
            _ => return None,
        })
    }

    fn bucket(self, time: IndexedTime) -> Option<String> {
        let rendered = time.to_rfc3339();
        match self {
            Self::Hour => Some(format!("{}:00:00Z", rendered.get(..13)?)),
            Self::Day => Some(rendered.get(..10)?.into()),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CloudTrailTransferPlan {
    pub sources: BTreeSet<EvidenceHash>,
    pub group: TransferGroup,
    pub grain: Option<TransferGrain>,
    pub prefix: Option<String>,
}

impl EventQuery {
    pub(crate) fn for_cloudtrail_transfer(
        time: GraphQueryFilter,
        predicates: &str,
        plan: CloudTrailTransferPlan,
    ) -> Result<Self, AppError> {
        let predicates: Vec<Predicate> =
            parse_predicates(Some(predicates), Some("parser-json")).map_err(|_| invalid())?;
        Ok(Self {
            time,
            source: None,
            parser: Some("parser-json".into()),
            category: None,
            event_type: None,
            outcome: None,
            entity: None,
            predicates,
            fields: Vec::new(),
            descending: false,
            limit: 20,
            observe_bounds: false,
            cloudtrail_transfer: Some(plan),
        })
    }
}

#[derive(Debug, Default, Serialize, serde::Deserialize)]
pub struct TransferDirection {
    pub recorded: u64,
    pub missing: u64,
    pub unavailable: u64,
    #[serde(with = "decimal")]
    pub bytes: u128,
}

mod decimal {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<u128, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl TransferDirection {
    fn observe(
        &mut self,
        original: Option<&Value>,
        visible: Option<&Value>,
    ) -> Result<(), AppError> {
        let (counter, amount) = match original {
            None | Some(Value::Null) => (&mut self.missing, None),
            Some(original) => match original.as_u64().filter(|_| Some(original) == visible) {
                Some(bytes) => (&mut self.recorded, Some(bytes)),
                None => (&mut self.unavailable, None),
            },
        };
        *counter = counter.checked_add(1).ok_or_else(invalid)?;
        if let Some(amount) = amount {
            self.bytes = self
                .bytes
                .checked_add(u128::from(amount))
                .ok_or_else(invalid)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, serde::Deserialize)]
struct TransferWitness {
    micros: i64,
    submicro_nanos: u16,
    source: String,
    record: u64,
}

impl TransferWitness {
    fn citation(&self) -> String {
        format!("[{}#{}]", self.source.as_str(), self.record)
    }
}

#[derive(Debug, Default, Serialize, serde::Deserialize)]
pub struct TransferTotals {
    pub incoming: TransferDirection,
    pub outgoing: TransferDirection,
    pub citations: Vec<String>,
    pub reported_citations: Vec<String>,
    first: Option<TransferWitness>,
    last: Option<TransferWitness>,
}

impl TransferTotals {
    fn observe(
        &mut self,
        raw: &Value,
        visible: &Value,
        origin: &irmind_domain::EventOrigin,
        instant: irmind_domain::IndexedInstant,
    ) -> Result<(), AppError> {
        self.incoming
            .observe(raw.pointer(BYTES_IN), visible.pointer(BYTES_IN))?;
        self.outgoing
            .observe(raw.pointer(BYTES_OUT), visible.pointer(BYTES_OUT))?;
        let witness = TransferWitness {
            micros: instant.unix_micros(),
            submicro_nanos: instant.submicro_nanos(),
            source: origin.source().as_str().to_owned(),
            record: origin.record(),
        };
        let cite = witness.citation();
        if self.first.as_ref().is_none_or(|first| witness < *first) {
            self.first = Some(witness.clone());
        }
        if self.last.as_ref().is_none_or(|last| witness > *last) {
            self.last = Some(witness);
        }
        let reports_bytes = [BYTES_IN, BYTES_OUT].into_iter().any(|path| {
            raw.pointer(path).is_some_and(Value::is_u64)
                && raw.pointer(path) == visible.pointer(path)
        });
        if reports_bytes && self.reported_citations.len() < 3 {
            self.reported_citations.push(cite);
        } else if self.citations.len() < 3 {
            self.citations.push(cite);
        }
        Ok(())
    }

    pub fn first_citation(&self) -> Option<String> {
        self.first.as_ref().map(TransferWitness::citation)
    }

    pub fn last_citation(&self) -> Option<String> {
        self.last
            .as_ref()
            .filter(|last| Some(*last) != self.first.as_ref())
            .map(TransferWitness::citation)
    }

    pub fn has_unavailable(&self) -> bool {
        self.incoming.unavailable != 0 || self.outgoing.unavailable != 0
    }
}

#[derive(Debug, Serialize, serde::Deserialize)]
pub struct TransferRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_match: Option<usize>,
    pub object_bucket: Option<String>,
    pub group: Option<String>,
    pub bucket: Option<String>,
    pub totals: TransferTotals,
}

#[derive(Debug, Serialize, serde::Deserialize)]
pub struct TransferAnswer {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub named_accounts: Vec<TransferTotals>,
    #[serde(default, skip_serializing_if = "super::native_index_count_is_zero")]
    pub named_account_count: usize,
    pub totals: TransferTotals,
    pub rows: Vec<TransferRow>,
    pub groups: usize,
    pub grouping_partial: bool,
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct GroupKey {
    account: Option<(String, String)>,
    value: Option<String>,
    bucket_time: Option<String>,
    object_bucket: Option<String>,
}

impl GroupKey {
    fn from_plan(
        plan: &CloudTrailTransferPlan,
        time: IndexedTime,
        raw: &Value,
        visible: &Value,
    ) -> Result<Self, ()> {
        let find = |group, path| {
            grouped_value(group, raw.pointer(path), visible.pointer(path))
                .map(|value| value.map(str::to_owned))
        };
        let value = plan
            .group
            .pointer()
            .map(|path| find(plan.group, path))
            .transpose()?
            .flatten();
        let object_bucket = if matches!(plan.group, TransferGroup::Object) {
            find(
                TransferGroup::Bucket,
                "/source/requestParameters/bucketName",
            )?
        } else {
            None
        };
        Ok(Self {
            account: None,
            value,
            bucket_time: plan.grain.and_then(|grain| grain.bucket(time)),
            object_bucket,
        })
    }
}

#[derive(Default)]
pub struct TransferAccumulator {
    separate_accounts: bool,
    accounts: BTreeMap<(String, String), TransferTotals>,
    totals: TransferTotals,
    groups: BTreeMap<GroupKey, TransferTotals>,
    group_bytes: usize,
    grouping_partial: bool,
}

impl TransferAccumulator {
    pub fn with_named_identity(separate_accounts: bool) -> Self {
        Self {
            separate_accounts,
            ..Self::default()
        }
    }

    fn observe_named(
        &mut self,
        event: &CommonEventV1,
        time: IndexedTime,
        raw: &Value,
        visible: &Value,
    ) -> Result<Option<(String, String)>, AppError> {
        let Some((partition, account)) = raw
            .pointer("/source/userIdentity/arn")
            .and_then(Value::as_str)
            .and_then(crate::cloudtrail_aggregate::selector::arn_account)
        else {
            return Ok(None);
        };
        let key = (partition.to_owned(), account.to_owned());
        if !self.accounts.contains_key(&key) {
            let bytes = 768 + partition.len() + account.len();
            if self.group_bytes + bytes > MAX_GROUP_BYTES {
                return Ok(None);
            }
            self.group_bytes += bytes;
        }
        self.accounts.entry(key.clone()).or_default().observe(
            raw,
            visible,
            event.origin(),
            time.instant(),
        )?;
        Ok(Some(key))
    }

    /// Returns false when a guarded or unreadable grouping/filter field prevented
    /// classification. Such a field never reveals whether a hidden value matched.
    pub fn observe(
        &mut self,
        plan: &CloudTrailTransferPlan,
        event: &CommonEventV1,
        time: IndexedTime,
        raw: &Value,
        visible: &Value,
    ) -> Result<bool, AppError> {
        if let Some(prefix) = &plan.prefix {
            match (raw.pointer(OBJECT), visible.pointer(OBJECT)) {
                (None | Some(Value::Null), _) => return Ok(true),
                (Some(raw), Some(value)) if raw == value => {
                    let Some(key) = value.as_str() else {
                        return Ok(false);
                    };
                    if !key.starts_with(prefix) {
                        return Ok(true);
                    }
                }
                _ => return Ok(false),
            }
        }
        self.totals
            .observe(raw, visible, event.origin(), time.instant())?;
        let account = if self.separate_accounts {
            let Some(account) = self.observe_named(event, time, raw, visible)? else {
                self.grouping_partial = true;
                return Ok(false);
            };
            Some(account)
        } else {
            None
        };
        let mut group_plan;
        // The authorized name and account are already known here. Do not compare
        // or use the visible account marker as an identity when grouping.
        let effective = if self.separate_accounts && matches!(plan.group, TransferGroup::Identity) {
            group_plan = plan.clone();
            group_plan.group = TransferGroup::All;
            &group_plan
        } else {
            plan
        };
        let Ok(mut key) = GroupKey::from_plan(effective, time, raw, visible) else {
            self.grouping_partial = true;
            return Ok(false);
        };
        key.account = account;
        let entry_bytes = 768
            + [&key.value, &key.bucket_time, &key.object_bucket]
                .into_iter()
                .map(|value| value.as_ref().map_or(0, String::len))
                .sum::<usize>()
            + key.account.as_ref().map_or(0, |(p, a)| p.len() + a.len());
        if let Some(totals) = self.groups.get_mut(&key) {
            totals.observe(raw, visible, event.origin(), time.instant())?;
        } else if self.group_bytes + entry_bytes <= MAX_GROUP_BYTES {
            let mut totals = TransferTotals::default();
            totals.observe(raw, visible, event.origin(), time.instant())?;
            self.groups.insert(key, totals);
            self.group_bytes += entry_bytes;
        } else {
            self.grouping_partial = true;
        }
        Ok(true)
    }

    pub fn finish(self, limit: usize) -> TransferAnswer {
        let groups = self.groups.len();
        let accounts: BTreeMap<_, _> = self
            .accounts
            .keys()
            .enumerate()
            .map(|(index, key)| (key, index + 1))
            .collect();
        let mut rows: Vec<_> = self
            .groups
            .into_iter()
            .map(|(key, totals)| TransferRow {
                account_match: key
                    .account
                    .as_ref()
                    .and_then(|key| accounts.get(key).copied()),
                object_bucket: key.object_bucket,
                group: key.value,
                bucket: key.bucket_time,
                totals,
            })
            .collect();
        rows.sort_unstable_by(|a, b| {
            b.totals
                .outgoing
                .bytes
                .cmp(&a.totals.outgoing.bytes)
                .then_with(|| a.group.cmp(&b.group))
                .then_with(|| a.object_bucket.cmp(&b.object_bucket))
                .then_with(|| a.bucket.cmp(&b.bucket))
                .then_with(|| a.account_match.cmp(&b.account_match))
        });
        rows.truncate(limit);
        TransferAnswer {
            named_account_count: self.accounts.len(),
            named_accounts: self.accounts.into_values().take(limit).collect(),
            totals: self.totals,
            rows,
            groups,
            grouping_partial: self.grouping_partial,
        }
    }
}

fn grouped_value<'a>(
    group: TransferGroup,
    raw: Option<&Value>,
    visible: Option<&'a Value>,
) -> Result<Option<&'a str>, ()> {
    let Some(raw) = raw.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let value = visible.and_then(Value::as_str).ok_or(())?;
    if matches!(group, TransferGroup::AccessKey) {
        return (raw
            .as_str()
            .is_some_and(crate::case_aws_key::is_aws_access_key)
            && crate::case_aws_key::is_aws_key_alias(value))
        .then_some(Some(value))
        .ok_or(());
    }
    (visible == Some(raw) && value.len() <= MAX_GROUP_VALUE && !value.chars().any(char::is_control))
        .then_some(Some(value))
        .ok_or(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn distinguishes_zero_missing_protected_and_malformed_bytes() -> Result<(), AppError> {
        let mut direction = TransferDirection::default();
        for (raw, screened) in [
            (json!(0), json!(0)),
            (json!(u64::MAX), json!(u64::MAX)),
            (json!(u64::MAX), json!(u64::MAX)),
            (Value::Null, Value::Null),
            (json!(-1), json!(-1)),
            (json!(31), json!("[protected]")),
        ] {
            direction.observe(Some(&raw), Some(&screened))?;
        }
        assert_eq!(
            (direction.recorded, direction.missing, direction.unavailable),
            (3, 1, 2)
        );
        assert_eq!(direction.bytes, u128::from(u64::MAX) * 2);
        Ok(())
    }

    #[test]
    fn groups_access_keys_only_under_guard_issued_aliases() {
        let raw = json!(format!("AKIA{}", "Z".repeat(16)));
        let alias = json!(format!("[AWSKEY_V1_{}]", "f".repeat(32)));
        assert_eq!(
            grouped_value(TransferGroup::AccessKey, Some(&raw), Some(&raw)),
            Err(())
        );
        assert_eq!(
            grouped_value(TransferGroup::AccessKey, Some(&raw), Some(&alias)),
            Ok(alias.as_str())
        );
        assert_eq!(
            grouped_value(TransferGroup::Bucket, Some(&raw), Some(&alias)),
            Err(())
        );
    }
}
