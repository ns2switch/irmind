//! A finite data grammar, not an expression or scripting language.
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Definition {
    pub interpreter: String,
    pub id: String,
    pub version: String,
    pub target_schema: String,
    pub source_contract: String,
    pub parser: String,
    pub parser_versions: Vec<String>,
    pub format: Option<String>,
    pub format_version: Option<String>,
    pub dataset: Option<String>,
    pub provider: Option<String>,
    pub channel: Option<String>,
    pub native_type: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<Condition>,
    pub action: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub omit_invalid_action: bool,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub fields: Vec<Field>,
    #[serde(default)]
    pub partition: Partition,
}
impl Definition {
    pub(super) fn interpreter(
        &self,
    ) -> Result<&'static str, irmind_mapping_contracts::source_mapping::MappingError> {
        if self.interpreter == "irmind-mapping-tables-v2" {
            Ok("irmind-mapping-tables-v2")
        } else {
            Err(irmind_mapping_contracts::source_mapping::MappingError::InvalidDefinition)
        }
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rule {
    #[serde(default)]
    pub when: Vec<Condition>,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub types: Vec<String>,
    #[serde(default = "unknown")]
    pub outcome: String,
    #[serde(default = "event")]
    pub kind: String,
    #[serde(default)]
    pub fields: Vec<Field>,
}
fn unknown() -> String {
    "unknown".into()
}
fn event() -> String {
    "event".into()
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Condition {
    pub path: Vec<String>,
    pub predicate: Predicate,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(
    tag = "op",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) enum Predicate {
    Missing,
    Null,
    Present,
    Text(String),
    Boolean(bool),
    Number(String),
    IntegerInterval { first: i64, last: i64 },
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Field {
    pub source: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_index: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<Condition>,
    pub target: String,
    #[serde(default)]
    pub conversion: Conversion,
    pub observation: Option<Observation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observations: Vec<Observation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omit_text: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub omit_invalid: bool,
}
#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Conversion {
    #[default]
    Copy,
    Decimal,
    U64Id,
    Hex,
    Ip,
    EndpointIp,
    EndpointDomain,
    Domain,
    Md5,
    Sha1,
    Sha256,
    KubernetesServiceAccountName,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Observation {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub when: Vec<Condition>,
    pub kind: String,
    pub role: String,
    #[serde(default)]
    pub scope: Scope,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub omit_invalid_scope: bool,
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(
    tag = "kind",
    content = "path",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(super) enum Scope {
    #[default]
    SourceRecord,
    Global,
    Host(Vec<String>),
    Account(Vec<String>),
    ProviderProcess {
        provider: String,
        tenant: Vec<String>,
        host: Vec<String>,
    },
    ProcessLifetime {
        host: Vec<String>,
        lifetime: Vec<String>,
    },
    Cluster {
        namespace: Option<Vec<String>>,
        service_account_principal: Option<Vec<String>>,
    },
}
#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Partition {
    pub host: Option<Vec<String>>,
    pub account: Option<Vec<String>>,
    pub region: Option<Vec<String>>,
}

impl Field {
    pub(super) fn operation_budget(&self) -> usize {
        33 + self.omit_text.len()
            + usize::from(self.source_index.is_some())
            + self.when.iter().map(|c| c.path.len() + 1).sum::<usize>()
            + self.observation.as_ref().map_or(0, observation_budget)
            + self
                .observations
                .iter()
                .map(|o| 33 + observation_budget(o))
                .sum::<usize>()
    }
}
fn observation_budget(o: &Observation) -> usize {
    o.when.iter().map(|c| c.path.len() + 1).sum::<usize>()
        + match o.scope {
            Scope::ProcessLifetime { .. } => 66,
            Scope::ProviderProcess { .. } => 97,
            Scope::Cluster { .. } => 34,
            _ => 0,
        }
}
