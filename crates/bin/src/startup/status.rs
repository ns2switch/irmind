use super::{
    BTreeMap, Cli, ModuleRegistry, ModuleStatus, PersistentConfig, RootWorkspaceIo, configuration,
};
use irmind_app::modules::ModulePort;
use irmind_tui::{ModuleKind, ModuleParameter, ModuleSelectionSource};

struct StatusBuilder<'a> {
    registry: &'a ModuleRegistry,
    issues: &'a BTreeMap<&'static str, String>,
    keystore: &'a RootWorkspaceIo,
    saved: &'a PersistentConfig,
    out: Vec<ModuleStatus>,
}

pub(super) fn module_statuses(
    cli: &Cli,
    registry: &ModuleRegistry,
    issues: &BTreeMap<&'static str, String>,
    keystore: &RootWorkspaceIo,
    saved: &PersistentConfig,
) -> Vec<ModuleStatus> {
    let mut builder = StatusBuilder {
        registry,
        issues,
        keystore,
        saved,
        out: Vec::new(),
    };
    append_parser_statuses(&mut builder);
    for (id, compiled) in [
        ("keystore-os", cfg!(feature = "keystore-os")),
        ("keystore-file", cfg!(feature = "keystore-file")),
    ] {
        let backend = id.strip_prefix("keystore-").unwrap_or(id);
        let signer = keystore.signer_id == backend;
        let secrets = keystore.secrets_id == backend;
        builder.out.push(ModuleStatus {
            id: id.into(),
            compiled,
            enabled: signer || secrets,
            configuration: format!("signer={signer}, secrets={secrets}"),
            kind: ModuleKind::Keystore,
            selected: signer || secrets,
            selection_source: ModuleSelectionSource::Persistent,
            parameters: Vec::new(),
            credentials: Vec::new(),
            missing: Vec::new(),
        });
    }
    append_product_statuses(cli, &mut builder);
    builder.out
}

const PARSER_STATUSES: &[(&str, bool)] = &[
    ("parser-s3-access", cfg!(feature = "parser-s3-access")),
    ("parser-elb", cfg!(feature = "parser-elb")),
    ("parser-iis-w3c", cfg!(feature = "parser-iis-w3c")),
    ("parser-windows-dns", cfg!(feature = "parser-windows-dns")),
    ("parser-route53", cfg!(feature = "parser-route53")),
    (
        "parser-google-workspace",
        cfg!(feature = "parser-google-workspace"),
    ),
    ("parser-github-audit", cfg!(feature = "parser-github-audit")),
    ("parser-macos", cfg!(feature = "parser-macos")),
    ("parser-fdr", cfg!(feature = "parser-fdr")),
    ("parser-defender", cfg!(feature = "parser-defender")),
    ("parser-email", cfg!(feature = "parser-email")),
    ("parser-vpc-flow", cfg!(feature = "parser-vpc-flow")),
    ("parser-pcap", cfg!(feature = "parser-pcap")),
    ("parser-azure-flow", cfg!(feature = "parser-azure-flow")),
    ("parser-gcp-flow", cfg!(feature = "parser-gcp-flow")),
    ("parser-m365", cfg!(feature = "parser-m365")),
    ("parser-okta", cfg!(feature = "parser-okta")),
    ("parser-guardduty", cfg!(feature = "parser-guardduty")),
    ("parser-entra", cfg!(feature = "parser-entra")),
    ("parser-gcp-audit", cfg!(feature = "parser-gcp-audit")),
    ("parser-kubernetes", cfg!(feature = "parser-kubernetes")),
    ("parser-falco", cfg!(feature = "parser-falco")),
    ("parser-evtx", cfg!(feature = "parser-evtx")),
    ("parser-json", cfg!(feature = "parser-json")),
    ("parser-syslog", cfg!(feature = "parser-syslog")),
    ("parser-linux", cfg!(feature = "parser-linux")),
    ("parser-ecs", cfg!(feature = "parser-ecs")),
    ("parser-ocsf", cfg!(feature = "parser-ocsf")),
    ("parser-velociraptor", cfg!(feature = "parser-velociraptor")),
    ("parser-hayabusa", cfg!(feature = "parser-hayabusa")),
    ("parser-chainsaw", cfg!(feature = "parser-chainsaw")),
    ("parser-plaso", cfg!(feature = "parser-plaso")),
    ("parser-eztools", cfg!(feature = "parser-eztools")),
    ("parser-zeek", cfg!(feature = "parser-zeek")),
    ("parser-suricata", cfg!(feature = "parser-suricata")),
];

fn append_parser_statuses(builder: &mut StatusBuilder<'_>) {
    let versions = builder
        .registry
        .parser_catalog()
        .available()
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    for &(id, compiled) in PARSER_STATUSES {
        builder.out.push(ModuleStatus {
            id: id.into(),
            compiled,
            enabled: compiled
                && builder.registry.manifest(id).is_some()
                && !builder.issues.contains_key(id)
                && versions.contains_key(id),
            configuration: if let Some(issue) = builder.issues.get(id) {
                issue.clone()
            } else if compiled {
                versions.get(id).map_or_else(
                    || "experimental; source decoder unavailable".into(),
                    |version| format!("experimental; {version}"),
                )
            } else {
                format!("not compiled; enable --features {id}")
            },
            kind: ModuleKind::Local,
            selected: false,
            selection_source: ModuleSelectionSource::Persistent,
            parameters: Vec::new(),
            credentials: Vec::new(),
            missing: Vec::new(),
        });
    }
}

fn append_product_statuses(cli: &Cli, builder: &mut StatusBuilder<'_>) {
    builder.push(
        "siem-chronicle",
        cfg!(feature = "siem-chronicle"),
        cli.enable_chronicle,
    );
    builder.push(
        "siem-elastic",
        cfg!(feature = "siem-elastic"),
        cli.enable_elastic,
    );
    append_llm_statuses(cli, builder);
    builder.push(
        "siem-splunk",
        cfg!(feature = "siem-splunk"),
        cli.enable_splunk,
    );
    builder.push("cloud-aws", cfg!(feature = "cloud-aws"), cli.enable_aws);
    builder.push(
        "storage-s3",
        cfg!(feature = "storage-s3"),
        cli.enable_storage_s3,
    );
    builder.push(
        "storage-gcs",
        cfg!(feature = "storage-gcs"),
        cli.enable_storage_gcs,
    );
    builder.push(
        "storage-azure",
        cfg!(feature = "storage-azure"),
        cli.enable_storage_azure,
    );
    builder.push(
        "edr-crowdstrike",
        cfg!(feature = "edr-crowdstrike"),
        cli.enable_crowdstrike,
    );
    builder.push(
        "edr-sentinelone",
        cfg!(feature = "edr-sentinelone"),
        cli.enable_sentinelone,
    );
    builder.push("ti-misp", cfg!(feature = "ti-misp"), cli.enable_misp);
    builder.push(
        "ti-virustotal",
        cfg!(feature = "ti-virustotal"),
        cli.enable_virustotal,
    );
}

fn append_llm_statuses(cli: &Cli, builder: &mut StatusBuilder<'_>) {
    for (id, compiled) in [
        ("llm-openai-compatible", true),
        ("llm-anthropic", cfg!(feature = "llm-anthropic")),
        ("llm-deepseek", cfg!(feature = "llm-deepseek")),
        ("llm-openrouter", cfg!(feature = "llm-openrouter")),
    ] {
        builder.push(id, compiled, cli.llm_module.as_deref() == Some(id));
    }
}

impl StatusBuilder<'_> {
    fn push(&mut self, id: &'static str, compiled: bool, requested: bool) {
        let enabled = self.registry.manifest(id).is_some();
        let configuration = if let Some(issue) = self.issues.get(id) {
            issue.clone()
        } else if enabled {
            "valid".into()
        } else if !compiled {
            "not compiled".into()
        } else if requested {
            "invalid configuration; check required settings and keystore".into()
        } else {
            "disabled".into()
        };
        let manifest = self
            .keystore
            .manifests
            .iter()
            .copied()
            .find(|item| item.id == id);
        let parameters = self.parameters(id, manifest);
        let credentials = manifest.map_or_else(Vec::new, |item| {
            item.config
                .iter()
                .filter(|field| field.secret)
                .map(|field| field.name.into())
                .collect()
        });
        self.out.push(ModuleStatus {
            id: id.into(),
            compiled,
            enabled,
            configuration,
            kind: if manifest.is_some_and(|item| item.ports.contains(&ModulePort::Llm))
                || id.starts_with("llm-")
            {
                ModuleKind::Llm
            } else {
                ModuleKind::Connector
            },
            selected: requested,
            selection_source: if self.keystore.module_overrides.contains(id)
                || (id.starts_with("llm-") && self.keystore.module_overrides.contains("llm"))
            {
                ModuleSelectionSource::Override
            } else {
                ModuleSelectionSource::Persistent
            },
            parameters,
            credentials,
            missing: manifest.map_or_else(Vec::new, |manifest| {
                configuration::missing_required_settings(
                    manifest,
                    self.keystore.secret_backend.as_ref(),
                    self.saved,
                    self.keystore.allow_environment,
                )
            }),
        });
    }

    fn parameters(
        &self,
        id: &str,
        manifest: Option<&irmind_app::modules::ModuleManifest>,
    ) -> Vec<ModuleParameter> {
        manifest.map_or_else(Vec::new, |item| {
            item.config
                .iter()
                .filter(|field| !field.secret)
                .map(|field| {
                    let configured = configuration::effective_value(
                        id,
                        field.name,
                        self.saved,
                        self.keystore.allow_environment,
                    )
                    .ok()
                    .flatten();
                    let default = default_value(id, field.name);
                    ModuleParameter {
                        name: field.name.into(),
                        value: configured
                            .clone()
                            .or_else(|| default.map(str::to_owned))
                            .unwrap_or_default(),
                        defaulted: configured.is_none() && default.is_some(),
                        required: field.required,
                        overridden: (self.keystore.allow_environment
                            && std::env::var_os(field.name).is_some())
                            || self.keystore.module_overrides.contains(id)
                            || (id.starts_with("llm-")
                                && self.keystore.module_overrides.contains("llm")),
                    }
                })
                .collect()
        })
    }
}

fn default_value(module: &str, field: &str) -> Option<&'static str> {
    match (module, field) {
        ("siem-chronicle", "IRMIND_CHRONICLE_SCOPE_MODE") => Some("event-account"),
        ("llm-openai-compatible", "IRMIND_LLM_BASE_URL") => Some("https://api.openai.com/v1/"),
        ("llm-anthropic", "IRMIND_ANTHROPIC_BASE_URL") => Some("https://api.anthropic.com/"),
        ("llm-deepseek", "IRMIND_DEEPSEEK_BASE_URL") => Some("https://api.deepseek.com/"),
        ("llm-openrouter", "IRMIND_OPENROUTER_BASE_URL") => Some("https://openrouter.ai/api/v1/"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::default_value;

    #[test]
    fn llm_default_urls_are_visible_without_saved_values() {
        for (module, field, url) in [
            (
                "llm-openai-compatible",
                "IRMIND_LLM_BASE_URL",
                "https://api.openai.com/v1/",
            ),
            (
                "llm-anthropic",
                "IRMIND_ANTHROPIC_BASE_URL",
                "https://api.anthropic.com/",
            ),
            (
                "llm-deepseek",
                "IRMIND_DEEPSEEK_BASE_URL",
                "https://api.deepseek.com/",
            ),
            (
                "llm-openrouter",
                "IRMIND_OPENROUTER_BASE_URL",
                "https://openrouter.ai/api/v1/",
            ),
        ] {
            assert_eq!(default_value(module, field), Some(url));
        }
    }
}
