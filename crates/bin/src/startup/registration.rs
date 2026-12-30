#[cfg(any(
    feature = "mapping-evtx",
    feature = "mapping-json-compat",
    feature = "mapping-journald-compat",
    feature = "mapping-linux",
    feature = "mapping-ecs",
    feature = "mapping-ocsf",
    feature = "mapping-dfir",
    feature = "mapping-syslog",
    feature = "mapping-network",
    feature = "mapping-kubernetes",
    feature = "mapping-gcp-audit",
    feature = "mapping-entra",
    feature = "mapping-identity",
    feature = "mapping-guardduty",
    feature = "mapping-cloud-flow",
    feature = "parser-pcap",
    feature = "mapping-s3-access",
    feature = "mapping-elb",
    feature = "mapping-iis-w3c",
    feature = "mapping-windows-dns",
    feature = "mapping-route53",
    feature = "mapping-github-audit",
    feature = "mapping-google-workspace",
    feature = "mapping-macos",
    feature = "mapping-fdr",
    feature = "mapping-defender",
    feature = "mapping-email",
    feature = "mapping-falco",
))]
mod mapping;
#[cfg(feature = "llm-anthropic")]
use super::Anthropic;
#[cfg(feature = "cloud-aws")]
use super::AwsCloudTrail;
#[cfg(feature = "edr-crowdstrike")]
use super::CrowdStrike;
#[cfg(feature = "llm-deepseek")]
use super::DeepSeek;
#[cfg(feature = "parser-json")]
use super::JsonParser;
#[cfg(feature = "ti-misp")]
use super::Misp;
#[cfg(feature = "llm-openrouter")]
use super::OpenRouter;
#[cfg(feature = "edr-sentinelone")]
use super::SentinelOne;
#[cfg(feature = "siem-splunk")]
use super::Splunk;
#[cfg(feature = "ti-virustotal")]
use super::VirusTotal;
use super::{
    BTreeMap, Cli, DEFAULT_LLM_MODULE, ModuleRegistry, OpenAiCompatible, PersistentConfig, Result,
    SecretBackend, anyhow, configuration_issue, load_module_config,
};
#[cfg(any(
    feature = "parser-evtx",
    feature = "parser-json",
    feature = "parser-ecs",
    feature = "parser-ocsf",
    feature = "parser-kubernetes",
    feature = "parser-gcp-audit",
    feature = "parser-entra",
    feature = "parser-m365",
    feature = "parser-okta",
    feature = "parser-guardduty",
    feature = "parser-pcap",
    feature = "parser-vpc-flow",
    feature = "parser-s3-access",
    feature = "parser-elb",
    feature = "parser-iis-w3c",
    feature = "parser-windows-dns",
    feature = "parser-route53",
    feature = "parser-github-audit",
    feature = "parser-google-workspace",
    feature = "parser-macos",
    feature = "parser-fdr",
    feature = "parser-defender",
    feature = "parser-email",
    feature = "parser-azure-flow",
    feature = "parser-gcp-flow",
    feature = "parser-falco",
    feature = "parser-velociraptor",
    feature = "parser-hayabusa",
    feature = "parser-chainsaw",
    feature = "parser-plaso",
    feature = "parser-eztools",
    feature = "parser-syslog",
    feature = "parser-linux",
    feature = "parser-zeek",
    feature = "parser-suricata",
))]
use irmind_app::modules::ModuleConfig;
#[cfg(feature = "parser-chainsaw")]
use irmind_mod_parser_chainsaw::ChainsawParser;
#[cfg(feature = "parser-ecs")]
use irmind_mod_parser_ecs::EcsParser;
#[cfg(feature = "parser-eztools")]
use irmind_mod_parser_eztools::EztoolsParser;
#[cfg(feature = "parser-hayabusa")]
use irmind_mod_parser_hayabusa::HayabusaParser;
#[cfg(feature = "parser-linux")]
use irmind_mod_parser_linux::LinuxParser;
#[cfg(feature = "parser-ocsf")]
use irmind_mod_parser_ocsf::OcsfParser;
#[cfg(feature = "parser-plaso")]
use irmind_mod_parser_plaso::PlasoParser;
#[cfg(feature = "parser-suricata")]
use irmind_mod_parser_suricata::SuricataParser;
#[cfg(feature = "parser-syslog")]
use irmind_mod_parser_syslog::SyslogParser;
#[cfg(feature = "parser-velociraptor")]
use irmind_mod_parser_velociraptor::VelociraptorParser;
#[cfg(feature = "parser-zeek")]
use irmind_mod_parser_zeek::ZeekParser;

#[cfg(any(
    feature = "storage-s3",
    feature = "storage-gcs",
    feature = "storage-azure"
))]
use irmind_mod_storage_object::StorageObject;

pub(super) fn configured_registry(
    cli: &Cli,
    saved: &PersistentConfig,
    secrets: &dyn SecretBackend,
    allow_environment: bool,
    interactive: bool,
    data_root: &std::path::Path,
) -> Result<(ModuleRegistry, BTreeMap<&'static str, String>)> {
    let _ = data_root;
    let mut registry = ModuleRegistry::new();
    let mut config_issues = BTreeMap::<&'static str, String>::new();
    register_enabled_parsers(&mut registry, &mut config_issues, data_root)?;

    register_llm(
        cli,
        saved,
        secrets,
        allow_environment,
        interactive,
        &mut registry,
        &mut config_issues,
    )?;
    register_security_products(
        cli,
        saved,
        secrets,
        allow_environment,
        interactive,
        &mut registry,
        &mut config_issues,
    )?;
    register_object_storage(
        cli,
        saved,
        secrets,
        allow_environment,
        interactive,
        &mut registry,
        &mut config_issues,
    )?;
    register_edr_and_intel(
        cli,
        saved,
        secrets,
        allow_environment,
        interactive,
        &mut registry,
        &mut config_issues,
    )?;
    #[cfg(feature = "query-azure-log-analytics")]
    {
        use irmind_app::SourceDecoder as _;
        use irmind_mod_query_azure_log_analytics::AzureAnalyticsCaptureDecoder as Decoder;
        for decoder in [Decoder::SignIn, Decoder::Audit, Decoder::Activity] {
            let identity = decoder.identity();
            let identity =
                irmind_domain::SourceDecoderIdentityV1::try_new(identity.name, identity.version)
                    .map_err(|_| irmind_app::source_queries::SourceQueryError::Invalid)?;
            registry.add_source_mapper(std::sync::Arc::new(
                irmind_mod_mapping_entra::EntraMapping::for_capture(
                    decoder.file_format(),
                    &identity,
                )
                .map_err(irmind_app::AppError::from)?,
            ))?;
            registry.add_source_decoder(std::sync::Arc::new(decoder))?;
        }
    }
    #[cfg(feature = "query-bigquery")]
    {
        registry.add_source_decoder(std::sync::Arc::new(
            irmind_mod_query_bigquery::BigQueryCaptureDecoder,
        ))?;
        registry.add_source_mapper(std::sync::Arc::new(
            irmind_mod_mapping_gcp_audit::CloudAuditMapping::for_capture()
                .map_err(irmind_app::AppError::from)?,
        ))?;
        registry.add_retired_bundled_mapper(std::sync::Arc::new(
            irmind_mod_mapping_gcp_audit::CloudAuditMapping::retired_for_capture()
                .map_err(irmind_app::AppError::from)?,
        ));
    }
    #[cfg(feature = "query-athena")]
    register_athena_capture(&mut registry)?;
    Ok((registry, config_issues))
}

#[cfg(feature = "query-athena")]
fn register_athena_capture(registry: &mut ModuleRegistry) -> Result<()> {
    use irmind_mod_mapping_cloudtrail::CloudTrailMapping;
    use std::sync::Arc;
    registry.add_source_decoder(Arc::new(irmind_mod_query_athena::AthenaCaptureDecoder))?;
    registry.add_source_mapper(Arc::new(
        CloudTrailMapping::for_capture().map_err(irmind_app::AppError::from)?,
    ))?;
    registry.add_retired_bundled_mapper(Arc::new(
        CloudTrailMapping::retired_for_capture().map_err(irmind_app::AppError::from)?,
    ));
    Ok(())
}

fn register_enabled_parsers(
    registry: &mut ModuleRegistry,
    issues: &mut BTreeMap<&'static str, String>,
    data_root: &std::path::Path,
) -> Result<()> {
    let _ = (&registry, &issues, data_root);
    #[cfg(any(
        feature = "parser-evtx",
        feature = "parser-json",
        feature = "parser-ecs",
        feature = "parser-ocsf",
        feature = "parser-kubernetes",
        feature = "parser-gcp-audit",
        feature = "parser-entra",
        feature = "parser-m365",
        feature = "parser-okta",
        feature = "parser-guardduty",
        feature = "parser-pcap",
        feature = "parser-vpc-flow",
        feature = "parser-s3-access",
        feature = "parser-elb",
        feature = "parser-iis-w3c",
        feature = "parser-windows-dns",
        feature = "parser-route53",
        feature = "parser-github-audit",
        feature = "parser-google-workspace",
        feature = "parser-macos",
        feature = "parser-fdr",
        feature = "parser-defender",
        feature = "parser-email",
        feature = "parser-azure-flow",
        feature = "parser-gcp-flow",
        feature = "parser-falco",
        feature = "parser-velociraptor",
        feature = "parser-hayabusa",
        feature = "parser-chainsaw",
        feature = "parser-plaso",
        feature = "parser-eztools",
        feature = "parser-syslog",
        feature = "parser-linux",
        feature = "parser-zeek",
        feature = "parser-suricata",
    ))]
    register_parsers(registry, issues, data_root)?;
    #[cfg(any(
        feature = "parser-s3-access",
        feature = "parser-elb",
        feature = "parser-iis-w3c",
        feature = "parser-windows-dns",
        feature = "parser-route53",
        feature = "parser-github-audit",
        feature = "parser-google-workspace",
        feature = "parser-macos"
    ))]
    register_offline_exports(registry)?;
    Ok(())
}

#[cfg(any(
    feature = "parser-evtx",
    feature = "parser-json",
    feature = "parser-ecs",
    feature = "parser-ocsf",
    feature = "parser-kubernetes",
    feature = "parser-gcp-audit",
    feature = "parser-entra",
    feature = "parser-m365",
    feature = "parser-okta",
    feature = "parser-guardduty",
    feature = "parser-pcap",
    feature = "parser-vpc-flow",
    feature = "parser-s3-access",
    feature = "parser-elb",
    feature = "parser-iis-w3c",
    feature = "parser-windows-dns",
    feature = "parser-route53",
    feature = "parser-github-audit",
    feature = "parser-google-workspace",
    feature = "parser-macos",
    feature = "parser-fdr",
    feature = "parser-defender",
    feature = "parser-email",
    feature = "parser-azure-flow",
    feature = "parser-gcp-flow",
    feature = "parser-falco",
    feature = "parser-velociraptor",
    feature = "parser-hayabusa",
    feature = "parser-chainsaw",
    feature = "parser-plaso",
    feature = "parser-eztools",
    feature = "parser-syslog",
    feature = "parser-linux",
    feature = "parser-zeek",
    feature = "parser-suricata",
))]
fn register_parsers(
    registry: &mut ModuleRegistry,
    issues: &mut BTreeMap<&'static str, String>,
    data_root: &std::path::Path,
) -> Result<()> {
    let _ = (&issues, data_root);
    #[cfg(any(
        feature = "mapping-evtx",
        feature = "mapping-json-compat",
        feature = "mapping-journald-compat",
        feature = "mapping-linux",
        feature = "mapping-ecs",
        feature = "mapping-ocsf",
        feature = "mapping-dfir",
        feature = "mapping-syslog",
        feature = "mapping-network",
        feature = "mapping-kubernetes",
        feature = "mapping-gcp-audit",
        feature = "mapping-entra",
        feature = "mapping-identity",
        feature = "mapping-guardduty",
        feature = "mapping-cloud-flow",
        feature = "parser-pcap",
        feature = "mapping-s3-access",
        feature = "mapping-elb",
        feature = "mapping-iis-w3c",
        feature = "mapping-windows-dns",
        feature = "mapping-route53",
        feature = "mapping-github-audit",
        feature = "mapping-google-workspace",
        feature = "mapping-macos",
        feature = "mapping-fdr",
        feature = "mapping-defender",
        feature = "mapping-email",
        feature = "mapping-falco",
    ))]
    mapping::register(registry)?;
    #[cfg(any(
        feature = "parser-entra",
        feature = "parser-m365",
        feature = "parser-okta",
        feature = "parser-guardduty",
        feature = "parser-pcap",
        feature = "parser-vpc-flow",
        feature = "parser-fdr",
        feature = "parser-defender",
        feature = "parser-email",
        feature = "parser-azure-flow",
        feature = "parser-gcp-flow",
        feature = "parser-gcp-audit",
        feature = "parser-kubernetes",
        feature = "parser-falco"
    ))]
    register_contextual_parsers(registry)?;
    #[cfg(feature = "parser-zeek")]
    registry.register(Box::new(ZeekParser), &ModuleConfig::new())?;
    #[cfg(feature = "parser-suricata")]
    registry.register(Box::new(SuricataParser), &ModuleConfig::new())?;
    #[cfg(feature = "parser-json")]
    registry.register(Box::new(JsonParser), &ModuleConfig::new())?;
    #[cfg(feature = "parser-ecs")]
    registry.register(Box::new(EcsParser), &ModuleConfig::new())?;
    #[cfg(feature = "parser-ocsf")]
    registry.register(Box::new(OcsfParser), &ModuleConfig::new())?;
    #[cfg(feature = "parser-velociraptor")]
    registry.register(Box::new(VelociraptorParser), &ModuleConfig::new())?;
    #[cfg(feature = "parser-hayabusa")]
    registry.register(Box::new(HayabusaParser), &ModuleConfig::new())?;
    #[cfg(feature = "parser-chainsaw")]
    registry.register(Box::new(ChainsawParser), &ModuleConfig::new())?;
    #[cfg(feature = "parser-plaso")]
    registry.register(Box::new(PlasoParser), &ModuleConfig::new())?;
    #[cfg(feature = "parser-eztools")]
    registry.register(Box::new(EztoolsParser), &ModuleConfig::new())?;

    #[cfg(feature = "parser-linux")]
    registry.register(Box::new(LinuxParser), &ModuleConfig::new())?;
    #[cfg(feature = "parser-syslog")]
    registry.register(Box::new(SyslogParser), &ModuleConfig::new())?;

    #[cfg(feature = "parser-evtx")]
    register_evtx_parser(registry, issues, data_root)?;
    Ok(())
}

#[cfg(feature = "parser-evtx")]
fn register_evtx_parser(
    registry: &mut ModuleRegistry,
    issues: &mut BTreeMap<&'static str, String>,
    data_root: &std::path::Path,
) -> Result<()> {
    let helper = std::env::current_exe()?.with_file_name(if cfg!(windows) {
        "irmind-evtx.exe"
    } else {
        "irmind-evtx"
    });
    let parser = irmind_mod_parser_evtx::EvtxParser::new(&helper, data_root);
    let issue = parser.unavailable_reason().map(str::to_owned);
    registry.register(Box::new(parser), &ModuleConfig::new())?;
    if let Some(reason) = issue {
        registry.mark_parser_unavailable("parser-evtx", reason.clone())?;
        issues.insert("parser-evtx", reason);
    }
    Ok(())
}

fn register_object_storage(
    cli: &Cli,
    saved: &PersistentConfig,
    secrets: &dyn SecretBackend,
    allow_environment: bool,
    interactive: bool,
    registry: &mut ModuleRegistry,
    config_issues: &mut BTreeMap<&'static str, String>,
) -> Result<()> {
    let _ = (
        secrets,
        saved,
        allow_environment,
        interactive,
        &registry,
        &config_issues,
    );
    #[cfg(any(
        feature = "storage-s3",
        feature = "storage-gcs",
        feature = "storage-azure"
    ))]
    macro_rules! register_storage {
        ($constructor:expr, $manifest:expr) => {{
            let outcome = (|| -> Result<()> {
                let config = load_module_config(&$manifest, secrets, saved, allow_environment)?;
                registry.register(Box::new($constructor(&config)?), &config)?;
                Ok(())
            })();
            if let Err(error) = outcome {
                if interactive {
                    config_issues.insert(
                        $manifest.id,
                        configuration_issue(&$manifest, secrets, saved, allow_environment),
                    );
                } else {
                    return Err(error);
                }
            }
        }};
    }
    #[cfg(feature = "storage-s3")]
    if cli.enable_storage_s3 {
        register_storage!(
            StorageObject::from_s3_config,
            irmind_mod_storage_object::S3_MANIFEST
        );
    }
    #[cfg(not(feature = "storage-s3"))]
    if cli.enable_storage_s3 && !interactive {
        return Err(anyhow!(
            "this binary was built without the storage-s3 feature"
        ));
    }
    #[cfg(feature = "storage-gcs")]
    if cli.enable_storage_gcs {
        register_storage!(
            StorageObject::from_gcs_config,
            irmind_mod_storage_object::GCS_MANIFEST
        );
    }
    #[cfg(not(feature = "storage-gcs"))]
    if cli.enable_storage_gcs && !interactive {
        return Err(anyhow!(
            "this binary was built without the storage-gcs feature"
        ));
    }
    #[cfg(feature = "storage-azure")]
    if cli.enable_storage_azure {
        register_storage!(
            StorageObject::from_azure_config,
            irmind_mod_storage_object::AZURE_MANIFEST
        );
    }
    #[cfg(not(feature = "storage-azure"))]
    if cli.enable_storage_azure && !interactive {
        return Err(anyhow!(
            "this binary was built without the storage-azure feature"
        ));
    }
    Ok(())
}

fn register_llm(
    cli: &Cli,
    saved: &PersistentConfig,
    secrets: &dyn SecretBackend,
    allow_environment: bool,
    interactive: bool,
    registry: &mut ModuleRegistry,
    config_issues: &mut BTreeMap<&'static str, String>,
) -> Result<()> {
    if cli.llm_module.is_some() {
        match cli
            .llm_module
            .as_deref()
            .ok_or_else(|| anyhow!("select an approved LLM explicitly with --llm-module"))?
        {
            DEFAULT_LLM_MODULE => register_configured!(
                registry,
                OpenAiCompatible,
                irmind_mod_llm_openai_compatible::MANIFEST,
                secrets,
                saved,
                allow_environment,
                interactive,
                config_issues
            ),
            #[cfg(feature = "llm-anthropic")]
            irmind_mod_llm_anthropic::MODULE_ID => {
                register_configured!(
                    registry,
                    Anthropic,
                    irmind_mod_llm_anthropic::MANIFEST,
                    secrets,
                    saved,
                    allow_environment,
                    interactive,
                    config_issues
                );
            }
            #[cfg(feature = "llm-deepseek")]
            irmind_mod_llm_deepseek::MODULE_ID => {
                register_configured!(
                    registry,
                    DeepSeek,
                    irmind_mod_llm_deepseek::MANIFEST,
                    secrets,
                    saved,
                    allow_environment,
                    interactive,
                    config_issues
                );
            }
            #[cfg(feature = "llm-openrouter")]
            irmind_mod_llm_openrouter::MODULE_ID => {
                register_configured!(
                    registry,
                    OpenRouter,
                    irmind_mod_llm_openrouter::MANIFEST,
                    secrets,
                    saved,
                    allow_environment,
                    interactive,
                    config_issues
                );
            }
            _ if interactive => {}
            _ => return Err(anyhow!("LLM module is not compiled into this binary")),
        }
    }
    Ok(())
}

fn register_security_products(
    cli: &Cli,
    saved: &PersistentConfig,
    secrets: &dyn SecretBackend,
    allow_environment: bool,
    interactive: bool,
    registry: &mut ModuleRegistry,
    config_issues: &mut BTreeMap<&'static str, String>,
) -> Result<()> {
    register_chronicle(
        cli,
        saved,
        secrets,
        allow_environment,
        interactive,
        registry,
        config_issues,
    )?;
    register_elastic(
        cli,
        saved,
        secrets,
        allow_environment,
        interactive,
        registry,
        config_issues,
    )?;
    #[cfg(feature = "siem-splunk")]
    if cli.enable_splunk {
        register_configured!(
            registry,
            Splunk,
            irmind_mod_siem_splunk::MANIFEST,
            secrets,
            saved,
            allow_environment,
            interactive,
            config_issues
        );
    }
    #[cfg(not(feature = "siem-splunk"))]
    if cli.enable_splunk && !interactive {
        return Err(anyhow!(
            "this binary was built without the siem-splunk feature"
        ));
    }
    #[cfg(feature = "ti-misp")]
    if cli.enable_misp {
        register_configured!(
            registry,
            Misp,
            irmind_mod_ti_misp::MANIFEST,
            secrets,
            saved,
            allow_environment,
            interactive,
            config_issues
        );
    }
    #[cfg(not(feature = "ti-misp"))]
    if cli.enable_misp && !interactive {
        return Err(anyhow!("this binary was built without the ti-misp feature"));
    }
    #[cfg(feature = "cloud-aws")]
    if cli.enable_aws {
        register_configured!(
            registry,
            AwsCloudTrail,
            irmind_mod_cloud_aws::MANIFEST,
            secrets,
            saved,
            allow_environment,
            interactive,
            config_issues
        );
    }
    #[cfg(not(feature = "cloud-aws"))]
    if cli.enable_aws && !interactive {
        return Err(anyhow!(
            "this binary was built without the cloud-aws feature"
        ));
    }
    Ok(())
}

fn register_edr_and_intel(
    cli: &Cli,
    saved: &PersistentConfig,
    secrets: &dyn SecretBackend,
    allow_environment: bool,
    interactive: bool,
    registry: &mut ModuleRegistry,
    config_issues: &mut BTreeMap<&'static str, String>,
) -> Result<()> {
    let _ = (
        &secrets,
        &registry,
        &config_issues,
        saved,
        allow_environment,
    );
    #[cfg(feature = "edr-crowdstrike")]
    if cli.enable_crowdstrike {
        register_configured!(
            registry,
            CrowdStrike,
            irmind_mod_edr_crowdstrike::MANIFEST,
            secrets,
            saved,
            allow_environment,
            interactive,
            config_issues
        );
    }
    #[cfg(not(feature = "edr-crowdstrike"))]
    if cli.enable_crowdstrike && !interactive {
        return Err(anyhow!(
            "this binary was built without the edr-crowdstrike feature"
        ));
    }
    #[cfg(feature = "edr-sentinelone")]
    if cli.enable_sentinelone {
        register_configured!(
            registry,
            SentinelOne,
            irmind_mod_edr_sentinelone::MANIFEST,
            secrets,
            saved,
            allow_environment,
            interactive,
            config_issues
        );
    }
    #[cfg(not(feature = "edr-sentinelone"))]
    if cli.enable_sentinelone && !interactive {
        return Err(anyhow!(
            "this binary was built without the edr-sentinelone feature"
        ));
    }
    #[cfg(feature = "ti-virustotal")]
    if cli.enable_virustotal {
        register_configured!(
            registry,
            VirusTotal,
            irmind_mod_ti_virustotal::MANIFEST,
            secrets,
            saved,
            allow_environment,
            interactive,
            config_issues
        );
    }
    #[cfg(not(feature = "ti-virustotal"))]
    if cli.enable_virustotal && !interactive {
        return Err(anyhow!(
            "this binary was built without the ti-virustotal feature"
        ));
    }
    Ok(())
}

fn register_elastic(
    cli: &Cli,
    saved: &PersistentConfig,
    secrets: &dyn SecretBackend,
    allow_environment: bool,
    interactive: bool,
    registry: &mut ModuleRegistry,
    config_issues: &mut BTreeMap<&'static str, String>,
) -> Result<()> {
    let _ = (
        &secrets,
        &registry,
        &config_issues,
        saved,
        allow_environment,
    );
    #[cfg(feature = "siem-elastic")]
    if cli.enable_elastic {
        register_configured!(
            registry,
            irmind_mod_siem_elastic::Elastic,
            irmind_mod_siem_elastic::MANIFEST,
            secrets,
            saved,
            allow_environment,
            interactive,
            config_issues
        );
    }
    #[cfg(not(feature = "siem-elastic"))]
    if cli.enable_elastic && !interactive {
        return Err(anyhow!(
            "this binary was built without the siem-elastic feature"
        ));
    }
    #[cfg(feature = "siem-elastic")]
    if registry.manifest("siem-elastic").is_none() {
        registry.add_source_decoder(std::sync::Arc::new(
            irmind_mod_siem_elastic::ElasticSourceDecoder,
        ))?;
    }
    #[cfg(feature = "siem-elastic")]
    registry.register(
        Box::new(
            irmind_mod_mapping_ecs::EcsMapping::for_elastic()
                .map_err(irmind_app::AppError::from)?,
        ),
        &irmind_app::modules::ModuleConfig::new(),
    )?;
    Ok(())
}

fn register_chronicle(
    cli: &Cli,
    saved: &PersistentConfig,
    secrets: &dyn SecretBackend,
    allow_environment: bool,
    interactive: bool,
    registry: &mut ModuleRegistry,
    config_issues: &mut BTreeMap<&'static str, String>,
) -> Result<()> {
    let _ = (
        &secrets,
        &registry,
        &config_issues,
        saved,
        allow_environment,
    );
    #[cfg(feature = "siem-chronicle")]
    if cli.enable_chronicle {
        register_configured!(
            registry,
            irmind_mod_siem_chronicle::Chronicle,
            irmind_mod_siem_chronicle::MANIFEST,
            secrets,
            saved,
            allow_environment,
            interactive,
            config_issues
        );
    }
    #[cfg(not(feature = "siem-chronicle"))]
    if cli.enable_chronicle && !interactive {
        return Err(anyhow!(
            "this binary was built without the siem-chronicle feature"
        ));
    }
    #[cfg(feature = "siem-chronicle")]
    if registry.manifest("siem-chronicle").is_none() {
        registry.add_source_decoder(std::sync::Arc::new(
            irmind_mod_siem_chronicle::ChronicleSourceDecoder,
        ))?;
    }
    #[cfg(feature = "siem-chronicle")]
    registry.register(
        Box::new(irmind_mod_mapping_udm::UdmMapping::new().map_err(irmind_app::AppError::from)?),
        &irmind_app::modules::ModuleConfig::new(),
    )?;
    Ok(())
}

#[cfg(any(
    feature = "parser-entra",
    feature = "parser-m365",
    feature = "parser-okta",
    feature = "parser-guardduty",
    feature = "parser-pcap",
    feature = "parser-vpc-flow",
    feature = "parser-fdr",
    feature = "parser-defender",
    feature = "parser-email",
    feature = "parser-azure-flow",
    feature = "parser-gcp-flow",
    feature = "parser-gcp-audit",
    feature = "parser-kubernetes",
    feature = "parser-falco"
))]
fn register_contextual_parsers(registry: &mut ModuleRegistry) -> Result<()> {
    #[cfg(feature = "parser-pcap")]
    registry.register(
        Box::new(irmind_mod_parser_pcap::PcapParser),
        &irmind_app::modules::ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-fdr")]
    registry.register(
        Box::new(irmind_mod_parser_fdr::FdrParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-defender")]
    registry.register(
        Box::new(irmind_mod_parser_defender::DefenderParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-email")]
    registry.register(
        Box::new(irmind_mod_parser_email::EmailParser),
        &irmind_app::modules::ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-vpc-flow")]
    registry.register(
        Box::new(irmind_mod_parser_vpc_flow::VpcFlowParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-azure-flow")]
    registry.register(
        Box::new(irmind_mod_parser_azure_flow::AzureFlowParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-gcp-flow")]
    registry.register(
        Box::new(irmind_mod_parser_gcp_flow::GcpFlowParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-guardduty")]
    registry.register(
        Box::new(irmind_mod_parser_guardduty::GuardDutyParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-m365")]
    registry.register(
        Box::new(irmind_mod_parser_m365::M365Parser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-okta")]
    registry.register(
        Box::new(irmind_mod_parser_okta::OktaParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-entra")]
    registry.register(
        Box::new(irmind_mod_parser_entra::EntraParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-gcp-audit")]
    registry.register(
        Box::new(irmind_mod_parser_gcp_audit::GcpAuditParser::default()),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-kubernetes")]
    registry.register(
        Box::new(irmind_mod_parser_kubernetes::KubernetesParser::default()),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-falco")]
    registry.register(
        Box::new(irmind_mod_parser_falco::FalcoParser::default()),
        &ModuleConfig::new(),
    )?;
    Ok(())
}

#[cfg(any(
    feature = "parser-s3-access",
    feature = "parser-elb",
    feature = "parser-iis-w3c",
    feature = "parser-windows-dns",
    feature = "parser-route53",
    feature = "parser-github-audit",
    feature = "parser-google-workspace",
    feature = "parser-macos"
))]
fn register_offline_exports(registry: &mut ModuleRegistry) -> Result<()> {
    #[cfg(feature = "parser-s3-access")]
    registry.register(
        Box::new(irmind_mod_parser_s3_access::S3AccessParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-elb")]
    registry.register(
        Box::new(irmind_mod_parser_elb::ElbParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-iis-w3c")]
    registry.register(
        Box::new(irmind_mod_parser_iis_w3c::IisW3cParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-windows-dns")]
    registry.register(
        Box::new(irmind_mod_parser_windows_dns::WindowsDnsParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-route53")]
    registry.register(
        Box::new(irmind_mod_parser_route53::Route53Parser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-github-audit")]
    registry.register(
        Box::new(irmind_mod_parser_github_audit::GitHubAuditParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-google-workspace")]
    registry.register(
        Box::new(irmind_mod_parser_google_workspace::GoogleWorkspaceParser),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "parser-macos")]
    registry.register(
        Box::new(irmind_mod_parser_macos::MacosParser),
        &ModuleConfig::new(),
    )?;
    Ok(())
}
