//! Compile-time parser features select independently identified pure mappings.
use super::{ModuleRegistry, Result};
use irmind_app::modules::ModuleConfig;

#[cfg(feature = "mapping-evtx")]
mod evtx;

#[cfg(feature = "mapping-dfir")]
const DFIR_PARSERS: &[&str] = &[
    #[cfg(feature = "parser-velociraptor")]
    "parser-velociraptor",
    #[cfg(feature = "parser-hayabusa")]
    "parser-hayabusa",
    #[cfg(feature = "parser-chainsaw")]
    "parser-chainsaw",
    #[cfg(feature = "parser-plaso")]
    "parser-plaso",
    #[cfg(feature = "parser-eztools")]
    "parser-eztools",
];

#[cfg(feature = "mapping-network")]
const NETWORK_PARSERS: &[&str] = &[
    #[cfg(feature = "parser-zeek")]
    "parser-zeek",
    #[cfg(feature = "parser-suricata")]
    "parser-suricata",
];

pub(super) fn register(registry: &mut ModuleRegistry) -> Result<()> {
    register_export_mappings(registry)?;
    #[cfg(feature = "parser-pcap")]
    registry.register(
        Box::new(irmind_mod_mapping_pcap::PcapMapping::new()?),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "mapping-json-compat")]
    registry.register(Box::new(json_compatibility()?), &ModuleConfig::new())?;
    #[cfg(feature = "mapping-journald-compat")]
    registry.register(
        Box::new(irmind_mod_mapping_journald_compat::JournaldCompatibilityMapping::new()?),
        &ModuleConfig::new(),
    )?;
    #[cfg(any(
        feature = "mapping-kubernetes",
        feature = "mapping-falco",
        feature = "mapping-gcp-audit",
        feature = "mapping-entra"
    ))]
    register_contextual(registry)?;
    #[cfg(feature = "mapping-cloudtrail")]
    {
        use irmind_mod_mapping_cloudtrail::CloudTrailMapping;
        registry.register(Box::new(CloudTrailMapping::new()?), &ModuleConfig::new())?;
        registry.add_retired_bundled_mapper(std::sync::Arc::new(CloudTrailMapping::retired()?));
    }
    #[cfg(feature = "mapping-linux")]
    register_linux(registry)?;
    #[cfg(feature = "mapping-evtx")]
    register_evtx(registry)?;
    #[cfg(feature = "mapping-ecs")]
    registry.register(
        Box::new(irmind_mod_mapping_ecs::EcsMapping::new()?),
        &ModuleConfig::new(),
    )?;
    #[cfg(feature = "mapping-dfir")]
    for &parser in DFIR_PARSERS {
        let mapper = irmind_mod_mapping_dfir::DfirExtractionMapping::new(parser)?;
        registry.register(Box::new(mapper), &ModuleConfig::new())?;
    }
    #[cfg(feature = "mapping-syslog")]
    registry.register(
        Box::new(irmind_mod_mapping_syslog::SyslogExtractionMapping::new()?),
        &ModuleConfig::new(),
    )?;

    #[cfg(feature = "mapping-network")]
    for &parser in NETWORK_PARSERS {
        let mapper = irmind_mod_mapping_network::NetworkMapping::new(parser)?;
        registry.register(Box::new(mapper), &ModuleConfig::new())?;
    }

    #[cfg(feature = "mapping-ocsf")]
    registry.register(
        Box::new(irmind_mod_mapping_ocsf::OcsfMapping::new()?),
        &ModuleConfig::new(),
    )?;
    Ok(())
}
fn register_export_mappings(registry: &mut ModuleRegistry) -> Result<()> {
    register_web_and_identity_exports(registry)?;
    #[cfg(feature = "mapping-macos")]
    registry.register(
        Box::new(irmind_mod_mapping_macos::MacosMapping::new()?),
        &ModuleConfig::new(),
    )?;
    #[cfg(all(feature = "mapping-fdr", feature = "parser-fdr"))]
    registry.register(
        Box::new(irmind_mod_mapping_fdr::FdrMapping::new()?),
        &ModuleConfig::new(),
    )?;
    #[cfg(all(feature = "mapping-defender", feature = "parser-defender"))]
    registry.register(
        Box::new(irmind_mod_mapping_defender::DefenderMapping::new()?),
        &ModuleConfig::new(),
    )?;
    let _ = &registry;
    #[cfg(all(feature = "mapping-email", feature = "parser-email"))]
    registry.register(
        Box::new(irmind_mod_mapping_email::EmailMapping::new()?),
        &ModuleConfig::new(),
    )?;
    #[cfg(all(feature = "mapping-cloud-flow", feature = "parser-vpc-flow"))]
    registry.register(
        Box::new(irmind_mod_mapping_cloud_flow::CloudFlowMapping::aws()?),
        &ModuleConfig::new(),
    )?;
    #[cfg(all(feature = "mapping-cloud-flow", feature = "parser-gcp-flow"))]
    registry.register(
        Box::new(irmind_mod_mapping_cloud_flow::CloudFlowMapping::gcp()?),
        &ModuleConfig::new(),
    )?;
    #[cfg(all(feature = "mapping-cloud-flow", feature = "parser-azure-flow"))]
    for mapper in irmind_mod_mapping_cloud_flow::CloudFlowMapping::azure()? {
        registry.register(Box::new(mapper), &ModuleConfig::new())?;
    }

    #[cfg(all(feature = "mapping-guardduty", feature = "parser-guardduty"))]
    registry.register(
        Box::new(irmind_mod_mapping_guardduty::GuardDutyMapping::new()?),
        &ModuleConfig::new(),
    )?;
    #[cfg(all(feature = "mapping-identity", feature = "parser-m365"))]
    registry.register(
        Box::new(irmind_mod_mapping_identity::IdentityMapping::m365()?),
        &ModuleConfig::new(),
    )?;
    #[cfg(all(feature = "mapping-identity", feature = "parser-okta"))]
    registry.register(
        Box::new(irmind_mod_mapping_identity::IdentityMapping::okta()?),
        &ModuleConfig::new(),
    )?;

    Ok(())
}

fn register_web_and_identity_exports(registry: &mut ModuleRegistry) -> Result<()> {
    let _ = &registry;
    #[cfg(feature = "mapping-s3-access")]
    {
        use irmind_mod_mapping_s3_access::S3AccessMapping;
        registry.register(Box::new(S3AccessMapping::new()?), &ModuleConfig::new())?;
        registry.add_retired_bundled_mapper(std::sync::Arc::new(S3AccessMapping::retired()?));
    }
    #[cfg(feature = "mapping-elb")]
    {
        use irmind_mod_mapping_elb::ElbMapping;
        registry.register(Box::new(ElbMapping::new()?), &ModuleConfig::new())?;
        registry.add_retired_bundled_mapper(std::sync::Arc::new(ElbMapping::retired()?));
    }
    #[cfg(feature = "mapping-iis-w3c")]
    {
        use irmind_mod_mapping_iis_w3c::IisW3cMapping;
        registry.register(Box::new(IisW3cMapping::new()?), &ModuleConfig::new())?;
        registry.add_retired_bundled_mapper(std::sync::Arc::new(IisW3cMapping::retired()?));
    }
    #[cfg(feature = "mapping-windows-dns")]
    {
        use irmind_mod_mapping_windows_dns::WindowsDnsMapping;
        registry.register(Box::new(WindowsDnsMapping::new()?), &ModuleConfig::new())?;
        registry.add_retired_bundled_mapper(std::sync::Arc::new(WindowsDnsMapping::retired()?));
    }
    #[cfg(feature = "mapping-route53")]
    {
        use irmind_mod_mapping_route53::Route53Mapping;
        registry.register(Box::new(Route53Mapping::new()?), &ModuleConfig::new())?;
        registry.add_retired_bundled_mapper(std::sync::Arc::new(Route53Mapping::retired()?));
    }
    #[cfg(feature = "mapping-github-audit")]
    {
        use irmind_mod_mapping_github_audit::GitHubAuditMapping;
        registry.register(Box::new(GitHubAuditMapping::new()?), &ModuleConfig::new())?;
        registry.add_retired_bundled_mapper(std::sync::Arc::new(GitHubAuditMapping::retired()?));
    }
    #[cfg(feature = "mapping-google-workspace")]
    registry.register(
        Box::new(irmind_mod_mapping_google_workspace::GoogleWorkspaceMapping::new()?),
        &ModuleConfig::new(),
    )?;
    Ok(())
}

#[cfg(any(
    feature = "mapping-kubernetes",
    feature = "mapping-falco",
    feature = "mapping-gcp-audit",
    feature = "mapping-entra"
))]
fn register_contextual(registry: &mut ModuleRegistry) -> Result<()> {
    #[cfg(feature = "mapping-entra")]
    for mapper in irmind_mod_mapping_entra::EntraMapping::all()? {
        registry.register(Box::new(mapper), &ModuleConfig::new())?;
    }
    #[cfg(feature = "mapping-gcp-audit")]
    {
        registry.register(
            Box::new(irmind_mod_mapping_gcp_audit::CloudAuditMapping::new()?),
            &ModuleConfig::new(),
        )?;
        registry.add_retired_bundled_mapper(std::sync::Arc::new(
            irmind_mod_mapping_gcp_audit::CloudAuditMapping::retired()?,
        ));
        registry.register(
            Box::new(irmind_mod_mapping_gcp_audit::GkeMapping::new()?),
            &ModuleConfig::new(),
        )?;
    }
    #[cfg(feature = "mapping-kubernetes")]
    {
        use irmind_mod_mapping_kubernetes::KubernetesMapping;
        for mapper in KubernetesMapping::all()? {
            registry.register(Box::new(mapper), &ModuleConfig::new())?;
        }
        for mapper in KubernetesMapping::retired()? {
            registry.add_retired_bundled_mapper(std::sync::Arc::new(mapper));
        }
    }
    #[cfg(feature = "mapping-falco")]
    {
        use irmind_mod_mapping_falco::{AuditPluginMapping, HostMapping, KubernetesMapping};
        register_table(
            registry,
            AuditPluginMapping::new()?,
            AuditPluginMapping::retired()?,
        )?;
        register_table(registry, HostMapping::new()?, HostMapping::retired()?)?;
        register_table(
            registry,
            KubernetesMapping::new()?,
            KubernetesMapping::retired()?,
        )?;
    }
    Ok(())
}
#[cfg(feature = "mapping-evtx")]
fn register_evtx(registry: &mut ModuleRegistry) -> Result<()> {
    use irmind_mod_mapping_evtx::{
        DnsAnalyticalMapping, OperationsMapping, PowerShellMapping, SecurityMapping, SysmonMapping,
        SystemMapping,
    };
    for &event_id in SecurityMapping::EVENT_IDS {
        register_table(
            registry,
            SecurityMapping::new(event_id)?,
            SecurityMapping::retired(event_id)?,
        )?;
    }
    register_table(registry, SystemMapping::new()?, SystemMapping::retired()?)?;
    registry.register(Box::new(OperationsMapping::new()?), &ModuleConfig::new())?;
    register_table(
        registry,
        PowerShellMapping::new()?,
        PowerShellMapping::retired()?,
    )?;
    register_table(registry, SysmonMapping::new()?, SysmonMapping::retired()?)?;
    register_table(
        registry,
        DnsAnalyticalMapping::new()?,
        DnsAnalyticalMapping::retired()?,
    )?;
    evtx::register(registry)?;
    registry.replace_evtx_mappers(|existing| {
        use irmind_app::SourceMapper;
        use irmind_domain::CommonEventSchema;
        use irmind_mod_mapping_evtx::WindowsChannelMapping;
        use std::sync::Arc;

        let grouped = |schema| {
            WindowsChannelMapping::group(existing, schema).map(|groups| {
                groups
                    .into_iter()
                    .map(|mapper| Arc::new(mapper) as Arc<dyn SourceMapper>)
                    .collect()
            })
        };
        Ok((
            grouped(CommonEventSchema::V1)?,
            grouped(CommonEventSchema::V2)?,
        ))
    })?;
    Ok(())
}
#[cfg(any(
    feature = "mapping-evtx",
    feature = "mapping-falco",
    feature = "mapping-linux"
))]
fn register_table<T>(registry: &mut ModuleRegistry, active: T, retired: Option<T>) -> Result<()>
where
    T: irmind_app::modules::Module + irmind_app::SourceMapper + 'static,
{
    registry.register(Box::new(active), &ModuleConfig::new())?;
    if let Some(retired) = retired {
        registry.add_retired_bundled_mapper(std::sync::Arc::new(retired));
    }
    Ok(())
}

#[cfg(feature = "mapping-linux")]
fn register_linux(registry: &mut ModuleRegistry) -> Result<()> {
    use irmind_mod_mapping_linux::{
        AuditMapping, AuthExtractionMapping, HttpMapping, SshdMapping, SuMapping, SudoMapping,
    };
    register_table(registry, SshdMapping::new()?, SshdMapping::retired()?)?;
    register_table(registry, SudoMapping::new()?, SudoMapping::retired()?)?;
    register_table(registry, SuMapping::new()?, SuMapping::retired()?)?;
    register_table(registry, HttpMapping::new()?, HttpMapping::retired()?)?;
    registry.register(Box::new(AuditMapping::new()?), &ModuleConfig::new())?;
    registry.register(
        Box::new(AuthExtractionMapping::new()?),
        &ModuleConfig::new(),
    )?;
    Ok(())
}
#[cfg(feature = "mapping-json-compat")]
fn json_compatibility() -> Result<irmind_mod_mapping_json_compat::JsonCompatibilityMapping> {
    #[cfg(feature = "mapping-cloudtrail")]
    let mapper = irmind_mod_mapping_json_compat::JsonCompatibilityMapping::generic_only()?;
    #[cfg(not(feature = "mapping-cloudtrail"))]
    let mapper = irmind_mod_mapping_json_compat::JsonCompatibilityMapping::new()?;
    Ok(mapper)
}
#[cfg(all(
    test,
    feature = "mapping-json-compat",
    feature = "mapping-journald-compat"
))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Arc;
    #[test]
    fn compiled_mapping_modules_register_their_exact_ports() {
        let mut registry = ModuleRegistry::new();
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_json::JsonSourceDecoder))
            .unwrap();
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_linux::LinuxSourceDecoder))
            .unwrap();
        #[cfg(feature = "mapping-ecs")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_ecs::EcsSourceDecoder))
            .unwrap();
        #[cfg(feature = "mapping-evtx")]
        {
            let root = tempfile::tempdir().unwrap();
            registry
                .add_source_decoder(Arc::new(irmind_mod_parser_evtx::EvtxParser::new(
                    &root.path().join("missing-helper"),
                    root.path(),
                )))
                .unwrap();
        }
        #[cfg(feature = "mapping-dfir")]
        let decoders: Vec<Arc<dyn irmind_app::SourceDecoder>> = vec![
            #[cfg(feature = "parser-velociraptor")]
            Arc::new(irmind_mod_parser_velociraptor::VelociraptorSourceDecoder),
            #[cfg(feature = "parser-hayabusa")]
            Arc::new(irmind_mod_parser_hayabusa::HayabusaSourceDecoder),
            #[cfg(feature = "parser-chainsaw")]
            Arc::new(irmind_mod_parser_chainsaw::ChainsawSourceDecoder),
            #[cfg(feature = "parser-plaso")]
            Arc::new(irmind_mod_parser_plaso::PlasoSourceDecoder),
            #[cfg(feature = "parser-eztools")]
            Arc::new(irmind_mod_parser_eztools::EztoolsSourceDecoder),
        ];
        #[cfg(feature = "mapping-dfir")]
        for decoder in decoders {
            registry.add_source_decoder(decoder).unwrap();
        }
        #[cfg(feature = "mapping-syslog")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_syslog::SyslogSourceDecoder))
            .unwrap();

        #[cfg(feature = "mapping-network")]
        {
            #[cfg(feature = "parser-zeek")]
            registry
                .add_source_decoder(Arc::new(irmind_mod_parser_zeek::ZeekSourceDecoder))
                .unwrap();
            #[cfg(feature = "parser-suricata")]
            registry
                .add_source_decoder(Arc::new(irmind_mod_parser_suricata::SuricataSourceDecoder))
                .unwrap();
        }

        #[cfg(feature = "mapping-ocsf")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_ocsf::OcsfSourceDecoder))
            .unwrap();
        #[cfg(feature = "mapping-kubernetes")]
        registry
            .add_source_decoder(Arc::new(
                irmind_mod_parser_kubernetes::KubernetesSourceDecoder,
            ))
            .unwrap();
        #[cfg(feature = "mapping-falco")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_falco::FalcoSourceDecoder))
            .unwrap();
        #[cfg(feature = "mapping-gcp-audit")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_gcp_audit::GcpAuditSourceDecoder))
            .unwrap();
        #[cfg(feature = "mapping-entra")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_entra::EntraSourceDecoder))
            .unwrap();
        register_additional_decoders(&mut registry);
        register(&mut registry).unwrap();
        check_catalog(&registry);
    }
    fn register_additional_decoders(registry: &mut ModuleRegistry) {
        #[cfg(feature = "parser-pcap")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_pcap::PcapSourceDecoder))
            .unwrap();
        #[cfg(feature = "parser-s3-access")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_s3_access::S3AccessSourceDecoder))
            .unwrap();
        #[cfg(feature = "parser-elb")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_elb::ElbSourceDecoder))
            .unwrap();
        #[cfg(feature = "parser-iis-w3c")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_iis_w3c::IisW3cSourceDecoder))
            .unwrap();
        #[cfg(feature = "parser-windows-dns")]
        registry
            .add_source_decoder(Arc::new(
                irmind_mod_parser_windows_dns::WindowsDnsSourceDecoder,
            ))
            .unwrap();
        #[cfg(feature = "parser-route53")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_route53::Route53SourceDecoder))
            .unwrap();
        #[cfg(feature = "parser-github-audit")]
        registry
            .add_source_decoder(Arc::new(
                irmind_mod_parser_github_audit::GitHubAuditSourceDecoder,
            ))
            .unwrap();
        #[cfg(feature = "parser-google-workspace")]
        registry
            .add_source_decoder(Arc::new(
                irmind_mod_parser_google_workspace::GoogleWorkspaceSourceDecoder,
            ))
            .unwrap();
        #[cfg(feature = "parser-macos")]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_macos::MacosSourceDecoder))
            .unwrap();
        #[cfg(all(feature = "mapping-fdr", feature = "parser-fdr"))]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_fdr::FdrSourceDecoder))
            .unwrap();
        #[cfg(all(feature = "mapping-defender", feature = "parser-defender"))]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_defender::DefenderSourceDecoder))
            .unwrap();
        #[cfg(all(feature = "mapping-email", feature = "parser-email"))]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_email::EmailSourceDecoder))
            .unwrap();
        register_cloud_decoders(registry);
    }

    fn register_cloud_decoders(registry: &mut ModuleRegistry) {
        let _ = &registry;
        #[cfg(all(feature = "mapping-cloud-flow", feature = "parser-vpc-flow"))]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_vpc_flow::VpcFlowSourceDecoder))
            .unwrap();
        #[cfg(all(feature = "mapping-cloud-flow", feature = "parser-azure-flow"))]
        registry
            .add_source_decoder(Arc::new(
                irmind_mod_parser_azure_flow::AzureFlowSourceDecoder,
            ))
            .unwrap();
        #[cfg(all(feature = "mapping-cloud-flow", feature = "parser-gcp-flow"))]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_gcp_flow::GcpFlowSourceDecoder))
            .unwrap();
        #[cfg(all(feature = "mapping-guardduty", feature = "parser-guardduty"))]
        registry
            .add_source_decoder(Arc::new(
                irmind_mod_parser_guardduty::GuardDutySourceDecoder,
            ))
            .unwrap();
        #[cfg(all(feature = "mapping-identity", feature = "parser-m365"))]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_m365::M365SourceDecoder))
            .unwrap();
        #[cfg(all(feature = "mapping-identity", feature = "parser-okta"))]
        registry
            .add_source_decoder(Arc::new(irmind_mod_parser_okta::OktaSourceDecoder))
            .unwrap();
    }
    fn check_catalog(registry: &ModuleRegistry) {
        let catalog = registry.mapping_catalog().unwrap();
        assert!(catalog.supports_decoder("parser-json", "json-source-v1"));
        assert!(catalog.supports_decoder("parser-linux", "linux-source-v1"));
        assert_eq!(
            catalog.supports_decoder("parser-pcap", "pcap-source-v1"),
            cfg!(feature = "parser-pcap")
        );
        assert_eq!(
            catalog.supports_decoder("parser-macos", "macos-source-v1"),
            cfg!(feature = "parser-macos")
        );
        assert_eq!(
            catalog.snapshots().unwrap().len(),
            2 + usize::from(cfg!(feature = "parser-pcap"))
                + usize::from(cfg!(feature = "mapping-s3-access"))
                + usize::from(cfg!(feature = "mapping-elb"))
                + usize::from(cfg!(feature = "mapping-iis-w3c"))
                + usize::from(cfg!(feature = "mapping-windows-dns"))
                + usize::from(cfg!(feature = "mapping-route53"))
                + usize::from(cfg!(feature = "mapping-github-audit"))
                + usize::from(cfg!(feature = "mapping-google-workspace"))
                + usize::from(cfg!(feature = "mapping-macos"))
                + usize::from(cfg!(all(feature = "mapping-fdr", feature = "parser-fdr")))
                + usize::from(cfg!(all(
                    feature = "mapping-defender",
                    feature = "parser-defender"
                )))
                + usize::from(cfg!(all(
                    feature = "mapping-email",
                    feature = "parser-email"
                )))
                + usize::from(cfg!(all(
                    feature = "mapping-cloud-flow",
                    feature = "parser-vpc-flow"
                )))
                + usize::from(cfg!(all(
                    feature = "mapping-cloud-flow",
                    feature = "parser-gcp-flow"
                )))
                + 2 * usize::from(cfg!(all(
                    feature = "mapping-cloud-flow",
                    feature = "parser-azure-flow"
                )))
                + usize::from(cfg!(all(
                    feature = "mapping-guardduty",
                    feature = "parser-guardduty"
                )))
                + usize::from(cfg!(all(
                    feature = "mapping-identity",
                    feature = "parser-m365"
                )))
                + usize::from(cfg!(all(
                    feature = "mapping-identity",
                    feature = "parser-okta"
                )))
                + 5 * usize::from(cfg!(feature = "mapping-entra"))
                + 2 * usize::from(cfg!(feature = "mapping-gcp-audit"))
                + 3 * usize::from(cfg!(feature = "mapping-falco"))
                + 3 * usize::from(cfg!(feature = "mapping-kubernetes"))
                + usize::from(cfg!(feature = "mapping-cloudtrail"))
                + usize::from(cfg!(feature = "mapping-syslog"))
                + 6 * usize::from(cfg!(feature = "mapping-linux"))
                + usize::from(cfg!(feature = "parser-zeek"))
                + usize::from(cfg!(feature = "parser-suricata"))
                + usize::from(cfg!(feature = "mapping-ecs"))
                + usize::from(cfg!(feature = "parser-velociraptor"))
                + usize::from(cfg!(feature = "parser-hayabusa"))
                + usize::from(cfg!(feature = "parser-chainsaw"))
                + usize::from(cfg!(feature = "parser-plaso"))
                + usize::from(cfg!(feature = "parser-eztools"))
                + usize::from(cfg!(feature = "mapping-ocsf"))
                + 13 * usize::from(cfg!(feature = "mapping-evtx"))
        );
    }
}
