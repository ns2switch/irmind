#[cfg(feature = "llm-anthropic")]
use super::Anthropic;
#[cfg(feature = "cloud-aws")]
use super::AwsCloudTrail;
#[cfg(feature = "edr-crowdstrike")]
use super::CrowdStrike;
#[cfg(feature = "llm-deepseek")]
use super::DeepSeek;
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
use super::policy_config::LoadedPolicy;
use super::{
    Arc, BTreeMap, CancellationToken, Cli, Command, ConfigurationStore, Context, CryptoPorts,
    DEFAULT_LLM_MODULE, Engine, EnginePorts, ExecutionMode, JsonParser, LocalExportVerifier,
    LocalStore, LocalVerifier, MandatoryGuard, ModuleRegistry, ModuleStatus, OpenAiCompatible,
    Parser, PathBuf, PersistentConfig, ProjectDirs, Repository, Result, RootWorkspaceIo,
    SecretBackend, SignerBackend, SystemClock, TomlConfigurationStore, anyhow, cli,
    compiled_credential_fields, configuration, configuration_issue, keystore, load_module_config,
    load_policy, load_pricing,
};
use irmind_app::ContentGuard as _;

mod status;
use status::module_statuses;
mod preflight;
mod retired_syslog;
mod storage;
use preflight::{decide_overrides, reconcile_configuration};

struct PreparedStartup {
    subagent_review: Arc<irmind_app::subagents::AnalystPlanMailbox>,
    #[cfg(feature = "parser-declarative")]
    definitions: irmind_app::ApprovedDefinitions,
    cli: Cli,
    interactive: bool,
    home: PathBuf,
    store: Arc<LocalStore>,
    keystore_lease: std::fs::File,
    active: keystore::ActiveKeystore,
    config_store: Arc<TomlConfigurationStore>,
    manifests: Vec<&'static irmind_app::modules::ModuleManifest>,
    saved: PersistentConfig,
    allow_environment: bool,
    module_overrides: std::collections::HashSet<String>,
    overrides_active: bool,
    verifier: Arc<LocalVerifier>,
    guard: Arc<MandatoryGuard>,
    organization: Option<LoadedPolicy>,
}

struct WorkspaceRestart {
    home: PathBuf,
    migration: Option<keystore::PendingSecretMigration>,
}

impl WorkspaceRestart {
    fn new(workspace: RootWorkspaceIo) -> Result<Self> {
        Ok(Self {
            home: workspace.home,
            migration: workspace
                .pending_secret_migration
                .into_inner()
                .map_err(|_| anyhow!("keystore migration state is unavailable"))?,
        })
    }

    fn run(self) -> Result<bool> {
        if let Some(migration) = self.migration
            && let Err(error) = migration.apply(&self.home)
        {
            return irmind_tui::show_startup_error(&format!("Keystore migration failed. {error}"));
        }
        Ok(true)
    }
}

pub(super) fn run_once(
    cancel: &CancellationToken,
    descriptor_secret: &mut Option<secrecy::SecretString>,
) -> Result<bool> {
    let cli = Cli::parse();
    #[cfg(target_os = "linux")]
    if let Some(Command::Mcp {
        command: cli::McpCommand::Profile { minor, library },
    }) = &cli.command
    {
        super::local_mcp::capture_profile(*minor, library)?;
        return Ok(false);
    }
    if let Some(Command::Serve { case_id, .. }) = &cli.command {
        admit_stdio_case(case_id, cli.passphrase_fd)?;
        return run_configured(cli, false, cancel, descriptor_secret)
            .map_err(|_| anyhow!("Local engine session ended with an error. Check the case and configuration in IRMind."));
    }
    if let Some(Command::Demo {
        scripted,
        presentation_speed,
    }) = cli.command.as_ref()
    {
        super::demo::run(cancel, *scripted, *presentation_speed)?;
        return Ok(false);
    }
    let interactive = matches!(&cli.command, None | Some(Command::Tui { .. }));
    if let Some(Command::VerifyExport { path, expected_key }) = &cli.command {
        return run_verify_export(path, expected_key.as_deref());
    }
    run_configured(cli, interactive, cancel, descriptor_secret)
}

fn run_configured(
    cli: Cli,
    interactive: bool,
    cancel: &CancellationToken,
    descriptor_secret: &mut Option<secrecy::SecretString>,
) -> Result<bool> {
    let prepared = match PreparedStartup::new(cli, interactive, descriptor_secret) {
        Err(error) if error.downcast_ref::<keystore::SetupCancelled>().is_some() => {
            return Ok(false);
        }
        other => other?,
    };
    let Some(prepared) = prepared else {
        return Ok(false);
    };
    // Drop the engine and its shared leases before taking the exclusive
    // leases required for the backend switch.
    prepared
        .run(cancel)?
        .map_or(Ok(false), WorkspaceRestart::run)
}

fn admit_stdio_case(case_id: &str, passphrase_fd: Option<u32>) -> Result<()> {
    use std::io::IsTerminal as _;
    irmind_app::engine_rpc::canonical_case_id(case_id)?;
    if std::io::stdin().is_terminal() || std::io::stdout().is_terminal() {
        return Err(anyhow!(
            "serve needs separate protocol pipes and the analyst's local terminal"
        ));
    }
    if let Some(fd) = passphrase_fd {
        validate_serve_passphrase_descriptor(fd)?;
    }
    let answer = rpassword::prompt_password(format!(
        "IRMind local client requests access to case {case_id}. Type the case ID to admit this session, or press Enter to decline: "
    )).context("confirm the local engine session in a trusted IRMind terminal")?;
    if answer != case_id {
        return Err(anyhow!("local engine session declined"));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_serve_passphrase_descriptor(fd: u32) -> Result<()> {
    use std::{
        fs::{File, OpenOptions},
        os::{
            fd::AsFd as _,
            unix::fs::{MetadataExt as _, OpenOptionsExt as _},
        },
    };

    if fd < 3 {
        return Err(anyhow!(
            "serve requires a separate --passphrase-fd of 3 or higher"
        ));
    }
    // Darwin exposes /dev/fd entries as special files. Compare the opened
    // endpoints so a duplicate of stdin is detected on Linux and macOS.
    let supplied = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(format!("/dev/fd/{fd}"))
        .and_then(|file| file.metadata())
        .context("inspect the separate passphrase descriptor")?;
    for stdio in [
        std::io::stdin().as_fd().try_clone_to_owned(),
        std::io::stdout().as_fd().try_clone_to_owned(),
        std::io::stderr().as_fd().try_clone_to_owned(),
    ] {
        let reserved = stdio
            .and_then(|fd| File::from(fd).metadata())
            .context("inspect serve standard streams")?;
        if (supplied.dev(), supplied.ino()) == (reserved.dev(), reserved.ino()) {
            return Err(anyhow!(
                "the passphrase descriptor aliases a standard stream"
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn validate_serve_passphrase_descriptor(_: u32) -> Result<()> {
    Err(anyhow!(
        "serve reserves stdin for its protocol. On Windows, unlock in the analyst terminal"
    ))
}

impl PreparedStartup {
    #[allow(
        clippy::too_many_lines,
        reason = "Keep startup admission checks in order"
    )]
    fn new(
        mut cli: Cli,
        interactive: bool,
        descriptor_secret: &mut Option<secrecy::SecretString>,
    ) -> Result<Option<Self>> {
        let (home, store, active, keystore_lease) =
            open_local(&cli, interactive, descriptor_secret)?;
        if matches!(
            cli.command,
            Some(Command::Case {
                command: cli::CaseCommand::RotateWitnessKey
            })
        ) {
            if active.signer.actor() != irmind_domain::Actor::Analyst {
                return Err(anyhow!(
                    "rotating a case head witness key requires the analyst"
                ));
            }
            store.rotate_case_head_witness(active.secret_backend.as_ref())?;
            println!("The local case head witness key was rotated.");
            return Ok(None);
        }

        let config_store = Arc::new(TomlConfigurationStore::new(&home));
        let manifests = configuration::compiled_manifests();
        let verifier = Arc::new(trusted_verifier(
            store.as_ref(),
            active.signer.as_ref(),
            active.signer_backend.as_ref(),
        )?);
        let guard =
            Arc::new(MandatoryGuard::new()?.with_email_keystore(active.secret_backend.clone()));
        let preflight = Engine::new(
            EnginePorts::new(
                store.clone(),
                store.clone(),
                store.clone(),
                store.clone(),
                CryptoPorts::new(active.signer.clone(), verifier.clone()),
                guard.clone(),
            ),
            ExecutionMode::Attended,
            Arc::new(SystemClock),
        )?;
        super::parser_definitions::clean_temporaries(&preflight, &home);
        #[cfg(feature = "parser-declarative")]
        let definitions = preflight.approved_definitions()?;
        let Some(saved) = load_approved_config(
            &preflight,
            config_store.as_ref(),
            &manifests,
            &home,
            interactive,
            guard.as_ref(),
        )?
        else {
            return Ok(None);
        };
        let overrides = configuration::collect_egress_overrides(&cli, &saved);
        let Some(allow_environment) = retry_startup(
            || {
                decide_overrides(
                    &preflight,
                    config_store.as_ref(),
                    &manifests,
                    &overrides,
                    interactive,
                    guard.as_ref(),
                )
            },
            &home,
            guard.as_ref(),
            interactive,
            "override-review",
            "Correct the override or restart without it",
        )?
        else {
            return Ok(None);
        };
        let module_overrides = if allow_environment {
            configuration::selection_overrides(&cli)
        } else {
            std::collections::HashSet::default()
        };
        configuration::resolve_cli(&mut cli, &saved, allow_environment)?;
        Ok(Some(Self {
            subagent_review: Arc::default(),
            #[cfg(feature = "parser-declarative")]
            definitions,
            organization: cli.policy.as_deref().map(load_policy).transpose()?,
            cli,
            interactive,
            home,
            store,
            keystore_lease,
            active,
            config_store,
            manifests,
            saved,
            allow_environment,
            module_overrides,
            overrides_active: allow_environment && !overrides.is_empty(),
            verifier,
            guard,
        }))
    }

    fn parser_catalog(
        registry: &ModuleRegistry,
        #[cfg(feature = "parser-declarative")] definitions: &irmind_app::ApprovedDefinitions,
    ) -> irmind_app::modules::ParserCatalog {
        #[cfg(not(feature = "parser-declarative"))]
        let resolver: Option<Arc<dyn irmind_app::modules::ParserResolver>> = None;
        #[cfg(feature = "parser-declarative")]
        let resolver = Some(
            definitions.resolver(Arc::new(irmind_mod_parser_declarative::DeclarativeCompiler)),
        );
        resolver.map_or_else(
            || registry.parser_catalog(),
            |resolver| registry.parser_catalog().with_resolver(resolver),
        )
    }

    fn prepare_catalog(
        &mut self,
        registry: &ModuleRegistry,
    ) -> Result<irmind_app::modules::ParserCatalog> {
        let catalog = Self::parser_catalog(
            registry,
            #[cfg(feature = "parser-declarative")]
            &self.definitions,
        );
        let catalog = storage::experimental_parsers(catalog, &self.saved, registry)?;
        if let Some(mut store) = storage::experimental(&self.home, &self.saved, registry)? {
            store.bind_case_head_witness(self.active.secret_backend.clone())?;
            self.store = Arc::new(store);
        }
        self.store.set_parallel_worker_limit(
            self.saved
                .max_parallel_workers
                .and_then(std::num::NonZeroU16::new),
        );
        self.store.set_query_scan_seconds(
            self.cli.timeline_scan_seconds,
            self.cli.search_scan_seconds,
            self.cli.graph_scan_seconds,
            self.cli.record_scan_seconds,
        )?;
        Ok(catalog)
    }

    fn prepare_registry(&self) -> Result<(ModuleRegistry, BTreeMap<&'static str, String>)> {
        let (registry, config_issues) = configured_registry(
            &self.cli,
            &self.saved,
            self.active.secret_backend.as_ref(),
            self.allow_environment,
            self.interactive,
            &self.home,
        )?;
        #[cfg(feature = "parser-declarative")]
        let registry =
            super::parser_definitions::register(registry, &self.definitions, &self.home)?;
        Ok((registry, config_issues))
    }

    fn run(mut self, cancel: &CancellationToken) -> Result<Option<WorkspaceRestart>> {
        let (registry, config_issues) = self.prepare_registry()?;
        let catalog = self.prepare_catalog(&registry)?;
        let Some(engine) = self.compose_with_retry(&registry, &catalog)? else {
            return Ok(None);
        };
        resume_signed_deletions(&engine, cancel)?;
        let Self {
            subagent_review,
            cli,
            interactive,
            home,
            store,
            keystore_lease: _keystore_lease,
            active,
            config_store,
            manifests,
            saved,
            allow_environment,
            module_overrides,
            overrides_active,
            verifier: _,
            guard,
            organization,
            #[cfg(feature = "parser-declarative")]
                definitions: _,
        } = self;
        let secrets = active.secret_backend;
        let signer_backend = active.signer_backend;
        let workspace_io = RootWorkspaceIo {
            subagent_review,
            parser_catalog: catalog,
            definition_store: irmind_infra::FileDefinitionStore::new(&home),
            home: home.clone(),
            credential_fields: credential_fields(organization.as_ref()),
            source_query_settings: organization.and_then(|policy| policy.source_queries),
            store: store.clone(),
            signer_backend,
            secret_backend: secrets.clone(),
            config_store,
            manifests,
            module_overrides,
            allow_environment,

            signer_id: active.signer_id,
            secrets_id: active.secrets_id,
            pending_secret_migration: std::sync::Mutex::default(),
            #[cfg(feature = "keystore-file")]
            file_backend: active.file_backend,
        };
        let module_statuses =
            module_statuses(&cli, &registry, &config_issues, &workspace_io, &saved);
        let selected_model = match cli.llm_module.as_deref() {
            Some(id) if interactive => registry.llm(id).ok(),
            Some(id) => Some(registry.llm(id)?),
            None => None,
        };
        present(
            cli.command,
            cli::AutomationContext {
                engine: &engine,
                store: &store,
                guard: &guard,
                registry: &registry,
                llm_module: cli.llm_module.as_deref(),
                selected_model,
                workspace_io: &workspace_io,
                module_statuses: &module_statuses,
                cancel,
                new_analyst_key: interactive && active.new_analyst_key,
                overrides_active,
                mouse_capture: saved.mouse_capture.unwrap_or(true),
            },
        )
        .and_then(|restart| {
            restart
                .then(|| WorkspaceRestart::new(workspace_io))
                .transpose()
        })
    }

    fn compose_with_retry<'a>(
        &self,
        registry: &'a ModuleRegistry,
        catalog: &irmind_app::modules::ParserCatalog,
    ) -> Result<Option<Engine<'a>>> {
        retry_startup(
            || self.compose_engine(registry, catalog.clone()),
            &self.home,
            self.guard.as_ref(),
            self.interactive,
            "skill-session",
            "Check the selected signing backend and local skill storage",
        )
    }

    fn compose_engine<'a>(
        &self,
        registry: &'a ModuleRegistry,
        catalog: irmind_app::modules::ParserCatalog,
    ) -> Result<Engine<'a>> {
        let agent = super::skills::agent(self.active.signer_backend.as_ref())?;
        let verifier = Arc::new(
            self.verifier
                .as_ref()
                .clone()
                .with_trusted_key(&agent.actor(), &agent.public_key())?,
        );
        #[cfg(target_os = "linux")]
        let runtime_agent = agent.clone();
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let hook_agent = agent.clone();
        let services = super::skills::services(&self.home, agent)?.with_catalog(
            self.store.catalog_services().with_source(
                Arc::new(super::catalog_source::GitHubCatalogSource),
                env!("CARGO_PKG_VERSION"),
            )?,
        );
        let mut ports = EnginePorts::new(
            self.store.clone(),
            self.store.clone(),
            self.store.clone(),
            self.store.clone(),
            CryptoPorts::new(self.active.signer.clone(), verifier),
            self.guard.clone(),
        )
        .with_source_evidence_reader(self.store.source_evidence_reader());
        if self.interactive || matches!(self.cli.command, Some(Command::Serve { .. })) {
            ports = ports.with_subagents(irmind_app::subagents::SubagentPorts {
                branches: Arc::new(irmind_infra::ParquetStore::open(&self.home)?),
                queries: self
                    .store
                    .task_evidence_queries(self.store.source_evidence_reader()),
                analyst: self.subagent_review.clone(),
            });
        }
        let clock: Arc<dyn irmind_app::Clock> = Arc::new(SystemClock);
        if let Some(settings) = self
            .organization
            .as_ref()
            .and_then(|policy| policy.source_queries.as_ref())
        {
            ports = ports
                .with_source_queries(settings.build(self.active.secret_backend.as_ref(), &clock)?);
        }
        let engine = registry.bind(
            Engine::new(ports, ExecutionMode::Attended, clock)?
                .with_case_lifecycle(self.store.clone())
                .with_skills(services)?
                .with_forensic_methods_enabled(!self.cli.no_forensic_methods)
                .with_large_case_pipeline(self.store.clone(), Arc::new(JsonParser))
                .with_parser_catalog(catalog),
        )?;
        #[cfg(target_os = "linux")]
        let engine = if self.cli.enable_local_mcp {
            if self.organization.is_none() {
                return Err(anyhow!(
                    "An explicit organization policy is required for local MCP"
                ));
            }
            engine.with_mcp_runtime(super::local_mcp::runtime(&self.home, runtime_agent)?)?
        } else {
            engine
        };

        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        let engine = self.attach_hook_runtime(engine, hook_agent)?;
        apply_session_policy(
            engine,
            self.organization.as_ref(),
            &self.saved,
            self.config_store.as_ref(),
            &self.manifests,
        )
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn attach_hook_runtime<'a>(
        &self,
        engine: Engine<'a>,
        agent: Arc<dyn irmind_app::Signer>,
    ) -> Result<Engine<'a>> {
        let runtime = super::local_hook_worker::runtime(&self.home, agent)?;
        let runtime = if let Some(policy) = &self.organization {
            runtime.with_status_limit(policy.max_status_hook_evaluations_per_case)?
        } else {
            runtime
        };
        Ok(engine.with_hook_runtime(runtime)?)
    }
}

fn load_approved_config(
    preflight: &Engine<'_>,
    config_store: &TomlConfigurationStore,
    manifests: &[&irmind_app::modules::ModuleManifest],
    home: &std::path::Path,
    interactive: bool,
    guard: &MandatoryGuard,
) -> Result<Option<PersistentConfig>> {
    let reconciled = retry_startup(
        || reconcile_configuration(preflight, config_store, manifests, home, interactive, guard),
        home,
        guard,
        interactive,
        "config-recovery",
        "Review or restore config.toml",
    )?;
    if reconciled != Some(true) {
        return Ok(None);
    }
    retry_startup(
        || {
            let saved = config_store.load()?;
            saved.validate(manifests)?;
            Ok(saved)
        },
        home,
        guard,
        interactive,
        "config-load",
        "Restore the approved copy or correct config.toml",
    )
}

fn retry_startup<T>(
    mut operation: impl FnMut() -> Result<T>,
    home: &std::path::Path,
    guard: &MandatoryGuard,
    interactive: bool,
    stage: &str,
    advice: &str,
) -> Result<Option<T>> {
    loop {
        match operation() {
            Ok(value) => return Ok(Some(value)),
            Err(error) if interactive => {
                let reason = guard.screen(&format!("{error:#}"))?.text;
                tracing::error!(target: "irmind::operations", stage, causes = %reason, "startup operation failed");
                let message = format!(
                    "{reason}. {advice}, then retry. Diagnostics: {}",
                    home.join("diagnostics.log").display()
                );
                if !irmind_tui::show_startup_error(&message)? {
                    return Ok(None);
                }
            }
            Err(error) => return Err(error),
        }
    }
}

fn credential_fields(organization: Option<&LoadedPolicy>) -> Vec<String> {
    let mut fields = compiled_credential_fields()
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if let Some(settings) = organization.and_then(|policy| policy.source_queries.as_ref()) {
        fields.extend(settings.credential_names());
        fields.sort_unstable();
        fields.dedup();
    }
    fields
}

fn apply_session_policy<'a>(
    mut engine: Engine<'a>,
    organization: Option<&LoadedPolicy>,
    saved: &PersistentConfig,
    store: &dyn ConfigurationStore,
    manifests: &[&irmind_app::modules::ModuleManifest],
) -> Result<Engine<'a>> {
    if let Some(policy) = organization {
        engine = engine.with_policy(policy.rules.clone(), policy.fingerprint.clone())?;
    }
    if let Some(limits) = saved.case_budget_defaults {
        engine = engine.with_case_budget_defaults(limits)?;
    }
    if let Some(pricing) = load_pricing(saved)? {
        engine = engine.with_pricing(pricing);
    }
    engine.verify_configuration(store, manifests)?;
    Ok(engine)
}

fn run_verify_export(path: &std::path::Path, expected_key: Option<&str>) -> Result<bool> {
    let result = irmind_app::verify_export_details(&LocalExportVerifier, path, expected_key)?;
    println!(
        "verified {} audit entries; analyst key fingerprint {}",
        result.entries, result.analyst_key_fingerprint
    );
    for notice in &result.source_query_limits {
        println!("{} — {}", notice.capture_sha256(), notice.message());
    }
    if result.cloudtrail_aggregates_local_only {
        println!("CloudTrail aggregate claims are verifiable only in the local case.");
    }
    if result.source_manifests > 0 {
        println!(
            "signed source manifests: {}; original bytes verified: {}; originals unavailable in package: {}",
            result.source_manifests, result.source_bytes_verified, result.source_bytes_unavailable
        );
    }
    Ok(false)
}

fn present(command: Option<Command>, context: cli::AutomationContext<'_, '_>) -> Result<bool> {
    match command {
        None => {
            let saved = context.workspace_io.config_store.load()?;
            let outcome = irmind_tui::run_workspace(
                context.engine,
                context.selected_model,
                context.workspace_io,
                context.module_statuses,
                context.cancel,
                irmind_tui::WorkspaceLaunch {
                    subagent_review: Some(context.workspace_io.subagent_review.as_ref()),
                    initial_case: None,
                    resume_last_case: saved.resume_last_case.unwrap_or(true).into(),
                    new_analyst_key: context.new_analyst_key,
                    overrides_active: context.overrides_active,
                    mouse_capture: context.mouse_capture,
                    theme: saved.theme.as_deref(),
                    max_parallel_workers: saved.max_parallel_workers,
                    status_bar: saved.status_bar.as_ref(),
                    data_directory: Some(&context.workspace_io.home),
                },
            )?;
            match outcome {
                irmind_tui::WorkspaceOutcome::Exit => Ok(false),
                irmind_tui::WorkspaceOutcome::Restart => Ok(true),
                irmind_tui::WorkspaceOutcome::Demo => {
                    super::demo::run(context.cancel, false, 1)?;
                    Ok(false)
                }
            }
        }
        Some(command) => context.run(command),
    }
}

mod registration;
use registration::configured_registry;

fn open_local(
    cli: &Cli,
    interactive: bool,
    descriptor_secret: &mut Option<secrecy::SecretString>,
) -> Result<(
    PathBuf,
    Arc<LocalStore>,
    keystore::ActiveKeystore,
    std::fs::File,
)> {
    let home = match &cli.home {
        Some(path) => path.clone(),
        None => ProjectDirs::from("", "IRMind", "IRMind")
            .ok_or_else(|| anyhow!("cannot determine the user's standard data directory"))?
            .data_local_dir()
            .to_path_buf(),
    };
    let store = loop {
        match storage::open(&home) {
            Ok(store) => break Arc::new(store),
            Err(error) if interactive => {
                let message = format!(
                    "Cannot open the private data directory {}: {error}. Check ownership and permissions, then retry.",
                    home.display()
                );
                if !irmind_tui::show_startup_error(&message)? {
                    return Err(error.into());
                }
            }
            Err(error) => return Err(error.into()),
        }
    };
    let keystore_lease = store.keystore_selection_lease(false).map_err(|_| {
        anyhow!(
            "IRMind is changing the selected keystore. Wait for the migration to finish and retry."
        )
    })?;
    super::diagnostics::init(&home)?;
    let active = loop {
        match keystore::load_or_configure(
            &home,
            cli.passphrase_fd,
            interactive,
            !store.list_cases()?.is_empty(),
            descriptor_secret,
        ) {
            Ok(active) => break active,
            Err(error) if error.downcast_ref::<keystore::SetupCancelled>().is_some() => {
                return Err(error);
            }
            Err(error) if interactive && cli.passphrase_fd.is_none() => {
                let message = format!(
                    "Cannot read keystore configuration in {}: {error:#}. Repair the file or restore a backup, then retry.",
                    home.display()
                );
                tracing::error!(target: "irmind::operations", stage = "keystore-config", causes = %error, "startup operation failed");
                if !irmind_tui::show_startup_error(&message)? {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
    };
    Ok((home, store, active, keystore_lease))
}

fn trusted_verifier(
    store: &LocalStore,
    signer: &dyn irmind_app::Signer,
    signer_backend: &dyn SignerBackend,
) -> Result<LocalVerifier> {
    let mut verifier = LocalVerifier::from_signer(signer);
    for actor in store.case_audit_actors()? {
        if actor != signer.actor() {
            let key = signer_backend
                .public_key_for_actor(&actor)
                .with_context(|| format!("load trusted public key for {}", actor.as_storage()))?;
            verifier = verifier.with_trusted_key(&actor, &key)?;
        }
    }
    Ok(verifier)
}

fn resume_signed_deletions(engine: &Engine<'_>, cancel: &CancellationToken) -> Result<()> {
    for result in engine.resume_case_deletions(cancel)? {
        if !result.complete {
            tracing::warn!(case_id=%result.case_id.as_str(), message=%engine.guard.screen(&result.message)?.text, "Pending signed case deletion");
        }
    }
    Ok(())
}
