#![forbid(unsafe_code)]

mod parsers;
mod skills;

mod budgets;
mod case;
mod case_deletion;
mod demo_choice;
mod home;
mod menu_layout;
pub mod scripted;
mod setup;
mod startup_review;
mod status_bar;
mod theme;
mod utc_display;
mod workflow;
pub use workflow::folder::{FolderImport, FolderPass, FolderProgress, import_folder};

use anyhow::Result;
use crossterm::{
    event::{DisableBracketedPaste, EnableBracketedPaste},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use irmind_app::{CancellationToken, Engine, LlmPort};
use ratatui::{Terminal, backend::CrosstermBackend};
use secrecy::SecretString;
use std::{
    io,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Eq, PartialEq)]
enum ExitConfirmation {
    Inactive,
    Pending,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ModuleKind {
    Llm,
    Connector,
    Local,
    Keystore,
}

#[derive(Clone)]
pub struct ModuleParameter {
    pub name: String,
    pub value: String,
    pub defaulted: bool,
    pub required: bool,
    pub overridden: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ModuleSelectionSource {
    Persistent,
    Override,
}

#[derive(Clone)]
pub struct ModuleStatus {
    pub id: String,
    pub compiled: bool,
    pub enabled: bool,
    pub configuration: String,
    pub kind: ModuleKind,
    pub selected: bool,
    pub selection_source: ModuleSelectionSource,
    pub parameters: Vec<ModuleParameter>,
    pub credentials: Vec<String>,
    pub missing: Vec<String>,
}

impl ModuleStatus {
    #[must_use]
    pub fn selection_overridden(&self) -> bool {
        self.selection_source == ModuleSelectionSource::Override
    }
}

#[derive(Clone)]
pub struct CredentialStatus {
    pub name: String,
    pub present: bool,
}

#[derive(Clone)]
pub struct KeystoreStatus {
    pub signer_backend: String,
    pub secrets_backend: String,
    pub analyst_fingerprint: String,
    pub credentials: Vec<CredentialStatus>,
    pub file_backend_active: bool,
}

pub use demo_choice::choose_demo_model;
pub use setup::{KeystoreChoice, KeystoreWizard, run_keystore_wizard};
pub use startup_review::{
    ConfigurationRecoveryChoice, OverrideReviewEntry, resolve_configuration_review,
    resolve_override_review,
};

#[derive(Clone, Copy)]
pub struct WorkspaceLaunch<'a> {
    pub subagent_review: Option<&'a irmind_app::subagents::AnalystPlanMailbox>,
    pub initial_case: Option<&'a irmind_app::CaseId>,
    pub resume_last_case: ResumeMode,
    pub new_analyst_key: bool,
    pub overrides_active: bool,
    pub mouse_capture: bool,
    pub theme: Option<&'a str>,
    pub max_parallel_workers: Option<u16>,
    pub status_bar: Option<&'a irmind_app::StatusBarTemplate>,
    pub data_directory: Option<&'a Path>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ResumeMode {
    Enabled,
    Disabled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkspaceOutcome {
    Exit,
    Restart,
    Demo,
}

impl ResumeMode {
    #[must_use]
    pub fn enabled(self) -> bool {
        self == Self::Enabled
    }
}

impl From<bool> for ResumeMode {
    fn from(value: bool) -> Self {
        if value { Self::Enabled } else { Self::Disabled }
    }
}

/// Filesystem selection is presentation I/O. The composition root supplies the
/// same bounded, no-follow reader used by the noninteractive ingest command.
/// The analyst reviews this immutable package before the workspace may sign it.
pub struct SigmaPackagePreview {
    pub detail: String,
    pub name: String,
    pub bytes: Vec<u8>,
    pub asset: [u8; 32],
    pub previous: Option<[u8; 32]>,
    pub catalog: Option<irmind_app::catalog::SigmaCatalogIndex>,
    pub selection: Option<Vec<u8>>,
}

pub trait WorkspaceIo: Send + Sync {
    fn show_hints(&self) -> bool {
        true
    }
    fn demo_mode(&self) -> bool {
        false
    }
    fn demo_initial_ingest(&self) -> Option<PathBuf> {
        None
    }
    fn demo_check(&self, _engine: &Engine<'_>, _id: &irmind_app::CaseId) -> Result<Option<String>> {
        Ok(None)
    }
    fn demo_export_identity(&self) -> Option<(PathBuf, String)> {
        None
    }
    fn demo_source_root(&self) -> Option<PathBuf> {
        None
    }
    fn load_last_case(&self) -> Result<Option<irmind_app::CaseId>> {
        Ok(None)
    }
    fn remember_last_case(&self, _id: &irmind_app::CaseId) -> Result<()> {
        Ok(())
    }
    fn input_files(&self, root: &Path) -> Result<Vec<PathBuf>>;
    fn definition_store(&self) -> Option<&dyn irmind_app::ParserDefinitionStore> {
        None
    }
    fn definition_compiler(&self) -> Option<&dyn irmind_app::DefinitionCompiler> {
        None
    }
    fn read_parser_input(&self, _path: &Path, _limit: usize) -> Result<Vec<u8>> {
        anyhow::bail!("declarative parser input is unavailable")
    }
    fn parser_catalog(&self) -> Option<&irmind_app::modules::ParserCatalog> {
        None
    }
    fn read_format_sample(&self, _path: &Path) -> Result<Vec<u8>> {
        anyhow::bail!("bounded parser sampling is unavailable")
    }
    /// Opens a folder member using the same selected root as Parquet ingestion.
    fn open_folder_member(&self, _root: &Path, _relative: &Path) -> Result<std::fs::File> {
        anyhow::bail!("rooted folder reads are unavailable")
    }
    fn read_evidence(&self, path: &Path) -> Result<Vec<u8>>;
    fn audit_source_name(&self, root: &Path, file: &Path) -> Result<String>;
    fn save_evidence(&self, path: &Path, bytes: &[u8]) -> Result<()>;
    fn verify_export(&self, path: &Path, expected_key: &str) -> Result<String>;
    fn case_exporter(&self) -> &dyn irmind_app::CaseExporter;
    fn preview_sigma_package_change(
        &self,
        _engine: &Engine<'_>,
        _source: &str,
        _update: Option<&str>,
        _cancel: &irmind_app::CancellationToken,
    ) -> Result<SigmaPackagePreview, irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "Sigma installation is unavailable in this workspace".into(),
        ))
    }
    fn apply_sigma_package_change(
        &self,
        _engine: &Engine<'_>,
        _preview: &SigmaPackagePreview,
        _cancel: &irmind_app::CancellationToken,
    ) -> Result<String, irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "Sigma installation is unavailable in this workspace".into(),
        ))
    }
    fn sigma_package_info(
        &self,
        _engine: &Engine<'_>,
        _case: &irmind_app::CaseId,
        _name: &str,
        _cancel: &irmind_app::CancellationToken,
    ) -> Result<String, irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "Sigma package information is unavailable in this workspace".into(),
        ))
    }
    fn inspect_sigma_pack(
        &self,
        _directory: &Path,
        _cancel: &irmind_app::CancellationToken,
    ) -> Result<String, irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "Sigma is unavailable in this workspace".into(),
        ))
    }
    fn prepare_sigma_admission(
        &self,
        _directory: &Path,
        _cancel: &irmind_app::CancellationToken,
    ) -> Result<([u8; 32], usize), irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "Sigma admission is unavailable in this workspace".into(),
        ))
    }
    fn admit_sigma_pack(
        &self,
        _engine: &Engine<'_>,
        _directory: &Path,
        _manifest: [u8; 32],
        _license: &str,
        _cancel: &irmind_app::CancellationToken,
    ) -> Result<(), irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "Sigma admission is unavailable in this workspace".into(),
        ))
    }
    fn run_installed_sigma_package(
        &self,
        _engine: &Engine<'_>,
        _case: &irmind_app::CaseId,
        _selection: &irmind_app::v10_proofs::InstalledSigmaRunSelection,
        _time: std::ops::Range<i64>,
        _cancel: &irmind_app::CancellationToken,
    ) -> Result<String, irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "Installed Sigma package execution is unavailable in this workspace".into(),
        ))
    }
    fn run_sigma_pack(
        &self,
        _engine: &Engine<'_>,
        _case: &irmind_app::CaseId,
        _manifest: [u8; 32],
        _time: std::ops::Range<i64>,
        _cancel: &irmind_app::CancellationToken,
    ) -> Result<String, irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "Sigma execution is unavailable in this workspace".into(),
        ))
    }
    fn publish_cited_report(
        &self,
        _engine: &Engine<'_>,
        _id: &irmind_app::CaseId,
        _language: irmind_app::ReportDocumentLanguage,
        _format: irmind_app::ReportDocumentFormat,
        _audit_base: Option<[u8; 32]>,
        _cancel: &irmind_app::CancellationToken,
    ) -> Result<irmind_app::AnalystToolOutcome, irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "Signed report publication is unavailable in this workspace".into(),
        ))
    }
    fn preview_cited_report(
        &self,
        _engine: &Engine<'_>,
        _id: &irmind_app::CaseId,
        _language: irmind_app::ReportDocumentLanguage,
        _cancel: &irmind_app::CancellationToken,
    ) -> Result<String, irmind_app::AppError> {
        Err(irmind_app::AppError::Policy(
            "Cited report previews are unavailable in this workspace".into(),
        ))
    }
    fn large_case_exporter(&self) -> Option<&dyn irmind_app::LargeCaseExporter> {
        None
    }
    fn large_case_store(&self) -> Option<&dyn irmind_app::LargeCaseStore> {
        None
    }
    fn streaming_parser(&self) -> Option<&dyn irmind_app::StreamingEventParser> {
        None
    }
    fn keystore_status(&self) -> Result<KeystoreStatus>;
    fn put_credential(&self, name: &str, value: &SecretString) -> Result<()>;
    fn delete_credential(&self, name: &str) -> Result<()>;
    fn change_keystore_passphrase(&self, value: &SecretString) -> Result<()>;
    fn migrate_keystore(
        &self,
        engine: &Engine<'_>,
        capability: &str,
        target: &str,
        passphrase: Option<&SecretString>,
    ) -> Result<()>;
    fn change_module_configuration(
        &self,
        engine: &Engine<'_>,
        change: irmind_app::ConfigChange,
        confirmed: bool,
    ) -> Result<bool>;
    fn ca_fingerprint(&self, _path: &Path) -> Result<String> {
        anyhow::bail!("CA inspection is unavailable in this workspace")
    }
    fn list_ollama_models(&self, _base_url: &str) -> Result<Vec<String>> {
        anyhow::bail!("Ollama discovery is unavailable in this workspace")
    }
    fn list_provider_models(
        &self,
        provider: &str,
        base_url: &str,
        _key: Option<&SecretString>,
    ) -> Result<Vec<String>> {
        if provider == "llm-openai-compatible" && base_url.starts_with("http://127.0.0.1:11434/") {
            return self.list_ollama_models(base_url);
        }
        anyhow::bail!("Model listing is unavailable in this workspace")
    }
    fn test_model_connection(
        &self,
        _provider: &str,
        _base_url: &str,
        _model: &str,
        _key: Option<&SecretString>,
        _output: irmind_app::ModelOutputProfile,
    ) -> Result<String> {
        anyhow::bail!("Model connection testing is unavailable in this workspace")
    }
}

struct TerminalSession;

pub(crate) fn prompt_hidden(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    prompt: &str,
) -> Result<SecretString> {
    setup::prompt_secret(terminal, prompt)
}

impl TerminalSession {
    fn enter() -> Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen, EnableBracketedPaste)?;
        Ok(Self)
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), DisableBracketedPaste, LeaveAlternateScreen);
    }
}

pub fn run_workspace(
    engine: &Engine<'_>,
    model: Option<&dyn LlmPort>,
    io_ops: &dyn WorkspaceIo,
    modules: &[ModuleStatus],
    shutdown: &CancellationToken,
    launch: WorkspaceLaunch<'_>,
) -> Result<WorkspaceOutcome> {
    run_workspace_options(
        engine,
        model,
        io_ops,
        modules,
        shutdown,
        WorkspacePresentation {
            launch,
            demo_speed: 1,
        },
    )
}

/// Present only the isolated demo; the application ports and normal workspace API are unchanged.
pub fn run_demo_presentation(
    engine: &Engine<'_>,
    model: Option<&dyn LlmPort>,
    io_ops: &dyn WorkspaceIo,
    modules: &[ModuleStatus],
    shutdown: &CancellationToken,
    launch: WorkspaceLaunch<'_>,
    speed: u8,
) -> Result<WorkspaceOutcome> {
    anyhow::ensure!(
        io_ops.demo_mode(),
        "presentation requires an isolated demo workspace"
    );
    run_workspace_options(
        engine,
        model,
        io_ops,
        modules,
        shutdown,
        WorkspacePresentation {
            launch,
            demo_speed: speed.clamp(1, 50),
        },
    )
}

#[derive(Clone, Copy)]
pub(crate) struct WorkspacePresentation<'a> {
    launch: WorkspaceLaunch<'a>,
    demo_speed: u8,
}

fn run_workspace_options(
    engine: &Engine<'_>,
    model: Option<&dyn LlmPort>,
    io_ops: &dyn WorkspaceIo,
    modules: &[ModuleStatus],
    shutdown: &CancellationToken,
    options: WorkspacePresentation<'_>,
) -> Result<WorkspaceOutcome> {
    let launch = options.launch;
    let _theme = theme::Theme::configure(launch.theme);
    let _session = TerminalSession::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    home::run_home(
        &mut terminal,
        engine,
        model,
        io_ops,
        modules,
        shutdown,
        options,
    )
}

/// A startup failure is rendered inside the TUI without constructing an engine.
/// A missing configured backend never triggers a silent backend change.
pub fn show_startup_error(message: &str) -> Result<bool> {
    let _session = TerminalSession::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    home::show_startup_error(&mut terminal, message)
}

mod retired_parser_time;
pub use retired_parser_time::confirm_retired_parser_time_settings;
