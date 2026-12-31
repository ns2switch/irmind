use super::{
    AutomationContext, CaseCommand, Command, FindingKind, Repository, Result, Severity, anyhow,
    parse_approval_args, parse_id,
};

fn create_case(
    engine: &irmind_app::Engine<'_>,
    selected_model: Option<&dyn irmind_app::LlmPort>,
    options: super::NewCaseOptions,
) -> Result<()> {
    let super::NewCaseOptions {
        title,
        scope,
        severity,
        capture,
        model_tokens,
        show_budget,
    } = options;
    if show_budget {
        println!(
            "{}",
            engine.case_budget_guidance(selected_model, model_tokens)?
        );
        return Ok(());
    }
    let severity = Severity::parse(&severity)
        .map_err(|_| anyhow!("severity must be low, medium, high or critical"))?;
    let case = if let Some(tokens) = model_tokens {
        if tokens > irmind_app::CaseBudgetLimits::default().model_tokens {
            eprintln!("A larger model-token allocation can increase provider charges.");
        }
        engine.create_case_with_model_budget(&title, severity, &scope, capture, tokens)?
    } else if capture {
        engine.create_capture_case(&title, severity, &scope)?
    } else {
        engine.create_case_with_severity(&title, severity, &scope)?
    };
    println!("{}", case.id.as_str());
    Ok(())
}

impl AutomationContext<'_, '_> {
    pub(crate) fn run(self, command: Command) -> Result<bool> {
        match command {
            Command::Demo { .. } => {
                Err(anyhow!("demo must start before opening persistent storage"))
            }
            cmd @ Command::Case { .. } => self.handle_case(cmd),
            #[cfg(target_os = "linux")]
            Command::Mcp { command } => self.handle_mcp(command),
            Command::SourceQuery { command } => self.handle_source_query(command),
            cmd @ Command::Ingest { .. } => self.handle_ingest(cmd),
            cmd @ Command::Ask { .. } => self.handle_ask(cmd),
            Command::Serve {
                case_id,
                protocol_version,
            } => self.handle_serve(&case_id, protocol_version),
            cmd @ (Command::Approvals { .. }
            | Command::Approve { .. }
            | Command::Deny { .. }
            | Command::EditApproval { .. }) => self.handle_approvals(cmd),
            cmd @ (Command::AddFinding { .. }
            | Command::ConfirmFinding { .. }
            | Command::DismissFinding { .. }
            | Command::Findings { .. }) => self.handle_findings(cmd),
            cmd @ (Command::Report { .. } | Command::Evidence { .. } | Command::Seal { .. }) => {
                self.handle_custody(cmd)
            }
            Command::CloudtrailAggregate { case_id, from, to } => {
                use irmind_app::cloudtrail_aggregate::Interval;
                let interval = match (from, to) {
                    (Some(from), Some(to)) => Interval::from_utc(&from, &to)?,
                    (None, None) => Interval::ALL_ACQUIRED,
                    _ => return Err(anyhow::anyhow!("supply both interval bounds")),
                };
                let descriptor = self.engine.materialize_cloudtrail_aggregate(
                    &parse_id(&case_id)?,
                    interval,
                    self.cancel,
                )?;
                println!("{}", String::from_utf8(descriptor.encode()?)?);
                Ok(false)
            }
            cmd @ Command::Verify { .. } => self.handle_verify(cmd),
            cmd @ (Command::Graph { .. }
            | Command::VerifyGraph { .. }
            | Command::Timeline { .. }) => self.handle_graph_summary(cmd),
            cmd @ (Command::Entity { .. }
            | Command::Neighbors { .. }
            | Command::EntityTimeline { .. }
            | Command::GraphPath { .. }) => self.handle_graph_entities(cmd),
            cmd @ (Command::TextSearch { .. } | Command::RawRecords { .. }) => {
                self.handle_graph_search(cmd)
            }
            cmd @ (Command::Export { .. } | Command::VerifyExport { .. } | Command::Tui { .. }) => {
                self.handle_export_and_tui(cmd)
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn handle_mcp(self, command: super::McpCommand) -> Result<bool> {
        use super::McpCommand;
        use crate::local_mcp;
        use irmind_app::ProposedCall;
        use irmind_domain::Tool;
        match command {
            McpCommand::Profile { .. } => {
                return Err(anyhow!("MCP profiles are captured before opening a case"));
            }
            McpCommand::Admit { path } => local_mcp::admit(self.engine, &path, self.cancel)?,
            McpCommand::Retire { admission, reason } => {
                local_mcp::retire(self.engine, &admission, reason)?;
            }
            McpCommand::Call {
                case_id,
                admission,
                tool,
                source,
                row,
            } => {
                let call = ProposedCall {
                    tool: Tool::McpCall,
                    args: std::collections::BTreeMap::from([
                        ("admission".into(), admission),
                        ("name".into(), tool),
                        ("source".into(), source),
                        ("row".into(), row.to_string()),
                    ]),
                };
                let text =
                    self.engine
                        .request_tool_as_analyst(&parse_id(&case_id)?, call, self.cancel)?;
                println!(
                    "{}",
                    crate::cli::terminal_safe_path(std::path::Path::new(&text))
                );
            }
        }
        Ok(false)
    }

    fn handle_serve(self, case_id: &str, protocol_version: u8) -> Result<bool> {
        use irmind_app::engine_rpc::{canonical_case_id, serve, serve_v2};
        let admitted = canonical_case_id(case_id)?;
        if protocol_version == 1 {
            serve(
                self.engine,
                admitted,
                self.selected_model,
                self.cancel,
                std::io::stdin(),
                std::io::stdout(),
            )?;
        } else {
            #[cfg(feature = "keystore-file")]
            let verify = self
                .workspace_io
                .file_backend
                .as_deref()
                .filter(|_| self.workspace_io.signer_id == "file")
                .map(|backend| {
                    move |phrase: &secrecy::SecretString, key: &[u8]| {
                        backend.verify_analyst_passphrase(phrase, key).is_ok()
                    }
                });
            #[cfg(feature = "keystore-file")]
            let verifier = verify
                .as_ref()
                .map(|verify| verify as &irmind_app::engine_rpc::PassphraseVerifier<'_>);
            #[cfg(not(feature = "keystore-file"))]
            let verifier = None;
            serve_v2(
                self.engine,
                admitted,
                self.selected_model,
                self.cancel,
                verifier,
                unbuffered_rpc_input()?,
                std::io::stdout(),
            )?;
        }
        Ok(false)
    }

    fn handle_case(self, command: Command) -> Result<bool> {
        let Self {
            engine,
            store,
            guard,
            selected_model,
            ..
        } = self;
        match command {
            Command::Case { command } => match command {
                CaseCommand::New(options) => create_case(engine, selected_model, options)?,
                CaseCommand::RotateWitnessKey => {
                    return Err(anyhow!(
                        "case head witness rotation requires a separate maintenance session"
                    ));
                }
                CaseCommand::List => {
                    for case in store.list_cases()? {
                        println!(
                            "{}\t{}\t{}",
                            case.id.as_str(),
                            if case.sealed { "sealed" } else { "open" },
                            irmind_app::ContentGuard::screen(guard.as_ref(), &case.title)?.text
                        );
                    }
                }
                CaseCommand::Show { case_id } => {
                    let case = store.get_case(&parse_id(&case_id)?)?;
                    println!(
                        "{}\nTitle: {}\nSeverity: {}\nScope: {}\nSealed: {}",
                        case.id.as_str(),
                        irmind_app::ContentGuard::screen(guard.as_ref(), &case.title)?.text,
                        case.severity.as_str(),
                        irmind_app::ContentGuard::screen(guard.as_ref(), &case.scope)?.text,
                        case.sealed
                    );
                }
                CaseCommand::Reindex {
                    case_id,
                    source_root,
                } => {
                    let large = super::LargeCaseUseCases {
                        engine,
                        store: store.as_ref(),
                        parser: &super::JsonParser,
                    };
                    let groups = large.reindex_local_case(
                        &parse_id(&case_id)?,
                        &source_root,
                        self.cancel,
                    )?;
                    println!(
                        "Verified originals and signed Parquet artifacts; published {groups} layout bundles"
                    );
                }
                CaseCommand::Scope { case_id, scope } => {
                    engine.change_scope(&parse_id(&case_id)?, &scope)?;
                    println!("case scope updated and signed");
                }
            },
            _ => return Err(anyhow!("invalid command dispatch")),
        }
        Ok(false)
    }

    fn handle_ask(self, command: Command) -> Result<bool> {
        let Self {
            engine,
            registry,
            llm_module,
            cancel,
            ..
        } = self;
        match command {
            Command::Ask { case_id, alert } => {
                let model = registry.llm(llm_module.ok_or_else(|| {
                    anyhow!("select an approved LLM explicitly with --llm-module")
                })?)?;
                println!(
                    "{}",
                    engine.investigate_with_cancel(&parse_id(&case_id)?, &alert, model, cancel)?
                );
            }
            _ => return Err(anyhow!("invalid command dispatch")),
        }
        Ok(false)
    }

    fn handle_approvals(self, command: Command) -> Result<bool> {
        let Self { engine, .. } = self;
        match command {
            Command::Approvals { case_id } => {
                for request in engine.pending_approvals(&parse_id(&case_id)?)? {
                    println!(
                        "{} {:?} {} {:?}",
                        request.id,
                        request.mode,
                        request.tool.as_str(),
                        request.args
                    );
                }
            }
            Command::Approve {
                case_id,
                request_id,
            } => {
                println!("{}", engine.approve(&parse_id(&case_id)?, &request_id)?);
            }
            Command::Deny {
                case_id,
                request_id,
                reason,
            } => {
                println!(
                    "{}",
                    engine.deny(&parse_id(&case_id)?, &request_id, &reason)?
                );
            }
            Command::EditApproval {
                case_id,
                request_id,
                args_json,
            } => {
                let args = parse_approval_args(&args_json)?;
                println!(
                    "{}",
                    engine.edit_approval(&parse_id(&case_id)?, &request_id, args)?
                );
            }
            _ => return Err(anyhow!("invalid command dispatch")),
        }
        Ok(false)
    }

    fn handle_findings(self, command: Command) -> Result<bool> {
        let Self { engine, guard, .. } = self;
        match command {
            Command::AddFinding {
                case_id,
                kind,
                value,
                evidence_hash,
            } => println!(
                "{}",
                engine.add_finding(
                    &parse_id(&case_id)?,
                    FindingKind::parse(&kind)?,
                    &value,
                    &evidence_hash
                )?
            ),
            Command::ConfirmFinding {
                case_id,
                finding_id,
            } => {
                engine.confirm_finding(&parse_id(&case_id)?, &finding_id)?;
                println!("finding confirmed");
            }
            Command::DismissFinding {
                case_id,
                finding_id,
                reason,
            } => {
                engine.dismiss_finding(&parse_id(&case_id)?, &finding_id, &reason)?;
                println!("finding dismissed");
            }
            Command::Findings { case_id } => {
                for finding in engine.findings(&parse_id(&case_id)?)? {
                    println!(
                        "{} {:?} {} {} [{}]",
                        finding.id,
                        finding.kind,
                        if finding.confirmed {
                            "confirmed"
                        } else if finding.dismissed {
                            "dismissed"
                        } else {
                            "proposed"
                        },
                        irmind_app::ContentGuard::screen(guard.as_ref(), &finding.value)?.text,
                        finding.evidence_hash
                    );
                }
            }
            _ => return Err(anyhow!("invalid command dispatch")),
        }
        Ok(false)
    }
}

// Rust's global Stdin has a BufReader. Secret-bearing bytes must be read
// directly into the bounded, zeroizing buffers of the RPC decoder.
fn unbuffered_rpc_input() -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    {
        use std::os::{fd::AsFd as _, unix::fs::FileTypeExt as _};
        let input = std::fs::File::from(std::io::stdin().as_fd().try_clone_to_owned()?);
        let output = std::fs::File::from(std::io::stdout().as_fd().try_clone_to_owned()?);
        if !input.metadata()?.file_type().is_fifo() || !output.metadata()?.file_type().is_fifo() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "RPC V2 needs private pipes",
            ));
        }
        Ok(input)
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle as _;
        std::io::stdin()
            .as_handle()
            .try_clone_to_owned()
            .map(std::fs::File::from)
    }
}
