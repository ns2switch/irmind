use super::CaseRuntime;
use crate::case::Confirmation;
use irmind_app::{
    AppError, hex,
    hooks::{AFTER_HOOK_RECEIPT_WARNING, HookAdmission, HookRetirement},
};
use std::io::Read as _;
use std::path::Path;

impl CaseRuntime<'_, '_, '_> {
    pub(super) fn hooks_command(&mut self, prompt: &str) -> bool {
        if prompt == "/hooks" || prompt == "/hooks list" {
            let engine = self.engine;
            let id = self.id;
            self.start_task("List signed hooks", move |_| {
                let mut lines = Vec::new();
                if engine.hook_receipt_warning(id).is_some() {
                    lines.push(AFTER_HOOK_RECEIPT_WARNING.to_owned());
                }
                let active = match engine.active_hooks() {
                    Ok(active) => active,
                    Err(error) if lines.is_empty() => return Err(error),
                    Err(_) => {
                        lines.push("Signed hooks could not be listed.".to_owned());
                        return Ok(lines.join("\n"));
                    }
                };
                if active.is_empty() {
                    lines.push(format!(
                        "No active local hooks. Use /hooks admit <manifest> or /hooks retire <admission SHA-256>. Policy SHA-256: {}.",
                        engine.hook_policy_digest(),
                    ));
                }
                lines.extend(active.into_iter().map(|(hash, admission)| format!("{} · mode {} · {}",
                    hex(&hash), admission.mode, admission.tools.join(", "))));
                Ok(lines.join("\n"))
            });
            return true;
        }

        if prompt == "/hooks profile" {
            let engine = self.engine;
            self.start_task("Show local hook profile", move |_| {
                engine.check_hook_admission_available()?;
                let profile = engine
                    .hook_runtime_digest()
                    .ok_or(irmind_app::hooks::HookError::Unavailable)?;
                let configurations = [0, 1, 2, 3]
                    .into_iter()
                    .map(|mode| {
                        Ok(format!(
                            "Mode {mode} configuration SHA-256 {}",
                            HookAdmission::configuration_digest(mode)?
                        ))
                    })
                    .collect::<Result<Vec<_>, AppError>>()?;
                Ok(format!(
                    "Runtime SHA-256 {profile}\nPolicy SHA-256 {}\n{}",
                    engine.hook_policy_digest(),
                    configurations.join("\n")
                ))
            });
            return true;
        }
        if let Some(path) = prompt.strip_prefix("/hooks admit ") {
            self.hook_admission(prompt, path.trim());
            return true;
        }
        if let Some(hash) = prompt.strip_prefix("/hooks retire ") {
            self.hook_retirement(prompt, hash.trim());
            return true;
        }
        false
    }

    fn hook_admission(&mut self, prompt: &str, path: &str) {
        let engine = self.engine;
        if let Err(error) = engine.check_hook_admission_available() {
            self.state.messages.push(error.to_string());
            return;
        }
        if let Some(Confirmation::HookAdmission {
            command, admission, ..
        }) = self.state.confirmed_action.take()
            && command == prompt
        {
            self.start_task("Sign exact hook admission", move |cancel| {
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                let operation = engine.admit_hook(&admission)?;
                Ok(format!("Hook admitted · SHA-256 {}", hex(&operation.hash)))
            });
            return;
        }

        let command = prompt.to_owned();
        let path = std::path::PathBuf::from(path);
        let sender = self.confirmation_tx.clone();
        self.start_task("Review exact hook manifest", move |cancel| {
            let admission = read_manifest(&path)?;
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            if admission.policy != engine.hook_policy_digest() {
                return Err(AppError::Policy("Hook manifest names a different policy".into()));
            }
            let detail = format!(
                "Admit local hook {}?\nModule {}\nRuntime {}\nConfiguration {}\nPolicy {}\nMode {} · tools {}\nI/O {} / {} bytes · {} ms\n1. Cancel  2. Sign exact admission",
                admission.id, admission.program, admission.runtime, admission.configuration,
                admission.policy, admission.mode, admission.tools.join(", "),
                admission.max_input_bytes, admission.max_output_bytes, admission.timeout_ms,
            );
            sender.send(Confirmation::HookAdmission {
                command, admission: Box::new(admission), detail,
            }).map_err(|_| AppError::Cancelled)?;
            Ok("Review the exact hook before signing".into())
        });
    }

    fn hook_retirement(&mut self, prompt: &str, hash: &str) {
        let engine = self.engine;
        if let Some(Confirmation::HookRetirement { command, hash, .. }) =
            self.state.confirmed_action.take()
            && command == prompt
        {
            self.start_task("Retire signed hook", move |cancel| {
                if cancel.is_cancelled() {
                    return Err(AppError::Cancelled);
                }
                engine.retire_hook(hash, "retired in the TUI".into())?;
                Ok(format!("Hook retired · SHA-256 {}", hex(&hash)))
            });
            return;
        }
        let Ok(decoded) = HookRetirement::parse_admission_hash(hash) else {
            self.state
                .messages
                .push("Enter the exact hook admission SHA-256.".into());
            return;
        };
        let confirmation = Confirmation::HookRetirement {
            command: prompt.into(),
            hash: decoded,
            detail: format!(
                "Retire the signed hook admission {hash}?\n1. Cancel  2. Sign retirement"
            ),
        };
        self.state.confirmation = Some(confirmation);
        self.state.confirmation_option = 0;
    }
}

fn read_manifest(path: &Path) -> Result<HookAdmission, AppError> {
    const LIMIT: u64 = 16 << 10;
    let file = std::fs::File::open(path)
        .map_err(|_| AppError::Storage("Hook manifest could not be opened".into()))?;
    if !file
        .metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.len() <= LIMIT)
    {
        return Err(AppError::Policy(
            "Hook manifest must be a regular file of at most 16 KiB".into(),
        ));
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| AppError::Storage("Hook manifest could not be read".into()))?;
    if bytes.len() as u64 > LIMIT {
        return Err(AppError::Policy("Hook manifest exceeds 16 KiB".into()));
    }
    let admission: HookAdmission = serde_json::from_slice(&bytes)
        .map_err(|_| AppError::Policy("Invalid hook manifest".into()))?;
    admission.payload()?;
    Ok(admission)
}
