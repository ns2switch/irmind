#![no_main]

use irmind_app::hooks::{HookAdmission, HookRequest, HookResponse};
use irmind_security::MandatoryGuard;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

const ID: &str = "00000000-0000-4000-8000-000000000081";
const MAXIMUM: usize = 4096;

fuzz_target!(|input: &[u8]| {
    let Some((&selector, bytes)) = input.split_first() else {
        return;
    };
    if bytes.len() > MAXIMUM + 1 {
        return;
    }
    let mode = selector % 4;
    let action = "a".repeat(64);
    let request = match mode {
        0 | 1 => HookRequest::before(ID, "graph_summary", &action),
        2 => HookRequest::after(ID, "graph_summary", &action, true),
        _ => HookRequest::status(ID, 0, 0),
    };
    let admission = HookAdmission {
        version: 1,
        id: ID.into(),
        program: action.clone(),
        runtime: action.clone(),
        configuration: HookAdmission::configuration_digest(mode).unwrap(),
        policy: action.clone(),
        mode,
        tools: (mode != 3)
            .then(|| "graph_summary".into())
            .into_iter()
            .collect(),
        max_input_bytes: 4096,
        max_output_bytes: MAXIMUM as u32,
        timeout_ms: 1000,
    };
    static GUARD: OnceLock<MandatoryGuard> = OnceLock::new();
    let guard = GUARD.get_or_init(|| MandatoryGuard::new().unwrap());
    if let Ok(response) = HookResponse::guarded(bytes, &request, &admission, guard) {
        assert!(bytes.len() <= MAXIMUM);
        assert!(mode == 0 || response.decision() <= 1);
        assert!(mode != 3 || response.text().len() <= 256);
        assert!(response.canonical(MAXIMUM).unwrap().len() <= MAXIMUM);
    }
});
