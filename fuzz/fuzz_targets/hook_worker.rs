#![no_main]

use libfuzzer_sys::fuzz_target;
#[path = "../../crates/bin/src/local_hook_worker/validation.rs"]
mod validation;
use validation::{INPUT_BYTES, MODULE_BYTES, compile_module, hook_engine, read_frame};

fuzz_target!(|input: &[u8]| {
    if input.len() > MODULE_BYTES + 4 {
        return;
    }
    let mut frames = input;
    if let Ok(module) = read_frame(&mut frames, MODULE_BYTES) {
        let _ = compile_module(&hook_engine(), &module);
        let _ = read_frame(&mut frames, INPUT_BYTES);
    }
    if input.starts_with(b"\0asm") {
        let _ = compile_module(&hook_engine(), input);
    }
});
