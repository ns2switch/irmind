use std::io::{self, Read};
use wasmi::{Config, Engine, ExternType, Module};

pub(super) const HOST: &str = "irmind";
pub(super) const MODULE_BYTES: usize = 1 << 20;
pub(super) const INPUT_BYTES: usize = 16 << 10;
pub(super) const MEMORY_BYTES: usize = 8 << 20;

pub(super) fn read_frame(reader: &mut impl Read, max: usize) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let len = usize::try_from(u32::from_be_bytes(header)).map_err(io::Error::other)?;
    if !(1..=max).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub(super) fn hook_engine() -> Engine {
    Engine::new(
        Config::default()
            .consume_fuel(true)
            .set_max_stack_height(256 * 1024)
            .set_max_recursion_depth(128)
            .wasm_multi_memory(false),
    )
}

pub(super) fn compile_module(engine: &Engine, bytes: &[u8]) -> Result<Module, wasmi::Error> {
    let module = Module::new(engine, bytes)?;
    for import in module.imports() {
        let ExternType::Func(signature) = import.ty() else {
            return Err(wasmi::Error::new("unsupported import"));
        };
        let expected: &[wasmi::ValType] = match (import.module(), import.name()) {
            (HOST, "read_input") => &[wasmi::ValType::I32],
            (HOST, "write_output") => &[],
            _ => return Err(wasmi::Error::new("unsupported import")),
        };
        if signature.params() != [wasmi::ValType::I32; 2] || signature.results() != expected {
            return Err(wasmi::Error::new("unsupported import signature"));
        }
    }
    if !matches!(
        module.get_export("memory"),
        Some(ExternType::Memory(memory)) if memory.minimum() <= MEMORY_BYTES as u64 / 65_536
    ) || !matches!(
        module.get_export("irmind_run"),
        Some(ExternType::Func(entry)) if entry.params().is_empty() && entry.results().is_empty()
    ) {
        return Err(wasmi::Error::new("unsupported hook exports"));
    }
    Ok(module)
}
