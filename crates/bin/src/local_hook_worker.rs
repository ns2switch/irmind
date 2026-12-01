mod launch;

pub(crate) use launch::runtime;

use anyhow::{Result, anyhow, bail};
use std::io::{self, Read, Write};
use wasmi::{
    Caller, Config, Engine, Extern, ExternType, Linker, Module, Store, StoreLimits,
    StoreLimitsBuilder,
};

const WORKER: &str = "--irmind-hook-worker-v1";
const READY: &[u8] = b"IRMIND-HOOK-CONTAINED-v1\n";
const MODULE_BYTES: usize = 1 << 20;
const INPUT_BYTES: usize = 16 << 10;
const OUTPUT_BYTES: usize = 4 << 10;
const MEMORY_BYTES: usize = 8 << 20;
const TABLE_ELEMENTS: usize = 256;
const FUEL: u64 = 2_000_000;
const HOST: &str = "irmind";

pub(super) fn run_if_requested() -> Result<bool> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(WORKER)) {
        return Ok(false);
    }
    let parent = args
        .next()
        .and_then(|value| value.to_str()?.parse().ok())
        .filter(|pid| *pid > 0)
        .ok_or_else(|| anyhow!("Invalid hook launcher"))?;
    let expected = args
        .next()
        .and_then(|value| value.into_string().ok())
        .filter(|hash| {
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        })
        .ok_or_else(|| anyhow!("Invalid hook module hash"))?;
    let validate = match args.next() {
        None => false,
        Some(value) if value == "--validate" && args.next().is_none() => true,
        _ => bail!("Invalid hook worker arguments"),
    };

    // Hash and interpret guest bytes only after all kernel restrictions are active.
    irmind_process_containment::enter_hook(parent)
        .map_err(|_| anyhow!("The Linux hook sandbox could not be enforced"))?;
    io::stderr().write_all(READY)?;
    io::stderr().flush()?;
    let mut input = io::stdin().lock();
    let module = read_frame(&mut input, MODULE_BYTES)?;
    if irmind_app::hex(&irmind_app::sha256(&module)) != expected {
        bail!("Hook module changed");
    }
    if validate {
        if input.read(&mut [0])? != 0 {
            bail!("Unexpected data after the hook module");
        }
        compile_module(&hook_engine(), &module).map_err(|_| anyhow!("Hook module rejected"))?;
        return Ok(true);
    }
    let request = read_frame(&mut input, INPUT_BYTES)?;
    if input.read(&mut [0])? != 0 {
        bail!("Unexpected data after the hook request");
    }
    let output =
        run_module(&module, &request).map_err(|_| anyhow!("Hook module rejected or trapped"))?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(&u32::try_from(output.len())?.to_be_bytes())?;
    stdout.write_all(&output)?;
    stdout.flush()?;
    Ok(true)
}

fn read_frame(reader: &mut impl Read, max: usize) -> io::Result<Vec<u8>> {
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

struct Guest<'a> {
    input: &'a [u8],
    output: Option<Vec<u8>>,
    limits: StoreLimits,
}

fn hook_engine() -> Engine {
    Engine::new(
        Config::default()
            .consume_fuel(true)
            .set_max_stack_height(256 * 1024)
            .set_max_recursion_depth(128)
            .wasm_multi_memory(false),
    )
}

fn compile_module(engine: &Engine, bytes: &[u8]) -> Result<Module, wasmi::Error> {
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

fn run_module(module: &[u8], input: &[u8]) -> Result<Vec<u8>, wasmi::Error> {
    let engine = hook_engine();
    let module = compile_module(&engine, module)?;

    let limits = StoreLimitsBuilder::new()
        .memory_size(MEMORY_BYTES)
        .table_elements(TABLE_ELEMENTS)
        .memories(1)
        .tables(1)
        .instances(1)
        .trap_on_grow_failure(true)
        .build();
    let mut store = Store::new(
        &engine,
        Guest {
            input,
            output: None,
            limits,
        },
    );
    store.limiter(|guest| &mut guest.limits);
    store.set_fuel(FUEL)?;

    let mut linker = Linker::new(&engine);
    linker.func_wrap(HOST, "read_input", read_input)?;
    linker.func_wrap(HOST, "write_output", write_output)?;
    let instance = linker.instantiate_and_start(&mut store, &module)?;
    instance
        .get_typed_func::<(), ()>(&store, "irmind_run")?
        .call(&mut store, ())?;
    store
        .into_data()
        .output
        .ok_or_else(|| wasmi::Error::new("missing hook response"))
}

fn read_input(
    mut caller: Caller<'_, Guest<'_>>,
    address: i32,
    capacity: i32,
) -> Result<i32, wasmi::Error> {
    let input = caller.data().input;
    let size = i32::try_from(input.len()).map_err(|_| wasmi::Error::new("input size"))?;
    if capacity < 0 {
        return Err(wasmi::Error::new("invalid input capacity"));
    }
    if capacity != 0 && capacity >= size {
        let address = usize::try_from(address).map_err(|_| wasmi::Error::new("input address"))?;
        memory(&caller)?
            .write(&mut caller, address, input)
            .map_err(|_| wasmi::Error::new("input out of bounds"))?;
    }
    Ok(size)
}

fn write_output(
    mut caller: Caller<'_, Guest<'_>>,
    address: i32,
    len: i32,
) -> Result<(), wasmi::Error> {
    let address = usize::try_from(address).map_err(|_| wasmi::Error::new("output address"))?;
    let len = usize::try_from(len).map_err(|_| wasmi::Error::new("output size"))?;
    if !(1..=OUTPUT_BYTES).contains(&len) || caller.data().output.is_some() {
        return Err(wasmi::Error::new("invalid or duplicate output"));
    }
    let mut result = vec![0; len];
    memory(&caller)?
        .read(&caller, address, &mut result)
        .map_err(|_| wasmi::Error::new("output out of bounds"))?;
    caller.data_mut().output = Some(result);
    Ok(())
}

fn memory(caller: &Caller<'_, Guest<'_>>) -> Result<wasmi::Memory, wasmi::Error> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| wasmi::Error::new("missing guest memory"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const HEADER: &[u8] = b"\0asm\x01\0\0\0";
    // Type 0 is the entry function. Type 1 is the output function.
    const TYPES: &[u8] = b"\x02\x60\0\0\x60\x02\x7f\x7f\0";
    const EXPORTS: &[u8] = b"\x02\x06memory\x02\x00\x0airmind_run\x00\x01";
    const OUTPUT_BODY: &[u8] = b"\x00\x41\x00\x41\x02\x10\x00\x0b";

    fn section(module: &mut Vec<u8>, id: u8, bytes: &[u8]) {
        assert!(bytes.len() < 128);
        module.extend([id, u8::try_from(bytes.len()).unwrap()]);
        module.extend(bytes);
    }

    fn program(import: &str, body: &[u8], memory: &[u8], table: Option<&[u8]>) -> Vec<u8> {
        let mut bytes = HEADER.to_vec();
        section(&mut bytes, 1, TYPES);
        let mut imports = vec![1, 6];
        imports.extend(b"irmind");
        imports.push(u8::try_from(import.len()).unwrap());
        imports.extend(import.as_bytes());
        imports.extend([0, 1]); // function import, type 1
        section(&mut bytes, 2, &imports);
        section(&mut bytes, 3, &[1, 0]); // local entry with signature 0
        if let Some(table) = table {
            section(&mut bytes, 4, table);
        }
        section(&mut bytes, 5, memory);
        section(&mut bytes, 7, EXPORTS);
        let mut functions = vec![1, u8::try_from(body.len()).unwrap()];
        functions.extend(body);
        section(&mut bytes, 10, &functions);
        section(&mut bytes, 11, b"\x01\x00\x41\x00\x0b\x02ok");
        bytes
    }

    #[test]
    fn host_admits_only_the_closed_imports_and_a_single_bounded_response() {
        let input = br#"{"version":1}"#;
        let memory = [1, 0, 1];
        assert_eq!(
            run_module(&program("write_output", OUTPUT_BODY, &memory, None), input).unwrap(),
            b"ok"
        );
        for name in ["open_file", "socket", "clock", "spawn", "ipc"] {
            let error = run_module(&program(name, OUTPUT_BODY, &memory, None), input).unwrap_err();
            assert!(error.to_string().contains("unsupported import"));
        }
        let duplicate = b"\x00\x41\x00\x41\x02\x10\x00\x41\x00\x41\x02\x10\x00\x0b";
        assert!(run_module(&program("write_output", duplicate, &memory, None), input).is_err());
    }

    #[test]
    fn host_rejects_excess_memory_and_table_lengths_and_exhausts_fuel() {
        let large_memory = [1, 0, 0x81, 1];
        let normal_memory = [1, 0, 1];
        let large_table = [1, 0x70, 0, 0x81, 2];
        let valid = "write_output";
        assert!(run_module(&program(valid, OUTPUT_BODY, &large_memory, None), b"1").is_err());
        assert!(
            run_module(
                &program(valid, OUTPUT_BODY, &normal_memory, Some(&large_table)),
                b"1"
            )
            .is_err()
        );
        let infinite = b"\x00\x03\x40\x0c\x00\x0b\x0b";
        let error = run_module(&program(valid, infinite, &normal_memory, None), b"1").unwrap_err();
        assert_eq!(error.as_trap_code(), Some(wasmi::TrapCode::OutOfFuel),);
    }

    #[test]
    fn length_is_checked_before_allocating_a_frame() {
        assert!(read_frame(&mut 50_000u32.to_be_bytes().as_slice(), INPUT_BYTES).is_err());
        assert!(read_frame(&mut b"\x00\x00\x00\x02x".as_slice(), INPUT_BYTES).is_err());
        assert_eq!(
            read_frame(&mut b"\x00\x00\x00\x02ok".as_slice(), INPUT_BYTES).unwrap(),
            b"ok"
        );
    }
}
