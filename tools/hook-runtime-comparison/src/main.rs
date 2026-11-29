use std::io::{self, Read as _, Write as _};
use wasmi::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

const HEADER: &[u8] = b"\0asm\x01\0\0\0";
const TYPE: &[u8] = b"\x01\x06\x01\x60\x01\x7f\x01\x7f";
const FUNCTION: &[u8] = b"\x03\x02\x01\x00\x07\x08\x01\x04hook\x00\x00";
const DECIDE: &[u8] = b"\x0a\x09\x01\x07\x00\x20\x00\x41\x07\x46\x0b";
const LOOP: &[u8] = b"\x0a\x0b\x01\x09\x00\x03\x40\x0c\x00\x0b\x41\x00\x0b";

fn engine() -> Engine {
    let mut config = Config::default();
    config.consume_fuel(true);
    Engine::new(&config)
}

fn store(engine: &Engine) -> Store<StoreLimits> {
    let mut store = Store::new(
        engine,
        StoreLimitsBuilder::new()
            .memory_size(64 * 1024)
            .table_elements(0)
            .memories(1)
            .tables(0)
            .instances(1)
            .build(),
    );
    store.limiter(|limits| limits);
    store.set_fuel(1_000).unwrap();
    store
}

fn check_wasm_boundary() {
    let engine = engine();
    for name in ["network", "unrelated_file", "child_process", "external_ipc"] {
        let mut import = vec![
            2,
            u8::try_from(name.len() + 8).unwrap(),
            1,
            3,
            b'o',
            b's',
            b'x',
        ];
        import.push(u8::try_from(name.len()).unwrap());
        import.extend_from_slice(name.as_bytes());
        import.extend_from_slice(&[0, 0]);
        let bytes = [HEADER, TYPE, &import].concat();
        let module = Module::new(&engine, &bytes).expect("valid module with one forbidden import");
        assert!(
            Linker::new(&engine)
                .instantiate_and_start(&mut store(&engine), &module)
                .is_err()
        );
    }
    let module = Module::new(&engine, &[HEADER, TYPE, FUNCTION, LOOP].concat()).unwrap();
    let mut store = store(&engine);
    let instance = Linker::new(&engine)
        .instantiate_and_start(&mut store, &module)
        .unwrap();
    let func = instance.get_typed_func::<i32, i32>(&store, "hook").unwrap();
    assert!(func.call(&mut store, 7).is_err());
    let memory = b"\x05\x03\x01\x00\x02";
    let module = Module::new(&engine, &[HEADER, memory].concat()).unwrap();
    assert!(
        Linker::new(&engine)
            .instantiate_and_start(&mut self::store(&engine), &module)
            .is_err()
    );
    println!("empty linker, fuel and memory limit verified");
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some("check") {
        check_wasm_boundary();
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    hook_runtime_comparison::enter_linux()?;
    let mut input = [0; 1];
    io::stdin().read_exact(&mut input)?;
    let engine = engine();
    let module = Module::new(&engine, &[HEADER, TYPE, FUNCTION, DECIDE].concat())?;
    let mut store = store(&engine);
    let instance = Linker::new(&engine).instantiate_and_start(&mut store, &module)?;
    let func = instance.get_typed_func::<i32, i32>(&store, "hook")?;
    let decision = u8::try_from(func.call(&mut store, i32::from(input[0]))?)?;
    io::stdout().write_all(&[decision])?;
    io::stdout().flush()?;
    // Give the Windows observer time to sample PeakWorkingSetSize.
    let _ = io::stdin().read(&mut input)?;
    Ok(())
}
