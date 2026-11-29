#[cfg(target_os = "linux")]
pub fn enter_linux() -> Result<(), Box<dyn std::error::Error>> {
    use rustix::{
        fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create},
        process::Pid,
    };
    use std::{env, fs::File, io::Write as _};

    let parent = Pid::from_raw(env::var("BENCH_PARENT_PID")?.parse()?).ok_or("invalid parent")?;
    let mut input = File::from(memfd_create(
        c"synthetic-hook",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    input.write_all(b"synthetic experiment")?;
    fcntl_add_seals(
        &input,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )?;
    irmind_process_containment::enter_mcp(&input, parent)?;
    Ok(())
}

// The development-only Python launcher calls this before invoking the fixture.
#[cfg(target_os = "linux")]
#[unsafe(no_mangle)]
pub extern "C" fn enter_benchmark_containment() -> i32 {
    match enter_linux() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}
