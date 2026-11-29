//! Exercise the production launch boundary on synthetic descriptors.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use irmind_process_containment::CpythonRuntime;
    use rustix::process::Pid;
    use std::{env, fs::File};

    let args: Vec<_> = env::args().skip(1).collect();
    let [
        parent,
        entry,
        loader,
        interpreter,
        policy_bridge,
        ctypes,
        stdlib,
        program,
        libraries @ ..,
    ] = args.as_slice()
    else {
        return Err("expected synthetic launch descriptors".into());
    };
    let parent = Pid::from_raw(parent.parse()?).ok_or("invalid launcher")?;
    let open = |fd: &String| {
        let fd = fd.parse::<u32>().map_err(std::io::Error::other)?;
        File::open(format!("/proc/self/fd/{fd}"))
    };
    let libraries = libraries.iter().map(open).collect::<Result<Vec<_>, _>>()?;
    let runtime = CpythonRuntime {
        loader: &open(loader)?,
        interpreter: &open(interpreter)?,
        policy_bridge: &open(policy_bridge)?,
        ctypes: &open(ctypes)?,
        stdlib: &open(stdlib)?,
        libraries: &libraries,
        policy_entry: entry,
    };
    runtime.exec(&open(program)?, parent)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {}
