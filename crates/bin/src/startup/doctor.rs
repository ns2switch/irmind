use anyhow::{Context as _, Result, bail};
use irmind_app::CancellationToken;
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    time::{Duration, Instant},
};

const FILES: u32 = 128;
const BLOCK_BYTES: usize = 16 * 1024;
const STREAM_BLOCKS: u32 = 4096;

pub(super) fn storage(
    home: &Path,
    evidence_scratch: &Path,
    cancel: &CancellationToken,
) -> Result<()> {
    let started = Instant::now();
    let checkpoint = || {
        if cancel.is_cancelled() {
            return Err(io::Error::other("diagnostic cancelled"));
        }
        if started.elapsed() >= Duration::from_mins(2) {
            return Err(io::Error::other("diagnostic reached its two-minute budget"));
        }
        Ok(())
    };
    for (label, root) in [
        ("IRMind data", home),
        ("evidence scratch", evidence_scratch),
    ] {
        measure_volume(label, root, &checkpoint)
            .with_context(|| format!("{label} diagnostic incomplete"))?;
    }
    #[cfg(feature = "parser-json")]
    {
        let cpu = irmind_mod_parser_json::measure_cloudtrail_decoding(cancel, &checkpoint)
            .context("CloudTrail decoding diagnostic incomplete")?;
        println!(
            "CloudTrail gzip and CRC: {:.1} compressed MB/s, {:.1} decoded MB/s",
            throughput(cpu.compressed_bytes, cpu.gzip),
            throughput(cpu.decoded_bytes, cpu.gzip)
        );
        println!(
            "CloudTrail JSON decoding: {:.1} decoded MB/s",
            throughput(cpu.decoded_bytes, cpu.json)
        );
        let combined = throughput(cpu.decoded_bytes, cpu.gzip + cpu.json);
        println!("CloudTrail combined single-worker CPU rate: {combined:.1} decoded MB/s");
        if combined < 45.0 {
            println!(
                "CloudTrail advisory: this rate would fall short of 180 decoded MB/s even with ideal four-worker scaling."
            );
        }
    }
    #[cfg(not(feature = "parser-json"))]
    println!("CloudTrail decoding was unavailable in this build.");
    Ok(())
}

fn measure_volume(label: &str, root: &Path, checkpoint: &dyn Fn() -> io::Result<()>) -> Result<()> {
    checkpoint()?;
    let metadata = fs::symlink_metadata(root).context("open existing diagnostic directory")?;
    if !metadata.is_dir() || irmind_fs::is_source_link(&metadata) {
        bail!("diagnostic directory must be a regular directory");
    }
    let scratch = tempfile::Builder::new()
        .prefix("irmind-doctor-")
        .tempdir_in(root)?;
    irmind_fs::private_dir(scratch.path())?;
    let block = [0x5a; BLOCK_BYTES];
    let mut file_sync = Vec::new();
    #[cfg(not(windows))]
    let mut directory_sync = Vec::new();
    let started = Instant::now();
    for index in 0..FILES {
        checkpoint()?;
        let mut file = File::create_new(scratch.path().join(format!("small-{index}")))?;
        file.write_all(&block)?;
        let syncing = Instant::now();
        file.sync_all()?;
        file_sync.push(syncing.elapsed());
        #[cfg(not(windows))]
        {
            let syncing = Instant::now();
            irmind_fs::sync_directory(scratch.path())?;
            directory_sync.push(syncing.elapsed());
        }
    }
    let files_per_second = f64::from(FILES) / seconds(started.elapsed());
    let file_p95 = sync_stats(label, "file", &mut file_sync);
    #[cfg(not(windows))]
    sync_stats(label, "directory", &mut directory_sync);
    #[cfg(windows)]
    println!("{label} directory fsync unavailable on Windows.");
    println!("{label} small-file rate: {files_per_second:.1} files/s");
    if file_p95 > Duration::from_millis(20) || files_per_second < 100.0 {
        println!("{label} advisory: check metadata and sync costs.");
    }
    measure_sequential(label, scratch.path(), &block, checkpoint)?;
    scratch.close().context("remove private diagnostic files")?;
    Ok(())
}

fn measure_sequential(
    label: &str,
    directory: &Path,
    block: &[u8; BLOCK_BYTES],
    checkpoint: &dyn Fn() -> io::Result<()>,
) -> Result<()> {
    let path = directory.join("sequential");
    let started = Instant::now();
    let mut output = File::create_new(&path)?;
    for _ in 0..STREAM_BLOCKS {
        checkpoint()?;
        output.write_all(block)?;
    }
    output.sync_all()?;
    drop(output);
    let bytes = u64::from(STREAM_BLOCKS) * BLOCK_BYTES as u64;
    let write = throughput(bytes, started.elapsed());

    let started = Instant::now();
    let mut input = irmind_fs::open_regular_no_follow(directory, Path::new("sequential"))?;
    let mut buffer = [0; BLOCK_BYTES];
    for _ in 0..STREAM_BLOCKS {
        checkpoint()?;
        input.read_exact(&mut buffer)?;
    }
    let read = throughput(bytes, started.elapsed());
    checkpoint()?;
    println!("{label} sequential: {write:.1} MB/s synced write, {read:.1} MB/s buffered reread");
    if write < 50.0 || read < 50.0 {
        println!("{label} advisory: check sequential volume throughput.");
    }
    Ok(())
}

fn sync_stats(label: &str, kind: &str, values: &mut [Duration]) -> Duration {
    values.sort_unstable();
    let p50 = values[(values.len() - 1) / 2];
    let p95 = values[(values.len() * 95).div_ceil(100) - 1];
    println!(
        "{label} {kind} fsync: median {:.3} ms, p95 {:.3} ms",
        p50.as_secs_f64() * 1000.0,
        p95.as_secs_f64() * 1000.0
    );
    p95
}

fn seconds(elapsed: Duration) -> f64 {
    elapsed.max(Duration::from_nanos(1)).as_secs_f64()
}

fn throughput(bytes: u64, elapsed: Duration) -> f64 {
    // Both samples are bounded well below f64's exact-integer range.
    let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
    f64::from(bytes) / 1_000_000.0 / seconds(elapsed)
}
