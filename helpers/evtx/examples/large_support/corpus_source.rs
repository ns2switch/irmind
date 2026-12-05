//! Deterministic EVTX corpus for native helper and main binary tests.
use std::{
    fs::File,
    io::{BufWriter, Write as _},
    path::Path,
};

const FIXTURE: &[u8] = include_bytes!("Security.evtx");
pub(crate) const RECORDS_PER_CHUNK: u64 = 64;

fn chunk_header(chunk: &mut [u8], first: u64, last: u64, end: usize, checksum: fn(&[u8]) -> u32) {
    for (offset, value) in [(8, first), (16, last), (24, first), (32, last)] {
        chunk[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    let crc = checksum(&chunk[512..end]);
    chunk[52..56].copy_from_slice(&crc.to_le_bytes());
    let crc = checksum(&[&chunk[..120], &chunk[128..512]].concat());
    chunk[124..128].copy_from_slice(&crc.to_le_bytes());
}

fn user_offsets(chunk: &[u8]) -> Vec<usize> {
    let user = "synthetic-user"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    chunk
        .windows(user.len())
        .enumerate()
        .filter_map(|(offset, value)| (value == user).then_some(offset))
        .collect()
}

fn users(chunk: &mut [u8], offsets: &[usize], index: u64) {
    let name = format!("synthetic-{:04}", index % 1024)
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    for offset in offsets {
        chunk[*offset..*offset + name.len()].copy_from_slice(&name);
    }
}

fn record_layout(
    chunk: &[u8],
    end: usize,
) -> Result<Vec<(usize, usize)>, Box<dyn std::error::Error>> {
    let (mut cursor, mut ordinal) = (512, 1);
    let mut layout = Vec::new();
    while cursor < end {
        let size = usize::try_from(u32::from_le_bytes(
            chunk[cursor + 4..cursor + 8].try_into()?,
        ))?;
        let id = format!("{ordinal:020}")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let position = chunk[cursor + 24..cursor + size - 4]
            .windows(id.len())
            .position(|value| value == id)
            .ok_or("missing synthetic XML record id")?;
        layout.push((cursor, cursor + 24 + position));
        cursor += size;
        ordinal += 1;
    }
    Ok(layout)
}

pub(crate) fn source(
    path: &Path,
    chunks: u16,
    first: u64,
    dense: bool,
    checksum: fn(&[u8]) -> u32,
) -> Result<u64, Box<dyn std::error::Error>> {
    let fixture: &[u8] = if dense {
        include_bytes!("SecurityDense.evtx")
    } else {
        FIXTURE
    };
    let records_per_chunk = if dense { 128 } else { RECORDS_PER_CHUNK };
    let mut header = fixture[..4096].to_vec();
    header[16..24].copy_from_slice(&(u64::from(chunks) - 1).to_le_bytes());
    header[24..32].copy_from_slice(&(first + u64::from(chunks) * records_per_chunk).to_le_bytes());
    header[42..44].copy_from_slice(&chunks.to_le_bytes());
    let crc = checksum(&header[..120]);
    header[124..128].copy_from_slice(&crc.to_le_bytes());
    let mut output = BufWriter::new(File::create(path)?);
    output.write_all(&header)?;
    let mut chunk = fixture[4096..].to_vec();
    let offsets = user_offsets(&chunk);
    let end = usize::try_from(u32::from_le_bytes(chunk[48..52].try_into()?))?;
    let layout = record_layout(&chunk, end)?;
    let base = u64::from_le_bytes(chunk[528..536].try_into()?);
    let mut ordinal = first;
    let time_step = if dense { 1 } else { 1_000_000 };
    for _ in 0..chunks {
        let start = ordinal;
        users(&mut chunk, &offsets, ordinal / records_per_chunk);
        for &(cursor, xml_id) in &layout {
            chunk[cursor + 8..cursor + 16].copy_from_slice(&ordinal.to_le_bytes());
            chunk[cursor + 16..cursor + 24]
                .copy_from_slice(&(base + ordinal * time_step).to_le_bytes());
            let id = format!("{ordinal:020}")
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>();
            chunk[xml_id..xml_id + id.len()].copy_from_slice(&id);
            ordinal += 1;
        }
        chunk_header(&mut chunk, start, ordinal - 1, end, checksum);
        output.write_all(&chunk)?;
    }
    output.flush()?;
    Ok(4096 + u64::from(chunks) * 65_536)
}
