// SPDX-License-Identifier: MIT OR Apache-2.0

const INPUT_CAPACITY: i64 = 16 * 1024;
const RESPONSE_ADDRESS: i64 = 32 * 1024;
const INVOCATION_KEY: &[u8; 14] = b"\"invocation\":\"";
const UUID_BYTES: u32 = 36;

fn main() -> std::io::Result<()> {
    let path = std::env::args_os().nth(1).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected an output .wasm path",
        )
    })?;
    std::fs::write(path, module(DECISION, TEXT))
}

fn module(decision: u8, text: &str) -> Vec<u8> {
    assert!(matches!(decision, 0..=2) && text.len() <= 256);
    assert!(text.bytes().all(|byte| matches!(byte, b' '..=b'~')));
    let prefix = format!("{{\"decision\":{decision},\"invocation\":\"");
    let mut response = prefix.as_bytes().to_vec();
    response.extend([b'0'; UUID_BYTES as usize]);
    response.extend(b"\",\"text\":\"");
    for byte in text.bytes() {
        if matches!(byte, b'"' | b'\\') {
            response.push(b'\\');
        }
        response.push(byte);
    }
    response.extend(b"\",\"version\":1}");

    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    // Types for read_input, write_output and irmind_run, in that order.
    section(
        &mut wasm,
        1,
        b"\x03\x60\x02\x7f\x7f\x01\x7f\x60\x02\x7f\x7f\0\x60\0\0",
    );
    section(
        &mut wasm,
        2,
        b"\x02\x06irmind\x0aread_input\0\0\x06irmind\x0cwrite_output\0\x01",
    );
    section(&mut wasm, 3, b"\x01\x02");
    section(&mut wasm, 5, b"\x01\x01\x01\x01"); // Exactly one 64 KiB memory page.
    section(&mut wasm, 7, b"\x02\x06memory\x02\0\x0airmind_run\0\x02");

    let body = run_body(prefix.len() as i64, response.len() as i64);
    let mut code = vec![1]; // One function body.
    unsigned(&mut code, body.len() as u32);
    code.extend(body);
    section(&mut wasm, 10, &code);

    let mut data = vec![1, 0]; // One active data segment in memory 0.
    constant(&mut data, 0x41, RESPONSE_ADDRESS);
    data.push(0x0b); // End the data offset expression.
    unsigned(&mut data, response.len() as u32);
    data.extend(response);
    section(&mut wasm, 11, &data);
    wasm
}

fn run_body(uuid_offset: i64, response_size: i64) -> Vec<u8> {
    // Two i32 locals hold the last candidate offset and the search cursor.
    let mut code = vec![1, 2, 0x7f];
    let closing_quote = INVOCATION_KEY.len() as u32 + UUID_BYTES;
    let required = i64::from(closing_quote + 1);
    constant(&mut code, 0x41, 0);
    constant(&mut code, 0x41, INPUT_CAPACITY);
    code.extend([0x10, 0, 0x22, 0]); // read_input, local.tee 0
    constant(&mut code, 0x41, required);
    code.extend([0x48, 0x04, 0x40, 0x0f, 0x0b]); // Return if length < required.
    code.extend([0x20, 0]); // local.get 0
    constant(&mut code, 0x41, INPUT_CAPACITY);
    code.extend([0x4a, 0x04, 0x40, 0x0f, 0x0b]); // Return if length > capacity.
    code.extend([0x20, 0]);
    constant(&mut code, 0x41, required);
    code.extend([0x6b, 0x21, 0, 0x03, 0x40]); // Set the last offset and start the loop.

    // Match the key using two overlapping, alignment-independent i64 loads.
    for offset in [0, INVOCATION_KEY.len() - 8] {
        code.extend([0x20, 1, 0x29, 0]); // local.get 1, i64.load with alignment 0
        unsigned(&mut code, offset as u32);
        let chunk = INVOCATION_KEY[offset..][..8].try_into().unwrap();
        constant(&mut code, 0x42, i64::from_le_bytes(chunk));
        code.push(0x51); // i64.eq
    }
    code.extend([0x71, 0x20, 1, 0x2d, 0]); // i32.and, local.get 1, i32.load8_u
    unsigned(&mut code, closing_quote);
    constant(&mut code, 0x41, i64::from(b'"'));
    code.extend([0x46, 0x71, 0x04, 0x40]); // i32.eq, i32.and, if

    // The host provides a canonical request. Copy its 36 UUID bytes into the response.
    for offset in (0..UUID_BYTES).step_by(4) {
        constant(
            &mut code,
            0x41,
            RESPONSE_ADDRESS + uuid_offset + i64::from(offset),
        );
        code.extend([0x20, 1, 0x28, 0]); // local.get 1, i32.load with alignment 0
        unsigned(&mut code, INVOCATION_KEY.len() as u32 + offset);
        code.extend([0x36, 0, 0]); // i32.store with alignment 0 and offset 0
    }
    constant(&mut code, 0x41, RESPONSE_ADDRESS);
    constant(&mut code, 0x41, response_size);
    code.extend([0x10, 1, 0x0f, 0x0b]); // write_output, return, end if
    code.extend([0x20, 1, 0x41, 1, 0x6a, 0x22, 1]); // Increment the cursor.
    code.extend([0x20, 0, 0x4d, 0x0d, 0, 0x0b, 0x0b]); // Continue while cursor <= last.
    code
}

fn section(wasm: &mut Vec<u8>, id: u8, bytes: &[u8]) {
    wasm.push(id);
    unsigned(wasm, bytes.len().try_into().unwrap());
    wasm.extend_from_slice(bytes);
}

fn unsigned(bytes: &mut Vec<u8>, mut number: u32) {
    loop {
        let low = (number & 0x7f) as u8;
        number >>= 7;
        if number == 0 {
            bytes.push(low);
            return;
        }
        bytes.push(low | 0x80);
    }
}

fn constant(bytes: &mut Vec<u8>, opcode: u8, mut number: i64) {
    bytes.push(opcode);
    loop {
        let low = (number & 0x7f) as u8;
        number >>= 7;
        if (number == 0 && low & 0x40 == 0) || (number == -1 && low & 0x40 != 0) {
            bytes.push(low);
            return;
        }
        bytes.push(low | 0x80);
    }
}
