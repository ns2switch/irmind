// SPDX-License-Identifier: MIT OR Apache-2.0
use core::panic::PanicInfo;

// The only imports pass bytes between linear Wasm memory and IRMind.
// They are supplied by the interpreter, not by the operating system.
#[link(wasm_import_module = "irmind")]
unsafe extern "C" {
    fn read_input(address: *mut u8, capacity: i32) -> i32;
    fn write_output(address: *const u8, length: i32);
}

#[panic_handler]
fn trapped(_: &PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

fn invocation(input: &[u8]) -> Option<&[u8]> {
    let mut depth = 0u32;
    let mut quoted = false;
    let mut escaped = false;
    for (index, &byte) in input.iter().enumerate() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else {
            match byte {
                b'{' | b'[' => depth += 1,
                b'}' | b']' => depth = depth.checked_sub(1)?,
                b'"' => {
                    if depth == 1
                        && let Some(field) = input[index..].strip_prefix(b"\"invocation\":\"")
                    {
                        let uuid = field.get(..36)?;
                        if field.get(36) == Some(&b'"')
                            && uuid.iter().enumerate().all(|(offset, &value)| {
                                if matches!(offset, 8 | 13 | 18 | 23) {
                                    value == b'-'
                                } else {
                                    value.is_ascii_digit() || matches!(value, b'a'..=b'f')
                                }
                            })
                        {
                            return Some(uuid);
                        }
                        return None;
                    }
                    quoted = true;
                }
                _ => {}
            }
        }
    }
    None
}

#[unsafe(no_mangle)]
pub extern "C" fn irmind_run() {
    let mut input = [0; 16 * 1024];
    // SAFETY: the passed buffer is initialized linear memory with this capacity.
    let len = unsafe { read_input(input.as_mut_ptr(), 16 * 1024) };
    let Some(uuid) = usize::try_from(len)
        .ok()
        .and_then(|len| input.get(..len))
        .and_then(invocation)
    else {
        return;
    };

    let mut output = [0u8; 256];
    let decision = [DECISION];
    let fields = [
        b"{\"decision\":".as_slice(),
        &decision,
        b",\"invocation\":\"",
        uuid,
        b"\",\"text\":\"",
        TEXT,
        b"\",\"version\":1}",
    ];
    let mut length = 0;
    for field in fields {
        let end = length + field.len();
        output[length..end].copy_from_slice(field);
        length = end;
    }
    // SAFETY: the entire published range is in the initialized output buffer.
    unsafe { write_output(output.as_ptr(), i32::try_from(length).unwrap_or(0)) };
}
