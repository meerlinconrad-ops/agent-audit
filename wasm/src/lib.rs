//! Minimal zero-dependency WebAssembly FFI shim around the `#![forbid(unsafe_code)]`
//! `agent-audit` crate for 100% client-side in-browser security auditing.

use std::path::Path;

use agent_audit::{format_json, format_sarif, scan_file_content};

const NAME_CAP: usize = 256;
const INPUT_CAP: usize = 65_536;
const OUTPUT_CAP: usize = 131_072;

static mut FILENAME: [u8; NAME_CAP] = [0u8; NAME_CAP];
static mut INPUT: [u8; INPUT_CAP] = [0u8; INPUT_CAP];
static mut OUTPUT: [u8; OUTPUT_CAP] = [0u8; OUTPUT_CAP];

#[no_mangle]
pub extern "C" fn filename_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(FILENAME).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn input_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(INPUT).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn output_ptr() -> *const u8 {
    core::ptr::addr_of!(OUTPUT).cast::<u8>()
}

#[no_mangle]
pub extern "C" fn max_filename_len() -> usize {
    NAME_CAP
}

#[no_mangle]
pub extern "C" fn max_input_len() -> usize {
    INPUT_CAP
}

#[no_mangle]
pub extern "C" fn max_output_len() -> usize {
    OUTPUT_CAP
}

/// Audits `INPUT[..input_len]` as filename `FILENAME[..name_len]`.
///
/// `format_mode`:
/// - `0` => JSON (`agent_audit::format_json`)
/// - `1` => SARIF 2.1.0 (`agent_audit::format_sarif`)
///
/// Returns byte length written to `OUTPUT`, or negative on UTF-8/capacity error.
#[no_mangle]
pub extern "C" fn audit_content_wasm(name_len: usize, input_len: usize, format_mode: u32) -> i32 {
    let safe_name_len = name_len.min(NAME_CAP);
    let safe_input_len = input_len.min(INPUT_CAP);

    // SAFETY: Single-threaded WASM linear memory; JS populates FILENAME and INPUT before calling.
    let name_bytes = unsafe {
        core::slice::from_raw_parts(core::ptr::addr_of!(FILENAME).cast::<u8>(), safe_name_len)
    };
    // SAFETY: Single-threaded WASM linear memory; JS populates INPUT before calling.
    let input_bytes = unsafe {
        core::slice::from_raw_parts(core::ptr::addr_of!(INPUT).cast::<u8>(), safe_input_len)
    };

    let name = String::from_utf8_lossy(name_bytes);
    let display = if name.is_empty() { "SKILL.md" } else { name.as_ref() };
    let content = String::from_utf8_lossy(input_bytes);

    let mut findings = Vec::new();
    scan_file_content(Path::new(display), display, &content, &mut findings);
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.line.cmp(&b.line)));

    let formatted = match format_mode {
        1 => format_sarif(&findings),
        _ => format_json(&findings),
    };

    let out_bytes = formatted.as_bytes();
    let copy_len = out_bytes.len().min(OUTPUT_CAP);
    // SAFETY: Single-threaded WASM linear memory; JS reads OUTPUT[..return_val] after return.
    unsafe {
        let dst = core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(OUTPUT).cast::<u8>(),
            copy_len,
        );
        dst.copy_from_slice(&out_bytes[..copy_len]);
    }
    copy_len as i32
}
