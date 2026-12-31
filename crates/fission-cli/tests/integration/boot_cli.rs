//! `boot`: what the command prints when the guest finishes and when the run
//! ends in an error. The guests are built in code.

use fission_util::tempdir::tempdir;
use serde_json::Value;
use std::process::{Command, Output};

/// Boot a Multiboot 1 kernel of the 32-bit code `code`.
fn boot(code: &[u8], options: &[&str]) -> Output {
    const MAGIC: u32 = 0x1BAD_B002;
    const FLAGS: u32 = 1 << 16;
    const LOAD: u32 = 0x10_0000;
    let checksum = 0u32.wrapping_sub(MAGIC).wrapping_sub(FLAGS);
    let mut image: Vec<u8> = [MAGIC, FLAGS, checksum, LOAD, LOAD, 0, 0, LOAD + 32]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    image.extend_from_slice(code);

    let dir = tempdir().expect("temporary directory");
    let path = dir.path().join("kernel.mb");
    std::fs::write(&path, image).expect("write the kernel");
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["boot", path.to_str().expect("UTF-8 path")])
        .args(options)
        .env_remove("FISSION_CONTRACT")
        .output()
        .expect("run fission_cli")
}

/// `mov dx, 0x3F8; mov al, 'K'; out dx, al`
const PRINT_K: &[u8] = &[0x66, 0xBA, 0xF8, 0x03, 0xB0, b'K', 0xEE];
/// `mov dx, 0x604; mov ax, 0x2000; out dx, ax`
const POWER_OFF: &[u8] = &[0x66, 0xBA, 0x04, 0x06, 0x66, 0xB8, 0x00, 0x20, 0x66, 0xEF];
/// `push ds`, which this machine does not run.
const REFUSED: &[u8] = &[0x1E];

#[test]
fn a_guest_that_powers_off_is_a_success() {
    let output = boot(&[PRINT_K, POWER_OFF].concat(), &["--json"]);
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON value");
    assert_eq!(report["serial_output"], "K");
    assert_eq!(report["powered_off"], true);
    assert_eq!(report["stopped_by"], Value::Null);
}

/// What the guest wrote used to be lost with the error, though it is often what
/// explains it.
#[test]
fn a_run_that_ends_in_an_error_still_prints_its_report() {
    let code = [PRINT_K, REFUSED].concat();
    let output = boot(&code, &["--json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON value");
    assert_eq!(report["serial_output"], "K");
    assert_eq!(report["instructions"], 3);
    let reason = report["stopped_by"].as_str().expect("a reason");
    assert!(reason.contains("at 0x100027"), "{reason}");
    assert!(
        reason.contains("a segment register on the stack"),
        "{reason}"
    );

    let output = boot(&code, &[]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let printed = String::from_utf8_lossy(&output.stdout);
    assert!(printed.contains("instructions=3 "), "{printed}");
    assert!(printed.ends_with('K'), "{printed}");
    let error = crate::diagnostic_words(&output.stderr);
    assert!(error.contains("a segment register on the stack"), "{error}");
}

#[test]
fn an_image_that_cannot_be_loaded_has_no_report() {
    let output = boot(POWER_OFF, &["--json", "--cpus", "2"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
}
