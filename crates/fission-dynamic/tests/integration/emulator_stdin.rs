//! Standard input and arguments given to an emulated launch.
//!
//! `x64_binary_stdin_sys.elf` (source: `fission-emulator/fixtures/src/
//! build_binary_stdin_sys.py`) does `read(0, buf, 4)` at 0x400094, then
//! writes the buffer to stdout. Stopped at 0x400096, `rax` is `read`'s
//! return value.
#![cfg(feature = "interactive_runtime")]

use fission_dynamic::debug::emulator_backend::EmulatorBackend;
use fission_dynamic::debug::traits::ExecutionBackend;
use fission_dynamic::debug::types::DebugEvent;

const AFTER_READ: u64 = 0x400096;

fn fixture() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_binary_stdin_sys.elf"
    )
    .to_string()
}

/// What `read(0, buf, 4)` returned, with `stdin` handed to the launch.
fn bytes_read(stdin: Option<Option<&[u8]>>) -> u64 {
    let mut backend = EmulatorBackend::new();
    if let Some(stdin) = stdin {
        backend.set_stdin(stdin.map(<[u8]>::to_vec));
    }
    backend.launch(&fixture(), &[]).expect("launch");
    backend.set_sw_breakpoint(AFTER_READ).expect("breakpoint");
    backend.continue_execution().expect("continue");
    let regs = backend.fetch_registers(1).expect("registers");
    assert_eq!(regs.pc, AFTER_READ);
    regs.get("RAX").expect("rax")
}

#[test]
fn stdin_bytes_reach_read() {
    let mut backend = EmulatorBackend::new();
    backend.set_stdin(Some(b"wxyz".to_vec()));
    backend.launch(&fixture(), &[]).expect("launch");
    backend.continue_execution().expect("continue");
    let mut output = String::new();
    while let Some(event) = backend.poll_event(0).expect("poll") {
        if let DebugEvent::OutputString { message } = event {
            output.push_str(&message);
        }
    }
    assert_eq!(output, "wxyz");
    assert_eq!(bytes_read(Some(Some(b"wxyz"))), 4);
}

#[test]
fn empty_stdin_reads_eof() {
    assert_eq!(bytes_read(Some(Some(b""))), 0);
}

#[test]
fn no_stdin_keeps_default() {
    // Never set, and set to `None`, are the launch this crate has always made.
    let never = bytes_read(None);
    assert_eq!(bytes_read(Some(None)), never);
    assert_eq!(never, 0, "the default is end-of-file, not host input");
}
