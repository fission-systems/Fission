//! A restored Windows process that loads a DLL the snapshot does not hold.
//!
//! The host fixture (`testdata/src/winsnap_host.c`) reads one file and, for
//! a leading `P`, does what the closed-source filters do to reach the next
//! filter: `LoadLibraryA`, then `GetProcAddress` by name and by ordinal, then
//! calls what it got. Every expected number below is computed here from the
//! C source's arithmetic, not read back from the emulator.
//!
//! Before the loader existed `LoadLibraryA` answered a dummy handle and
//! `GetProcAddress` a trampoline, so the first call into the plugin stopped
//! the run with `unmodelled Win32 API: Filter`.

mod support;

use fission_fuzz::harness::{CrashKind, ExecStatus};
use fission_fuzz::winsnap::{SnapImage, WinSnapHarness, WinSnapOptions};
use support::*;

const PLUGIN: &str = "winsnap_plug.dll";

fn harness(plugin: Option<Vec<u8>>) -> WinSnapHarness {
    let image = SnapImage::parse(fsnp(&world())).expect("the test snapshot parses");
    let opts = WinSnapOptions {
        target_modules: vec!["winsnap_rt.dll".into()],
        files: plugin
            .map(|b| vec![(PLUGIN.to_string(), b)])
            .unwrap_or_default(),
        ..WinSnapOptions::default()
    };
    WinSnapHarness::build(&image, &fixture_path("winsnap_host.exe"), &opts)
        .expect("the harness builds from the fixture")
}

fn run(h: &mut WinSnapHarness, input: &[u8]) -> (ExecStatus, Option<i32>) {
    let s = h.exec(input).expect("exec");
    (s, h.last_return.map(|v| v as i32))
}

/// What the C source computes for `P` + `body`: `Filter` is
/// `Mix(ops[body[0] & 1](body)) + g_init` with `Mix(x) = 3x + 1`,
/// `g_init = 0x1000` set by `DllMain`, `ops` = {sum, xor}; `Second` is
/// `100 * len(body)`.
fn expected_p(body: &[u8]) -> i32 {
    let op = if body[0] & 1 == 0 {
        body.iter().map(|&b| i32::from(b)).sum::<i32>()
    } else {
        body.iter().fold(0, |a, &b| a ^ i32::from(b))
    };
    (op * 3 + 1) + 0x1000 + 100 * body.len() as i32
}

#[test]
fn the_host_alone_still_runs() {
    let mut h = harness(Some(fixture(PLUGIN)));
    // Control: no plugin is touched, so this must hold with or without the loader.
    assert_eq!(run(&mut h, b"Hx"), (ExecStatus::Ok, Some(i32::from(b'x'))));
}

#[test]
fn a_plugin_is_mapped_relocated_linked_and_called() {
    let mut h = harness(Some(fixture(PLUGIN)));
    // 'a' is odd -> xor; 'b' is even -> sum: both ops, so both entries of the
    // relocated pointer table are called.
    for body in [&b"ab"[..], b"bb", b"abc", b"zzzz"] {
        let mut input = vec![b'P'];
        input.extend_from_slice(body);
        let (status, ret) = run(&mut h, &input);
        assert_eq!(
            status,
            ExecStatus::Ok,
            "input {input:?}: {:?}",
            h.last_error
        );
        assert_eq!(ret, Some(expected_p(body)), "input {input:?}");
    }
}

#[test]
fn a_bug_inside_the_mapped_plugin_is_a_fault_in_the_plugin() {
    let mut h = harness(Some(fixture(PLUGIN)));
    let (status, _) = run(&mut h, b"PBOOM");
    let ExecStatus::Crash(sig) = status else {
        panic!(
            "expected the planted write to fault, got {status:?} ({:?})",
            h.last_error
        );
    };
    assert_eq!(sig.kind, CrashKind::MemoryFault);
    let plug = h
        .loaded_modules()
        .into_iter()
        .find(|m| m.name.eq_ignore_ascii_case(PLUGIN))
        .expect("the plugin is listed as loaded");
    assert_ne!(
        plug.base, 0x1000_0000,
        "the snapshot occupies the plugin's link base, so it must have moved"
    );
    let pc = sig.pc as u32;
    assert!(
        (plug.base..plug.base + plug.size).contains(&pc),
        "fault pc 0x{pc:x} is outside the plugin at 0x{:x}+0x{:x}",
        plug.base,
        plug.size
    );
    // A heap block ends at its page's end, so one byte past it is unmapped.
    assert!(
        h.fault_summary().unwrap().contains("write"),
        "{:?}",
        h.fault_summary()
    );
}

#[test]
fn each_execution_starts_without_the_last_one_s_modules() {
    let mut h = harness(Some(fixture(PLUGIN)));
    let first = run(&mut h, b"Pab");
    let bases: Vec<u32> = h.loaded_modules().iter().map(|m| m.base).collect();
    assert_eq!(bases.len(), 1, "one dynamic module after the first run");
    assert_eq!(run(&mut h, b"Hx").0, ExecStatus::Ok);
    assert!(
        h.loaded_modules().is_empty(),
        "a run that loads nothing lists nothing"
    );
    assert_eq!(run(&mut h, b"Pab"), first, "replay is deterministic");
    let again: Vec<u32> = h.loaded_modules().iter().map(|m| m.base).collect();
    assert_eq!(
        bases, again,
        "the same input maps the plugin at the same base"
    );
}

#[test]
fn a_dll_that_does_not_exist_fails_the_load_like_windows() {
    let mut h = harness(Some(fixture(PLUGIN)));
    // `missing.dll` is not a file the process can see: NULL, not a stop.
    assert_eq!(run(&mut h, b"Mxx"), (ExecStatus::Ok, Some(-21)));
    // The plugin's own file is absent: LoadLibraryA returns NULL, the host says -1.
    let mut none = harness(None);
    assert_eq!(run(&mut none, b"Pab"), (ExecStatus::Ok, Some(-1)));
}

#[test]
fn a_file_the_mapper_cannot_map_stops_the_run_instead_of_failing_the_load() {
    // A truncated plugin is a file the process *can* see. Answering "load
    // failed" would send the parser down its error path and report a result
    // the real machine would not give; an unknown is reported as an unknown.
    let mut bytes = fixture(PLUGIN);
    bytes.truncate(0x180);
    let mut h = harness(Some(bytes));
    let (status, _) = run(&mut h, b"Pab");
    let ExecStatus::EmulatorStop(msg) = status else {
        panic!("expected an explicit stop, got {status:?}");
    };
    assert!(msg.contains(PLUGIN), "the stop names the file: {msg}");
}
