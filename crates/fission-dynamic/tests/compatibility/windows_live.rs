//! Live Windows debugger tests against processes built here.
//!
//! Every target is one small Rust program, compiled by these tests for
//! x86-64 (`x86_64-pc-windows-msvc`) and for x86 (`i686-pc-windows-msvc`), so
//! each operation is checked on a native 64-bit process and on a 32-bit
//! process under WOW64, driven by the same 64-bit debugger. Both targets
//! must be installed: a missing one fails the test rather than skipping it,
//! because a skipped half of the matrix reads as a pass.
//!
//! The target exports `marker`, `other` and `CELL` from its image, so a test
//! finds them through the debugger's own export reader at the run's load
//! address (ASLR moves the image every run). `marker(x)` returns `CELL + x`;
//! `main` calls it with 1 and then 2 and exits with the sum, so the exit code
//! says what the program saw: 85 untouched, other values for each change a
//! test makes through the debugger.

#![cfg(all(windows, feature = "windows_native_debugger"))]

use fission_dynamic::debug::platform::windows::WindowsDebugger;
use fission_dynamic::debug::traits::ExecutionBackend;
use fission_dynamic::debug::types::{DebugEvent, DebugStatus};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const TARGET_SOURCE: &str = r#"
use std::ptr::read_volatile;

#[no_mangle]
pub static mut CELL: u32 = 41;

#[no_mangle]
#[inline(never)]
pub extern "C" fn marker(x: u32) -> u32 {
    unsafe { read_volatile(&raw const CELL) }.wrapping_add(x)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn other(x: u32) -> u32 {
    1000 + x
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("wait") {
        // Runs until a debugger changes CELL, then exits with it.
        while unsafe { read_volatile(&raw const CELL) } == 41 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::process::exit(unsafe { read_volatile(&raw const CELL) } as i32);
    }
    let f: extern "C" fn(u32) -> u32 = std::hint::black_box(marker);
    let a = f(1);
    let b = f(2);
    std::process::exit(a.wrapping_add(b) as i32);
}
"#;

/// The exit code of the target nobody touched: (41 + 1) + (41 + 2).
const UNTOUCHED_EXIT: u32 = 85;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Arch {
    X64,
    X86,
}

impl Arch {
    fn triple(self) -> &'static str {
        match self {
            Arch::X64 => "x86_64-pc-windows-msvc",
            Arch::X86 => "i686-pc-windows-msvc",
        }
    }
}

/// Compile the target for `arch` into a directory of its own.
fn build_target(arch: Arch, test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fission-windows-live-{}-{test}-{arch:?}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("target.rs");
    std::fs::write(&source, TARGET_SOURCE).unwrap();
    let binary = dir.join("target.exe");
    let output = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--target", arch.triple()])
        .args(["-C", "link-arg=/EXPORT:marker"])
        .args(["-C", "link-arg=/EXPORT:other"])
        .args(["-C", "link-arg=/EXPORT:CELL,DATA"])
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .output()
        .expect("rustc is needed for the live tests");
    assert!(
        output.status.success(),
        "the {} target must compile (`rustup target add {}`): {}",
        arch.triple(),
        arch.triple(),
        String::from_utf8_lossy(&output.stderr)
    );
    binary
}

fn new_debugger() -> Box<dyn ExecutionBackend> {
    Box::new(WindowsDebugger::new())
}

fn next_event(debugger: &mut dyn ExecutionBackend) -> DebugEvent {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Some(event) = debugger.poll_event(200).expect("poll_event") {
            return event;
        }
    }
    panic!("no debug event within 30 seconds");
}

/// What the callback did with the stopped target.
enum Next {
    /// Nothing that resumed it: the driver continues it.
    Continue,
    /// It resumed the target itself (a single step).
    Resumed,
}

/// Run the target to its exit, giving every event to `on_event` while the
/// target is stopped on it. Returns every event and the exit code.
fn run_to_exit(
    debugger: &mut dyn ExecutionBackend,
    mut on_event: impl FnMut(&mut dyn ExecutionBackend, &DebugEvent) -> Next,
) -> (Vec<DebugEvent>, u32) {
    let mut events = Vec::new();
    for _ in 0..10_000 {
        let event = next_event(debugger);
        events.push(event.clone());
        if let DebugEvent::ProcessExited { exit_code } = event {
            return (events, exit_code);
        }
        match on_event(debugger, &event) {
            Next::Continue => debugger.continue_execution().expect("continue"),
            Next::Resumed => {}
        }
    }
    panic!("the target did not exit within 10,000 events: {events:?}");
}

/// The target's image base, at its creation event: the one module listed.
fn image_base(debugger: &dyn ExecutionBackend) -> u64 {
    let modules = debugger.get_state().modules;
    match modules.keys().collect::<Vec<_>>()[..] {
        [base] => *base,
        _ => panic!("expected the process image alone at creation: {modules:?}"),
    }
}

/// The run-time address of the export `name` of the image at `base`.
fn export(debugger: &dyn ExecutionBackend, base: u64, name: &str) -> u64 {
    let exports = debugger
        .get_module_exports(base)
        .expect("the target's export table");
    exports
        .iter()
        .find(|export| export.name == name)
        .map(|export| export.address)
        .unwrap_or_else(|| panic!("the target exports {name}: {exports:?}"))
}

fn u32_at(debugger: &dyn ExecutionBackend, address: u64) -> u32 {
    let bytes = debugger.read_memory(address, 4).expect("read 4 bytes");
    u32::from_le_bytes(bytes.try_into().unwrap())
}

/// The first argument of `marker`, at its first instruction: RCX on x86-64,
/// the stack word above the return address on x86 (cdecl).
fn first_argument(debugger: &mut dyn ExecutionBackend, arch: Arch, thread: u32) -> u64 {
    let registers = debugger.fetch_registers(thread).expect("registers");
    match arch {
        Arch::X64 => registers.get("RCX").expect("RCX"),
        Arch::X86 => {
            let esp = registers.get("ESP").expect("ESP");
            u64::from(u32_at(debugger, esp + 4))
        }
    }
}

fn launch(debugger: &mut dyn ExecutionBackend, target: &Path) -> u32 {
    debugger
        .launch(target.to_str().unwrap(), &[])
        .expect("launch")
}

fn breakpoint_hits(events: &[DebugEvent]) -> Vec<u64> {
    events
        .iter()
        .filter_map(|event| match event {
            DebugEvent::BreakpointHit { address, .. } => Some(*address),
            _ => None,
        })
        .collect()
}

fn foreign_exceptions(events: &[DebugEvent]) -> Vec<&DebugEvent> {
    events
        .iter()
        .filter(|event| matches!(event, DebugEvent::Exception { .. }))
        .collect()
}

// ---------------------------------------------------------------------------
// The checks, one function per operation, each run for both architectures.
// ---------------------------------------------------------------------------

/// Launch, run to the end, exit code. The loader's initial breakpoint is the
/// only stop nobody asked for: one, on either architecture. A WOW64 process
/// raises a second one in its 32-bit ntdll; that is the loader's too.
fn launch_runs_to_exit(arch: Arch) {
    let target = build_target(arch, "exit");
    let mut debugger = new_debugger();
    let pid = launch(&mut *debugger, &target);
    let (events, exit_code) = run_to_exit(&mut *debugger, |_, _| Next::Continue);
    assert!(
        matches!(events[0], DebugEvent::ProcessCreated { pid: created, .. } if created == pid),
        "{events:?}"
    );
    assert_eq!(exit_code, UNTOUCHED_EXIT, "{events:?}");
    assert_eq!(
        breakpoint_hits(&events).len(),
        1,
        "only the loader's initial breakpoint stops a launch: {events:?}"
    );
    assert!(foreign_exceptions(&events).is_empty(), "{events:?}");
    assert!(!debugger.is_attached());
}

/// A breakpoint stays set and is hit by both calls; the thread stands on it
/// (the program counter is the breakpoint, not one past it); the argument is
/// read from the stopped thread's registers; memory reads hide the INT3.
fn breakpoint_is_hit_by_every_call(arch: Arch) {
    let target = build_target(arch, "breakpoint");
    let mut debugger = new_debugger();
    launch(&mut *debugger, &target);
    let mut marker = None;
    let mut arguments = Vec::new();
    let (events, exit_code) = run_to_exit(&mut *debugger, |debugger, event| {
        match *event {
            DebugEvent::ProcessCreated { .. } => {
                let base = image_base(debugger);
                let address = export(debugger, base, "marker");
                let original = debugger.read_memory(address, 1).unwrap();
                debugger.set_sw_breakpoint(address).expect("breakpoint");
                assert_eq!(
                    debugger.read_memory(address, 1).unwrap(),
                    original,
                    "a read shows the original byte, not the INT3"
                );
                marker = Some(address);
            }
            DebugEvent::BreakpointHit { address, thread_id } if Some(address) == marker => {
                let registers = debugger.fetch_registers(thread_id).expect("registers");
                assert_eq!(registers.pc, address, "the thread stands on the breakpoint");
                arguments.push(first_argument(debugger, arch, thread_id));
            }
            _ => {}
        }
        Next::Continue
    });
    let marker = marker.expect("the process was created");
    let hits = breakpoint_hits(&events);
    assert_eq!(
        hits.iter().filter(|&&address| address == marker).count(),
        2,
        "{events:?}"
    );
    assert_eq!(arguments, [1, 2], "{events:?}");
    assert_eq!(exit_code, UNTOUCHED_EXIT, "{events:?}");
    assert!(foreign_exceptions(&events).is_empty(), "{events:?}");
}

/// One step from the breakpoint runs one instruction of `marker` and stops;
/// the breakpoint is back for the second call afterwards.
fn single_step_from_a_breakpoint(arch: Arch) {
    let target = build_target(arch, "step");
    let mut debugger = new_debugger();
    launch(&mut *debugger, &target);
    let mut marker = None;
    let mut steps = Vec::new();
    let mut stepping = false;
    let (events, exit_code) = run_to_exit(&mut *debugger, |debugger, event| match *event {
        DebugEvent::ProcessCreated { .. } => {
            let address = export(debugger, image_base(debugger), "marker");
            debugger.set_sw_breakpoint(address).expect("breakpoint");
            marker = Some(address);
            Next::Continue
        }
        DebugEvent::BreakpointHit { address, .. }
            if Some(address) == marker && steps.is_empty() =>
        {
            debugger.single_step().expect("step");
            stepping = true;
            Next::Resumed
        }
        DebugEvent::SingleStep { thread_id } if stepping => {
            stepping = false;
            steps.push(debugger.fetch_registers(thread_id).expect("registers").pc);
            Next::Continue
        }
        _ => Next::Continue,
    });
    let marker = marker.expect("the process was created");
    assert_eq!(steps.len(), 1, "one step, one stop: {events:?}");
    let after = steps[0];
    assert!(
        after > marker && after - marker <= 15,
        "one instruction past 0x{marker:x}, got 0x{after:x}: {events:?}"
    );
    assert_eq!(
        breakpoint_hits(&events)
            .iter()
            .filter(|&&address| address == marker)
            .count(),
        2,
        "the breakpoint is back after the step: {events:?}"
    );
    assert_eq!(exit_code, UNTOUCHED_EXIT, "{events:?}");
}

/// Memory: the target's variable is read, written, and the program sees the
/// write. 100 + 1 and 100 + 2 make 203.
fn memory_is_read_and_written(arch: Arch) {
    let target = build_target(arch, "memory");
    let mut debugger = new_debugger();
    launch(&mut *debugger, &target);
    let mut marker = None;
    let mut cell = None;
    let mut seen = None;
    let (events, exit_code) = run_to_exit(&mut *debugger, |debugger, event| {
        match *event {
            DebugEvent::ProcessCreated { .. } => {
                let base = image_base(debugger);
                let address = export(debugger, base, "marker");
                debugger.set_sw_breakpoint(address).expect("breakpoint");
                marker = Some(address);
                cell = Some(export(debugger, base, "CELL"));
            }
            DebugEvent::BreakpointHit { address, .. } if Some(address) == marker => {
                let cell = cell.unwrap();
                if seen.is_none() {
                    seen = Some(u32_at(debugger, cell));
                    debugger
                        .write_memory(cell, &100u32.to_le_bytes())
                        .expect("write");
                    assert_eq!(u32_at(debugger, cell), 100, "the write reads back");
                }
            }
            _ => {}
        }
        Next::Continue
    });
    assert_eq!(seen, Some(41), "{events:?}");
    assert_eq!(exit_code, 203, "{events:?}");
}

/// Registers: a scratch register written at the breakpoint reads back, and
/// a program counter moved to `other` sends the first call there:
/// (1000 + 1) + (41 + 2) = 1044.
fn registers_are_written(arch: Arch) {
    let target = build_target(arch, "registers");
    let mut debugger = new_debugger();
    launch(&mut *debugger, &target);
    let mut marker = None;
    let mut other = None;
    let mut redirected = false;
    let scratch = match arch {
        Arch::X64 => "RDX",
        Arch::X86 => "EDX",
    };
    let (events, exit_code) = run_to_exit(&mut *debugger, |debugger, event| {
        match *event {
            DebugEvent::ProcessCreated { .. } => {
                let base = image_base(debugger);
                let address = export(debugger, base, "marker");
                debugger.set_sw_breakpoint(address).expect("breakpoint");
                marker = Some(address);
                other = Some(export(debugger, base, "other"));
            }
            DebugEvent::BreakpointHit { address, thread_id }
                if Some(address) == marker && !redirected =>
            {
                let mut registers = debugger.fetch_registers(thread_id).expect("registers");
                registers.set(scratch, 0x1234_5678);
                registers.pc = other.unwrap();
                debugger
                    .set_registers(thread_id, &registers)
                    .expect("set registers");
                let back = debugger.fetch_registers(thread_id).expect("registers");
                assert_eq!(back.get(scratch), Some(0x1234_5678));
                assert_eq!(back.pc, other.unwrap());
                redirected = true;
            }
            _ => {}
        }
        Next::Continue
    });
    assert!(redirected, "{events:?}");
    assert_eq!(exit_code, 1044, "{events:?}");
}

/// Modules: at the breakpoint the image, ntdll and kernel32 are listed by
/// name; on x86 the image's kernel32 is the 32-bit one.
fn modules_are_listed(arch: Arch) {
    let target = build_target(arch, "modules");
    let mut debugger = new_debugger();
    launch(&mut *debugger, &target);
    let mut marker = None;
    let mut listed = None;
    let (events, exit_code) = run_to_exit(&mut *debugger, |debugger, event| {
        match *event {
            DebugEvent::ProcessCreated { .. } => {
                let address = export(debugger, image_base(debugger), "marker");
                debugger.set_sw_breakpoint(address).expect("breakpoint");
                marker = Some(address);
            }
            DebugEvent::BreakpointHit { address, .. }
                if Some(address) == marker && listed.is_none() =>
            {
                listed = Some(debugger.list_modules().expect("modules"));
            }
            _ => {}
        }
        Next::Continue
    });
    assert_eq!(exit_code, UNTOUCHED_EXIT, "{events:?}");
    let report = listed.expect("the breakpoint was hit");
    let named = |name: &str| {
        report
            .modules
            .iter()
            .filter(|module| module.name.eq_ignore_ascii_case(name))
            .collect::<Vec<_>>()
    };
    let unnamed: Vec<_> = report
        .modules
        .iter()
        .filter(|module| module.name.is_empty() || module.name.contains('<'))
        .collect();
    assert!(unnamed.is_empty(), "modules without a name: {report:#?}");
    assert_eq!(named("target.exe").len(), 1, "{report:#?}");
    assert!(!named("ntdll.dll").is_empty(), "{report:#?}");
    let kernel32 = named("kernel32.dll");
    assert_eq!(kernel32.len(), 1, "{report:#?}");
    let kernel32_path = kernel32[0].path.to_ascii_lowercase();
    match arch {
        Arch::X64 => assert!(kernel32_path.contains("system32"), "{report:#?}"),
        Arch::X86 => assert!(kernel32_path.contains("syswow64"), "{report:#?}"),
    }
}

/// Attach to a running process, write its variable, detach: the process
/// goes on without the debugger and exits with the value written.
fn attach_writes_and_detaches(arch: Arch) {
    let target = build_target(arch, "attach");
    let mut child = Waiting::start(&target);
    std::thread::sleep(Duration::from_millis(300));
    let mut debugger = new_debugger();
    let pid = child.0.id();
    {
        debugger.attach(pid).expect("attach");
        assert_eq!(debugger.attached_pid(), Some(pid));
        // Run to the break-in: the process is stopped and its modules known.
        let mut stopped = false;
        for _ in 0..1_000 {
            if let DebugEvent::BreakpointHit { .. } = next_event(&mut *debugger) {
                stopped = true;
                break;
            }
            debugger.continue_execution().expect("continue");
        }
        assert!(stopped, "attaching stops the process");
        let base = debugger
            .get_state()
            .modules
            .values()
            .find(|module| module.name.eq_ignore_ascii_case("target.exe"))
            .map(|module| module.base_address)
            .expect("the image is listed after attaching");
        let cell = export(&*debugger, base, "CELL");
        assert_eq!(u32_at(&*debugger, cell), 41);
        debugger
            .write_memory(cell, &5u32.to_le_bytes())
            .expect("write");
        debugger.detach().expect("detach");
        assert!(!debugger.is_attached());
    }
    let status = child.wait(Duration::from_secs(30));
    assert_eq!(
        status,
        Some(5),
        "the detached process ran on with the write"
    );
}

/// Attach, stay attached, and see the process exit.
fn attach_and_run_to_exit(arch: Arch) {
    let target = build_target(arch, "attach-exit");
    let mut child = Waiting::start(&target);
    std::thread::sleep(Duration::from_millis(300));
    let mut debugger = new_debugger();
    debugger.attach(child.0.id()).expect("attach");
    let mut cell = None;
    let (events, exit_code) = run_to_exit(&mut *debugger, |debugger, event| {
        if cell.is_none() && matches!(event, DebugEvent::BreakpointHit { .. }) {
            let base = debugger
                .get_state()
                .modules
                .values()
                .find(|module| module.name.eq_ignore_ascii_case("target.exe"))
                .map(|module| module.base_address)
                .expect("the image is listed after attaching");
            let address = export(debugger, base, "CELL");
            debugger
                .write_memory(address, &9u32.to_le_bytes())
                .expect("write");
            cell = Some(address);
        }
        Next::Continue
    });
    assert_eq!(child.wait(Duration::from_secs(30)), Some(9));
    assert!(cell.is_some(), "{events:?}");
    assert_eq!(exit_code, 9, "{events:?}");
    assert_eq!(debugger.get_state().status, DebugStatus::Terminated);
}

/// The target in its `wait` mode, started by the test for an attach. It
/// runs until something writes its variable, so a failing test must not
/// leave it behind: a leftover process kept the CI step from ending.
struct Waiting(std::process::Child);

impl Waiting {
    fn start(target: &Path) -> Self {
        let child = std::process::Command::new(target)
            .arg("wait")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("start the target");
        Waiting(child)
    }

    /// Its exit code, or `None` if it did not exit within `limit`.
    fn wait(&mut self, limit: Duration) -> Option<i32> {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if let Some(status) = self.0.try_wait().expect("try_wait") {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

macro_rules! for_both_architectures {
    ($($check:ident),* $(,)?) => {
        mod x64 {
            $(#[test] fn $check() { super::$check(super::Arch::X64) })*
        }
        mod x86 {
            $(#[test] fn $check() { super::$check(super::Arch::X86) })*
        }
    };
}

for_both_architectures!(
    launch_runs_to_exit,
    breakpoint_is_hit_by_every_call,
    single_step_from_a_breakpoint,
    memory_is_read_and_written,
    registers_are_written,
    modules_are_listed,
    attach_writes_and_detaches,
    attach_and_run_to_exit,
);
