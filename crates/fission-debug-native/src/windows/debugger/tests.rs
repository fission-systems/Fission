//! Unit and live-process tests for the Windows debugger.

use super::*;
use fission_dynamic::debug::types::DebugEvent;

fn exception_event(thread_id: u32, code: u32, address: u64) -> DEBUG_EVENT {
    let mut event = DEBUG_EVENT::default();
    event.dwProcessId = 1234;
    event.dwThreadId = thread_id;
    event.dwDebugEventCode = EXCEPTION_DEBUG_EVENT;
    event.u.Exception.ExceptionRecord.ExceptionCode = NTSTATUS(code as i32);
    event.u.Exception.ExceptionRecord.ExceptionAddress = address as *mut c_void;
    event.u.Exception.dwFirstChance = 1;
    event
}

/// A debugger past its system breakpoint, with a persistent breakpoint
/// at 0x401000 in its test memory.
fn debugger_with_breakpoint() -> WindowsDebugger {
    let mut dbg = WindowsDebugger::new();
    dbg.state.attached_pid = Some(1234);
    dbg.state.system_breakpoint_consumed = true;
    dbg.set_test_memory(0x401000, &[0x55, 0x48, 0x89, 0xE5]);
    dbg.set_sw_breakpoint(0x401000).expect("set breakpoint");
    assert_eq!(dbg.read_raw_memory(0x401000, 1).unwrap(), [0xCC]);
    assert_eq!(dbg.read_memory(0x401000, 1).unwrap(), [0x55]);
    dbg
}

#[test]
fn a_persistent_breakpoint_stays_armed_and_counts_its_hit() {
    let mut dbg = debugger_with_breakpoint();
    let (event, _) =
        dbg.process_debug_event(&exception_event(7, EXCEPTION_BREAKPOINT_CODE, 0x401000));
    assert!(matches!(
        event,
        Some(DebugEvent::BreakpointHit {
            address: 0x401000,
            thread_id: 7
        })
    ));
    let bp = &dbg.state.breakpoints[&0x401000];
    assert_eq!(bp.hits, 1);
    assert_eq!(bp.original_byte, 0x55);
    assert_eq!(dbg.read_raw_memory(0x401000, 1).unwrap(), [0xCC]);
    assert_eq!(dbg.read_memory(0x401000, 1).unwrap(), [0x55]);
}

#[test]
fn the_step_off_a_breakpoint_re_arms_it_and_reports_only_when_asked() {
    for report in [false, true] {
        let mut dbg = debugger_with_breakpoint();
        // Lifted for the step, as `step_off_breakpoint` leaves it.
        dbg.write_memory(0x401000, &[0x55]).unwrap();
        dbg.step_off = Some(StepOffBreakpoint {
            thread_id: 7,
            address: 0x401000,
            report,
        });
        let (event, _) =
            dbg.process_debug_event(&exception_event(7, EXCEPTION_SINGLE_STEP_CODE, 0x401001));
        assert_eq!(
            dbg.read_raw_memory(0x401000, 1).unwrap(),
            [0xCC],
            "the breakpoint is back (report = {report})"
        );
        assert_eq!(dbg.read_memory(0x401000, 1).unwrap(), [0x55]);
        assert!(dbg.step_off.is_none());
        if report {
            assert!(matches!(
                event,
                Some(DebugEvent::SingleStep { thread_id: 7 })
            ));
            assert_eq!(dbg.state.status, DebugStatus::Suspended);
        } else {
            assert!(
                event.is_none(),
                "a continue's step is not an event: {event:?}"
            );
            assert_eq!(dbg.state.status, DebugStatus::Running);
        }
    }
}

#[test]
fn a_single_step_of_another_thread_does_not_finish_the_step_off() {
    let mut dbg = debugger_with_breakpoint();
    dbg.write_memory(0x401000, &[0x55]).unwrap();
    dbg.step_off = Some(StepOffBreakpoint {
        thread_id: 7,
        address: 0x401000,
        report: false,
    });
    let (event, _) =
        dbg.process_debug_event(&exception_event(9, EXCEPTION_SINGLE_STEP_CODE, 0x500000));
    assert!(matches!(
        event,
        Some(DebugEvent::SingleStep { thread_id: 9 })
    ));
    assert!(dbg.step_off.is_some(), "thread 7's step is still pending");
    assert_eq!(dbg.read_raw_memory(0x401000, 1).unwrap(), [0x55]);
}

/// The target's own exception is passed back to it unhandled at either
/// chance. At second chance `DBG_CONTINUE` resumed the faulting
/// instruction, which faulted again for ever, where the process should
/// end. No process; the name puts it in the pre-merge Windows job.
#[test]
fn windows_native_backend_the_targets_exception_is_passed_back_at_both_chances() {
    for first_chance in [true, false] {
        let mut dbg = debugger_with_breakpoint();
        let mut raw = exception_event(7, 0xC000_0005, 0x401234);
        raw.u.Exception.dwFirstChance = u32::from(first_chance);
        let (event, status) = dbg.process_debug_event(&raw);
        assert!(matches!(
            event,
            Some(DebugEvent::Exception { code: 0xC000_0005, address: 0x401234, first_chance: f })
                if f == Some(first_chance)
        ));
        assert_eq!(
            status, DBG_EXCEPTION_NOT_HANDLED,
            "first chance = {first_chance}"
        );
    }
}

/// In a WOW64 process the debugger's own `INT3` and trap-flag step are
/// reported with the WX86 codes; they are the same events.
#[test]
fn windows_native_backend_wow64_breakpoint_and_step_codes_are_the_debuggers_own() {
    let mut dbg = debugger_with_breakpoint();
    let (event, status) =
        dbg.process_debug_event(&exception_event(7, STATUS_WX86_BREAKPOINT, 0x401000));
    assert!(
        matches!(
            event,
            Some(DebugEvent::BreakpointHit {
                address: 0x401000,
                thread_id: 7
            })
        ),
        "{event:?}"
    );
    assert_eq!(status, DBG_CONTINUE, "not passed on to the target");
    assert_eq!(dbg.state.breakpoints[&0x401000].hits, 1);

    // The step off it re-arms the breakpoint and is no event.
    dbg.write_memory(0x401000, &[0x55]).unwrap();
    dbg.step_off = Some(StepOffBreakpoint {
        thread_id: 7,
        address: 0x401000,
        report: false,
    });
    let (event, status) =
        dbg.process_debug_event(&exception_event(7, STATUS_WX86_SINGLE_STEP, 0x401001));
    assert!(event.is_none(), "{event:?}");
    assert_eq!(status, DBG_CONTINUE);
    assert_eq!(dbg.read_raw_memory(0x401000, 1).unwrap(), [0xCC]);
    assert!(dbg.step_off.is_none());
}

/// A module whose debug event carries no readable name is named from the
/// event's file handle: its Win32 path, without the `\\?\` prefix. No
/// process; the name puts it in the pre-merge Windows job.
#[test]
fn windows_native_backend_a_file_handle_is_named_by_its_win32_path() {
    use std::os::windows::io::AsRawHandle;
    let dir = std::env::temp_dir().join(format!("fission-win-path-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("module.dll");
    std::fs::write(&path, b"MZ").unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let named = file_handle_path(HANDLE(file.as_raw_handle())).expect("the file is named");
    assert!(!named.starts_with(r"\\?\"), "{named}");
    assert!(named.ends_with("module.dll"), "{named}");
    // The temp directory may be spelled with 8.3 names; compare the files.
    assert_eq!(
        std::fs::canonicalize(&named).unwrap(),
        std::fs::canonicalize(&path).unwrap()
    );
    assert_eq!(file_handle_path(HANDLE::default()), None);
    assert_eq!(
        file_handle_path(windows::Win32::Foundation::INVALID_HANDLE_VALUE),
        None
    );
    drop(file);
    let _ = std::fs::remove_dir_all(&dir);
}

/// After its exit event is continued, the process is forgotten: not
/// attached, terminated, its WOW64 state and pending status gone.
/// No process; the name puts it in the pre-merge Windows job.
#[test]
fn windows_native_backend_an_exited_process_is_no_longer_attached() {
    let mut dbg = WindowsDebugger::new();
    dbg.state.attached_pid = Some(1234);
    dbg.state.status = DebugStatus::Suspended;
    dbg.is_wow64 = Some(true);
    dbg.wow64_loader_breakpoint_pending = true;
    dbg.pending_continue_status = Some(DBG_CONTINUE);
    dbg.forget_exited_process();
    assert!(!dbg.is_attached());
    assert_eq!(dbg.attached_pid(), None);
    assert_eq!(dbg.state.status, DebugStatus::Terminated);
    assert_eq!(dbg.is_wow64, None);
    assert!(!dbg.wow64_loader_breakpoint_pending);
    assert!(dbg.pending_continue_status.is_none());
    assert!(dbg.process_handle.is_none());
}

/// A launched WOW64 process raises a second loader breakpoint, in its
/// 32-bit ntdll. It was reported as a `BreakpointHit` at an address
/// nobody set (#1812). It is absorbed once, for a launch only; a later
/// 32-bit `INT3`, an attached process's, and one of ours are reported.
/// No process; the name puts it in the pre-merge Windows job.
#[test]
fn windows_native_backend_a_launched_wow64_loader_breakpoint_is_not_a_users() {
    let launched = || {
        let mut dbg = debugger_with_breakpoint();
        dbg.is_wow64 = Some(true);
        dbg.wow64_loader_breakpoint_pending = true;
        dbg
    };
    fn hit_at(event: &Option<DebugEvent>, at: u64) -> bool {
        matches!(event, Some(DebugEvent::BreakpointHit { address, .. }) if *address == at)
    }

    let mut dbg = launched();
    let (event, status) =
        dbg.process_debug_event(&exception_event(7, STATUS_WX86_BREAKPOINT, 0x7700_1000));
    assert!(event.is_none(), "the loader's: {event:?}");
    assert_eq!(status, DBG_CONTINUE);
    assert!(!dbg.wow64_loader_breakpoint_pending);
    let (event, status) =
        dbg.process_debug_event(&exception_event(7, STATUS_WX86_BREAKPOINT, 0x7700_2000));
    assert!(hit_at(&event, 0x7700_2000), "only the first: {event:?}");
    assert_eq!(status, DBG_CONTINUE);

    // Attached: no loader breakpoint is pending, so none is absorbed.
    let mut dbg = debugger_with_breakpoint();
    dbg.is_wow64 = Some(true);
    let (event, _) =
        dbg.process_debug_event(&exception_event(7, STATUS_WX86_BREAKPOINT, 0x7700_1000));
    assert!(hit_at(&event, 0x7700_1000), "{event:?}");

    // Ours, even while the loader's is pending.
    let mut dbg = launched();
    let (event, _) = dbg.process_debug_event(&exception_event(7, STATUS_WX86_BREAKPOINT, 0x401000));
    assert!(hit_at(&event, 0x401000), "{event:?}");
    assert_eq!(dbg.state.breakpoints[&0x401000].hits, 1);
    assert!(dbg.wow64_loader_breakpoint_pending);
}

/// The instruction a step off a breakpoint runs can raise an exception
/// of its own instead of finishing. That ends the step: its single-step
/// exception never comes, so the breakpoint goes back at once. It stayed
/// lifted, and the next arrival at it ran straight through.
#[test]
fn windows_native_backend_an_exception_that_ends_a_step_off_re_arms_the_breakpoint() {
    for report in [false, true] {
        let mut dbg = debugger_with_breakpoint();
        dbg.write_memory(0x401000, &[0x55]).unwrap();
        dbg.step_off = Some(StepOffBreakpoint {
            thread_id: 7,
            address: 0x401000,
            report,
        });
        let (event, status) = dbg.process_debug_event(&exception_event(7, 0xC000_0005, 0x401000));
        assert!(
            matches!(
                event,
                Some(DebugEvent::Exception {
                    code: 0xC000_0005,
                    ..
                })
            ),
            "the fault is reported: {event:?}"
        );
        assert_eq!(
            status, DBG_EXCEPTION_NOT_HANDLED,
            "and passed to the target"
        );
        assert_eq!(
            dbg.read_raw_memory(0x401000, 1).unwrap(),
            [0xCC],
            "the breakpoint is back (report = {report})"
        );
        assert!(dbg.step_off.is_none(), "the step is over");
    }

    // Another thread's exception leaves the step alone.
    let mut dbg = debugger_with_breakpoint();
    dbg.write_memory(0x401000, &[0x55]).unwrap();
    dbg.step_off = Some(StepOffBreakpoint {
        thread_id: 7,
        address: 0x401000,
        report: false,
    });
    let _ = dbg.process_debug_event(&exception_event(9, 0xC000_0005, 0x500000));
    assert!(dbg.step_off.is_some(), "thread 7's step is still pending");
    assert_eq!(dbg.read_raw_memory(0x401000, 1).unwrap(), [0x55]);
}

/// The target is owed its own exception, by code, until a discard
/// resumes it as handled; a breakpoint owes it nothing. No process; the
/// name puts it in the pre-merge Windows job.
#[test]
fn windows_native_backend_the_targets_exception_is_owed_until_discarded() {
    assert!(
        WindowsDebugger::new().discard_pending_signal().is_err(),
        "nothing to discard without a process"
    );

    let mut dbg = debugger_with_breakpoint();
    let (_, status) =
        dbg.process_debug_event(&exception_event(7, EXCEPTION_BREAKPOINT_CODE, 0x401000));
    dbg.pending_continue_status = Some(status);
    assert_eq!(dbg.pending_signal(), None, "a breakpoint is the debugger's");
    assert_eq!(dbg.discard_pending_signal().unwrap(), None);
    assert_eq!(dbg.pending_continue_status, Some(DBG_CONTINUE));

    let (_, status) = dbg.process_debug_event(&exception_event(7, 0xC000_0005, 0x401234));
    dbg.pending_continue_status = Some(status);
    assert_eq!(dbg.pending_signal(), Some(0xC000_0005));
    assert_eq!(dbg.discard_pending_signal().unwrap(), Some(0xC000_0005));
    assert_eq!(
        dbg.pending_continue_status,
        Some(DBG_CONTINUE),
        "resumed as handled"
    );
    assert_eq!(dbg.pending_signal(), None, "nothing is owed once discarded");
    assert_eq!(dbg.discard_pending_signal().unwrap(), None);
}

/// Run the target to its exit, continuing every event, and return the
/// events and the exit code. Bounded: a target that faults for ever
/// fails here instead of hanging the job.
fn run_to_exit(
    debugger: &mut dyn ExecutionBackend,
    mut on_event: impl FnMut(&mut dyn ExecutionBackend, &DebugEvent) -> FissionResult<()>,
) -> FissionResult<(Vec<DebugEvent>, u32)> {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut events = Vec::new();
    while std::time::Instant::now() < deadline && events.len() < 500 {
        let Some(event) = debugger.poll_event(500)? else {
            continue;
        };
        events.push(event.clone());
        if let DebugEvent::ProcessExited { exit_code } = event {
            return Ok((events, exit_code));
        }
        on_event(debugger, &event)?;
        debugger.continue_execution()?;
    }
    let exceptions = events
        .iter()
        .filter(|event| matches!(event, DebugEvent::Exception { .. }))
        .count();
    Err(FissionError::debug(format!(
        "the target did not exit: {} events, {exceptions} exceptions, last {:?}",
        events.len(),
        events.last()
    )))
}

/// A program with an unhandled access violation ends with it after the
/// debugger has seen both chances, as it would with no debugger.
#[test]
fn windows_native_backend_an_unhandled_fault_ends_the_process_after_its_second_chance() {
    let dir = std::env::temp_dir().join(format!("fission-win-fault-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("fault.rs");
    std::fs::write(
        &source,
        "fn main() { let p = std::hint::black_box(0usize) as *mut u8; \
         unsafe { p.write_volatile(1) }; }\n",
    )
    .unwrap();
    let binary = dir.join("fault.exe");
    let status = std::process::Command::new("rustc")
        .arg("-O")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .status()
        .expect("rustc builds the test target");
    assert!(status.success(), "the fault target must compile");

    let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());
    let result = (|| -> FissionResult<(Vec<DebugEvent>, u32)> {
        debugger.launch(binary.to_str().unwrap(), &[])?;
        run_to_exit(debugger.as_mut(), |_, _| Ok(()))
    })();
    if result.is_err() {
        let _ = debugger.terminate();
    }
    let (events, exit_code) = result.expect("the faulting target ends");
    let chances: Vec<bool> = events
        .iter()
        .filter_map(|event| match event {
            DebugEvent::Exception {
                code: 0xC000_0005,
                first_chance,
                ..
            } => *first_chance,
            _ => None,
        })
        .collect();
    assert_eq!(chances, [true, false], "one fault, seen at both chances");
    assert_eq!(exit_code, 0xC000_0005, "the process ends with the fault");
}

/// A program that faults on the same store twice and recovers each time
/// in its own exception handler, which resumes past the store with the
/// trap flag clear, as an `__except` block does. Its first argument
/// names a file it writes the store's address to before it stops at a
/// `DebugBreak`; it exits with the number of faults it recovered from.
const FAULT_AND_RECOVER_TARGET: &str = r#"
use std::arch::asm;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

static RESUME: AtomicUsize = AtomicUsize::new(0);
static FAULTS: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct Pointers { record: *const u32, context: *mut u8 }

#[link(name = "kernel32")]
extern "system" {
    fn AddVectoredExceptionHandler(
        first: u32,
        handler: unsafe extern "system" fn(*mut Pointers) -> i32,
    ) -> *mut u8;
    fn DebugBreak();
}

unsafe extern "system" fn recover(pointers: *mut Pointers) -> i32 {
    if *(*pointers).record != 0xC000_0005 {
        return 0; // EXCEPTION_CONTINUE_SEARCH
    }
    FAULTS.fetch_add(1, SeqCst);
    let context = (*pointers).context;
    // CONTEXT (x64): Rip at 0xF8, EFlags at 0x44; TF is bit 8.
    *(context.add(0xF8) as *mut u64) = RESUME.load(SeqCst) as u64;
    *(context.add(0x44) as *mut u32) &= !0x100;
    -1 // EXCEPTION_CONTINUE_EXECUTION
}

#[inline(never)]
fn store(target: usize) -> (usize, usize) {
    let (at, resume): (usize, usize);
    unsafe {
        asm!(
            "lea {at}, [rip + 2f]",
            "lea {resume}, [rip + 3f]",
            "2:",
            "mov byte ptr [{target}], 1",
            "3:",
            target = in(reg) target,
            at = out(reg) at,
            resume = out(reg) resume,
        );
    }
    (at, resume)
}

fn main() {
    let report = std::env::args().nth(1).unwrap();
    let mut cell = 0u8;
    let (at, resume) = store(&mut cell as *mut u8 as usize);
    RESUME.store(resume, SeqCst);
    unsafe { AddVectoredExceptionHandler(1, recover) };
    std::fs::write(&report, format!("{at:x}\n")).unwrap();
    unsafe { DebugBreak() };
    for _ in 0..2 {
        store(std::hint::black_box(0));
    }
    std::process::exit(FAULTS.load(SeqCst) as i32);
}
"#;

/// A breakpoint on a faulting store is hit every time the store runs,
/// though the target's handler resumes past it with the trap flag clear
/// and the step off the breakpoint never gets its single-step exception.
/// The breakpoint stayed lifted after the first hit, so the second
/// arrival faulted with no hit.
#[test]
fn windows_native_backend_a_breakpoint_on_a_store_that_faults_into_a_handler_stays_set() {
    let dir = std::env::temp_dir().join(format!("fission-win-fault-step-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("recover.rs");
    std::fs::write(&source, FAULT_AND_RECOVER_TARGET).unwrap();
    let binary = dir.join("recover.exe");
    let status = std::process::Command::new("rustc")
        .arg("-O")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .status()
        .expect("rustc builds the test target");
    assert!(
        status.success(),
        "the fault-and-recover target must compile"
    );
    let report = dir.join("store-address.txt");
    let _ = std::fs::remove_file(&report);

    let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());
    let result = (|| -> FissionResult<(Vec<DebugEvent>, u32, u64)> {
        debugger.launch(
            binary.to_str().unwrap(),
            &[report.to_str().unwrap().to_string()],
        )?;
        let mut store_at = None;
        let (events, exit_code) = run_to_exit(debugger.as_mut(), |debugger, event| {
            // The target's own `DebugBreak`, once it has written the
            // store's address: set the breakpoint there.
            if store_at.is_none() && matches!(event, DebugEvent::BreakpointHit { .. }) {
                if let Ok(text) = std::fs::read_to_string(&report) {
                    let address = u64::from_str_radix(text.trim(), 16)
                        .map_err(|e| FissionError::debug(format!("bad address: {e}")))?;
                    debugger.set_sw_breakpoint(address)?;
                    store_at = Some(address);
                }
            }
            Ok(())
        })?;
        let store_at = store_at.ok_or_else(|| FissionError::debug("the target never reported"))?;
        Ok((events, exit_code, store_at))
    })();
    if result.is_err() {
        let _ = debugger.terminate();
    }
    let (events, exit_code, store_at) = result.expect("the target runs to its end");
    let hits = events
        .iter()
        .filter(|event| {
            matches!(event, DebugEvent::BreakpointHit { address, .. } if *address == store_at)
        })
        .count();
    let faults: Vec<bool> = events
        .iter()
        .filter_map(|event| match event {
            DebugEvent::Exception {
                code: 0xC000_0005,
                first_chance,
                ..
            } => *first_chance,
            _ => None,
        })
        .collect();
    assert_eq!(hits, 2, "both arrivals at the store hit: {events:?}");
    assert_eq!(
        faults,
        [true, true],
        "two faults, each handled at first chance"
    );
    assert_eq!(exit_code, 2, "the target recovered from both faults");
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, DebugEvent::SingleStep { .. })),
        "no step was reported: none was asked for"
    );
}

/// Two threads that each call `tick` a fixed number of times, together.
/// Its first argument names a file it writes `tick`'s address to before
/// it stops at a `DebugBreak`; it exits with the number of calls made.
const TWO_THREAD_TICK_TARGET: &str = r#"
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Barrier};

const ROUNDS: usize = 100;
static TICKS: AtomicUsize = AtomicUsize::new(0);

#[link(name = "kernel32")]
extern "system" {
    fn DebugBreak();
}

#[inline(never)]
fn tick() {
    TICKS.fetch_add(1, SeqCst);
}

fn main() {
    let report = std::env::args().nth(1).unwrap();
    std::fs::write(&report, format!("{:x}\n", tick as fn() as usize)).unwrap();
    unsafe { DebugBreak() };
    let start = Arc::new(Barrier::new(2));
    let workers: Vec<_> = (0..2)
        .map(|_| {
            let start = start.clone();
            std::thread::spawn(move || {
                start.wait();
                for _ in 0..ROUNDS {
                    tick();
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    std::process::exit(TICKS.load(SeqCst) as i32);
}
"#;

/// Every call two threads make to a function with a breakpoint on it is
/// a hit. The step off a hit ran every thread with the breakpoint
/// lifted, so the other thread called through it unseen; and a hit
/// reported while that step ran replaced it, so the step's end was
/// reported as a step nobody asked for.
#[test]
fn windows_native_backend_a_breakpoint_two_threads_run_through_is_hit_by_every_call() {
    let dir = std::env::temp_dir().join(format!("fission-win-ticks-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("ticks.rs");
    std::fs::write(&source, TWO_THREAD_TICK_TARGET).unwrap();
    let binary = dir.join("ticks.exe");
    let status = std::process::Command::new("rustc")
        .arg("-O")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .status()
        .expect("rustc builds the test target");
    assert!(status.success(), "the two-thread target must compile");
    let report = dir.join("tick-address.txt");
    let _ = std::fs::remove_file(&report);

    let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());
    let result = (|| -> FissionResult<(Vec<DebugEvent>, u32, u64)> {
        debugger.launch(
            binary.to_str().unwrap(),
            &[report.to_str().unwrap().to_string()],
        )?;
        let mut tick_at = None;
        let (events, exit_code) = run_to_exit(debugger.as_mut(), |debugger, event| {
            if tick_at.is_none() && matches!(event, DebugEvent::BreakpointHit { .. }) {
                if let Ok(text) = std::fs::read_to_string(&report) {
                    let address = u64::from_str_radix(text.trim(), 16)
                        .map_err(|e| FissionError::debug(format!("bad address: {e}")))?;
                    debugger.set_sw_breakpoint(address)?;
                    tick_at = Some(address);
                }
            }
            Ok(())
        })?;
        let tick_at = tick_at.ok_or_else(|| FissionError::debug("the target never reported"))?;
        Ok((events, exit_code, tick_at))
    })();
    if result.is_err() {
        let _ = debugger.terminate();
    }
    let (events, exit_code, tick_at) = result.expect("the target runs to its end");
    let hits = events
        .iter()
        .filter(|event| {
            matches!(event, DebugEvent::BreakpointHit { address, .. } if *address == tick_at)
        })
        .count();
    let steps = events
        .iter()
        .filter(|event| matches!(event, DebugEvent::SingleStep { .. }))
        .count();
    assert_eq!(exit_code, 200, "both threads made all their calls");
    assert_eq!(hits, 200, "every call is a hit");
    assert_eq!(steps, 0, "no step was reported: none was asked for");
}

/// Raises a continuable exception no handler takes, then exits with 7.
const RAISE_TARGET: &str = r#"
#[link(name = "kernel32")]
unsafe extern "system" {
    fn RaiseException(code: u32, flags: u32, count: u32, arguments: *const usize);
}
fn main() {
    unsafe { RaiseException(0xE000_1234, 0, 0, std::ptr::null()) };
    std::process::exit(7);
}
"#;

/// The target's own exception, discarded at either chance, is resumed as
/// handled: `RaiseException` returns and the program runs to its own end.
/// Passed on, no handler takes it and the process ends with its code.
#[test]
fn windows_native_backend_a_discarded_exception_is_resumed_as_handled() {
    const CODE: u32 = 0xE000_1234;
    let dir = std::env::temp_dir().join(format!("fission-win-raise-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("raise.rs");
    std::fs::write(&source, RAISE_TARGET).unwrap();
    let binary = dir.join("raise.exe");
    let status = std::process::Command::new("rustc")
        .arg("-O")
        .arg("--edition=2024")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .status()
        .expect("rustc builds the test target");
    assert!(status.success(), "the raise target must compile");

    for discard_at_first_chance in [true, false] {
        let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());
        let mut discarded = Vec::new();
        let result = (|| -> FissionResult<(Vec<DebugEvent>, u32)> {
            debugger.launch(binary.to_str().unwrap(), &[])?;
            run_to_exit(debugger.as_mut(), |debugger, event| {
                match event {
                    DebugEvent::Exception {
                        code: CODE,
                        first_chance,
                        ..
                    } => {
                        assert_eq!(debugger.pending_signal(), Some(CODE));
                        if *first_chance == Some(discard_at_first_chance) {
                            discarded.push(debugger.discard_pending_signal()?);
                            assert_eq!(debugger.pending_signal(), None);
                            discarded.push(debugger.discard_pending_signal()?);
                        }
                    }
                    _ => assert_eq!(
                        debugger.pending_signal(),
                        None,
                        "{event:?} owes the target nothing"
                    ),
                }
                Ok(())
            })
        })();
        if result.is_err() {
            let _ = debugger.terminate();
        }
        let (events, exit_code) = result.expect("the target ends");
        let chances: Vec<bool> = events
            .iter()
            .filter_map(|event| match event {
                DebugEvent::Exception {
                    code: CODE,
                    first_chance,
                    ..
                } => *first_chance,
                _ => None,
            })
            .collect();
        let expected: &[bool] = if discard_at_first_chance {
            &[true]
        } else {
            &[true, false]
        };
        let at = if discard_at_first_chance {
            "first"
        } else {
            "second"
        };
        assert_eq!(chances, expected, "discarded at {at} chance");
        assert_eq!(discarded, [Some(CODE), None], "discarded at {at} chance");
        assert_eq!(
            exit_code, 7,
            "discarded at {at} chance, `RaiseException` returns"
        );
    }
}

/// A breakpoint in the 32-bit code of a WOW64 process is hit, stepped off,
/// and the program runs to its end. Its `INT3` raises
/// `STATUS_WX86_BREAKPOINT`, which was passed on to the target as a
/// foreign exception.
#[test]
fn windows_native_backend_a_breakpoint_in_32_bit_code_is_hit_and_stepped_off() {
    let cmd32 = r"C:\Windows\SysWOW64\cmd.exe";
    if !std::path::Path::new(cmd32).exists() {
        panic!("{cmd32} is needed: the runner has no WOW64 layer");
    }
    let mut debugger = WindowsDebugger::new();
    let mut entry = None;
    let mut hits = 0;
    let result = (|| -> FissionResult<(Vec<DebugEvent>, u32)> {
        debugger.launch(cmd32, &["/C".to_string(), "exit 3".to_string()])?;
        run_to_exit(&mut debugger, |debugger, event| {
            match event {
                // At the first stop, the 32-bit image is mapped: set a
                // breakpoint at its entry point, from its own PE header.
                DebugEvent::ProcessCreated { .. } => {
                    // The process image is the one module listed at its
                    // creation (its name is often unreadable this early).
                    let modules = debugger.get_state().modules;
                    let base = match modules.keys().collect::<Vec<_>>()[..] {
                        [base] => *base,
                        _ => {
                            return Err(FissionError::debug(format!(
                                "expected the process image alone at creation: {modules:?}"
                            )));
                        }
                    };
                    let word = |debugger: &mut dyn ExecutionBackend, at: u64| {
                        debugger.read_memory(at, 4).map(|bytes| {
                            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
                        })
                    };
                    let nt = base + u64::from(word(debugger, base + 0x3C)?);
                    let magic = word(debugger, nt + 0x18)? & 0xFFFF;
                    if magic != 0x10B {
                        return Err(FissionError::debug(format!(
                            "SysWOW64 cmd.exe is not PE32 (optional header magic {magic:#x})"
                        )));
                    }
                    let address = base + u64::from(word(debugger, nt + 0x28)?);
                    debugger.set_sw_breakpoint(address)?;
                    entry = Some(address);
                }
                DebugEvent::BreakpointHit { address, .. } if Some(*address) == entry => {
                    hits += 1;
                }
                _ => {}
            }
            Ok(())
        })
    })();
    if result.is_err() {
        let _ = debugger.terminate();
    }
    let (events, exit_code) = result.expect("the 32-bit target runs to its end");
    let foreign: Vec<&DebugEvent> = events
        .iter()
        .filter(|event| {
            matches!(
                event,
                DebugEvent::Exception {
                    code: STATUS_WX86_BREAKPOINT | STATUS_WX86_SINGLE_STEP,
                    ..
                }
            )
        })
        .collect();
    assert!(
        foreign.is_empty(),
        "WX86 traps reported as the target's: {foreign:?}"
    );
    assert_eq!(hits, 1, "the entry breakpoint is hit once: {events:?}");
    assert_eq!(exit_code, 3);
}

/// The address of `ntdll!NtTerminateProcess` in the debuggee, from its
/// own export table.
fn nt_terminate_process(debugger: &mut WindowsDebugger) -> FissionResult<u64> {
    let ntdll = debugger
        .state
        .modules
        .values()
        .find(|module| module.name.eq_ignore_ascii_case("ntdll.dll"))
        .map(|module| module.base_address)
        .ok_or_else(|| FissionError::debug("ntdll.dll is not loaded"))?;
    debugger
        .get_module_exports(ntdll)?
        .into_iter()
        .find(|export| export.name == "NtTerminateProcess")
        .map(|export| export.address)
        .ok_or_else(|| FissionError::debug("ntdll exports no NtTerminateProcess"))
}

/// A breakpoint stop leaves the thread on the breakpoint, and continuing
/// runs the instruction under it and keeps the breakpoint.
///
/// `ExitProcess` reaches `NtTerminateProcess` twice. The instruction
/// pointer used to be left one byte past the `INT3`, so the first stop
/// reported an address the thread was not at, and continuing ran
/// `NtTerminateProcess` from its second byte.
#[test]
fn a_breakpoint_stop_rewinds_the_thread_and_continuing_keeps_the_breakpoint() {
    let mut debugger = WindowsDebugger::new();
    let command = vec!["/C".to_string(), "exit 0".to_string()];
    let result = (|| -> FissionResult<(u32, u32)> {
        ExecutionBackend::launch(&mut debugger, r"C:\Windows\System32\cmd.exe", &command)?;
        // Run to the system breakpoint; ntdll is loaded by then.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            if std::time::Instant::now() > deadline {
                return Err(FissionError::debug("no initial breakpoint"));
            }
            match ExecutionBackend::poll_event(&mut debugger, 500)? {
                Some(DebugEvent::BreakpointHit { .. }) => break,
                Some(_) => ExecutionBackend::continue_execution(&mut debugger)?,
                None => {}
            }
        }
        let target = nt_terminate_process(&mut debugger)?;
        ExecutionBackend::set_sw_breakpoint(&mut debugger, target)?;
        ExecutionBackend::continue_execution(&mut debugger)?;

        let mut hits = 0;
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            if std::time::Instant::now() > deadline {
                return Err(FissionError::debug("the target did not exit"));
            }
            match ExecutionBackend::poll_event(&mut debugger, 500)? {
                Some(DebugEvent::BreakpointHit { address, thread_id }) => {
                    if address != target {
                        return Err(FissionError::debug(format!(
                            "hit at 0x{address:x}, expected 0x{target:x}"
                        )));
                    }
                    let pc = ExecutionBackend::fetch_registers(&mut debugger, thread_id)?.pc;
                    if pc != target {
                        return Err(FissionError::debug(format!(
                            "stopped at the breakpoint 0x{target:x} with the PC at 0x{pc:x}"
                        )));
                    }
                    hits += 1;
                    ExecutionBackend::continue_execution(&mut debugger)?;
                }
                Some(DebugEvent::ProcessExited { exit_code }) => return Ok((hits, exit_code)),
                Some(DebugEvent::Exception { code, address, .. }) => {
                    return Err(FissionError::debug(format!(
                        "exception 0x{code:08x} at 0x{address:x}"
                    )));
                }
                Some(_) => ExecutionBackend::continue_execution(&mut debugger)?,
                None => {}
            }
        }
    })();
    let _ = ExecutionBackend::terminate(&mut debugger);
    let (hits, exit_code) = result.expect("run to exit through the breakpoint");
    assert_eq!(exit_code, 0);
    assert!(
        hits >= 2,
        "ExitProcess calls NtTerminateProcess twice; the breakpoint was hit {hits} time(s)"
    );
}

#[test]
fn debugger_new_not_attached() {
    let dbg = WindowsDebugger::new();
    assert!(!dbg.is_attached());
    assert_eq!(dbg.attached_pid(), None);
    assert_eq!(dbg.state().status, DebugStatus::Detached);
}

#[test]
fn unsupported_native_breakpoint_operations_return_errors() {
    let mut debugger = WindowsDebugger::new();
    assert!(
        ExecutionBackend::set_memory_breakpoint(
            &mut debugger,
            0x1000,
            4,
            fission_dynamic::debug::types::MemoryBpKind::Write,
        )
        .is_err()
    );
    assert!(ExecutionBackend::remove_memory_breakpoint(&mut debugger, 0x1000).is_err());
    assert!(ExecutionBackend::set_dll_breakpoint(&mut debugger, "example.dll").is_err());
    assert!(ExecutionBackend::remove_dll_breakpoint(&mut debugger, "example.dll").is_err());
    assert!(ExecutionBackend::set_exception_breakpoint(&mut debugger, 0xc0000005).is_err());
    assert!(ExecutionBackend::remove_exception_breakpoint(&mut debugger, 0xc0000005).is_err());
}

#[test]
fn ttd_recording_no_timeline_is_noop() {
    let dbg = WindowsDebugger::new();
    // Should not panic when no timeline is attached
    dbg.start_ttd_recording();
    dbg.stop_ttd_recording();
}

#[test]
fn ttd_recording_with_timeline_starts_and_stops() {
    let mut dbg = WindowsDebugger::new();
    let timeline = Arc::new(Mutex::new(Timeline::new()));
    dbg.set_ttd_timeline(timeline.clone());

    dbg.start_ttd_recording();
    assert!(timeline.lock().unwrap().is_recording());

    dbg.stop_ttd_recording();
    assert!(!timeline.lock().unwrap().is_recording());
}

#[test]
fn get_module_size_no_handle_returns_zero() {
    let dbg = WindowsDebugger::new();
    assert_eq!(dbg.get_module_size(0x140000000), 0);
}

#[test]
fn suspend_resume_unknown_thread_returns_error() {
    let mut dbg = WindowsDebugger::new();
    assert!(dbg.suspend_thread(0xdeadbeef).is_err());
    assert!(dbg.resume_thread(0xdeadbeef).is_err());
}

#[test]
fn hw_breakpoint_slot_allocation_and_removal() {
    let mut dbg = WindowsDebugger::new();
    // Simulate 4 active slots without touching Windows APIs
    dbg.hw_breakpoints.insert(0x1000, 0);
    dbg.hw_breakpoints.insert(0x2000, 1);
    dbg.hw_breakpoints.insert(0x3000, 3);

    let used: std::collections::HashSet<u8> = dbg.hw_breakpoints.values().cloned().collect();
    let free_slot = (0..4u8).find(|i| !used.contains(i));
    assert_eq!(free_slot, Some(2));

    dbg.hw_breakpoints.insert(0x4000, 2);
    assert_eq!(dbg.hw_breakpoints.len(), 4);

    // Overflow
    let used2: std::collections::HashSet<u8> = dbg.hw_breakpoints.values().cloned().collect();
    let free_slot2 = (0..4u8).find(|i| !used2.contains(i));
    assert_eq!(free_slot2, None);

    // Removal frees slot
    dbg.hw_breakpoints.remove(&0x2000);
    let used3: std::collections::HashSet<u8> = dbg.hw_breakpoints.values().cloned().collect();
    let free_slot3 = (0..4u8).find(|i| !used3.contains(i));
    assert_eq!(free_slot3, Some(1));
}

#[test]
fn process_debug_event_tracks_threads() {
    let mut dbg = WindowsDebugger::new();
    dbg.state.attached_pid = Some(1234);

    // CREATE_THREAD
    let mut evt = DEBUG_EVENT::default();
    evt.dwProcessId = 1234;
    evt.dwThreadId = 5678;
    evt.dwDebugEventCode = CREATE_THREAD_DEBUG_EVENT;
    let (de, _) = dbg.process_debug_event(&evt);
    assert!(matches!(
        de,
        Some(DebugEvent::ThreadCreated { thread_id: 5678 })
    ));
    assert!(dbg.state.threads.contains_key(&5678));

    // EXIT_THREAD
    let mut evt2 = DEBUG_EVENT::default();
    evt2.dwProcessId = 1234;
    evt2.dwThreadId = 5678;
    evt2.dwDebugEventCode = EXIT_THREAD_DEBUG_EVENT;
    let (de2, _) = dbg.process_debug_event(&evt2);
    assert!(matches!(
        de2,
        Some(DebugEvent::ThreadExited { thread_id: 5678 })
    ));
    assert!(!dbg.state.threads.contains_key(&5678));
}

#[test]
fn process_debug_event_tracks_modules() {
    let mut dbg = WindowsDebugger::new();
    dbg.state.attached_pid = Some(1234);

    // LOAD_DLL
    let mut evt = DEBUG_EVENT::default();
    evt.dwProcessId = 1234;
    evt.dwThreadId = 1;
    evt.dwDebugEventCode = LOAD_DLL_DEBUG_EVENT;
    evt.u.LoadDll.lpBaseOfDll = 0x7ff00000 as *mut c_void;
    let (de, _) = dbg.process_debug_event(&evt);
    assert!(
        matches!(
            de,
            Some(DebugEvent::DllLoaded {
                base_address: 0x7ff00000,
                ..
            })
        ),
        "expected DllLoaded, got {:?}",
        de
    );
    assert!(dbg.state.modules.contains_key(&0x7ff00000));

    // UNLOAD_DLL
    let mut evt2 = DEBUG_EVENT::default();
    evt2.dwProcessId = 1234;
    evt2.dwThreadId = 1;
    evt2.dwDebugEventCode = UNLOAD_DLL_DEBUG_EVENT;
    evt2.u.UnloadDll.lpBaseOfDll = 0x7ff00000 as *mut c_void;
    let (de2, _) = dbg.process_debug_event(&evt2);
    assert!(matches!(
        de2,
        Some(DebugEvent::DllUnloaded {
            base_address: 0x7ff00000
        })
    ));
    assert!(!dbg.state.modules.contains_key(&0x7ff00000));
}

#[test]
fn process_debug_event_exception_sets_suspended() {
    let mut dbg = WindowsDebugger::new();
    dbg.state.attached_pid = Some(1234);
    dbg.state.status = DebugStatus::Running;

    let mut evt = DEBUG_EVENT::default();
    evt.dwProcessId = 1234;
    evt.dwThreadId = 1;
    evt.dwDebugEventCode = EXCEPTION_DEBUG_EVENT;
    evt.u.Exception.ExceptionRecord.ExceptionCode = NTSTATUS(EXCEPTION_BREAKPOINT_CODE as i32);
    evt.u.Exception.ExceptionRecord.ExceptionAddress = 0x401000 as *mut c_void;
    let (de, _) = dbg.process_debug_event(&evt);
    assert!(
        matches!(
            de,
            Some(DebugEvent::BreakpointHit {
                address: 0x401000,
                thread_id: 1
            })
        ),
        "expected BreakpointHit, got {:?}",
        de
    );
    assert_eq!(dbg.state.status, DebugStatus::Suspended);
    assert_eq!(dbg.state.last_thread_id, Some(1));
}

#[test]
fn read_debug_string_parses_ascii() {
    // Build an OUTPUT_DEBUG_STRING_INFO manually and test the parsing logic
    let raw = b"Hello world\0extra";
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let msg = String::from_utf8_lossy(&raw[..end]).to_string();
    assert_eq!(msg, "Hello world");
}

#[test]
fn read_debug_string_parses_unicode() {
    let text = "Hello\0world";
    let u16s: Vec<u16> = text.encode_utf16().collect();
    let bytes: Vec<u8> = u16s.iter().flat_map(|&c| c.to_le_bytes()).collect();
    let parsed: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .take_while(|&c| c != 0)
        .collect();
    assert_eq!(String::from_utf16_lossy(&parsed), "Hello");
}

#[test]
fn windows_native_backend_launches_steps_and_accesses_target() {
    let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());
    let command = vec!["/C".to_string(), "ping -n 10 127.0.0.1 >NUL".to_string()];

    let result = (|| -> FissionResult<()> {
        debugger.launch(r"C:\Windows\System32\cmd.exe", &command)?;
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut stopped_at_breakpoint = false;
        while std::time::Instant::now() < deadline {
            if let Some(event) = debugger.poll_event(500)? {
                if matches!(
                    event,
                    fission_dynamic::debug::types::DebugEvent::BreakpointHit { .. }
                ) {
                    stopped_at_breakpoint = true;
                    break;
                }
                debugger.continue_execution()?;
            }
        }
        assert!(
            stopped_at_breakpoint,
            "launch did not reach the initial breakpoint"
        );
        // Polling must not bypass an uncontinued debug event: it reports
        // no new event (a frozen process raises none) and leaves the
        // target suspended on the one it has, still to be continued.
        assert!(
            matches!(debugger.poll_event(0), Ok(None)),
            "polling must not bypass an uncontinued debug event"
        );
        assert_eq!(
            debugger.get_state().status,
            fission_dynamic::debug::types::DebugStatus::Suspended,
            "the target stays suspended on the pending event"
        );

        let thread_id = debugger
            .get_state()
            .last_thread_id
            .ok_or_else(|| FissionError::debug("debug event did not identify a thread"))?;
        let registers = debugger.fetch_registers(thread_id)?;
        assert_ne!(registers.pc, 0, "target instruction pointer is unavailable");
        let original_byte = debugger.read_memory(registers.pc, 1)?[0];
        assert_ne!(original_byte, 0xCC, "test address already contains INT3");
        debugger.set_registers(thread_id, &registers)?;
        let restored_registers = debugger.fetch_registers(thread_id)?;
        assert_eq!(
            restored_registers.pc,
            registers.pc,
            "register context round-trip changed PC (before RIP={:?}, EIP={:?}; after RIP={:?}, EIP={:?})",
            registers.get("RIP"),
            registers.get("EIP"),
            restored_registers.get("RIP"),
            restored_registers.get("EIP"),
        );

        debugger.set_sw_breakpoint(registers.pc)?;
        assert_eq!(debugger.read_memory(registers.pc, 1)?, [original_byte]);
        assert!(debugger.disable_breakpoint(registers.pc)?);
        assert_eq!(debugger.read_memory(registers.pc, 1)?, [original_byte]);
        assert!(debugger.enable_breakpoint(registers.pc)?);
        assert_eq!(debugger.read_memory(registers.pc, 1)?, [original_byte]);
        debugger.remove_sw_breakpoint(registers.pc)?;
        assert_eq!(debugger.read_memory(registers.pc, 1)?, [original_byte]);
        debugger.single_step()?;

        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut stepped = false;
        while std::time::Instant::now() < deadline {
            if let Some(event) = debugger.poll_event(500)? {
                if matches!(
                    event,
                    fission_dynamic::debug::types::DebugEvent::SingleStep { .. }
                ) {
                    stepped = true;
                    break;
                }
                debugger.continue_execution()?;
            }
        }
        assert!(stepped, "single-step did not produce a single-step event");
        debugger.continue_execution()?;
        Ok(())
    })();

    let _ = debugger.terminate();
    assert!(
        result.is_ok(),
        "native debugger launch/step path failed: {result:?}"
    );
}

/// `process_debug_event` applies the shared thread-selection contract.
/// No process is involved; the name puts it in the pre-merge Windows job.
#[test]
fn windows_native_backend_event_thread_selection_without_a_process() {
    let raw = |thread_id: u32, code| {
        let mut event = DEBUG_EVENT::default();
        event.dwProcessId = 1234;
        event.dwThreadId = thread_id;
        event.dwDebugEventCode = code;
        event
    };
    let mut dbg = WindowsDebugger::new();
    dbg.state.attached_pid = Some(1234);
    assert_eq!(
        dbg.process_debug_event(&raw(1, CREATE_PROCESS_DEBUG_EVENT))
            .1,
        DBG_CONTINUE
    );
    assert_eq!(dbg.state.main_thread_id, Some(1));
    assert_eq!(dbg.state.selected_thread_id(), Some(1));
    assert_eq!(
        dbg.process_debug_event(&raw(7, CREATE_THREAD_DEBUG_EVENT))
            .1,
        DBG_CONTINUE
    );
    assert_eq!(dbg.state.selected_thread_id(), Some(7));

    // Main selected explicitly; then thread 7 raises a breakpoint.
    dbg.set_current_thread(1).expect("main is tracked");
    let (event, _) =
        dbg.process_debug_event(&exception_event(7, EXCEPTION_BREAKPOINT_CODE, 0x401000));
    assert!(matches!(
        event,
        Some(DebugEvent::BreakpointHit { thread_id: 7, .. })
    ));
    assert_eq!(dbg.state.selected_thread_id(), Some(7), "the new stop wins");
    assert_eq!(dbg.state.last_thread_id, Some(7));
    assert_eq!(dbg.last_stop.as_deref(), Some("breakpoint:0x401000"));
    assert!(dbg.set_current_thread(99).is_err());
    assert_eq!(dbg.state.selected_thread_id(), Some(7));

    // Thread 7 exits while selected: main is selected, 7 is gone, and
    // the exit is still continued on thread 7.
    assert_eq!(
        dbg.process_debug_event(&raw(7, EXIT_THREAD_DEBUG_EVENT)).1,
        DBG_CONTINUE
    );
    assert!(!dbg.state.threads.contains_key(&7));
    assert_eq!(dbg.state.selected_thread_id(), Some(1));
    assert_eq!(dbg.event_thread_id(), Some(7));
    assert_eq!(dbg.last_stop.as_deref(), Some("thread-exited"));
}

/// The debuggee of
/// `windows_native_backend_thread_selection_follows_the_newest_stop`, run
/// in a child copy of this test binary. A worker thread -- never the
/// process's main thread -- raises a breakpoint the debugger did not set,
/// then runs on through four `nop`s, the second of which the debugger
/// patches with its own breakpoint. Outside a debugger it does nothing.
#[test]
#[ignore = "debuggee; launched by windows_native_backend_thread_selection_follows_the_newest_stop"]
fn windows_two_thread_debuggee_entry() {
    // SAFETY: `IsDebuggerPresent` takes no arguments and reads a flag in this process's own PEB; it
    // has no preconditions.
    if !unsafe { windows::Win32::System::Diagnostics::Debug::IsDebuggerPresent() }.as_bool() {
        return;
    }
    // SAFETY: `int3` raises a breakpoint exception, which only happens (and is handled) when a
    // debugger is attached: the check above returns early otherwise. The `nop`s touch no registers,
    // memory or flags, so the asm block is sound whether or not the debugger patches them.
    let worker = std::thread::spawn(|| unsafe {
        std::arch::asm!("int3", "nop", "nop", "nop", "nop");
    });
    worker.join().expect("debuggee worker thread");
}

/// Wait for the next reported event and check the thread-selection
/// contract on it: a reported event selects its thread, an exiting thread
/// is never left selected, and the stop reason names the event.
fn next_checked_event(
    debugger: &mut dyn ExecutionBackend,
    deadline: std::time::Instant,
) -> FissionResult<DebugEvent> {
    while std::time::Instant::now() < deadline {
        let Some(event) = debugger.poll_event(500)? else {
            continue;
        };
        let state = debugger.get_state();
        match &event {
            DebugEvent::ThreadExited { thread_id } => {
                assert!(!state.threads.contains_key(thread_id), "{event:?}");
                assert_ne!(state.selected_thread_id(), Some(*thread_id), "{event:?}");
            }
            DebugEvent::ProcessExited { .. } => {
                assert_eq!(state.status, DebugStatus::Terminated);
            }
            _ => {
                assert_eq!(
                    state.current_thread_id, state.last_thread_id,
                    "a reported event selects its own thread: {event:?}"
                );
                if let DebugEvent::BreakpointHit { thread_id, .. }
                | DebugEvent::SingleStep { thread_id }
                | DebugEvent::ThreadCreated { thread_id } = &event
                {
                    assert_eq!(state.selected_thread_id(), Some(*thread_id), "{event:?}");
                }
                assert_eq!(state.status, DebugStatus::Suspended, "{event:?}");
            }
        }
        assert_eq!(
            debugger.stop_reason(),
            Some(fission_dynamic::debug::types::stop_reason_for_event(&event)),
            "the stop reason names the event just reported"
        );
        return Ok(event);
    }
    Err(FissionError::debug("timed out waiting for a debug event"))
}

/// Continue past every event until one matches; returns it, stopped.
fn continue_until(
    debugger: &mut dyn ExecutionBackend,
    what: &str,
    mut wanted: impl FnMut(&DebugEvent, &DebugState) -> FissionResult<bool>,
) -> FissionResult<DebugEvent> {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let event = next_checked_event(debugger, deadline)
            .map_err(|e| FissionError::debug(format!("{what}: {e}")))?;
        if wanted(&event, &debugger.get_state())? {
            return Ok(event);
        }
        if matches!(event, DebugEvent::ProcessExited { .. }) {
            return Err(FissionError::debug(format!(
                "{what}: the process exited first"
            )));
        }
        debugger.continue_execution()?;
    }
}

/// The thread a new stop happened on is the one registers, state and stop
/// reason describe; an explicit switch holds until the next stop; polling
/// a frozen target changes nothing; an exited thread is never selected.
#[test]
fn windows_native_backend_thread_selection_follows_the_newest_stop() {
    let exe = std::env::current_exe().expect("test binary path");
    let args = [
        "windows_two_thread_debuggee_entry",
        "--ignored",
        "--test-threads=1",
    ]
    .map(String::from);
    let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());

    let result = (|| -> FissionResult<()> {
        let debugger = debugger.as_mut();
        debugger.launch(exe.to_str().expect("UTF-8 test binary path"), &args)?;

        // 1. The loader breakpoint, on the main thread.
        let loader = continue_until(debugger, "loader breakpoint", |event, _| {
            Ok(matches!(event, DebugEvent::BreakpointHit { .. }))
        })?;
        let DebugEvent::BreakpointHit {
            address: loader_bp,
            thread_id: main,
        } = loader
        else {
            unreachable!()
        };
        let state = debugger.get_state();
        assert_eq!(
            state.main_thread_id,
            Some(main),
            "the loader breaks on main"
        );
        assert_eq!(state.selected_thread_id(), Some(main));
        assert_eq!(debugger.fetch_registers(main)?.pc, loader_bp + 1);
        assert_eq!(state.registers.as_ref().map(|r| r.pc), Some(loader_bp + 1));

        // Polling while frozen: nothing new, nothing changes.
        assert!(matches!(debugger.poll_event(0), Ok(None)));
        let after_poll = debugger.get_state();
        assert_eq!(after_poll.status, DebugStatus::Suspended);
        assert_eq!(after_poll.selected_thread_id(), Some(main));
        assert_eq!(
            debugger.stop_reason(),
            Some(format!("breakpoint:0x{loader_bp:x}"))
        );

        // 2. The worker's own INT3: a breakpoint raised by a thread
        // other than main and other than the one selected.
        debugger.continue_execution()?;
        let raised = continue_until(debugger, "worker INT3", |event, _| {
            Ok(matches!(event, DebugEvent::BreakpointHit { thread_id, .. } if *thread_id != main))
        })?;
        let DebugEvent::BreakpointHit {
            address: int3,
            thread_id: worker,
        } = raised
        else {
            unreachable!()
        };
        let state = debugger.get_state();
        assert!(state.threads.contains_key(&worker));
        assert_eq!(state.selected_thread_id(), Some(worker));
        assert_eq!(state.last_thread_id, Some(worker));
        let worker_regs = debugger.fetch_registers(worker)?;
        assert_eq!(worker_regs.pc, int3 + 1, "past the INT3 it raised");
        assert_eq!(state.registers.as_ref().map(|r| r.pc), Some(int3 + 1));

        // 3. An explicit switch to main: registers and the cached state
        // follow it; the stop and the event thread do not.
        debugger.set_current_thread(main)?;
        let state = debugger.get_state();
        assert_eq!(state.selected_thread_id(), Some(main));
        assert_eq!(state.last_thread_id, Some(worker));
        let main_regs = debugger.fetch_registers(main)?;
        assert_ne!(main_regs.pc, worker_regs.pc);
        assert_eq!(state.registers.as_ref().map(|r| r.pc), Some(main_regs.pc));
        assert_eq!(
            debugger.stop_reason(),
            Some(format!("breakpoint:0x{int3:x}"))
        );
        assert!(matches!(debugger.poll_event(0), Ok(None)));
        assert_eq!(debugger.get_state().selected_thread_id(), Some(main));
        assert!(debugger.set_current_thread(u32::MAX).is_err());
        assert_eq!(debugger.get_state().selected_thread_id(), Some(main));

        // A register write reaches the selected thread and no other.
        let r15 = main_regs.get("R15").expect("x64 debuggee");
        let mut written = main_regs.clone();
        written.set("R15", r15 ^ 0x5a5a_5a5a);
        debugger.set_registers(main, &written)?;
        assert_eq!(
            debugger.fetch_registers(main)?.get("R15"),
            Some(r15 ^ 0x5a5a_5a5a)
        );
        assert_eq!(
            debugger.fetch_registers(worker)?.get("R15"),
            worker_regs.get("R15")
        );
        debugger.set_registers(main, &main_regs)?;
        assert_eq!(debugger.fetch_registers(main)?.get("R15"), Some(r15));

        // 4. Our breakpoint on the worker's path, set while main is
        // selected: the worker's stop there selects the worker.
        let patched = int3 + 2;
        debugger.set_sw_breakpoint(patched)?;
        debugger.continue_execution()?;
        let hit = continue_until(debugger, "breakpoint on the worker", |event, _| {
            Ok(matches!(event, DebugEvent::BreakpointHit { address, .. } if *address == patched))
        })?;
        assert!(matches!(hit, DebugEvent::BreakpointHit { thread_id, .. } if thread_id == worker));
        let state = debugger.get_state();
        assert_eq!(
            state.selected_thread_id(),
            Some(worker),
            "the new stop wins"
        );
        assert_eq!(
            debugger.fetch_registers(worker)?.pc,
            patched,
            "back on the breakpoint"
        );
        assert_eq!(state.breakpoints[&patched].hits, 1);

        // Stepping main while the worker stands on our breakpoint would
        // run that INT3 again: refused, and nothing moves.
        debugger.set_current_thread(main)?;
        assert!(debugger.single_step().is_err());
        assert_eq!(debugger.get_state().status, DebugStatus::Suspended);
        assert!(matches!(debugger.poll_event(0), Ok(None)));

        // 5. Continue with the worker selected: it steps off the
        // breakpoint without a second hit, finishes and exits, and the
        // selection moves off it.
        debugger.set_current_thread(worker)?;
        debugger.continue_execution()?;
        continue_until(debugger, "worker exit", |event, _| {
            if matches!(event, DebugEvent::BreakpointHit { address, .. } if *address == patched) {
                return Err(FissionError::debug("the breakpoint was hit twice"));
            }
            Ok(matches!(event, DebugEvent::ThreadExited { thread_id } if *thread_id == worker))
        })?;
        let state = debugger.get_state();
        let selected = state
            .selected_thread_id()
            .expect("a live thread is selected");
        assert_ne!(selected, worker);
        assert!(state.threads.contains_key(&selected));
        debugger.fetch_registers(selected)?;
        assert!(
            state.breakpoints[&patched].enabled,
            "re-armed after the step-off"
        );

        // 6. Process exit.
        debugger.continue_execution()?;
        continue_until(debugger, "process exit", |event, _| {
            Ok(matches!(event, DebugEvent::ProcessExited { .. }))
        })?;
        assert_eq!(debugger.get_state().status, DebugStatus::Terminated);
        assert_eq!(debugger.stop_reason(), Some("exited".to_string()));
        Ok(())
    })();

    let _ = debugger.terminate();
    assert!(
        result.is_ok(),
        "thread selection on a live target failed: {result:?}"
    );
}

#[test]
fn windows_native_backend_attaches_and_detaches_child_process() {
    let mut child = std::process::Command::new(r"C:\Windows\System32\cmd.exe")
        .args(["/C", "ping -n 10 127.0.0.1 >NUL"])
        .spawn()
        .expect("spawn debugger test target");
    let mut debugger: Box<dyn ExecutionBackend> = Box::new(WindowsDebugger::new());

    let result = (|| -> FissionResult<()> {
        debugger.attach(child.id())?;
        assert_eq!(debugger.attached_pid(), Some(child.id()));
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut received_event = false;
        while std::time::Instant::now() < deadline {
            if debugger.poll_event(500)?.is_some() {
                received_event = true;
                break;
            }
        }
        assert!(received_event, "attach did not produce a debug event");
        debugger.continue_execution()?;
        debugger.detach()?;
        assert!(!debugger.is_attached());
        Ok(())
    })();

    let _ = child.kill();
    let _ = child.wait();
    assert!(
        result.is_ok(),
        "native debugger attach/detach path failed: {result:?}"
    );
}

#[test]
fn pe_imports_32bit_ordinal_flag_does_not_abort_enumeration() {
    let mut dbg = WindowsDebugger::new();
    let base = 0x10000u64;

    // DOS header
    let mut dos = [0u8; 64];
    dos[60..64].copy_from_slice(&0x40u32.to_le_bytes()); // e_lfanew = 0x40
    dbg.set_test_memory(base, &dos);

    // PE signature
    dbg.set_test_memory(base + 0x40, b"PE\0\0");

    // COFF header (20 bytes at 0x44): machine = 0x014c (i386), size_optional = 224
    let mut coff = [0u8; 20];
    coff[0..2].copy_from_slice(&0x014cu16.to_le_bytes());
    coff[16..18].copy_from_slice(&224u16.to_le_bytes());
    dbg.set_test_memory(base + 0x44, &coff);

    // Optional header starts at 0x58.
    // DataDirectory offset for 32-bit = 0x58 + 96 = 0xB8.
    // DataDirectory[1] (Imports) is at 0xB8 + 8 = 0xC0.
    // import_rva = 0x2000, size = 40
    dbg.set_test_memory(base + 0xC0, &0x2000u32.to_le_bytes());
    dbg.set_test_memory(base + 0xC4, &40u32.to_le_bytes());

    // Import Directory at 0x12000:
    // desc 0: orig_first_thunk = 0x3000, name_rva = 0x2500, first_thunk = 0x4000
    let mut desc = [0u8; 40];
    desc[0..4].copy_from_slice(&0x3000u32.to_le_bytes());
    desc[12..16].copy_from_slice(&0x2500u32.to_le_bytes());
    desc[16..20].copy_from_slice(&0x4000u32.to_le_bytes());
    // Remaining 20 bytes are zero (null descriptor terminator)
    dbg.set_test_memory(base + 0x2000, &desc);

    // DLL name at 0x12500
    dbg.set_test_memory(base + 0x2500, b"ws2_32.dll\0");

    // Thunk table at 0x13000:
    // Thunk 0: 0x80000001 (IMAGE_ORDINAL_FLAG32 | ordinal 1)
    // Thunk 1: 0x00005000 (Name import)
    // Thunk 2: 0 (terminator)
    dbg.set_test_memory(base + 0x3000, &0x80000001u32.to_le_bytes());
    dbg.set_test_memory(base + 0x3004, &0x00005000u32.to_le_bytes());
    dbg.set_test_memory(base + 0x3008, &0u32.to_le_bytes());

    // Hint/Name entry at 0x15000: hint = 0, name = "socket\0"
    let mut hint_name = vec![0u8, 0];
    hint_name.extend_from_slice(b"socket\0");
    dbg.set_test_memory(base + 0x5000, &hint_name);

    let imports = dbg
        .get_module_imports(base)
        .expect("parse 32-bit PE imports");
    assert_eq!(imports.len(), 2);

    // Thunk 0: ordinal import
    assert_eq!(imports[0].module, "ws2_32.dll");
    assert_eq!(imports[0].ordinal, Some(1));
    assert_eq!(imports[0].name, None);
    assert_eq!(imports[0].address, base + 0x4000);

    // Thunk 1: name import
    assert_eq!(imports[1].module, "ws2_32.dll");
    assert_eq!(imports[1].ordinal, None);
    assert_eq!(imports[1].name.as_deref(), Some("socket"));
    assert_eq!(imports[1].address, base + 0x4004);
}

#[test]
fn pe_exports_base_ordinal_and_ordinal_only_and_forwarders() {
    let mut dbg = WindowsDebugger::new();
    let base = 0x140000000u64;

    // DOS header
    let mut dos = [0u8; 64];
    dos[60..64].copy_from_slice(&0x40u32.to_le_bytes());
    dbg.set_test_memory(base, &dos);

    // PE signature
    dbg.set_test_memory(base + 0x40, b"PE\0\0");

    // COFF header: machine = 0x8664, size_optional = 240
    let mut coff = [0u8; 20];
    coff[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
    coff[16..18].copy_from_slice(&240u16.to_le_bytes());
    dbg.set_test_memory(base + 0x44, &coff);

    // Optional header starts at 0x58.
    // DataDirectory offset for 64-bit = 0x58 + 112 = 0xC8.
    // DataDirectory[0] (Exports) is at 0xC8.
    // export_rva = 0x2000, export_size = 0x100
    dbg.set_test_memory(base + 0xC8, &0x2000u32.to_le_bytes());
    dbg.set_test_memory(base + 0xCC, &0x100u32.to_le_bytes());

    // Export Directory Table at 0x140002000 (40 bytes):
    // Base = 100 (offset 16)
    // NumberOfFunctions = 3 (offset 20)
    // NumberOfNames = 1 (offset 24)
    // AddressOfFunctions = 0x3000 (offset 28)
    // AddressOfNames = 0x3100 (offset 32)
    // AddressOfNameOrdinals = 0x3200 (offset 36)
    let mut ed = [0u8; 40];
    ed[16..20].copy_from_slice(&100u32.to_le_bytes());
    ed[20..24].copy_from_slice(&3u32.to_le_bytes());
    ed[24..28].copy_from_slice(&1u32.to_le_bytes());
    ed[28..32].copy_from_slice(&0x3000u32.to_le_bytes());
    ed[32..36].copy_from_slice(&0x3100u32.to_le_bytes());
    ed[36..40].copy_from_slice(&0x3200u32.to_le_bytes());
    dbg.set_test_memory(base + 0x2000, &ed);

    // AddressOfFunctions at 0x3000 (3 entries, 4 bytes each):
    // func 0: RVA 0x4000 (code)
    // func 1: RVA 0x4040 (code, ordinal-only)
    // func 2: RVA 0x2050 (inside [0x2000, 0x2100) -> forwarder)
    dbg.set_test_memory(base + 0x3000, &0x4000u32.to_le_bytes());
    dbg.set_test_memory(base + 0x3004, &0x4040u32.to_le_bytes());
    dbg.set_test_memory(base + 0x3008, &0x2050u32.to_le_bytes());

    // Forwarder string at 0x2050
    dbg.set_test_memory(base + 0x2050, b"NTDLL.RtlAllocateHeap\0");

    // AddressOfNames at 0x3100 (1 entry):
    // name 0: RVA 0x3300 ("ExportedFunc\0")
    dbg.set_test_memory(base + 0x3100, &0x3300u32.to_le_bytes());
    dbg.set_test_memory(base + 0x3300, b"ExportedFunc\0");

    // AddressOfNameOrdinals at 0x3200 (1 entry, 2 bytes):
    // Maps name 0 to func_idx 0
    dbg.set_test_memory(base + 0x3200, &0u16.to_le_bytes());

    let exports = dbg
        .get_module_exports(base)
        .expect("parse 64-bit PE exports");
    assert_eq!(exports.len(), 3);

    // Func 0: named export, ordinal = Base (100) + 0 = 100
    assert_eq!(exports[0].name, "ExportedFunc");
    assert_eq!(exports[0].ordinal, Some(100));
    assert_eq!(exports[0].address, base + 0x4000);

    // Func 1: ordinal-only export, ordinal = Base (100) + 1 = 101
    assert_eq!(exports[1].name, "");
    assert_eq!(exports[1].ordinal, Some(101));
    assert_eq!(exports[1].address, base + 0x4040);

    // Func 2: forwarder export, ordinal = Base (100) + 2 = 102
    // Since NTDLL is not in loaded modules, address is 0 (not pointing to ASCII forwarder string!)
    assert_eq!(exports[2].ordinal, Some(102));
    assert_eq!(exports[2].address, 0);
}

#[test]
fn step_out_finds_frame_return_address() {
    let mut dbg = WindowsDebugger::new();
    dbg.is_wow64 = Some(true);

    // 32-bit WOW64: EBP points to saved frame, [EBP + 4] has return address
    let mut regs = RegisterState::at(0x401050);
    regs.set("ESP", 0x1000);
    regs.set("EBP", 0x1020);

    // At [EBP + 4] = 0x1024, return address = 0x402000
    dbg.set_test_memory(0x1024, &0x402000u32.to_le_bytes());
    // Map target memory so memory check passes
    dbg.set_test_memory(0x402000, &[0x90]);

    let ret_addr = dbg
        .find_return_address(1, &regs)
        .expect("find return address");
    assert_eq!(ret_addr, 0x402000);
}

#[test]
fn read_memory_hides_armed_breakpoints_and_rejects_duplicate_bp() {
    let mut dbg = debugger_with_breakpoint();
    // Spanning read around 0x401000 must return the original 4-byte prologue.
    assert_eq!(
        dbg.read_memory(0x401000, 4).unwrap(),
        [0x55, 0x48, 0x89, 0xE5]
    );
    assert_eq!(
        dbg.read_raw_memory(0x401000, 4).unwrap(),
        [0xCC, 0x48, 0x89, 0xE5]
    );
    // Setting a second breakpoint at the same address is rejected before patching.
    assert!(dbg.set_sw_breakpoint(0x401000).is_err());
    assert_eq!(dbg.state.breakpoints[&0x401000].original_byte, 0x55);
}

#[test]
fn restore_armed_software_breakpoints_restores_memory_and_clears_step_off() {
    let mut dbg = debugger_with_breakpoint();
    dbg.set_sw_breakpoint(0x401002).expect("second breakpoint");
    dbg.disable_breakpoint(0x401002).expect("disable second");
    dbg.step_off = Some(StepOffBreakpoint {
        thread_id: 7,
        address: 0x401000,
        report: false,
    });

    dbg.restore_armed_software_breakpoints()
        .expect("restore armed breakpoints");

    assert_eq!(
        dbg.read_raw_memory(0x401000, 4).unwrap(),
        [0x55, 0x48, 0x89, 0xE5]
    );
    assert!(!dbg.state.breakpoints[&0x401000].enabled);
    assert!(dbg.step_off.is_none());
}
