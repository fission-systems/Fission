#![cfg(all(target_os = "linux", feature = "interactive_runtime"))]

use fission_dynamic::debug::platform::linux::LinuxDebugger;
use fission_dynamic::debug::{DebugEvent, DebugStatus, ExecutionBackend};

#[test]
fn launch_stops_at_exec_reports_creation_and_runs_with_arguments() {
    let mut debugger = LinuxDebugger::new();
    let args = vec!["-c".to_string(), "exit 23".to_string()];

    let pid = debugger
        .launch("/bin/sh", &args)
        .expect("launch child under ptrace");

    assert_eq!(debugger.attached_pid(), Some(pid));
    assert_eq!(debugger.state().attached_pid, Some(pid));
    assert_eq!(debugger.state().main_thread_id, Some(pid));
    assert_eq!(debugger.state().current_thread_id, Some(pid));
    assert_eq!(debugger.state().status, DebugStatus::Suspended);
    assert!(debugger.fetch_registers(pid).expect("initial registers").pc > 0);

    assert!(matches!(
        debugger.poll_event(0).expect("initial process event"),
        Some(DebugEvent::ProcessCreated {
            pid: event_pid,
            main_thread_id,
        }) if event_pid == pid && main_thread_id == pid
    ));

    debugger.continue_execution().expect("continue child");
    assert!(matches!(
        debugger.poll_event(5_000).expect("child exit event"),
        Some(DebugEvent::ProcessExited { exit_code: 23 })
    ));
    assert_eq!(debugger.state().status, DebugStatus::Terminated);
    assert_eq!(debugger.attached_pid(), None);
    assert_eq!(debugger.state().attached_pid, None);
}

#[test]
fn failed_launch_does_not_attach_a_nonexistent_child() {
    let mut debugger = LinuxDebugger::new();

    let error = debugger
        .launch("/definitely/not/a/fission-launch-target", &[])
        .expect_err("missing executable must fail");

    assert!(error.to_string().contains("launch"), "{error}");
    assert_eq!(debugger.attached_pid(), None);
    assert_eq!(debugger.state().status, DebugStatus::Detached);
}

// ---------------------------------------------------------------------------
// Signals the tracee stopped for are delivered on resume and detach (#1516).
//
// ptrace holds every signal back from a tracee until the tracer restarts it,
// and delivers it only if the restart passes it on. A debugger that restarts
// with 0 silently takes the signal away: a handler never runs, a default
// action never happens. The target is a C program built here; it reports its
// handler's address, stops itself so the test can set up, then raises the
// signal and exits with 42 if its handler ran and 0 if not.

const SIGUSR1: u32 = 10;
const SIGSTOP: u32 = 19;
const SIGTSTP: u32 = 20;

const SIGNAL_TARGET: &str = r#"
#include <signal.h>
#include <stdio.h>
#include <string.h>
static volatile sig_atomic_t handled;
__attribute__((noinline)) static void on_usr1(int signal) { (void)signal; handled++; }
static void report(const char *path, const char *format, unsigned long value) {
    FILE *f = fopen(path, "w");
    fprintf(f, format, value);
    fclose(f);
}
int main(int argc, char **argv) {
    (void)argc;
    const char *mode = argv[1];
    if (strcmp(mode, "handler") == 0) signal(SIGUSR1, on_usr1);
    report(argv[2], "%lx\n", (unsigned long)&on_usr1);
    raise(SIGSTOP);
    raise(strcmp(mode, "tstp") == 0 ? SIGTSTP : SIGUSR1);
    report(argv[3], "%lu\n", handled ? 42 : 0);
    return handled ? 42 : 0;
}
"#;

struct SignalTarget {
    binary: std::path::PathBuf,
    address_file: std::path::PathBuf,
    result_file: std::path::PathBuf,
}

fn build_signal_target(name: &str) -> SignalTarget {
    let dir = std::env::temp_dir().join(format!(
        "fission-linux-signal-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("target.c");
    std::fs::write(&source, SIGNAL_TARGET).unwrap();
    let binary = dir.join("target");
    let status = std::process::Command::new("cc")
        .arg("-O0")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .status()
        .expect("a C compiler is needed for the live signal tests");
    assert!(status.success(), "the signal target must compile");
    SignalTarget {
        binary,
        address_file: dir.join("address.txt"),
        result_file: dir.join("result.txt"),
    }
}

fn next_event(debugger: &mut LinuxDebugger) -> DebugEvent {
    debugger
        .poll_event(10_000)
        .expect("poll_event")
        .expect("a debug event within 10 seconds")
}

/// Kills the target when a test fails part way. A target left stopped (in a
/// group stop, say) keeps the test's output pipe open, and the run then hangs
/// until it times out instead of reporting the failure.
struct KillOnPanic(u32);

impl Drop for KillOnPanic {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", &self.0.to_string()])
                .status();
        }
    }
}

/// Launch the target in `mode` and run it to the stop it raises for itself.
/// Returns the debugger, the handler's address and the failure guard.
fn launch_to_setup_stop(target: &SignalTarget, mode: &str) -> (LinuxDebugger, u64, KillOnPanic) {
    let mut debugger = LinuxDebugger::new();
    let args = [
        mode.to_string(),
        target.address_file.display().to_string(),
        target.result_file.display().to_string(),
    ];
    let pid = debugger
        .launch(target.binary.to_str().unwrap(), &args)
        .expect("launch the signal target");
    let guard = KillOnPanic(pid);
    assert!(matches!(
        next_event(&mut debugger),
        DebugEvent::ProcessCreated { .. }
    ));
    debugger
        .continue_execution()
        .expect("run to the setup stop");
    match next_event(&mut debugger) {
        DebugEvent::Exception { code, .. } => assert_eq!(code, SIGSTOP, "the setup stop"),
        other => panic!("expected the target's own SIGSTOP, got {other:?}"),
    }
    // SIGSTOP is not passed on: the debugger resuming is what lifts it.
    assert_eq!(debugger.pending_signal(), None);
    let address = std::fs::read_to_string(&target.address_file).expect("handler address");
    let handler = u64::from_str_radix(address.trim(), 16).expect("hex handler address");
    (debugger, handler, guard)
}

/// Continue from the setup stop to the stop for the raised signal.
fn run_to_signal(debugger: &mut LinuxDebugger, signal: u32) {
    debugger.continue_execution().expect("run to the signal");
    match next_event(debugger) {
        DebugEvent::Exception { code, .. } => assert_eq!(code, signal),
        other => panic!("expected the stop for signal {signal}, got {other:?}"),
    }
    assert_eq!(debugger.pending_signal(), Some(signal));
}

fn exit_code_after_continue(debugger: &mut LinuxDebugger) -> u32 {
    debugger.continue_execution().expect("continue");
    match next_event(debugger) {
        DebugEvent::ProcessExited { exit_code } => exit_code,
        other => panic!("expected the target to exit, got {other:?}"),
    }
}

#[test]
fn a_reported_signal_reaches_its_handler_on_continue() {
    let target = build_signal_target("continue");
    let (mut debugger, _, _guard) = launch_to_setup_stop(&target, "handler");
    run_to_signal(&mut debugger, SIGUSR1);
    assert_eq!(
        exit_code_after_continue(&mut debugger),
        42,
        "the handler ran"
    );
    assert_eq!(debugger.pending_signal(), None);
}

#[test]
fn a_reported_signal_with_no_handler_takes_its_default_action() {
    let target = build_signal_target("default");
    let (mut debugger, _, _guard) = launch_to_setup_stop(&target, "default");
    run_to_signal(&mut debugger, SIGUSR1);
    // SIGUSR1's default action terminates the process.
    assert_eq!(exit_code_after_continue(&mut debugger), 128 + SIGUSR1);
}

#[test]
fn discarding_the_pending_signal_withholds_it_from_the_target() {
    let target = build_signal_target("discard");
    let (mut debugger, _, _guard) = launch_to_setup_stop(&target, "handler");
    run_to_signal(&mut debugger, SIGUSR1);
    assert_eq!(debugger.discard_pending_signal().unwrap(), Some(SIGUSR1));
    assert_eq!(debugger.pending_signal(), None);
    assert_eq!(
        debugger.discard_pending_signal().unwrap(),
        None,
        "only once"
    );
    assert_eq!(exit_code_after_continue(&mut debugger), 0, "no handler ran");
}

#[test]
fn a_single_step_from_a_signal_stop_enters_the_handler() {
    let target = build_signal_target("step");
    let (mut debugger, handler, _guard) = launch_to_setup_stop(&target, "handler");
    run_to_signal(&mut debugger, SIGUSR1);
    debugger.single_step().expect("step");
    match next_event(&mut debugger) {
        DebugEvent::SingleStep { .. } => {}
        other => panic!("expected a single step, got {other:?}"),
    }
    let pid = debugger.attached_pid().unwrap();
    assert_eq!(
        debugger.fetch_registers(pid).unwrap().pc,
        handler,
        "the step delivered the signal and stopped at the handler"
    );
    assert_eq!(debugger.pending_signal(), None, "delivered once");
    assert_eq!(exit_code_after_continue(&mut debugger), 42);
}

#[test]
fn a_breakpoint_in_the_handler_is_hit_once_the_signal_is_delivered() {
    let target = build_signal_target("breakpoint");
    let (mut debugger, handler, _guard) = launch_to_setup_stop(&target, "handler");
    debugger
        .set_sw_breakpoint(handler)
        .expect("breakpoint on the handler");
    run_to_signal(&mut debugger, SIGUSR1);
    debugger.continue_execution().expect("deliver the signal");
    match next_event(&mut debugger) {
        DebugEvent::BreakpointHit { address, .. } => assert_eq!(address, handler),
        other => panic!("expected the handler's breakpoint, got {other:?}"),
    }
    assert_eq!(debugger.pending_signal(), None, "a breakpoint owes nothing");
    // Stepping off the breakpoint and running on: the handler finishes.
    assert_eq!(exit_code_after_continue(&mut debugger), 42);
    let hits: Vec<u64> = debugger.list_breakpoints().iter().map(|b| b.hits).collect();
    assert_eq!(hits, [1], "one arrival, one hit");
}

#[test]
fn detach_delivers_the_pending_signal() {
    let target = build_signal_target("detach");
    let (mut debugger, _, _guard) = launch_to_setup_stop(&target, "handler");
    run_to_signal(&mut debugger, SIGUSR1);
    debugger.detach().expect("detach");
    assert_eq!(debugger.pending_signal(), None);

    // The target is no longer ours to wait for; it reports how it ended.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let result = loop {
        if let Ok(text) = std::fs::read_to_string(&target.result_file) {
            if text.ends_with('\n') {
                break text;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the detached target never finished"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    assert_eq!(result.trim(), "42", "the handler ran after detach");
}

/// A stopping signal with no handler is delivered once and then stops the
/// target in a job-control group stop. That second stop is not a delivery and
/// owes the target nothing: passing the signal on again would stop it again
/// for ever.
#[test]
fn a_group_stop_is_reported_but_owes_the_target_nothing() {
    let target = build_signal_target("tstp");
    let (mut debugger, _, _guard) = launch_to_setup_stop(&target, "tstp");
    run_to_signal(&mut debugger, SIGTSTP);
    debugger.continue_execution().expect("deliver SIGTSTP");
    match next_event(&mut debugger) {
        DebugEvent::Exception { code, .. } => assert_eq!(code, SIGTSTP, "the group stop"),
        other => panic!("expected the group stop, got {other:?}"),
    }
    assert_eq!(debugger.pending_signal(), None);
    assert_eq!(exit_code_after_continue(&mut debugger), 0);
}
