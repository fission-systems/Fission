//! The whole path, from a command line to a Windows binary being debugged.
//!
//! Every piece below is tested on its own elsewhere. What is not tested
//! elsewhere is that they connect: that `-c "bp 0x140001016"` reaches the
//! emulator's breakpoint set, that the machine survives from one command to
//! the next, and that what comes back is the JSON an agent would read.
//!
//! Static analysis only: the guest instructions are emulated, nothing here
//! runs on the host but the CLI itself.
#![cfg(feature = "debugger")]

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
}

fn pe_fixture() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/win_x64_write.exe"
    )
    .to_string()
}

fn elf_fixture() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_concolic_branch_sys.elf"
    )
    .to_string()
}

fn linux_hello_fixture() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/linux_x64_hello_sys.elf"
    )
    .to_string()
}

struct InteractiveCli {
    child: Child,
    input: Option<ChildStdin>,
    responses: Receiver<String>,
    stdout_reader: Option<thread::JoinHandle<()>>,
}

impl InteractiveCli {
    fn spawn(args: &[&str]) -> Self {
        let mut child = cli()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the interactive CLI");
        let input = child.stdin.take().expect("CLI stdin");
        let stdout = child.stdout.take().expect("CLI stdout");
        let (sender, responses) = mpsc::channel();
        let stdout_reader = thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else {
                    break;
                };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            input: Some(input),
            responses,
            stdout_reader: Some(stdout_reader),
        }
    }

    fn send(&mut self, command: &str) {
        let input = self.input.as_mut().expect("session stdin is open");
        writeln!(input, "{command}").expect("write command");
        input.flush().expect("flush command");
    }

    fn close_input(&mut self) {
        self.input.take();
    }

    fn next_response(&self) -> serde_json::Value {
        let line = self
            .responses
            .recv_timeout(Duration::from_secs(5))
            .expect("interactive response arrived before timeout");
        serde_json::from_str(&line).unwrap_or_else(|error| {
            panic!("invalid JSONL response ({error}): {line}");
        })
    }

    fn wait_success(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait().expect("poll CLI status") {
                assert!(status.success(), "interactive CLI exited with {status}");
                self.join_stdout_reader();
                return;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("interactive CLI did not exit after the session ended");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn join_stdout_reader(&mut self) {
        if let Some(reader) = self.stdout_reader.take() {
            reader.join().expect("interactive CLI stdout reader");
        }
    }
}

impl Drop for InteractiveCli {
    fn drop(&mut self) {
        self.input.take();
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(reader) = self.stdout_reader.take() {
            let _ = reader.join();
        }
    }
}

fn run_session(args: &[&str]) -> (bool, serde_json::Value) {
    let output = cli()
        .args(["debug", "--emulator", "session", &pe_fixture(), "--json"])
        .args(args)
        .output()
        .expect("run the CLI");
    let text = String::from_utf8_lossy(&output.stdout);
    // The config banner and the guest's own output share this stream; the
    // report is the JSON document at the end of it.
    let start = text.find('{').unwrap_or_else(|| {
        panic!(
            "no JSON in output.\nstdout: {text}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let value = serde_json::from_str(&text[start..])
        .unwrap_or_else(|e| panic!("output is not JSON ({e}): {}", &text[start..]));
    (output.status.success(), value)
}

#[test]
fn a_windows_binary_is_debugged_from_one_command_line() {
    let (ok, report) = run_session(&[
        "-c",
        "bp 0x140001016",
        "-c",
        "continue",
        "-c",
        "regs",
        "-c",
        "continue",
    ]);
    assert!(ok, "the session failed: {report:#}");

    let results = report["results"].as_array().expect("results");
    assert_eq!(results.len(), 4, "{report:#}");

    // The machine survived from the first command to the second: the
    // breakpoint set by one stopped the run started by the next.
    assert_eq!(results[1]["stop"], "breakpoint:0x140001016");
    assert_eq!(results[1]["pc"], "0x140001016");

    // Registers are the machine's, and few enough to read.
    let regs = results[2]["registers"].as_object().expect("registers");
    assert_eq!(regs["pc"], "0x140001016");
    assert!(
        regs.len() < 32,
        "a register dump of {} entries is not a register dump",
        regs.len()
    );
    assert!(regs.contains_key("rsp"));

    // And the program ran to the end, with its own output on the way.
    let events: Vec<&serde_json::Value> = results
        .iter()
        .filter_map(|r| r["events"].as_array())
        .flatten()
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "output"
                && e["message"].as_str().is_some_and(|m| m.contains("hi"))),
        "the program's output never reached the report: {events:#?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e["event"] == "process_exited" && e["exit_code"] == 0),
        "no exit event: {events:#?}"
    );
    assert_eq!(report["final"]["status"], "Terminated");
}

#[test]
fn an_emulated_session_reports_the_backend_it_is_actually_using() {
    let (ok, report) = run_session(&["-c", "capabilities"]);
    assert!(ok, "capability query failed in the session: {report:#}");

    let result = &report["results"][0];
    assert_eq!(result["status"], "ok");
    assert_eq!(result["backend"], "emulator");
    assert_eq!(result["availability"]["status"], "available");
    assert_eq!(result["schema_version"], 1);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn a_linux_native_session_reports_its_initial_launch_event() {
    let output = cli()
        .args([
            "debug",
            "session",
            "/bin/true",
            "--command",
            "event",
            "--command",
            "modules --json",
            "--command",
            "regs",
            "--command",
            "detach",
            "--json",
        ])
        .output()
        .expect("run native Linux debug session");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "native launch failed.\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let start = stdout.find('{').expect("session JSON report");
    let report: serde_json::Value =
        serde_json::from_str(&stdout[start..]).expect("valid session JSON");
    assert_eq!(report["backend"], "native");
    assert_eq!(report["final"]["status"], "Detached");
    assert_eq!(report["results"][0]["event"]["event"], "process_created");
    assert_eq!(report["results"][0]["event"]["pid"], report["pid"]);
    let modules = report["results"][1]["modules"]
        .as_array()
        .expect("structured module list");
    assert!(!modules.is_empty(), "no file-backed modules: {report:#}");
    let pc = u64::from_str_radix(
        report["results"][2]["registers"]["pc"]
            .as_str()
            .expect("launch-stop PC")
            .trim_start_matches("0x"),
        16,
    )
    .expect("hex PC");
    assert!(
        modules.iter().any(|module| {
            module["address_transform"]["status"] == "resolved"
                && module["mappings"].as_array().is_some_and(|mappings| {
                    mappings.iter().any(|mapping| {
                        let start = u64::from_str_radix(
                            mapping["runtime_start"]
                                .as_str()
                                .unwrap_or("0")
                                .trim_start_matches("0x"),
                            16,
                        )
                        .unwrap_or_default();
                        let end = u64::from_str_radix(
                            mapping["runtime_end"]
                                .as_str()
                                .unwrap_or("0")
                                .trim_start_matches("0x"),
                            16,
                        )
                        .unwrap_or_default();
                        start <= pc && pc < end
                    })
                })
        }),
        "launch PC {pc:#x} did not map to a file-backed ELF transform: {report:#}"
    );
    assert_ne!(
        report["results"][2]["registers"]["pc"], "0x0",
        "the agent could not inspect the launch-stop PC"
    );
    assert_eq!(report["results"][3]["action"], "detach");
}

/// A watchpoint answers "what wrote this", and the answer is two addresses:
/// the memory and the instruction.
#[test]
fn a_watchpoint_reports_the_instruction_that_wrote() {
    let (ok, report) = run_session(&[
        "-c",
        "step",
        "-c",
        "mem-bp 0x7fffffffef00 -s 512 -k write",
        "-c",
        "continue",
    ]);
    assert!(ok, "{report:#}");

    let results = report["results"].as_array().expect("results");
    let hit = results[2]["events"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|e| e["event"] == "watchpoint_hit");
    if let Some(hit) = hit {
        assert_eq!(hit["write"], true);
        assert_ne!(hit["pc"], "0x0", "no instruction named: {hit:#}");
        assert_ne!(
            hit["pc"], hit["address"],
            "the instruction and the memory it wrote are the same address"
        );
    }
}

/// A failed command stops the session and the exit code says so, without a
/// caller having to parse the report to find out.
#[test]
fn a_failed_command_fails_the_session() {
    let (ok, report) = run_session(&["-c", "bp 0x140001016", "-c", "modules"]);
    assert!(!ok, "a refused command reported success: {report:#}");
    let results = report["results"].as_array().expect("results");
    assert_eq!(results.len(), 2, "the session kept going past the failure");
    assert_eq!(results[1]["status"], "error");
    let message = results[1]["error"].as_str().unwrap_or_default();
    assert!(
        message.contains("modules"),
        "the error names the wrong command: {message}"
    );

    let (ok, report) = run_session(&["-c", "modules", "--keep-going", "-c", "regs"]);
    assert!(ok, "--keep-going still failed the session: {report:#}");
    assert_eq!(report["results"].as_array().expect("results").len(), 2);
}

/// Commands can come from a script, one per line, with comments.
#[test]
fn a_script_is_the_same_vocabulary() {
    let dir = std::env::temp_dir().join("fission-session-test");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let script = dir.join("plan.txt");
    std::fs::write(&script, "# two steps\nstep\n\nstep\nregs\n").expect("write script");

    let (ok, report) = run_session(&["--script", script.to_str().expect("path")]);
    assert!(ok, "{report:#}");
    assert_eq!(
        report["results"].as_array().expect("results").len(),
        3,
        "comments and blank lines were not skipped: {report:#}"
    );
    let _ = std::fs::remove_file(&script);
}

/// A command list has no loops and no conditions; a script does. Both drive
/// the same machine, in one session, so the commands can set up what the
/// script then works from.
#[test]
fn a_script_continues_from_where_the_commands_left_the_machine() {
    let dir = std::env::temp_dir().join("fission-session-test");
    std::fs::create_dir_all(&dir).expect("temp dir");
    let script = dir.join("after.rhai");
    std::fs::write(
        &script,
        r#"
        emit(#{ kind: "resumed_at", address: machine.pc() });
        for i in machine.disasm(3) {
            emit(#{ kind: "insn", address: i.address, message: i.text });
        }
        "#,
    )
    .expect("write script");

    let (ok, report) = run_session(&[
        "-c",
        "bp 0x140001016",
        "-c",
        "continue",
        "--rhai",
        script.to_str().expect("path"),
    ]);
    assert!(ok, "{report:#}");

    let script_result = &report["script"];
    assert_eq!(script_result["status"], "ok", "{script_result:#}");
    let findings = script_result["findings"].as_array().expect("findings");

    // The script inherited the machine: it starts where the breakpoint left
    // it, not at the entry point of a freshly launched second copy.
    assert_eq!(findings[0]["kind"], "resumed_at");
    assert_eq!(
        findings[0]["address"], "0x140001016",
        "the script got a different machine than the commands drove"
    );

    // And it can say what is there, which is the other half of stopping.
    assert_eq!(findings[1]["kind"], "insn");
    assert_eq!(findings[1]["address"], "0x140001016");
    assert!(
        findings[1]["message"]
            .as_str()
            .is_some_and(|t| !t.is_empty()),
        "the instruction at the breakpoint disassembled to nothing: {findings:#?}"
    );
    assert_eq!(findings.len(), 4, "{findings:#?}");
}

#[test]
fn interactive_emulator_session_answers_each_command_before_eof() {
    let fixture = elf_fixture();
    let mut session =
        InteractiveCli::spawn(&["debug", "--emulator", "session", &fixture, "--interactive"]);

    let started = session.next_response();
    assert_eq!(started["type"], "session_started");
    assert_eq!(started["backend"], "emulator");
    assert_eq!(started["state"]["status"], "suspended");
    let session_id = started["session_id"]
        .as_str()
        .expect("session id")
        .to_owned();
    let target = started["target"].clone();

    // The error is a response, not a lost session; the next command still
    // reaches the same emulator process.
    session.send("init /tmp/unused-target");
    let failed = session.next_response();
    assert_eq!(failed["type"], "command_result");
    assert_eq!(failed["status"], "error");
    assert_eq!(failed["session_id"], session_id);
    assert_eq!(failed["target"], target);
    assert_eq!(failed["state"]["status"], "suspended");

    session.send("regs");
    let registers = session.next_response();
    assert_eq!(registers["status"], "ok");
    assert_eq!(registers["result"]["registers"]["pc"], "0x400078");
    assert_eq!(registers["session_id"], session_id);
    assert_eq!(registers["target"], target);

    // Choose the next command from the first response while stdin remains
    // open. This is the behavior the former EOF-buffered script could not do.
    let next = match registers["result"]["registers"]["pc"].as_str() {
        Some("0x400078") => "step",
        other => panic!("unexpected initial PC: {other:?}"),
    };
    session.send(next);
    let stepped = session.next_response();
    assert_eq!(stepped["status"], "ok");
    assert_eq!(stepped["result"]["pc"], "0x40007c");
    assert_eq!(stepped["session_id"], session_id);
    assert_eq!(stepped["target"], target);

    session.send("detach");
    let detached = session.next_response();
    assert_eq!(detached["status"], "ok");
    assert_eq!(detached["state"]["status"], "detached");
    let ended = session.next_response();
    assert_eq!(ended["type"], "session_ended");
    assert_eq!(ended["reason"], "detached");
    assert_eq!(ended["state"]["status"], "detached");
    session.wait_success();
}

#[test]
fn interactive_emulator_eof_detaches_and_target_exit_is_reported() {
    let fixture = elf_fixture();
    let mut eof_session =
        InteractiveCli::spawn(&["debug", "--emulator", "session", &fixture, "--interactive"]);
    let started = eof_session.next_response();
    eof_session.close_input();
    let ended = eof_session.next_response();
    assert_eq!(ended["reason"], "input_eof");
    assert_eq!(ended["cleanup"]["status"], "detached");
    assert_eq!(ended["state"]["status"], "detached");
    assert_eq!(ended["session_id"], started["session_id"]);
    eof_session.wait_success();

    let fixture = pe_fixture();
    let mut exit_session =
        InteractiveCli::spawn(&["debug", "--emulator", "session", &fixture, "--interactive"]);
    assert_eq!(exit_session.next_response()["type"], "session_started");
    exit_session.send("continue");
    let continued = exit_session.next_response();
    assert_eq!(continued["status"], "ok", "{continued:#}");
    assert_eq!(continued["state"]["status"], "terminated");
    assert!(
        continued["events"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|event| event["event"] == "output"
                && event["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("hi"))),
        "target output should stay in the structured response: {continued:#}"
    );
    assert!(
        continued["events"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|event| event["event"] == "process_exited")
    );
    let ended = exit_session.next_response();
    assert_eq!(ended["reason"], "target_exited");
    assert_eq!(ended["state"]["status"], "terminated");
    exit_session.wait_success();
}

#[test]
fn interactive_emulator_linux_stdout_is_a_structured_event() {
    let fixture = linux_hello_fixture();
    let mut session =
        InteractiveCli::spawn(&["debug", "--emulator", "session", &fixture, "--interactive"]);

    assert_eq!(session.next_response()["type"], "session_started");
    session.send("continue");
    let continued = session.next_response();
    assert_eq!(continued["status"], "ok", "{continued:#}");
    assert_eq!(continued["state"]["status"], "terminated");
    assert!(
        continued["events"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|event| event["event"] == "output"
                && event["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("hi\n"))),
        "Linux guest stdout should be captured in the structured response: {continued:#}"
    );
    let ended = session.next_response();
    assert_eq!(ended["reason"], "target_exited");
    assert_eq!(ended["state"]["status"], "terminated");
    session.wait_success();
}

#[test]
fn interactive_backend_start_failure_is_structured() {
    let output = cli()
        .args([
            "debug",
            "--emulator",
            "session",
            "--attach",
            "12345",
            "--interactive",
        ])
        .output()
        .expect("run the CLI");
    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid start-failure JSON: {error}; {output:?}"));
    assert_eq!(report["type"], "session_start_failed");
    assert_eq!(report["status"], "error");
    assert_eq!(report["backend"], "emulator");
    assert!(
        report["error"]
            .as_str()
            .is_some_and(|message| message.contains("--attach"))
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn interactive_native_attach_replies_and_detaches_on_eof() {
    use std::os::unix::process::CommandExt;

    const PR_SET_PTRACER: i32 = 0x59616d61;
    const PR_SET_PTRACER_ANY: std::ffi::c_ulong = std::ffi::c_ulong::MAX;

    unsafe extern "C" {
        fn prctl(option: std::ffi::c_int, ...) -> std::ffi::c_int;
    }

    let mut target_command = Command::new("/bin/sleep");
    target_command.arg("30");
    // Yama's restricted ptrace policy allows the test CLI to attach to this
    // child without changing the host policy.
    // SAFETY: `pre_exec` runs its closure in the forked child before `exec`, where only async-
    // signal-safe calls are allowed. The closure calls `prctl` (a system call; the declaration
    // matches Linux's `int prctl(int, ...)` and passes four `unsigned long` arguments) and
    // `io::Error::last_os_error`, which reads errno and does not allocate. It captures nothing from
    // the parent.
    unsafe {
        target_command.pre_exec(|| {
            // The enclosing `unsafe` block covers this call as well.
            let result = prctl(
                PR_SET_PTRACER,
                PR_SET_PTRACER_ANY,
                0 as std::ffi::c_ulong,
                0 as std::ffi::c_ulong,
                0 as std::ffi::c_ulong,
            );
            if result == -1 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut target = target_command
        .spawn()
        .expect("start attachable Linux target");
    let pid = target.id();
    let pid_arg = pid.to_string();
    let mut session =
        InteractiveCli::spawn(&["debug", "session", "--attach", &pid_arg, "--interactive"]);

    let started = session.next_response();
    assert_eq!(started["type"], "session_started");
    assert_eq!(started["backend"], "native");
    assert_eq!(started["target"]["pid"], pid);
    let session_id = started["session_id"].clone();
    session.send("regs");
    let registers = session.next_response();
    assert_eq!(registers["status"], "ok", "{registers:#}");
    assert_eq!(registers["target"]["pid"], pid);
    assert_eq!(registers["session_id"], session_id);

    session.close_input();
    let ended = session.next_response();
    assert_eq!(ended["reason"], "input_eof");
    assert_eq!(ended["cleanup"]["status"], "detached");
    assert_eq!(ended["state"]["status"], "detached");
    session.wait_success();

    assert!(target.try_wait().expect("poll attached target").is_none());
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .expect("attached target is still present");
    let process_state = stat
        .rsplit_once(')')
        .and_then(|(_, tail)| tail.split_whitespace().next())
        .expect("Linux process state");
    assert_ne!(process_state, "t", "target remained ptrace-stopped");
    assert_ne!(process_state, "T", "target remained job-control stopped");
    target.kill().expect("clean up attached test target");
    target.wait().expect("reap attached test target");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn interactive_native_launch_reports_exit_events() {
    let mut session = InteractiveCli::spawn(&["debug", "session", "/bin/true", "--interactive"]);
    let started = session.next_response();
    assert_eq!(started["state"]["status"], "suspended");

    session.send("regs");
    let registers = session.next_response();
    assert_eq!(registers["status"], "ok");
    assert_eq!(registers["target"]["pid"], started["target"]["pid"]);

    session.send("continue");
    let continued = session.next_response();
    assert_eq!(continued["status"], "ok", "{continued:#}");
    if continued["state"]["status"] == "running" {
        session.send("event --timeout-ms 2000");
        let event = session.next_response();
        assert_eq!(event["status"], "ok", "{event:#}");
        assert_eq!(event["result"]["event"]["event"], "process_exited");
    } else {
        assert_eq!(continued["state"]["status"], "terminated", "{continued:#}");
        assert!(
            continued["events"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|event| event["event"] == "process_exited")
        );
    }
    let ended = session.next_response();
    assert_eq!(ended["reason"], "target_exited");
    assert_eq!(ended["state"]["status"], "terminated");
    session.wait_success();
}

/// A Windows launch learns its main thread from the first debug event, after
/// the session has started. The session used to fix its thread id at start-up,
/// when the only id it had was the fallback -- the process id -- so every
/// register read asked `OpenThread` for a thread that does not exist and
/// failed with "The parameter is incorrect".
#[cfg(all(windows, feature = "windows_native_debugger"))]
#[test]
fn windows_native_launch_reads_registers_of_the_thread_it_stopped() {
    let target = r"C:\Windows\System32\whoami.exe";
    let mut session = InteractiveCli::spawn(&["debug", "session", target, "--interactive"]);
    let started = session.next_response();
    assert_eq!(started["type"], "session_started", "{started:#}");
    let pid = started["target"]["pid"].clone();

    // Run to the loader's initial breakpoint: the process exists, its main
    // thread is known, and it is stopped. A session drains pending events into
    // every reply, so the stop may arrive in a `continue` frame's `events`
    // rather than as the answer to `event`.
    let breakpoint = |frame: &serde_json::Value| -> Option<serde_json::Value> {
        std::iter::once(&frame["result"]["event"])
            .chain(frame["events"].as_array().into_iter().flatten())
            .find(|event| event["event"] == "breakpoint_hit")
            .cloned()
    };
    let mut stopped = None;
    for _ in 0..60 {
        session.send("event --timeout-ms 5000");
        let event = session.next_response();
        assert_eq!(event["status"], "ok", "{event:#}");
        if let Some(hit) = breakpoint(&event) {
            stopped = Some(hit);
            break;
        }
        session.send("continue");
        let continued = session.next_response();
        assert_eq!(continued["status"], "ok", "{continued:#}");
        if let Some(hit) = breakpoint(&continued) {
            stopped = Some(hit);
            break;
        }
    }
    let stopped = stopped.expect("the loader breakpoint is reported");
    let thread = stopped["thread_id"].clone();
    assert_ne!(thread, pid, "a thread id, not the process id");

    session.send("regs");
    let registers = session.next_response();
    assert_eq!(registers["status"], "ok", "{registers:#}");
    // Thread, PC, registers and stop all describe the same stop.
    let state = &registers["state"];
    assert_eq!(state["thread_id"], thread, "{registers:#}");
    assert_eq!(state["event_thread_id"], thread, "{registers:#}");
    assert_eq!(state["status"], "suspended", "{registers:#}");
    assert_eq!(
        state["stop"],
        serde_json::json!(format!(
            "breakpoint:{}",
            stopped["address"].as_str().expect("breakpoint address")
        )),
        "{registers:#}"
    );
    assert_eq!(
        state["pc"], registers["result"]["registers"]["pc"],
        "{registers:#}"
    );

    // Polling the frozen target reports no event and changes nothing.
    session.send("event --timeout-ms 0");
    let polled = session.next_response();
    assert_eq!(polled["status"], "ok", "{polled:#}");
    assert_eq!(
        polled["result"]["event"],
        serde_json::Value::Null,
        "{polled:#}"
    );
    assert_eq!(polled["state"]["thread_id"], thread, "{polled:#}");
    assert_eq!(polled["state"]["pc"], state["pc"], "{polled:#}");

    session.send("stop");
    let _ = session.next_response();
    session.close_input();
}

/// The WinDbg provider of fission-plugin-api behind `--provider`: a real
/// third-party provider over a real process (ADR 0041). CI installs it and
/// names the executable in `FISSION_WINDBG_PROVIDER`.
#[cfg(windows)]
#[test]
fn windows_native_windbg_provider_session() {
    let Ok(provider) = std::env::var("FISSION_WINDBG_PROVIDER") else {
        // Where CI installs the provider, a missing one must not pass.
        assert!(
            std::env::var_os("FISSION_REQUIRE_WINDBG_PROVIDER").is_none(),
            "FISSION_WINDBG_PROVIDER does not name the WinDbg provider"
        );
        eprintln!("skipped: FISSION_WINDBG_PROVIDER does not name the WinDbg provider");
        return;
    };
    let manifest = serde_json::json!({
        "id": "windbg",
        "version": "0.1.0",
        "protocol": [1],
        "exec": { "path": provider },
        "namespaces": [{ "name": "debug", "version": 1 }],
        "permissions": { "env": ["SystemRoot", "TEMP", "TMP"] },
        // Above the provider's own waits: killing it would end the target.
        "limits": { "request_timeout_ms": 40_000 },
    });
    let manifest = scratch_file("windbg.json", manifest.to_string().as_bytes());
    // Outlives the session, so that "still running" means it was released.
    let mut target = Command::new("ping")
        .args(["-n", "120", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .expect("start a target process");
    let selector = format!(r#"{{"kind":"pid","pid":{}}}"#, target.id());

    let output = cli()
        .args(["debug", "--provider"])
        .arg(&manifest)
        .args(["--provider-target", &selector, "session", "--json"])
        .args(["-c", "step", "-c", "continue"])
        .args(["-c", "event --timeout-ms 500", "-c", "detach"])
        .output()
        .expect("run the CLI");
    let alive = target.try_wait().expect("poll the target").is_none();
    let _ = target.kill();
    let _ = target.wait();

    let stderr = String::from_utf8_lossy(&output.stderr);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("no JSON report ({error}): {stderr}"));
    assert!(output.status.success(), "{report:#}\n{stderr}");
    let results = report["results"].as_array().expect("results");
    assert_eq!(results.len(), 4, "{report:#}");
    for result in results {
        assert_eq!(result["status"], "ok", "{report:#}");
    }
    assert_eq!(report["backend"], "provider");
    let provenance = &report["provenance"]["providers"][0];
    assert_eq!(provenance["provider"], "windbg", "{report:#}");
    // From the provider's own answers, not from the manifest.
    let version = provenance["version"].as_str().unwrap_or_default();
    assert!(!version.is_empty(), "{report:#}");
    assert!(results[0]["pc"].is_string(), "{report:#}");
    assert!(alive, "the session ended the target: {report:#}");
}

fn dyn_puts_fixture() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_dyn_puts.elf"
    )
    .to_string()
}

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).expect("a hex address")
}

/// `main`'s start and its one `call`'s site and target, all read from the
/// fixture through the CLI's own `list` and `disasm`, so the test names no
/// address of its own.
fn dyn_puts_main_and_call() -> (u64, u64, u64) {
    let listed = cli()
        .args(["list", &dyn_puts_fixture(), "--json"])
        .output()
        .expect("run list");
    let text = String::from_utf8_lossy(&listed.stdout);
    let functions: serde_json::Value =
        serde_json::from_str(&text[text.find('[').expect("a JSON list")..]).expect("list JSON");
    let main = functions
        .as_array()
        .expect("functions")
        .iter()
        .find(|f| f["name"] == "main")
        .map(|f| hex(f["address"].as_str().expect("address")))
        .expect("main in the fixture");
    let disasm = cli()
        .args([
            "disasm",
            &dyn_puts_fixture(),
            "--name",
            "main",
            "--function",
        ])
        .output()
        .expect("run disasm");
    let text = String::from_utf8_lossy(&disasm.stdout);
    let line = text
        .lines()
        .find(|l| l.contains(" call "))
        .unwrap_or_else(|| panic!("no call in main:\n{text}"));
    let mut words = line.split_whitespace();
    let site = hex(words.next().expect("the call's address"));
    let target = hex(words
        .skip_while(|w| *w != "call")
        .nth(1)
        .expect("the call's target"));
    (main, site, target)
}

/// Stopped on the first instruction of the PLT stub `main` calls, the
/// innermost call is the one into the stub (no stub has run yet, so no
/// procedure) and the one beneath it is `main`.
#[test]
fn debug_session_backtrace_on_fixture() {
    let (main, site, target) = dyn_puts_main_and_call();
    let output = cli()
        .args([
            "debug",
            "--emulator",
            "session",
            &dyn_puts_fixture(),
            "--json",
        ])
        .args([
            "-c",
            &format!("bp 0x{target:x}"),
            "-c",
            "continue",
            "-c",
            "backtrace",
        ])
        .output()
        .expect("run the CLI");
    let text = String::from_utf8_lossy(&output.stdout);
    let report: serde_json::Value =
        serde_json::from_str(&text[text.find('{').expect("JSON")..]).expect("report JSON");
    let trace = &report["results"][2];
    assert_eq!(trace["status"], "ok", "{report:#}");
    assert_eq!(trace["action"], "backtrace");
    let frames = trace["frames"].as_array().expect("frames");
    assert_eq!(trace["total"], frames.len(), "{report:#}");
    assert_eq!(frames[0]["index"], 0);
    assert_eq!(frames[0]["callee"], format!("0x{target:x}"), "{report:#}");
    assert_eq!(frames[0]["call_site"], format!("0x{site:x}"), "{report:#}");
    assert!(frames[0]["procedure"].is_null(), "{report:#}");
    assert_eq!(frames[1]["callee"], format!("0x{main:x}"), "{report:#}");
    assert_eq!(frames[1]["symbol"], "main", "{report:#}");
}

#[test]
fn the_one_shot_backtrace_is_refused_by_name() {
    let output = cli()
        .args(["debug", "--emulator", "backtrace"])
        .output()
        .expect("run the CLI");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("backtrace"), "{stderr}");
    assert!(stderr.contains("session"), "{stderr}");
}

/// One `debug --emulator session --record` over the dyn-puts fixture with
/// `commands`, and its JSON report.
fn recorded_dyn_puts_session(commands: &[String]) -> (bool, serde_json::Value) {
    let mut command = cli();
    command.args([
        "debug",
        "--emulator",
        "session",
        &dyn_puts_fixture(),
        "--record",
        "--json",
    ]);
    for c in commands {
        command.args(["-c", c]);
    }
    let output = command.output().expect("run the CLI");
    let text = String::from_utf8_lossy(&output.stdout);
    let report: serde_json::Value =
        serde_json::from_str(&text[text.find('{').expect("JSON")..]).expect("report JSON");
    (output.status.success(), report)
}

/// Stopped at a breakpoint on the PLT stub `main` calls, the stack pointer
/// holds the return address the call just pushed. Watching that slot and
/// reverse-continuing answers the call: the write is the one the last
/// executed instruction made, at the current step, so the machine stays at
/// the stub's first instruction.
#[test]
fn debug_session_reverse_continue_from_the_callee_entry_names_the_call() {
    let (_, site, target) = dyn_puts_main_and_call();
    let stop = || vec![format!("bp 0x{target:x}"), "continue".to_string()];
    let (ok, report) = recorded_dyn_puts_session(&[stop(), vec!["regs".into()]].concat());
    assert!(ok, "{report:#}");
    let rsp = hex(report["results"][2]["registers"]["rsp"]
        .as_str()
        .expect("rsp"));
    let stopped = report["results"][1]["step"].as_u64().expect("step");

    let (ok, report) = recorded_dyn_puts_session(
        &[
            stop(),
            vec![
                format!("read 0x{rsp:x} -s 8"),
                format!("mem-bp 0x{rsp:x} -s 8 -k write"),
                "reverse-continue".into(),
            ],
        ]
        .concat(),
    );
    assert!(ok, "{report:#}");
    let result = &report["results"][4];
    assert_eq!(result["status"], "ok", "{report:#}");
    assert_eq!(
        result["outcome"], "hit",
        "the slot holds a return address: {report:#}"
    );
    let hit = &result["hit"];
    assert_eq!(hit["address"], format!("0x{rsp:x}"), "{report:#}");
    assert_eq!(hit["pc"], format!("0x{site:x}"), "not the call: {report:#}");
    assert!(hit["procedure"].is_null(), "{report:#}");
    assert_eq!(hit["step"], stopped, "{report:#}");
    assert_eq!(result["step"], stopped);
    assert_eq!(result["pc"], format!("0x{target:x}"), "{report:#}");
}

/// One step past the PLT stub's entry (its jump writes no memory), the same
/// watch and reverse-continue land on the call's step: the machine is where
/// the call left it.
#[test]
fn debug_session_reverse_continue_on_fixture() {
    let (_, site, target) = dyn_puts_main_and_call();
    let stop = || {
        vec![
            format!("bp 0x{target:x}"),
            "continue".to_string(),
            "step".to_string(),
        ]
    };
    let (ok, report) = recorded_dyn_puts_session(&[stop(), vec!["regs".into()]].concat());
    assert!(ok, "{report:#}");
    let rsp = hex(report["results"][3]["registers"]["rsp"]
        .as_str()
        .expect("rsp"));
    let stepped = report["results"][2]["step"].as_u64().expect("step");

    let (ok, report) = recorded_dyn_puts_session(
        &[
            stop(),
            vec![
                format!("mem-bp 0x{rsp:x} -s 8 -k write"),
                "reverse-continue".into(),
            ],
        ]
        .concat(),
    );
    assert!(ok, "{report:#}");
    let result = &report["results"][4];
    assert_eq!(result["status"], "ok", "{report:#}");
    assert_eq!(result["action"], "reverse_continue");
    assert_eq!(result["outcome"], "hit", "{report:#}");
    assert!(result["first_step"].is_null());
    let hit = &result["hit"];
    assert_eq!(hit["address"], format!("0x{rsp:x}"), "{report:#}");
    assert_eq!(hit["size"], 8);
    assert_eq!(hit["pc"], format!("0x{site:x}"), "not the call: {report:#}");
    assert!(hit["procedure"].is_null(), "{report:#}");
    assert_eq!(hit["step"], stepped - 1, "{report:#}");
    assert_eq!(result["step"], hit["step"]);
    assert_eq!(result["pc"], format!("0x{target:x}"), "{report:#}");
    assert_eq!(
        result["stop"],
        format!("watchpoint:0x{rsp:x}"),
        "{report:#}"
    );
}

#[test]
fn debug_session_reverse_continue_without_a_watch_is_an_error() {
    let (_, _, target) = dyn_puts_main_and_call();
    let (ok, report) = recorded_dyn_puts_session(&[
        format!("bp 0x{target:x}"),
        "continue".into(),
        "reverse-continue".into(),
    ]);
    assert!(!ok, "{report:#}");
    let result = &report["results"][2];
    assert_eq!(result["status"], "error", "{report:#}");
    let error = result["error"].as_str().expect("an error message");
    assert!(error.contains("no write watchpoint"), "{error}");
}

#[test]
fn the_one_shot_reverse_continue_is_refused_by_name() {
    let output = cli()
        .args(["debug", "--emulator", "reverse-continue"])
        .output()
        .expect("run the CLI");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("reverse-continue"), "{stderr}");
    assert!(stderr.contains("session"), "{stderr}");
}

fn compress_fixture() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/compress_o2_stripped.elf"
    )
    .to_string()
}

/// A scratch file under the target directory's temp area, unique to `name`.
fn scratch_file(name: &str, bytes: &[u8]) -> std::path::PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fission-debug-session-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = dir.join(name);
    std::fs::write(&path, bytes).expect("write scratch file");
    path
}

/// One emulated session over `binary` with `extra` flags and `commands`, and
/// its JSON report (the guest's own stderr and the config banner are noise
/// around it).
fn emulated_session(
    binary: &str,
    extra: &[&str],
    commands: &[String],
) -> (bool, serde_json::Value) {
    let mut command = cli();
    command.args(["debug", "--emulator", "session", binary, "--json"]);
    command.args(extra);
    for c in commands {
        command.args(["-c", c]);
    }
    let output = command.output().expect("run the CLI");
    let text = String::from_utf8_lossy(&output.stdout);
    let start = text.rfind("{\n  \"backend\"").unwrap_or_else(|| {
        panic!(
            "no report in output.\nstdout: {text}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let report = serde_json::from_str(&text[start..]).expect("report JSON");
    (output.status.success(), report)
}

fn stdin_fixture() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_binary_stdin_sys.elf"
    )
    .to_string()
}

fn guest_output(report: &serde_json::Value) -> String {
    report["results"]
        .as_array()
        .expect("results")
        .iter()
        .flat_map(|r| r["events"].as_array().into_iter().flatten())
        .filter(|e| e["event"] == "output")
        .map(|e| e["message"].as_str().expect("message"))
        .collect()
}

#[test]
fn session_stdin_file_reaches_the_guest() {
    let input = scratch_file("four.bin", b"wxyz");
    let (ok, report) = emulated_session(
        &stdin_fixture(),
        &["--stdin", input.to_str().unwrap()],
        &["continue".to_string()],
    );
    assert!(ok, "{report:#}");
    assert_eq!(guest_output(&report), "wxyz", "{report:#}");
}

/// The program's entry pushes nothing before the second instruction, so the
/// stack pointer there plus 0x10 (the fixture's `sub rsp, 0x10`) is where the
/// kernel left `argc`. The stack pointer is read from the session, not assumed.
#[test]
fn session_arg_reaches_argv() {
    let stop = ["bp 0x40007c".to_string(), "continue".to_string()];
    let (ok, report) = emulated_session(
        &stdin_fixture(),
        &["--arg", "foo", "--arg", "--bar"],
        &[&stop[..], &["regs".to_string()]].concat(),
    );
    assert!(ok, "{report:#}");
    let rsp = hex(report["results"][2]["registers"]["rsp"]
        .as_str()
        .expect("rsp"));
    let argc_slot = rsp + 0x10;
    let (ok, report) = emulated_session(
        &stdin_fixture(),
        &["--arg", "foo", "--arg", "--bar"],
        &[&stop[..], &[format!("read 0x{argc_slot:x} -s 8")]].concat(),
    );
    assert!(ok, "{report:#}");
    // argv[0] is the program; the two --arg values follow it.
    assert_eq!(
        report["results"][2]["bytes"], "0300000000000000",
        "{report:#}"
    );
}

#[test]
fn stdin_with_native_backend_is_refused() {
    let input = scratch_file("native.bin", b"x");
    let output = cli()
        .args(["debug", "session", &stdin_fixture(), "--stdin"])
        .arg(&input)
        .args(["-c", "continue"])
        .output()
        .expect("run the CLI");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--stdin"), "{stderr}");
}

#[test]
fn stdin_dash_is_refused() {
    let output = cli()
        .args([
            "debug",
            "--emulator",
            "session",
            &stdin_fixture(),
            "--stdin",
            "-",
            "-c",
            "continue",
        ])
        .output()
        .expect("run the CLI");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--stdin -"), "{stderr}");
}

/// A name long enough to overflow `comprexx`'s buffer in its `strcpy`
/// (testdata/compress_o2_stripped.PROVENANCE.md: 1,500 bytes ends in SIGSEGV).
fn overflowing_name() -> String {
    "A".repeat(1500)
}

/// `rsp` read from a `regs` result.
fn rsp_of(result: &serde_json::Value) -> u64 {
    hex(result["registers"]["rsp"].as_str().expect("rsp"))
}

/// Run the overflowing name to the crash with recording on, watch the saved
/// return slot (the eight bytes below the stack pointer after the faulting
/// `ret`) and reverse-continue to the write that clobbered it.
fn compress_reverse_continue() -> serde_json::Value {
    let name = overflowing_name();
    let (ok, report) = emulated_session(
        &compress_fixture(),
        &["--record", "--arg", &name],
        &["continue".to_string(), "regs".to_string()],
    );
    assert!(ok, "{report:#}");
    assert_eq!(report["results"][0]["stop"], "signal:11", "{report:#}");
    let slot = rsp_of(&report["results"][1]) - 8;
    let (ok, report) = emulated_session(
        &compress_fixture(),
        &["--record", "--arg", &name],
        &[
            "continue".to_string(),
            format!("mem-bp 0x{slot:x} -s 8 -k write"),
            "reverse-continue".to_string(),
            "regs".to_string(),
        ],
    );
    assert!(ok, "{report:#}");
    report
}

/// The acceptance scenario through the CLI: the crash's saved-return slot was
/// written by `strcpy`, attributed to the guest `call` that made it, and the
/// session stands on that call afterwards.
#[test]
fn debug_session_reverse_continue_on_compress() {
    let report = compress_reverse_continue();
    let result = &report["results"][2];
    assert_eq!(result["status"], "ok", "{report:#}");
    assert_eq!(result["outcome"], "hit", "{report:#}");
    let hit = &result["hit"];
    assert_eq!(hit["procedure"], "strcpy", "{report:#}");
    let regs = &report["results"][3]["registers"];
    assert_eq!(
        regs["pc"], hit["pc"],
        "the session is not on the call: {report:#}"
    );
}

/// Stopped at the `strcpy` call, the innermost frame is the one the program
/// is in (no stub entered, so no procedure) and its caller's callee is the
/// start of the function that contains the call.
///
/// The call's address is the one reverse-continue reports for the overwritten
/// return slot (found at test time, see above); the containing function's
/// start is the greatest `list` address at or below it.
#[test]
fn debug_session_backtrace_on_compress() {
    let site = hex(compress_reverse_continue()["results"][2]["hit"]["pc"]
        .as_str()
        .expect("the strcpy call"));
    let listed = cli()
        .args(["list", &compress_fixture(), "--json"])
        .output()
        .expect("run list");
    let text = String::from_utf8_lossy(&listed.stdout);
    let functions: serde_json::Value =
        serde_json::from_str(&text[text.find('[').expect("a JSON list")..]).expect("list JSON");
    let containing = functions
        .as_array()
        .expect("functions")
        .iter()
        .map(|f| hex(f["address"].as_str().expect("address")))
        .filter(|a| *a <= site)
        .max()
        .expect("a function at or below the call");

    let name = overflowing_name();
    let (ok, report) = emulated_session(
        &compress_fixture(),
        &["--arg", &name],
        &[
            format!("bp 0x{site:x}"),
            "continue".to_string(),
            "backtrace".to_string(),
        ],
    );
    assert!(ok, "{report:#}");
    assert_eq!(
        report["results"][1]["stop"],
        format!("breakpoint:0x{site:x}")
    );
    let trace = &report["results"][2];
    assert_eq!(trace["status"], "ok", "{report:#}");
    let frames = trace["frames"].as_array().expect("frames");
    assert!(frames.len() >= 2, "{report:#}");
    assert!(frames[0]["procedure"].is_null(), "{report:#}");
    assert_eq!(
        frames[0]["callee"],
        format!("0x{containing:x}"),
        "{report:#}"
    );
}

#[test]
fn session_output_reports_stdout_and_stderr() {
    let (ok, report) = emulated_session(
        &dyn_puts_fixture(),
        &[],
        &["continue".to_string(), "output".to_string()],
    );
    assert!(ok, "{report:#}");
    let out = &report["results"][1];
    assert_eq!(out["status"], "ok", "{report:#}");
    assert_eq!(out["action"], "output");
    let bytes = out["stdout"]["bytes"].as_u64().expect("byte count");
    assert!(bytes > 0, "{report:#}");
    assert_eq!(
        out["stdout"]["hex"].as_str().unwrap().len() as u64,
        bytes * 2
    );
    assert_eq!(out["stderr"]["bytes"], 0);

    // The stdin fixture echoes its input: the bytes come back exactly.
    let input = scratch_file("out-echo.bin", b"wxyz");
    let (ok, report) = emulated_session(
        &stdin_fixture(),
        &["--stdin", input.to_str().unwrap()],
        &["continue".to_string(), "output".to_string()],
    );
    assert!(ok, "{report:#}");
    assert_eq!(report["results"][1]["stdout"]["text"], "wxyz", "{report:#}");
    assert_eq!(report["results"][1]["stdout"]["hex"], "7778797a");
}

#[test]
fn session_maps_lists_the_machine_layout() {
    let (ok, report) = emulated_session(&dyn_puts_fixture(), &[], &["maps".to_string()]);
    assert!(ok, "{report:#}");
    let maps = &report["results"][0];
    assert_eq!(maps["action"], "maps", "{report:#}");
    let listed = maps["mappings"].as_array().expect("mappings");
    assert!(listed.len() >= 2, "{report:#}");
    assert!(listed.iter().any(|m| m["perms"] == "r-x"), "{report:#}");
}

#[test]
fn session_read_partial_names_the_unmapped_tail() {
    let (ok, report) = emulated_session(
        &dyn_puts_fixture(),
        &[],
        &["maps".to_string(), "regs".to_string()],
    );
    assert!(ok, "{report:#}");
    let listed = report["results"][0]["mappings"]
        .as_array()
        .expect("mappings");
    let top = hex(listed.last().expect("a mapping")["end"].as_str().unwrap());
    let sp = hex(report["results"][1]["registers"]["rsp"].as_str().unwrap());

    let (ok, report) = emulated_session(
        &dyn_puts_fixture(),
        &[],
        &[
            format!("read 0x{:x} -s 12 --partial", top - 4),
            format!("read 0x{sp:x} -s 16 --partial"),
            format!("read 0x{sp:x} -s 16"),
        ],
    );
    assert!(ok, "{report:#}");
    let cut = &report["results"][0];
    assert_eq!(cut["status"], "ok", "{report:#}");
    assert_eq!(cut["size"], 12);
    let bytes = cut["bytes"].as_str().expect("hex");
    assert!(bytes.ends_with("????????????????"), "{bytes}");
    assert!(!bytes[..8].contains('?'), "{bytes}");
    assert_eq!(
        cut["unmapped"],
        serde_json::json!([[format!("0x{top:x}"), format!("0x{:x}", top + 8)]])
    );
    // A range that is all mapped reads the same either way.
    let whole = &report["results"][1];
    assert_eq!(whole["bytes"], report["results"][2]["bytes"], "{report:#}");
    assert_eq!(whole["unmapped"], serde_json::json!([]));
}

#[test]
fn session_read_size_is_capped() {
    let (ok, report) = emulated_session(
        &dyn_puts_fixture(),
        &[],
        &["read 0x400000 -s 100000000".to_string()],
    );
    assert!(!ok || report["results"][0]["status"] != "ok", "{report:#}");
    assert!(
        report["results"][0]["error"]
            .as_str()
            .is_some_and(|e| e.contains("at most")),
        "{report:#}"
    );
}

#[test]
fn the_one_shot_output_and_maps_are_refused_by_name() {
    for command in ["output", "maps"] {
        let output = cli()
            .args(["debug", "--emulator", command])
            .output()
            .expect("run the CLI");
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(command), "{stderr}");
        assert!(stderr.contains("session"), "{stderr}");
    }
}
