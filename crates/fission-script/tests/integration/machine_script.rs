//! A script driving a live machine.
//!
//! The read-only half of this crate is a longer way to spell
//! `fission functions --json | jq`. This half has no outside equivalent: an
//! emulated process exists only inside the command that launched it, so
//! anything built from more than one step -- run until a buffer is written
//! and read it, step until the program counter leaves a range, break on every
//! import and see which are reached -- cannot be assembled from separate
//! invocations at any price.
//!
//! Static fixtures only; the guest instructions are emulated.
#![cfg(feature = "emulator")]

use fission_loader::loader::LoadedBinary;
use fission_script::{ScriptLimits, ScriptOptions, ScriptRunStatus, run_script_with};

fn fixture() -> LoadedBinary {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/win_x64_write.exe"
    );
    LoadedBinary::from_file(path).expect("load the fixture")
}

fn run(source: &str) -> fission_script::ScriptRunResult {
    let limits = ScriptLimits {
        max_runtime_ms: 30_000,
        max_operations: 100_000_000,
        ..ScriptLimits::default()
    };
    run_script_with(
        &fixture(),
        source,
        "test.rhai",
        limits,
        ScriptOptions {
            machine: true,
            ..ScriptOptions::default()
        },
    )
}

#[test]
fn a_script_can_step_and_read_the_machine() {
    let result = run(r#"
        let start = machine.pc();
        machine.step();
        machine.step();
        emit(#{ kind: "moved", address: machine.pc(), same: machine.pc() == start });
        "#);
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    let finding = &result.findings[0];
    assert_eq!(finding.kind, "moved");
    assert!(
        finding
            .address
            .as_deref()
            .is_some_and(|a| a.starts_with("0x")),
        "an address emitted as an integer was dropped or left in decimal: {finding:?}"
    );
    assert_eq!(
        finding.data.as_ref().unwrap()["same"],
        serde_json::json!(false)
    );
}

/// The thing separate invocations cannot do: a loop over a running program.
#[test]
fn a_script_can_watch_memory_and_name_the_instruction() {
    let result = run(r#"
        let sp = machine.reg("RSP");
        machine.watch(sp - 0x200, 0x200, "write");
        let seen = 0;
        while seen < 3 && !machine.finished() {
            let why = machine.resume();
            if !why.starts_with("watchpoint") { break; }
            for e in machine.events() {
                if e.event == "watchpoint_hit" {
                    emit(#{ kind: "write", address: e.address, by: hex(e.pc) });
                    seen += 1;
                }
            }
        }
        "#);
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    assert_eq!(result.findings.len(), 3, "{:?}", result.findings);
    for finding in &result.findings {
        let address = finding.address.as_deref().expect("the watched address");
        let by = finding.data.as_ref().expect("data")["by"]
            .as_str()
            .expect("the instruction");
        assert!(address.starts_with("0x") && by.starts_with("0x"));
        assert_ne!(
            address, by,
            "the memory written and the instruction that wrote it are the same address"
        );
    }
}

/// A program's own output, read back inside the script that ran it.
#[test]
fn a_script_sees_what_the_program_printed() {
    let result = run(r#"
        while !machine.finished() {
            machine.resume();
        }
        emit(#{ kind: "output", message: machine.output() });
        "#);
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    let message = result.findings[0].message.as_deref().unwrap_or_default();
    assert!(
        message.contains("hi"),
        "the program's output never reached the script: {message:?}"
    );
}

/// A machine is not handed to a script that did not ask for one: launching
/// costs a real program load, and reading a binary's inventory should not pay
/// for an emulator it never touches.
#[test]
fn no_machine_unless_asked() {
    let result = run_script_with(
        &fixture(),
        "emit(#{ kind: \"x\", address: machine.pc() });",
        "test.rhai",
        ScriptLimits::default(),
        ScriptOptions::default(),
    );
    assert_eq!(result.status, ScriptRunStatus::Error);
    assert!(
        result.diagnostics[0].message.contains("machine"),
        "unhelpful: {:?}",
        result.diagnostics
    );
}

/// Every key a script emits is kept. This used to read five names and drop
/// the rest without a word.
#[test]
fn emit_keeps_what_it_was_given() {
    let result = run(r#"emit(#{ kind: "k", functions: 12, note: "x" });"#);
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    let data = result.findings[0].data.as_ref().expect("extra keys kept");
    assert_eq!(data["functions"], serde_json::json!(12));
    assert_eq!(data["note"], serde_json::json!("x"));
}

/// Stopping somewhere and not being able to say what is there answers half
/// the question. The bytes come from the machine's memory, so this reads code
/// the program wrote or unpacked at run time, which a static listing of the
/// file cannot cover.
#[test]
fn a_script_can_read_the_code_it_stopped_in() {
    let result = run(r#"
        machine.step();
        let here = machine.disasm(4);
        let explicit = machine.disasm(machine.pc(), 1);
        emit(#{
            kind: "listing",
            count: here.len(),
            first: here[0].text,
            first_at: here[0].address,
            pc: machine.pc(),
            explicit: explicit[0].text,
            second_at: here[1].address,
            first_len: here[0].length,
        });
        "#);
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );

    let d = result.findings[0].data.as_ref().expect("data");
    assert_eq!(d["count"], serde_json::json!(4));

    let first = d["first"].as_str().expect("instruction text");
    assert!(!first.is_empty(), "an instruction disassembled to nothing");

    // The listing starts at the program counter.
    assert_eq!(
        d["first_at"], d["pc"],
        "disasm(n) did not start where the machine is"
    );
    // And `disasm(n)` and `disasm(pc, n)` are the same place.
    assert_eq!(d["explicit"], d["first"]);
    // Consecutive: the second instruction begins where the first ends.
    assert_eq!(
        d["second_at"].as_i64().expect("second address"),
        d["first_at"].as_i64().expect("first address")
            + d["first_len"].as_i64().expect("first length"),
        "the listing is not consecutive"
    );
}

/// Instructions placed immediately adjacent to an unmapped page boundary
/// must disassemble successfully without triggering speculative window
/// unmapped page faults.
#[test]
fn disasm_near_unmapped_page_boundary_succeeds_without_page_fault() {
    // 0x140005000 is mapped (.idata, 4096 bytes: 0x140005000..0x140006000),
    // 0x140006000 is unmapped. Disassemble near the trailing edge of .idata
    // (16 bytes before the boundary at 0x140005ff0).
    let result = run(r#"
        let target = 0x140005ff0;
        // Request 10 instructions (which would speculatively require 160 bytes and
        // cross 144 bytes into unmapped 0x140006000).
        let insns = machine.disasm(target, 10);
        emit(#{
            kind: "boundary_disasm",
            count: insns.len(),
            first_addr: insns[0].address,
        });
        "#);
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    let d = result.findings[0].data.as_ref().expect("data");
    assert!(
        d["count"].as_i64().unwrap() > 0,
        "must decode instructions up to the boundary"
    );
    assert_eq!(d["first_addr"], serde_json::json!(0x140005ff0i64));
}

#[test]
fn machine_execution_respects_max_runtime_ms() {
    let limits = ScriptLimits {
        max_runtime_ms: 50,
        max_operations: 0,
        ..ScriptLimits::default()
    };
    let result = run_script_with(
        &fixture(),
        r#"
        let entry = machine.pc();
        while true {
            machine.step();
            machine.set_reg("RIP", entry);
        }
        "#,
        "timeout_machine.rhai",
        limits,
        ScriptOptions {
            machine: true,
            ..ScriptOptions::default()
        },
    );
    assert_eq!(
        result.status,
        ScriptRunStatus::Timeout,
        "{:?}",
        result.diagnostics
    );
}

#[test]
fn disasm_near_section_boundary_does_not_bail_on_overread() {
    let fix = fixture();
    let sec = fix
        .executable_section_containing(fix.inner().entry_point)
        .or_else(|| fix.sections.iter().find(|s| s.is_executable))
        .expect("executable section");
    // Start 16 bytes before the end of the executable section
    let near_end = (sec.virtual_address + sec.virtual_size).saturating_sub(16);
    let src = format!(
        r#"
        let insns = machine.disasm(0x{:x}, 50);
        emit(#{{ kind: "near_boundary", count: insns.len() }});
        "#,
        near_end
    );
    let result = run_script_with(
        &fix,
        &src,
        "boundary.rhai",
        ScriptLimits::default(),
        ScriptOptions {
            machine: true,
            ..ScriptOptions::default()
        },
    );
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    assert_eq!(result.findings.len(), 1);
    assert_eq!(result.findings[0].kind, "near_boundary");
}

#[test]
fn machine_read_clamps_unbounded_size() {
    let result = run(r#"
        let pc = machine.pc();
        // Read a small valid window (16 bytes)
        let bytes = machine.read(pc, 16);
        emit(#{ kind: "valid_read", len: bytes.len() });

        // Request 100 million bytes -- must not OOM or panic with capacity overflow;
        // it is capped to <= 64KB and either returns <= 64KB or errors cleanly.
        try {
            let big = machine.read(pc, 100_000_000);
            emit(#{ kind: "capped_read", len: big.len() });
        } catch (e) {
            emit(#{ kind: "capped_read", error: e });
        }
    "#);
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    assert_eq!(
        result.findings[0].data.as_ref().unwrap()["len"],
        serde_json::json!(16)
    );
    let finding2 = result
        .findings
        .iter()
        .find(|f| f.kind == "capped_read")
        .unwrap();
    if let Some(len) = finding2.data.as_ref().unwrap().get("len") {
        assert!(len.as_i64().unwrap() <= 64 * 1024);
    } else {
        assert!(finding2.data.as_ref().unwrap().get("error").is_some());
    }
}

#[test]
fn machine_read_string_resilient_to_boundary() {
    let result = run(r#"
        let sp = machine.reg("RSP");
        // Write a null-terminated string onto stack
        machine.write(sp - 0x20, [104, 101, 108, 108, 111, 0]); // "hello\0"
        // Request a large size crossing beyond the buffer
        let s = machine.read_string(sp - 0x20, 10_000);
        emit(#{ kind: "read_str", str: s });
    "#);
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    assert_eq!(
        result.findings[0].data.as_ref().unwrap()["str"],
        serde_json::json!("hello")
    );
}

#[test]
fn machine_set_reg_pc_and_read_string_high_address_do_not_break_or_wrap() {
    let result = run(r#"
        let entry = machine.pc();
        let target = entry + 2;
        machine.set_reg("pc", target);
        let after = machine.pc();
        let rip = machine.reg("RIP");

        let err = "";
        try {
            let _s = machine.read_string(-1, 16);
        } catch (e) {
            err = e.to_string();
        }
        emit(#{ kind: "pc_and_wrap", target: target, after: after, rip: rip, has_err: err.len() > 0 });
    "#);
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    let data = result.findings[0].data.as_ref().expect("data");
    assert_eq!(data["after"], data["target"]);
    assert_eq!(data["rip"], data["target"]);
    assert_eq!(data["has_err"], serde_json::json!(true));
}

#[test]
fn run_script_on_machine_clears_deadline_after_completion() {
    let fix = fixture();
    let machine = fission_script::MachineHost::launch(&fix.path, &fix).expect("launch machine");

    // Run a short-deadline script that times out, which arms the shared MachineHost's deadline.
    let short_limits = ScriptLimits {
        max_runtime_ms: 15,
        max_operations: 0,
        ..ScriptLimits::default()
    };
    let timed_out = fission_script::run_script_on_machine(
        &fix,
        r#"
        let entry = machine.pc();
        while true {
            machine.step();
            machine.set_reg("pc", entry);
        }
        "#,
        "timeout_shared.rhai",
        short_limits,
        machine.clone(),
    );
    assert_eq!(timed_out.status, ScriptRunStatus::Timeout);

    // Wait briefly so the old deadline would definitely be expired if leaked.
    std::thread::sleep(std::time::Duration::from_millis(30));

    let next_run = fission_script::run_script_on_machine(
        &fix,
        r#"
        machine.step();
        emit(#{ kind: "after_timeout", pc: machine.pc() });
        "#,
        "after_timeout.rhai",
        ScriptLimits::default(),
        machine,
    );
    assert_eq!(
        next_run.status,
        ScriptRunStatus::Ok,
        "{:?}",
        next_run.diagnostics
    );
    assert_eq!(next_run.findings.len(), 1);
}

// ── Time travel ─────────────────────────────────────────────────────────────

fn run_recording(source: &str, interval: u64) -> fission_script::ScriptRunResult {
    let limits = ScriptLimits {
        max_runtime_ms: 30_000,
        max_operations: 100_000_000,
        ..ScriptLimits::default()
    };
    run_script_with(
        &fixture(),
        source,
        "test.rhai",
        limits,
        ScriptOptions {
            machine: true,
            record_interval: interval,
            static_relations: false,
        },
    )
}

/// Step until the machine has executed `n` instructions. A `step()` that lands
/// on an import stub does not advance the count, so the loop watches the count
/// rather than counting calls.
fn until_step(n: u32) -> String {
    format!("while machine.step_count() < {n} {{ machine.step(); }}")
}

/// The registers `machine` has after `n` instructions of a fresh run (the
/// fixture exits after about twenty). Built from the machine's own `regs()`
/// so the comparison covers every register, not a hand-picked few.
fn regs_after_fresh_steps(n: u32) -> serde_json::Value {
    let result = run(&format!(
        r#"{}
           emit(#{{ kind: "regs", regs: machine.regs(), count: machine.step_count() }});"#,
        until_step(n)
    ));
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    result.findings[0].data.clone().expect("regs finding")
}

/// Record, run forward past K, seek back to K: the registers are the ones a
/// fresh run has at K, and the seek says where it was sent and where it landed.
#[test]
fn seek_back_reads_the_registers_a_fresh_run_has_there() {
    let k = 8;
    let fresh = regs_after_fresh_steps(k);
    let result = run_recording(
        &format!(
            r#"{}
               let moved = machine.seek({k});
               emit(#{{ kind: "regs", regs: machine.regs(), count: machine.step_count(),
                        requested: moved.requested, reached: moved.reached }});"#,
            until_step(16)
        ),
        8,
    );
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    let data = result.findings[0].data.clone().unwrap();
    assert_eq!(data["regs"], fresh["regs"], "registers differ at step {k}");
    assert_eq!(data["count"], serde_json::json!(k));
    assert_eq!(data["requested"], serde_json::json!(k));
    assert_eq!(data["reached"], serde_json::json!(k));
}

/// `back_step` is a seek to one step earlier, and a seek forward again lands
/// on the registers the forward run had.
#[test]
fn back_step_then_seek_forward_round_trips() {
    let before = regs_after_fresh_steps(12);
    let go = until_step(12);
    let result = run_recording(
        &format!(
            r#"{go}
           machine.back_step();
           let one_back = machine.step_count();
           machine.seek(12);
           emit(#{{ kind: "regs", regs: machine.regs(), one_back: one_back }});"#
        ),
        4,
    );
    assert_eq!(
        result.status,
        ScriptRunStatus::Ok,
        "{:?}",
        result.diagnostics
    );
    let data = result.findings[0].data.clone().unwrap();
    assert_eq!(data["one_back"], serde_json::json!(11));
    assert_eq!(data["regs"], before["regs"]);
}

/// A machine launched without recording has no history to go back into; the
/// script is told so rather than handed a seek that did nothing.
#[test]
fn seek_without_recording_is_an_error() {
    for call in ["machine.seek(0);", "machine.back_step();"] {
        let result = run(&format!("machine.step(); machine.step(); {call}"));
        assert_eq!(result.status, ScriptRunStatus::Error, "{call}");
        assert!(
            result.diagnostics[0]
                .message
                .contains("records no execution history"),
            "unhelpful: {:?}",
            result.diagnostics
        );
    }
}

/// A seek past the end of the run, and a seek to a negative step, are errors,
/// and `back_step` at the first instruction has nothing to go back to.
#[test]
fn seek_out_of_range_is_an_error() {
    for (call, why) in [
        ("machine.seek(100000000);", "reached step 20"),
        ("machine.seek(-1);", "negative step"),
        ("machine.back_step();", "no step before it"),
    ] {
        let result = run_recording(call, 8);
        assert_eq!(result.status, ScriptRunStatus::Error, "{call}");
        assert!(
            result.diagnostics[0].message.contains(why),
            "{call} failed for another reason: {:?}",
            result.diagnostics
        );
    }
}

/// A packed input is analysed as the program rebuilt from it, but the machine
/// runs the file: its first instruction is the packed image's entry point, as
/// it is for `debug --emulator`, not the rebuilt program's.
#[test]
fn a_script_machine_runs_the_file_not_the_unpacked_analysis_image() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-loader/fixtures/upx/elf64_static.nrv2b.upx"
    );
    let packed = LoadedBinary::from_file(path).expect("load the packed fixture");
    let bytes = std::fs::read(path).expect("read the packed fixture");
    let rebuilt = fission_loader::loader::packers::unpack_static(&bytes)
        .expect("unpack")
        .expect("a UPX image");
    let analysed =
        LoadedBinary::from_bytes(rebuilt.bytes, packed.path.clone()).expect("load the rebuilt");
    assert_ne!(analysed.entry_point, packed.entry_point);

    let first_pc = |binary: &LoadedBinary| {
        fission_script::MachineHost::launch(&binary.path, binary)
            .expect("launch")
            .pc()
            .expect("read the program counter")
    };
    assert_eq!(first_pc(&analysed), first_pc(&packed));
}
