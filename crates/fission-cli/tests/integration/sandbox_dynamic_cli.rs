//! `sandbox` reports what its dynamic analyses found, as data: the inputs a
//! symbolic exploration solved for each path, the machine at a time-travel
//! step, and a snapshot written to disk. Runs only checked-in or generated
//! fixtures -- never a corpus binary.
//!
//! `x64_concolic_branch_sys.elf` (source: `fission-emulator/testdata/src/
//! build_concolic_sys.py`) reads one byte of stdin at entry 0x400078, exits 0
//! from 0x4000a2 when it is `A`, and from 0x4000ab otherwise.
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const CONCOLIC: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fission-emulator/testdata/x64_concolic_branch_sys.elf"
);

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .output()
        .expect("run fission_cli")
}

fn report(args: &[&str]) -> Value {
    let out = run(args);
    assert!(out.status.success(), "{out:?}");
    serde_json::from_slice(&out.stdout).expect("sandbox json")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fission-sandbox-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

/// Given `B`, exploration toward the success branch solves the byte that
/// takes it. Without `--find` nothing is "found".
#[test]
fn sym_explore_solves_the_input_that_reaches_find() {
    let body = report(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "B",
        "--sym-explore",
        "--find",
        "0x4000a2",
        "--avoid",
        "0x4000ab",
        "--json",
    ]);
    let symbolic = &body["symbolic"];
    let found = symbolic["found"].as_array().expect("found");
    assert_eq!(found.len(), 1, "{symbolic}");
    assert_eq!(found[0]["pc"], 0x4000a2);
    let inputs = found[0]["inputs"].as_array().expect("solved inputs");
    assert_eq!(inputs.len(), 1, "{symbolic}");
    assert!(inputs[0]["name"].as_str().unwrap().starts_with("stdin_"));
    assert_eq!(inputs[0]["value"], u64::from(b'A'));

    let unguided = report(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "B",
        "--sym-explore",
        "--json",
    ]);
    assert_eq!(unguided["symbolic"]["found"], serde_json::json!([]));
    // Both ways out are still explored, each with an input that leads there.
    let ended = unguided["symbolic"]["deadended"].as_array().unwrap();
    assert_eq!(ended.len(), 2, "{unguided}");
    let values: Vec<u64> = ended
        .iter()
        .map(|s| s["inputs"][0]["value"].as_u64().unwrap())
        .collect();
    assert!(values.contains(&u64::from(b'A')), "{values:?}");
    assert!(values.iter().any(|v| *v != u64::from(b'A')), "{values:?}");
}

/// After the seek the report holds the machine at that step: `read`
/// returned 1 in RAX, and the bytes asked for are the entry's `sub rsp,0x10`.
#[test]
fn ttd_seek_reports_registers_and_memory_at_the_step() {
    let body = report(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "A",
        "--ttd-record",
        "1",
        "--ttd-seek",
        "8",
        "--ttd-read",
        "0x400078:4",
        "--json",
    ]);
    let state = &body["ttd_state"];
    assert_eq!(state["step"], 8, "{state}");
    assert_eq!(state["registers"]["RAX"], 1, "{state}");
    assert_eq!(state["memory"][0]["bytes"], "4883ec10", "{state}");
    let status = &body["ttd_status"];
    assert_eq!(status["schema_version"], 1, "{status}");
    assert_eq!(
        status["capabilities"]["position_kind"], "instruction_count",
        "{status}"
    );
    assert_eq!(
        status["capabilities"]["checkpoint"], "available",
        "{status}"
    );
    assert_eq!(
        status["capabilities"]["external_inputs"], "partial",
        "{status}"
    );
    let completeness = &status["completeness"];
    assert!(completeness["retained_snapshots"].as_u64().unwrap() > 0);
    assert_eq!(
        completeness["retained_snapshots"],
        completeness["retained_backend_states"]
    );
    // Not asked for, not reported.
    let plain = report(&["sandbox", CONCOLIC, "--stdin-mock", "A", "--json"]);
    assert!(plain.get("ttd_state").is_none());
    assert!(plain.get("ttd_status").is_none());
}

#[test]
fn ttd_reverse_step_reports_the_previous_instruction_state() {
    let body = report(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "A",
        "--ttd-record",
        "1",
        "--ttd-reverse-step",
        "--json",
    ]);
    let state = &body["ttd_state"];
    let last = body["ttd_status"]["completeness"]["retained_range"][1]
        .as_u64()
        .expect("retained end position");
    assert_eq!(state["step"].as_u64(), Some(last + 1), "{body}");
}

/// The CLI can persist one recording's start checkpoint and trace archive,
/// replay that pair to an instruction position, and reject a checkpoint paired
/// with another run's archive.
#[test]
fn ttd_checkpoint_archive_replay_requires_the_matching_recording() {
    let checkpoint_a = scratch("run-a.ttdcp");
    let archive_a = scratch("run-a.ttd");
    let checkpoint_b = scratch("run-b.ttdcp");
    let archive_b = scratch("run-b.ttd");

    for (checkpoint, archive) in [(&checkpoint_a, &archive_a), (&checkpoint_b, &archive_b)] {
        let checkpoint = checkpoint.to_str().unwrap();
        let archive = archive.to_str().unwrap();
        let out = run(&[
            "sandbox",
            CONCOLIC,
            "--ttd-record",
            "1",
            "--ttd-checkpoint-out",
            checkpoint,
            "--ttd-archive-out",
            archive,
            "--json",
        ]);
        assert!(out.status.success(), "{out:?}");
        assert!(std::fs::metadata(checkpoint).unwrap().len() > 0);
        assert!(std::fs::metadata(archive).unwrap().len() > 0);
    }

    let replay = report(&[
        "sandbox",
        CONCOLIC,
        "--ttd-replay-checkpoint",
        checkpoint_a.to_str().unwrap(),
        "--ttd-replay-archive",
        archive_a.to_str().unwrap(),
        "--ttd-replay-to",
        "8",
        "--json",
    ]);
    assert_eq!(replay["ttd_state"]["step"], 8, "{replay}");
    assert_eq!(replay["ttd_status"]["schema_version"], 1, "{replay}");
    assert_eq!(
        replay["ttd_status"]["completeness"]["retained_backend_states"],
        replay["ttd_status"]["completeness"]["retained_snapshots"]
    );

    // Preserve replay compatibility for checkpoint files written before the
    // backend-neutral envelope was introduced.
    let legacy_checkpoint = scratch("legacy-run-a.ttdcp");
    let checkpoint_envelope =
        fission_emulator::BackendCheckpoint::load_from_disk(&checkpoint_a).unwrap();
    std::fs::write(&legacy_checkpoint, checkpoint_envelope.payload()).unwrap();
    let legacy_replay = report(&[
        "sandbox",
        CONCOLIC,
        "--ttd-replay-checkpoint",
        legacy_checkpoint.to_str().unwrap(),
        "--ttd-replay-archive",
        archive_a.to_str().unwrap(),
        "--ttd-replay-to",
        "8",
        "--json",
    ]);
    assert_eq!(legacy_replay["ttd_state"]["step"], 8, "{legacy_replay}");

    let beyond_recording = run(&[
        "sandbox",
        CONCOLIC,
        "--ttd-replay-checkpoint",
        checkpoint_a.to_str().unwrap(),
        "--ttd-replay-archive",
        archive_a.to_str().unwrap(),
        "--ttd-replay-to",
        "9999",
    ]);
    assert!(!beyond_recording.status.success(), "{beyond_recording:?}");
    let beyond_recording_stderr = String::from_utf8_lossy(&beyond_recording.stderr);
    assert!(
        beyond_recording_stderr.contains("exceeds the")
            && beyond_recording_stderr.contains("last retained trace snapshot"),
        "{beyond_recording:?}"
    );

    let mismatched = run(&[
        "sandbox",
        CONCOLIC,
        "--ttd-replay-checkpoint",
        checkpoint_a.to_str().unwrap(),
        "--ttd-replay-archive",
        archive_b.to_str().unwrap(),
        "--ttd-replay-to",
        "8",
    ]);
    assert!(!mismatched.status.success(), "{mismatched:?}");
    assert!(
        String::from_utf8_lossy(&mismatched.stderr).contains("same recording"),
        "{mismatched:?}"
    );
}

/// Replay reports the same guest registers and memory as an in-memory seek to
/// that position, including a byte read from initialized stdin state.
#[test]
fn ttd_checkpoint_replay_reports_and_matches_guest_memory() {
    let checkpoint = scratch("memory-replay.ttdcp");
    let archive = scratch("memory-replay.ttd");
    let recorded = report(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "A",
        "--ttd-record",
        "1",
        "--ttd-checkpoint-out",
        checkpoint.to_str().unwrap(),
        "--ttd-archive-out",
        archive.to_str().unwrap(),
        "--ttd-seek",
        "8",
        "--json",
    ]);
    let stack_pointer = recorded["ttd_state"]["registers"]["rsp"]
        .as_u64()
        .expect("replayed position has a stack pointer");
    let range = format!("0x{stack_pointer:x}:1");

    let seek = report(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "A",
        "--ttd-record",
        "1",
        "--ttd-seek",
        "8",
        "--ttd-read",
        &range,
        "--json",
    ]);
    let replay = report(&[
        "sandbox",
        CONCOLIC,
        "--ttd-replay-checkpoint",
        checkpoint.to_str().unwrap(),
        "--ttd-replay-archive",
        archive.to_str().unwrap(),
        "--ttd-replay-to",
        "8",
        "--ttd-read",
        &range,
        "--json",
    ]);

    assert_eq!(replay["ttd_state"], seek["ttd_state"]);
    assert_eq!(replay["ttd_state"]["memory"][0]["bytes"], "41");
}

#[test]
fn ttd_read_requires_a_seek_or_checkpoint_replay_target() {
    let out = run(&["sandbox", CONCOLIC, "--ttd-read", "0x400078:1"]);
    assert!(!out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("--ttd-read requires --ttd-seek or --ttd-replay-checkpoint"),
        "{out:?}"
    );
}

#[test]
fn ttd_archive_replay_restores_solver_local_shadow_history() {
    let checkpoint = scratch("shadow-run.ttdcp");
    let archive = scratch("shadow-run.ttd");
    let recorded = run(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "A",
        "--ttd-record",
        "1",
        "--ttd-checkpoint-out",
        checkpoint.to_str().unwrap(),
        "--ttd-archive-out",
        archive.to_str().unwrap(),
    ]);
    assert!(recorded.status.success(), "{recorded:?}");

    let replay = report(&[
        "sandbox",
        CONCOLIC,
        "--ttd-replay-checkpoint",
        checkpoint.to_str().unwrap(),
        "--ttd-replay-archive",
        archive.to_str().unwrap(),
        "--ttd-replay-to",
        "8",
        "--json",
    ]);
    assert_eq!(replay["ttd_state"]["step"], 8, "{replay}");
    assert_eq!(
        replay["ttd_status"]["capabilities"]["shadow_history"], "available",
        "{replay}"
    );
}

/// A snapshot taken right after the program read `A` carries that byte: a
/// run restored from it with `B` on stdin takes the `A` branch (exit 0),
/// where a run from the start with `B` exits 1. A restore that did nothing
/// would exit 1 here.
#[test]
fn a_snapshot_is_written_and_restores() {
    let path = scratch("after_read.snapshot");
    let path = path.to_str().unwrap();
    let out = run(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "A",
        "--snapshot-at",
        "0x40009c",
        "--snapshot-out",
        path,
    ]);
    assert!(out.status.success(), "{out:?}");
    assert!(std::fs::metadata(path).unwrap().len() > 0);

    let fresh = report(&["sandbox", CONCOLIC, "--stdin-mock", "B", "--json"]);
    assert_eq!(fresh["exit_code"], 1, "{fresh}");
    let restored = report(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "B",
        "--restore-snapshot",
        path,
        "--json",
    ]);
    assert_eq!(restored["exit_code"], 0, "{restored}");

    // An address the run never reaches leaves nothing to write, and says so.
    let missed = run(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "A",
        "--snapshot-at",
        "0x400099",
        "--snapshot-out",
        scratch("never.snapshot").to_str().unwrap(),
    ]);
    assert!(!missed.status.success());
    assert!(String::from_utf8_lossy(&missed.stderr).contains("never reached"));
}

#[test]
fn a_missing_host_loader_is_an_error_not_a_fallback() {
    let out = run(&[
        "sandbox",
        CONCOLIC,
        "--dynlink",
        "--ld-so",
        "/no/such/ld.so",
        "--json",
    ]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--ld-so"),
        "{out:?}"
    );
}

/// `--interp` is still accepted -- there is only the interpreter now -- and
/// changes nothing about the run.
#[test]
fn interp_is_accepted_and_changes_nothing() {
    let plain = report(&["sandbox", CONCOLIC, "--stdin-mock", "A", "--json"]);
    let interp = report(&[
        "sandbox",
        CONCOLIC,
        "--stdin-mock",
        "A",
        "--interp",
        "--json",
    ]);
    assert_eq!(plain["exit_code"], 0, "{plain}");
    assert_eq!(plain["exit_code"], interp["exit_code"]);
    assert_eq!(
        plain["metrics"]["instructions"], interp["metrics"]["instructions"],
        "{plain}\n{interp}"
    );
    assert_eq!(plain["metrics"]["tbs_compiled"], 0, "nothing is compiled");
}

/// `jmp $` never ends on its own; the wall-clock limit ends it.
#[test]
fn timeout_ms_ends_a_run_that_never_would() {
    let spin = scratch("spin.elf");
    std::fs::write(&spin, elf_x64(&[0xeb, 0xfe])).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args([
            "sandbox",
            spin.to_str().unwrap(),
            "--timeout-ms",
            "300",
            "--json",
        ])
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "{status:?}");
            break;
        }
        if started.elapsed() > Duration::from_secs(120) {
            child.kill().ok();
            panic!("--timeout-ms 300 did not end the run");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // ...and the report says the deadline ended it, not Ctrl+C or the guest.
    let mut stdout = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take().unwrap(), &mut stdout).unwrap();
    let body: Value = serde_json::from_str(&stdout).expect("sandbox json");
    assert_eq!(body["metrics"]["exit_reason"], "deadline", "{body}");
}

/// A minimal static x86-64 ELF: one RX segment at 0x400000, `code` at the
/// entry 0x400078 -- the same layout as `build_concolic_sys.py`.
fn elf_x64(code: &[u8]) -> Vec<u8> {
    let entry: u64 = 0x400078;
    let mut out = vec![0u8; 0x78];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&2u16.to_le_bytes());
    out[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&entry.to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&1u16.to_le_bytes());
    let size = (0x78 + code.len()) as u64;
    let ph = &mut out[64..120];
    ph[0..4].copy_from_slice(&1u32.to_le_bytes());
    ph[4..8].copy_from_slice(&5u32.to_le_bytes());
    ph[16..24].copy_from_slice(&0x400000u64.to_le_bytes());
    ph[24..32].copy_from_slice(&0x400000u64.to_le_bytes());
    ph[32..40].copy_from_slice(&size.to_le_bytes());
    ph[40..48].copy_from_slice(&size.to_le_bytes());
    ph[48..56].copy_from_slice(&0x1000u64.to_le_bytes());
    out.extend_from_slice(code);
    out
}
