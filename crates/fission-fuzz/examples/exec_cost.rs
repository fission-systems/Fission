//! Per-execution cost on the planted fixture, by phase. Prints JSON.
//! `cargo run --profile quick-release -p fission-fuzz --example exec_cost -- [N]`
use fission_fuzz::harness::{
    ArgSpec, FuzzTarget, Harness, HarnessOptions, HarnessSpec, ProgramInput,
};
use std::time::Instant;

fn main() {
    let n: u32 = std::env::args()
        .nth(1)
        .map(|s| s.parse().unwrap())
        .unwrap_or(20_000);
    let fixture =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/planted_x64.elf");
    let opts = |edges: bool, cmplog: bool| HarnessOptions {
        edge_coverage: edges,
        cmplog,
        ..HarnessOptions::default()
    };
    let parse = || HarnessSpec::Function {
        address: 0x401000,
        args: vec![ArgSpec::InputPtr, ArgSpec::InputLen],
    };
    let checksum = || HarnessSpec::Function {
        address: 0x40104d,
        args: vec![ArgSpec::InputPtr, ArgSpec::InputLen],
    };
    let program = || HarnessSpec::Program {
        input: ProgramInput::Stdin,
        args: vec![],
    };
    let cases = [
        (
            "parse, 4-byte input, no observers",
            parse(),
            vec![b'x'; 4],
            false,
            false,
        ),
        (
            "parse, 4-byte input, edge coverage",
            parse(),
            vec![b'x'; 4],
            true,
            false,
        ),
        (
            "parse, 4-byte input, edges + cmp-log idle",
            parse(),
            vec![b'x'; 4],
            true,
            true,
        ),
        (
            "checksum, 1024-byte input, no observers",
            checksum(),
            vec![7u8; 1024],
            false,
            false,
        ),
        (
            "checksum, 1024-byte input, edge coverage",
            checksum(),
            vec![7u8; 1024],
            true,
            false,
        ),
        (
            "checksum, 1024-byte input, edges + cmp-log idle",
            checksum(),
            vec![7u8; 1024],
            true,
            true,
        ),
        (
            "program, 4-byte stdin, no observers",
            program(),
            vec![b'x'; 4],
            false,
            false,
        ),
        (
            "program, 4-byte stdin, edge coverage",
            program(),
            vec![b'x'; 4],
            true,
            false,
        ),
    ];
    let mut rows = Vec::new();
    for (name, spec, input, edges, cmplog) in cases {
        let t = Instant::now();
        let mut h = Harness::build(&fixture, spec, &opts(edges, cmplog)).unwrap();
        let build_ms = t.elapsed().as_secs_f64() * 1e3;
        h.exec(&input).unwrap();
        let t = Instant::now();
        let mut insns = 0u64;
        for _ in 0..n {
            h.exec(&input).unwrap();
            insns += h.last_instructions;
        }
        let exec_ns = t.elapsed().as_nanos() as f64 / f64::from(n);
        rows.push(serde_json::json!({
            "case": name, "build_ms": build_ms, "execs": n,
            "ns_per_exec": exec_ns.round(), "execs_per_second": (1e9 / exec_ns).round(),
            "guest_insns_per_exec": insns / u64::from(n),
        }));
    }
    rows.extend(restore_cost(&fixture, n));
    println!("{}", serde_json::to_string_pretty(&rows).unwrap());
}

/// The checkpoint restore alone, after a whole-program run that dirtied
/// stack, data and VFS state: the flushing restore against the one that
/// keeps decoded blocks. Each row times only the restore; the run between
/// restores is untimed.
fn restore_cost(fixture: &std::path::Path, n: u32) -> Vec<serde_json::Value> {
    use fission_emulator::sym::state::ConcolicPathState;
    let binary = fission_loader::loader::LoadedBinary::from_file(fixture).unwrap();
    let mut state = fission_emulator::MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).unwrap();
    let spec = binary.load_spec().unwrap().clone();
    let sleigh =
        fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
            &spec,
        )
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let arch =
        fission_emulator::ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary))
            .unwrap();
    let mut emu = fission_emulator::Emulator::new(
        state,
        binary,
        sleigh,
        arch,
        Box::new(fission_emulator::LinuxEnv::new()),
    )
    .unwrap()
    .with_max_inst(Some(100_000))
    .with_host_stdin(false);
    emu.set_host_stdout_echo(false);
    emu.apply_linux_image(info).unwrap();
    let checkpoint = ConcolicPathState::capture(&emu).unwrap();
    let mut rows = Vec::new();
    for keep in [false, true] {
        let mut restore_ns = 0u128;
        let mut run_ns = 0u128;
        for _ in 0..n {
            let t = Instant::now();
            emu.seed_stdin(b"xxxx");
            emu.run().unwrap();
            run_ns += t.elapsed().as_nanos();
            let t = Instant::now();
            if keep {
                checkpoint.restore_keeping_translations(&mut emu).unwrap();
            } else {
                checkpoint.restore(&mut emu).unwrap();
            }
            restore_ns += t.elapsed().as_nanos();
        }
        rows.push(serde_json::json!({
            "case": if keep { "restore keeping decoded blocks" } else { "restore with block-cache flush" },
            "execs": n,
            "ns_per_restore": (restore_ns as f64 / f64::from(n)).round(),
            "ns_per_run_after_restore": (run_ns as f64 / f64::from(n)).round(),
        }));
    }
    rows
}
