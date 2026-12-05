//! Drive a Windows process snapshot (`tools/winsnap/snapimg.c`) in the emulator.
//!
//! ```text
//! winsnap replay --snapshot S --anchor DLL --input FILE
//! winsnap bench  --snapshot S --anchor DLL --input FILE [--execs N]
//! winsnap fuzz   --snapshot S --anchor DLL --seeds DIR --out DIR [--execs N] [--seed N]
//! ```
//! `--anchor` is the target module's file (the snapshot lists it by name).
//! `--module NAME` (repeatable) adds more target modules whose mutual
//! imports stay native; the anchor is always one. All numbers are printed as
//! JSON on stdout so a run can be compared with another.
//!
//! `--minidump FILE` starts from a user-mode minidump (`cdb`'s `.dump /ma`,
//! `procdump -ma`, `MiniDumpWriteDump`) in place of `--snapshot`. It takes
//! the thread's `EIP` and stack as the call; `--thread ID` picks the thread,
//! `--entry ADDR` and `--arg ADDR_OR_VALUE` (repeatable) override the call,
//! and `--filespec ADDR` is the address of the ANSI path of the file the
//! parser opens (hex, as the debugger prints it).
//!
//! `--files DIR` makes the files in DIR visible to the target, DLLs included:
//! a `LoadLibrary` of one of them maps it into the process. `--no-dllmain`
//! skips the entry point of those DLLs.
use fission_fuzz::coverage::GlobalCoverage;
use fission_fuzz::harness::ExecStatus;
use fission_fuzz::minidump::{MinidumpOptions, snapshot_from_minidump};
use fission_fuzz::mutate::havoc;
use fission_fuzz::rng::Rng;
use fission_fuzz::winsnap::{SnapImage, WinSnapHarness, WinSnapOptions};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Instant;

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn describe(s: &ExecStatus) -> String {
    match s {
        ExecStatus::Ok => "ok".into(),
        ExecStatus::Timeout => "timeout".into(),
        ExecStatus::Crash(c) => format!("crash:{:?}@0x{:x}", c.kind, c.pc),
        ExecStatus::EmulatorStop(m) => format!("emulator_stop:{m}"),
    }
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    let anchor = PathBuf::from(opt(&args, "--anchor").expect("--anchor"));
    let modules: Vec<String> = args
        .windows(2)
        .filter(|w| w[0] == "--module")
        .map(|w| w[1].clone())
        .collect();
    let mut files = Vec::new();
    if let Some(dir) = opt(&args, "--files") {
        for e in std::fs::read_dir(&dir)? {
            let e = e?;
            files.push((
                e.file_name().to_string_lossy().into_owned(),
                std::fs::read(e.path())?,
            ));
        }
    }
    let max_inst: u64 = opt(&args, "--max-inst").map_or(5_000_000, |s| s.parse().unwrap());

    let t0 = Instant::now();
    let image = if let Some(dump) = opt(&args, "--minidump") {
        let hex = |s: String| u32::from_str_radix(s.trim_start_matches("0x"), 16).expect("hex");
        let call_args: Vec<u32> = args
            .windows(2)
            .filter(|w| w[0] == "--arg")
            .map(|w| hex(w[1].clone()))
            .collect();
        snapshot_from_minidump(
            &std::fs::read(&dump)?,
            &MinidumpOptions {
                thread_id: opt(&args, "--thread").map(|s| s.parse().expect("--thread ID")),
                entry: opt(&args, "--entry").map(hex),
                args: (!call_args.is_empty()).then_some(call_args),
                filespec_path: opt(&args, "--filespec").map_or(0, hex),
            },
        )?
    } else {
        SnapImage::load(&PathBuf::from(
            opt(&args, "--snapshot").expect("--snapshot or --minidump"),
        ))?
    };
    let load_s = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();
    let mut h = WinSnapHarness::build(
        &image,
        &anchor,
        &WinSnapOptions {
            max_inst_per_exec: max_inst,
            target_modules: modules,
            files,
            skip_dll_main: args.iter().any(|a| a == "--no-dllmain"),
            ..WinSnapOptions::default()
        },
    )?;
    let build_s = t1.elapsed().as_secs_f64();
    eprintln!("snapshot parsed in {load_s:.2}s, harness built in {build_s:.2}s");

    match mode {
        "replay" => {
            let input = std::fs::read(opt(&args, "--input").expect("--input"))?;
            let status = h.exec(&input)?;
            let trail: Vec<String> = h
                .edges()
                .trail()
                .iter()
                .rev()
                .take(24)
                .map(|p| format!("0x{p:x}"))
                .collect();
            let out = serde_json::json!({
                "trail_newest_first": trail,
                "status": describe(&status),
                "return": h.last_return,
                "instructions": h.last_instructions,
                "fault": h.fault_summary(),
                "error": h.last_error,
                "apis": h.apis_seen(),
                "loaded_modules": h
                    .loaded_modules()
                    .iter()
                    .map(|m| format!("{} @0x{:x}+0x{:x}", m.name, m.base, m.size))
                    .collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        "bench" => {
            let input = std::fs::read(opt(&args, "--input").expect("--input"))?;
            let n: u64 = opt(&args, "--execs").map_or(20_000, |s| s.parse().unwrap());
            let first = h.exec(&input)?;
            let mut instructions = 0u64;
            let t = Instant::now();
            for _ in 0..n {
                let s = h.exec(&input)?;
                assert_eq!(describe(&s), describe(&first), "executions must agree");
                instructions += h.last_instructions;
            }
            let secs = t.elapsed().as_secs_f64();
            let t = Instant::now();
            for _ in 0..n {
                h.restore_only()?;
            }
            let restore_us = t.elapsed().as_secs_f64() / n as f64 * 1e6;
            let out = serde_json::json!({
                "status": describe(&first),
                "restore_only_us": restore_us,
                "execs": n,
                "seconds": secs,
                "execs_per_second": n as f64 / secs,
                "instructions_per_exec": instructions / n.max(1),
                "guest_mips": instructions as f64 / secs / 1e6,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        "fuzz" => {
            let seeds_dir = PathBuf::from(opt(&args, "--seeds").expect("--seeds"));
            let out_dir = PathBuf::from(opt(&args, "--out").expect("--out"));
            let execs: u64 = opt(&args, "--execs").map_or(50_000, |s| s.parse().unwrap());
            let seed: u64 = opt(&args, "--seed").map_or(1, |s| s.parse().unwrap());
            let max_len: usize = opt(&args, "--max-len").map_or(512, |s| s.parse().unwrap());
            std::fs::create_dir_all(out_dir.join("crashes"))?;
            let mut corpus: Vec<Vec<u8>> = Vec::new();
            for e in std::fs::read_dir(&seeds_dir)? {
                corpus.push(std::fs::read(e?.path())?);
            }
            let mut cov = GlobalCoverage::new(1 << 16);
            let mut rng = Rng::new(seed);
            let mut crashes: BTreeSet<(String, u64)> = BTreeSet::new();
            let mut stops: BTreeSet<String> = BTreeSet::new();
            let mut first_crash_at = None;
            let (mut timeouts, mut run) = (0u64, 0u64);
            let t = Instant::now();
            for i in 0..corpus.len() as u64 + execs {
                let input = if (i as usize) < corpus.len() {
                    corpus[i as usize].clone()
                } else {
                    let mut c = corpus[rng.below_usize(corpus.len())].clone();
                    havoc(&mut rng, &mut c, max_len, &[], &corpus);
                    c
                };
                let status = h.exec(&input)?;
                run += 1;
                match &status {
                    ExecStatus::Crash(sig) => {
                        let key = (format!("{:?}", sig.kind), sig.pc);
                        if crashes.insert(key.clone()) {
                            first_crash_at.get_or_insert(run);
                            let name = format!("crash-{}-0x{:x}-{}.bin", key.0, key.1, run);
                            std::fs::write(out_dir.join("crashes").join(&name), &input)?;
                            eprintln!(
                                "exec {run}: NEW {} at 0x{:x} ({} bytes) {:?}",
                                key.0,
                                key.1,
                                input.len(),
                                h.fault_summary()
                            );
                        }
                    }
                    ExecStatus::Timeout => timeouts += 1,
                    ExecStatus::EmulatorStop(m) => {
                        if stops.insert(m.clone()) {
                            eprintln!("exec {run}: emulator stop: {m}");
                        }
                    }
                    ExecStatus::Ok => {}
                }
                if matches!(status, ExecStatus::Ok | ExecStatus::Timeout)
                    && cov.merge(h.edges()).is_new()
                {
                    corpus.push(input);
                }
            }
            let secs = t.elapsed().as_secs_f64();
            let out = serde_json::json!({
                "execs": run,
                "seconds": secs,
                "execs_per_second": run as f64 / secs,
                "edges": cov.edges(),
                "corpus": corpus.len(),
                "timeouts": timeouts,
                "first_crash_at_exec": first_crash_at,
                "crashes": crashes.iter().map(|(k, pc)| format!("{k}@0x{pc:x}")).collect::<Vec<_>>(),
                "emulator_stops": stops,
            });
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        _ => eprintln!(
            "usage: winsnap replay|bench|fuzz (--snapshot S | --minidump D) --anchor DLL ..."
        ),
    }
    Ok(())
}
