//! Block chaining (`Emulator::chain_blocks`) runs consecutive cached blocks
//! from one loop instead of going back through the run loop for each, and
//! threaded execution (`Emulator::thread_blocks`) runs a block's compact
//! ops as runs of pre-resolved closures instead of op by op. Both must be
//! the same run: every stop where it was, every counter, register, p-code
//! temporary, byte of memory and observer event the same. The run with
//! neither is the reference; each case runs both ways and compares
//! everything a caller could see.
//!
//! The guests are the emulator's speed-measurement programs (run only in the
//! emulator), cut short by budgets, breakpoints, a return address, an
//! allowlist, watchpoints, signals and single steps.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::observe::{CodeRevisionId, IndirectTransfer, ObserveMask, Observer};
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const GUESTS: [&str; 6] = [
    "bench/hash.x64.elf",
    "bench/hash.a64.elf",
    "bench/collatz.x64.elf",
    "bench/collatz.a64.elf",
    "bench/memtab.x64.elf",
    "bench/memtab.a64.elf",
];

fn build(fixture: &str, budget: u64, chain: bool) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(fixture);
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(budget));
    emu.apply_linux_image(info).expect("image");
    emu.chain_blocks = chain;
    // The reference runs op by op as well (`Emulator::thread_blocks`).
    emu.thread_blocks = chain;
    emu
}

/// Every observer event, in order.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<String>>>);

struct Recorder {
    log: Log,
    mask: ObserveMask,
}

impl Recorder {
    fn push(&self, event: String) {
        self.log.0.lock().unwrap().push(event);
    }
}

impl Observer for Recorder {
    fn interest(&self) -> ObserveMask {
        self.mask
    }
    fn on_translate_revision(&mut self, revision: CodeRevisionId, insns: &[(u64, u32)]) {
        self.push(format!("translate {revision:?} {insns:?}"));
    }
    fn on_block_revision(&mut self, revision: CodeRevisionId) {
        self.push(format!("block {revision:?}"));
    }
    fn on_insn_attempt(&mut self, revision: CodeRevisionId, pc: u64, len: u32) {
        self.push(format!("insn {revision:?} {pc:#x} {len}"));
    }
    fn on_insn_retire(&mut self, revision: CodeRevisionId, pc: u64, len: u32) {
        self.push(format!("retire {revision:?} {pc:#x} {len}"));
    }
    fn on_insn_fault(&mut self, revision: CodeRevisionId, pc: u64, len: u32) {
        self.push(format!("fault {revision:?} {pc:#x} {len}"));
    }
    fn on_mem(&mut self, addr: u64, size: u32, write: bool, value: u64) {
        self.push(format!("mem {addr:#x} {size} {write} {value:#x}"));
    }
    fn on_syscall(&mut self, pc: u64, number: u64, args: &[u64; 6]) {
        self.push(format!("syscall {pc:#x} {number} {args:?}"));
    }
    fn on_cmp(&mut self, pc: u64, size: u32, a: u64, b: u64) {
        self.push(format!("cmp {pc:#x} {size} {a:#x} {b:#x}"));
    }
    fn on_indirect_transfer(&mut self, transfer: &IndirectTransfer) {
        self.push(format!("indirect {transfer:?}"));
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Everything a caller can see of a stopped run.
fn fingerprint(emu: &mut Emulator, outcome: &RunOutcome) -> String {
    let ram = emu.state.ram_space();
    let mut memory = DefaultHasher::new();
    if let Some(space) = emu.state.spaces.get(&ram) {
        let mut pages: Vec<u64> = space.pages.keys().copied().collect();
        pages.sort_unstable();
        for page in pages {
            let mut bytes = vec![0u8; space.page_size as usize];
            space.read_into(page, &mut bytes);
            (page, bytes).hash(&mut memory);
        }
    }
    let mut registers = DefaultHasher::new();
    emu.state.host_reg_file.hash(&mut registers);
    // P-code temporaries too: the threaded path writes them directly.
    let unique = emu.state.unique_space();
    emu.state
        .read_space_readonly(
            unique,
            0,
            fission_emulator::pcode::state::UNIQUE_FILE_LIMIT as usize,
        )
        .expect("temporaries")
        .hash(&mut registers);
    format!(
        "{outcome:?} pc={:#x} insns={} pcode={} hits={} exit={:?} code={:?} signal={:?} \
         halt={} fault={:?} regs={:#x} ram={:#x}",
        emu.pc,
        emu.inst_count,
        emu.pcode_ops,
        emu.metrics.tbs_cache_hits,
        emu.metrics.exit_reason,
        emu.exit_code,
        emu.exit_signal,
        emu.halt_requested,
        emu.last_fault,
        registers.finish(),
        memory.finish(),
    )
}

/// Run `setup` on a chained and an unchained emulator, then `drive` both,
/// and return each side's fingerprints and observer events.
fn both(
    fixture: &str,
    budget: u64,
    mask: Option<ObserveMask>,
    setup: impl Fn(&mut Emulator),
    drive: impl Fn(&mut Emulator) -> Vec<RunOutcome>,
) -> [(Vec<String>, Vec<String>); 2] {
    [true, false].map(|chain| {
        let mut emu = build(fixture, budget, chain);
        let log = Log::default();
        if let Some(mask) = mask {
            emu.add_observer(Box::new(Recorder {
                log: log.clone(),
                mask,
            }));
        }
        setup(&mut emu);
        let outcomes = drive(&mut emu);
        let prints = outcomes.iter().map(|o| fingerprint(&mut emu, o)).collect();
        let events = log.0.lock().unwrap().clone();
        (prints, events)
    })
}

fn assert_same(case: &str, fixture: &str, runs: [(Vec<String>, Vec<String>); 2]) {
    let [(chained, chained_events), (unchained, unchained_events)] = runs;
    assert_eq!(chained, unchained, "{case}: {fixture}");
    assert!(
        chained_events == unchained_events,
        "{case}: {fixture}: observer events differ ({} vs {})",
        chained_events.len(),
        unchained_events.len()
    );
}

/// The PCs of the first `n` instructions, from an unchained single-stepped run.
fn trace(fixture: &str, n: usize) -> Vec<u64> {
    let mut emu = build(fixture, 10_000_000, false);
    let mut pcs = Vec::with_capacity(n);
    while pcs.len() < n {
        pcs.push(emu.pc);
        if !matches!(emu.step_instruction().expect("step"), RunOutcome::Stepped) {
            break;
        }
    }
    pcs
}

/// The entry PCs of the first `n` blocks of an unchained run: where a run
/// loop check (a return address, an allowlist) can stop it.
fn block_entries(fixture: &str, n: usize) -> Vec<u64> {
    let mut emu = build(fixture, 1_000_000, false);
    let log = Log::default();
    emu.add_observer(Box::new(Recorder {
        log: log.clone(),
        mask: ObserveMask {
            block: true,
            ..ObserveMask::NONE
        },
    }));
    emu.resume().expect("run");
    let entries: Vec<u64> = log
        .0
        .lock()
        .unwrap()
        .iter()
        .take(n)
        .map(|event| {
            let at = event.find("entry_pc: ").expect("entry pc") + "entry_pc: ".len();
            event[at..]
                .split([',', ' '])
                .next()
                .unwrap()
                .parse()
                .unwrap()
        })
        .collect();
    assert_eq!(entries.len(), n);
    entries
}

fn resume(emu: &mut Emulator) -> Vec<RunOutcome> {
    vec![emu.resume().expect("run")]
}

#[test]
fn whole_runs_and_every_budget_tail_match() {
    for fixture in GUESTS {
        // The whole run of the shortest guests; budgets around a block's
        // length and far from it for the rest.
        let budgets: &[u64] = if fixture.contains("memtab") {
            &[1, 7, 8, 9, 15, 16, 17, 1_001, 77_777, 100_000_000]
        } else {
            &[1, 7, 8, 9, 15, 16, 17, 1_001, 77_777, 300_000]
        };
        for &budget in budgets {
            let runs = both(fixture, budget, None, |_| {}, resume);
            assert_same(&format!("budget {budget}"), fixture, runs);
        }
    }
}

#[test]
fn every_observer_event_matches() {
    let all = ObserveMask {
        block: true,
        insn: true,
        mem: true,
        indirect: true,
        cmp: true,
    };
    let blocks = ObserveMask {
        block: true,
        ..ObserveMask::NONE
    };
    for fixture in GUESTS {
        // `cmp` alone too: a fuzzer turns it on without the others, and
        // turning it on does not flush the decoded blocks.
        for mask in [all, blocks, ObserveMask::cmp(), ObserveMask::NONE] {
            let runs = both(fixture, 20_000, Some(mask), |_| {}, resume);
            assert!(!runs[1].1.is_empty(), "the observer saw the run");
            assert_same(&format!("observer {mask:?}"), fixture, runs);
        }
    }
}

/// A comparison observer added to a warm cache: turning `cmp` on keeps the
/// decoded blocks (a fuzzer adds it for one run in many), so the blocks the
/// observed run executes were decoded and cached without it.
#[test]
fn a_cmp_observer_added_after_the_blocks_are_cached_sees_the_same_comparisons() {
    for fixture in GUESTS {
        let runs = [true, false].map(|chain| {
            let mut emu = build(fixture, 30_000, chain);
            emu.resume().expect("warm-up");
            emu.max_inst = Some(60_000);
            let log = Log::default();
            emu.add_observer(Box::new(Recorder {
                log: log.clone(),
                mask: ObserveMask::cmp(),
            }));
            let outcome = emu.resume().expect("run");
            let events = log.0.lock().unwrap().clone();
            (vec![fingerprint(&mut emu, &outcome)], events)
        });
        assert!(!runs[1].1.is_empty(), "{fixture}: no comparison observed");
        assert_same("cmp observer on a warm cache", fixture, runs);
    }
}

/// Run the first 30,000 instructions, so the loops' blocks are cached and
/// a stop placed afterwards is met by a chained run; then allow 400,000.
fn warm(emu: &mut Emulator) -> RunOutcome {
    emu.max_inst = Some(30_000);
    let outcome = emu.resume().expect("warm-up");
    emu.max_inst = Some(400_000);
    outcome
}

/// What an unchained run did in the 30,000 instructions after [`warm`]'s:
/// block entries by how often each was entered (most first), and RAM
/// addresses by how often each was written. Two runs, because watching
/// memory cuts a block after each access and moves block entries.
fn hot(fixture: &str) -> (Vec<u64>, Vec<u64>) {
    // Watching from the start, so the blocks are cut as in a run nothing
    // watches (a block ends before one already cached, so they depend on
    // what was decoded first); the warm-up's events are dropped.
    let window = |mask: ObserveMask| {
        let mut emu = build(fixture, 60_000, false);
        let log = Log::default();
        emu.add_observer(Box::new(Recorder {
            log: log.clone(),
            mask,
        }));
        warm(&mut emu);
        log.0.lock().unwrap().clear();
        emu.max_inst = Some(60_000);
        emu.resume().expect("run");
        let events = log.0.lock().unwrap().clone();
        events
    };
    let by_count = |map: std::collections::HashMap<u64, usize>| {
        let mut v: Vec<(u64, usize)> = map.into_iter().collect();
        v.sort_by_key(|&(key, count)| (std::cmp::Reverse(count), key));
        v.into_iter().map(|(key, _)| key).collect::<Vec<u64>>()
    };
    let mut entries = std::collections::HashMap::<u64, usize>::new();
    for event in window(ObserveMask {
        block: true,
        ..ObserveMask::NONE
    }) {
        if let Some(rest) = event.strip_prefix("block ") {
            let at = rest.find("entry_pc: ").expect("entry pc") + "entry_pc: ".len();
            let pc: u64 = rest[at..]
                .split([',', ' '])
                .next()
                .unwrap()
                .parse()
                .unwrap();
            *entries.entry(pc).or_default() += 1;
        }
    }
    let mut writes = std::collections::HashMap::<u64, usize>::new();
    for event in window(ObserveMask {
        mem: true,
        ..ObserveMask::NONE
    }) {
        if let Some(rest) = event.strip_prefix("mem ") {
            let fields: Vec<&str> = rest.split(' ').collect();
            if fields[2] == "true" {
                let addr = u64::from_str_radix(fields[0].trim_start_matches("0x"), 16).unwrap();
                *writes.entry(addr).or_default() += 1;
            }
        }
    }
    (by_count(entries), by_count(writes))
}

#[test]
fn breakpoints_return_addresses_and_allowlists_stop_where_they_did() {
    for fixture in GUESTS {
        let pcs = trace(fixture, 3_000);
        let (hot_entries, _) = hot(fixture);
        assert!(hot_entries.len() >= 3, "{fixture}");

        // Breakpoints, cold and in hot loops, continued from several times.
        let picks = [
            pcs[40],
            pcs[999],
            pcs[2_500],
            hot_entries[0],
            hot_entries[2],
        ];
        let runs = both(
            fixture,
            400_000,
            None,
            |_| {},
            |emu| {
                let mut outcomes = vec![warm(emu)];
                for pc in picks {
                    emu.set_breakpoint(pc);
                }
                outcomes.extend((0..8).map(|_| emu.resume().expect("run")));
                outcomes
            },
        );
        assert!(
            runs[1].0[1].starts_with("HitBreakpoint"),
            "{}",
            runs[1].0[1]
        );
        assert_same("breakpoints", fixture, runs);

        // A return address, as `verify`'s harness stops on: first one the
        // run has not reached yet (a block decoded there), then hot ones it
        // reaches through cached blocks.
        let entries = block_entries(fixture, 3_000);
        let runs = both(
            fixture,
            400_000,
            None,
            |_| {},
            |emu| {
                let mut outcomes = vec![emu.run_until_pc(entries[2_500]).expect("run")];
                outcomes.push(warm(emu));
                for &stop in &hot_entries[..3] {
                    outcomes.push(emu.run_until_pc(stop).expect("run"));
                }
                outcomes
            },
        );
        for print in [&runs[1].0[0], &runs[1].0[2]] {
            assert!(print.starts_with("Returned"), "{print}");
        }
        assert_same("stop pc", fixture, runs);

        // An allowlist the run walks out of: cold, then at a hot block.
        let early: std::collections::BTreeSet<u64> = pcs[..1_500].iter().copied().collect();
        let mut all_but_one: std::collections::BTreeSet<u64> =
            hot_entries.iter().copied().collect();
        all_but_one.extend(pcs.iter().copied());
        all_but_one.remove(&hot_entries[1]);
        for (allowed, after_warming) in [(early, false), (all_but_one, true)] {
            let allowed = Arc::new(allowed);
            let runs = both(
                fixture,
                400_000,
                None,
                |_| {},
                |emu| {
                    let mut outcomes = Vec::new();
                    if after_warming {
                        outcomes.push(warm(emu));
                    }
                    emu.set_allowed_code_pcs(Some(allowed.clone()));
                    outcomes.push(emu.resume().expect("run"));
                    outcomes
                },
            );
            let last = runs[1].0.last().unwrap();
            // (collatz's first instructions are all of its code, so it never
            // leaves the early list.)
            if after_warming {
                assert!(last.starts_with("Halted"), "{fixture}: {last}");
            }
            assert_same("allowlist", fixture, runs);
        }
    }
}

#[test]
fn single_steps_watchpoints_and_signals_match() {
    for fixture in GUESTS {
        let (_, hot_writes) = hot(fixture);
        // Single steps, cold and through cached blocks, then a run to the
        // budget.
        let runs = both(
            fixture,
            400_000,
            None,
            |_| {},
            |emu| {
                let mut outcomes: Vec<RunOutcome> = (0..25)
                    .map(|_| emu.step_instruction().expect("step"))
                    .collect();
                outcomes.push(warm(emu));
                outcomes.extend((0..25).map(|_| emu.step_instruction().expect("step")));
                outcomes.push(emu.resume().expect("run"));
                outcomes
            },
        );
        assert_same("single steps", fixture, runs);

        // A watchpoint on the stack, where every guest writes early; then,
        // once its loops are cached, on the address they write most.
        let runs = both(
            fixture,
            400_000,
            None,
            |emu| {
                let sp = emu.read_register_u64(emu.arch.sp_reg).expect("sp");
                emu.set_watchpoint(sp.saturating_sub(0x200), 0x200, true, true);
            },
            |emu| {
                let mut outcomes = vec![emu.resume().expect("run")];
                emu.clear_watchpoint(emu.watchpoints()[0].start);
                outcomes.push(warm(emu));
                // collatz's loops write no memory at all.
                if let Some(&hot) = hot_writes.first() {
                    emu.set_watchpoint(hot, 1, false, true);
                    outcomes.extend((0..6).map(|_| emu.resume().expect("run")));
                }
                outcomes
            },
        );
        assert!(
            runs[1].0[0].starts_with("HitWatchpoint"),
            "{}",
            runs[1].0[0]
        );
        if !hot_writes.is_empty() {
            assert!(
                runs[1].0[2].starts_with("HitWatchpoint"),
                "{}",
                runs[1].0[2]
            );
        }
        assert_same("watchpoint", fixture, runs);

        // A signal raised in the middle of a hot loop: delivered after the
        // next block.
        let runs = both(
            fixture,
            400_000,
            None,
            |_| {},
            |emu| {
                let first = warm(emu);
                emu.raise_signal(fission_emulator::os::linux::signal::sig::SIGTERM);
                vec![first, emu.resume().expect("run")]
            },
        );
        assert!(
            runs[1].0[1].starts_with("ProcessExited"),
            "{}",
            runs[1].0[1]
        );
        assert_same("signal", fixture, runs);

        // A TTD recording: the same snapshots, and a seek back lands on the
        // same machine.
        let runs = both(
            fixture,
            60_000,
            None,
            |emu| {
                emu.ttd_snapshot_interval = 1_000;
                emu.ttd.start_recording();
                emu.state.tracing_memory = true;
            },
            |emu| {
                let mut outcomes = vec![emu.resume().expect("run")];
                let stats = emu.ttd.stats();
                outcomes.push(RunOutcome::HitBreakpoint(stats.count));
                outcomes.push(RunOutcome::HitBreakpoint(stats.memory_bytes as u64));
                emu.ttd_seek(20_000).expect("seek");
                outcomes.push(RunOutcome::HitBreakpoint(emu.inst_count));
                outcomes
            },
        );
        assert_same("ttd", fixture, runs);

        // A deadline far off changes nothing; one already past stops at once.
        for later in [true, false] {
            let runs = both(
                fixture,
                100_000,
                None,
                |emu| {
                    let now = std::time::Instant::now();
                    emu.set_deadline(Some(if later {
                        now + std::time::Duration::from_secs(3600)
                    } else {
                        now
                    }));
                },
                resume,
            );
            assert_same("deadline", fixture, runs);
        }
    }
}

/// A deadline that passes in the middle of a chained run still ends it at
/// the next block boundary.
#[test]
fn a_deadline_ends_a_chained_run() {
    let mut emu = build("bench/collatz.x64.elf", u64::MAX, true);
    emu.set_deadline(Some(
        std::time::Instant::now() + std::time::Duration::from_millis(100),
    ));
    let outcome = emu.resume().expect("run");
    assert_eq!(outcome, RunOutcome::Interrupted);
    assert_eq!(emu.metrics.exit_reason.as_deref(), Some("deadline"));
    // At the next block boundary, not whenever the chain next met an
    // undecoded block: that was 56 million instructions in, and 100 ms is
    // nowhere near 20 million on any host this runs on.
    assert!(
        emu.inst_count < 20_000_000,
        "{} instructions",
        emu.inst_count
    );
}
