//! Time travel in any order.
//!
//! `ttd_travel` checks single trips on real programs. This drives a small
//! machine through sequences of runs, single steps, seeks, snapshots and
//! changes made by hand, and after every one compares it with a machine that
//! never travelled: the same program run from its start, with the same changes
//! made at the same steps. What makes a sequence harder than its parts is that
//! a run after a seek goes over steps the recorder already holds.

use fission_emulator::pcode::page_map::prot;
use fission_emulator::reverse::ReverseOutcome;
use fission_emulator::{BareMetalEnv, Emulator, MachineState};
use fission_ttd::TTDRecorder;

const CODE: u64 = 0x10_0000;
const DATA: u64 = 0x20_0000;
/// The bytes every store of a generated program and every change falls into.
const WINDOW: u64 = 0x40;
const REGISTERS: [&str; 4] = ["RAX", "RCX", "RDX", "RBX"];

struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % bound
    }
}

fn machine(code: &[u8]) -> Emulator {
    let mut state = MachineState::new().with_page_faults(true);
    state.page_map.map_region(CODE, 0x1000, prot::RX, true);
    state.page_map.map_region(DATA, 0x1000, prot::RW, true);
    state.write_ram_unprotected(CODE, code).unwrap();
    let env = Box::new(BareMetalEnv::new());
    let mut emu = Emulator::from_image(state, "x86:LE:64:default", "ELF", env).unwrap();
    emu.pc = CODE;
    for (i, name) in (3..).zip(REGISTERS) {
        emu.write_register_u64(name, 0x0102_0304_0506_0708 * i)
            .unwrap();
    }
    emu
}

/// `op` with the absolute address `at` and the register numbered `reg`.
fn absolute(op: &[u8], reg: u64, at: u64) -> Vec<u8> {
    let mut code = op.to_vec();
    code.extend([0x04 | (reg as u8) << 3, 0x25]);
    code.extend((at as u32).to_le_bytes());
    code
}

/// An endless loop over a few stores, loads and additions in [`WINDOW`].
fn program(rng: &mut Rng) -> Vec<u8> {
    const OPS: [&[u8]; 6] = [
        &[0x88],       // mov [at], r8
        &[0x66, 0x89], // mov [at], r16
        &[0x89],       // mov [at], r32
        &[0x48, 0x89], // mov [at], r64
        &[0x48, 0x8b], // mov r64, [at]
        &[0x48, 0x01], // add [at], r64
    ];
    let mut code = Vec::new();
    for _ in 0..12 {
        let op = OPS[rng.below(OPS.len() as u64) as usize];
        let (reg, at) = (rng.below(4), DATA + rng.below(WINDOW - 8));
        code.extend(absolute(op, reg, at));
    }
    let back = -(code.len() as i32 + 5);
    code.push(0xe9); // jmp to the first instruction
    code.extend(back.to_le_bytes());
    code
}

#[derive(Debug, PartialEq)]
struct Seen {
    step: u64,
    pc: u64,
    registers: Vec<u64>,
    memory: Vec<u8>,
}

fn seen(emu: &mut Emulator) -> Seen {
    let ram = emu.state.ram_space();
    Seen {
        step: emu.inst_count,
        pc: emu.pc,
        registers: REGISTERS.map(|r| emu.read_register_u64(r).unwrap()).into(),
        memory: emu
            .state
            .read_space_readonly(ram, DATA, WINDOW as usize)
            .unwrap(),
    }
}

/// A byte of memory and a register written by hand, as a debugger does.
#[derive(Clone, Copy, Debug)]
struct Change {
    step: u64,
    at: u64,
    value: u8,
}

impl Change {
    fn make(self, emu: &mut Emulator) {
        let ram = emu.state.ram_space();
        emu.state.write_space(ram, self.at, &[self.value]).unwrap();
        emu.write_register_u64("RCX", self.value.into()).unwrap();
    }
}

fn run_to(emu: &mut Emulator, step: u64) {
    if step > emu.inst_count {
        emu.max_inst = Some(step);
        emu.run().unwrap();
    }
    assert_eq!(emu.inst_count, step);
}

fn steps(emu: &mut Emulator, count: u64) {
    for _ in 0..count {
        emu.step_instruction().unwrap();
    }
}

/// The machine at `step` of a run that never travelled.
fn straight(code: &[u8], changes: &[Change], step: u64) -> Seen {
    let mut emu = machine(code);
    for change in changes.iter().filter(|c| c.step <= step) {
        run_to(&mut emu, change.step);
        change.make(&mut emu);
    }
    run_to(&mut emu, step);
    seen(&mut emu)
}

fn held(emu: &Emulator) -> Vec<u64> {
    emu.ttd.snapshots_iter().map(|s| s.step_index).collect()
}

/// `mov [DATA], al`, then nothing but `nop`.
fn one_store() -> Vec<u8> {
    let mut code = absolute(&[0x88], 0, DATA);
    code.extend([0x90; 60]);
    code
}

/// A single step records no snapshot, so a machine that is stepped past the
/// recorded ones traced writes that those snapshots hold too. Going back took
/// all of them out and put only the target snapshot's own back.
#[test]
fn going_back_after_stepping_past_snapshots_keeps_earlier_writes() {
    let code = one_store();
    let mut emu = machine(&code).with_ttd(10);
    emu.record_ttd_snapshot();
    run_to(&mut emu, 40);
    assert!(held(&emu).len() > 3, "too few snapshots: {:?}", held(&emu));

    emu.ttd_seek(0).unwrap();
    steps(&mut emu, 38);
    for step in (0..38).rev() {
        emu.ttd_seek(step).unwrap();
        assert_eq!(seen(&mut emu), straight(&code, &[], step));
    }
}

/// A machine that goes back before a change and is stepped over that point
/// never had the change, so no later seek may bring back a part of it.
#[test]
fn stepping_over_a_change_leaves_it_out() {
    let code = one_store();
    let change = Change {
        step: 4,
        at: DATA + 8,
        value: 0x77,
    };
    let mut emu = machine(&code).with_ttd(100);
    emu.record_ttd_snapshot();
    run_to(&mut emu, change.step);
    change.make(&mut emu);
    emu.ttd_commit_hand_change();
    run_to(&mut emu, 9);
    emu.record_ttd_snapshot();

    emu.ttd_seek(2).unwrap();
    emu.ttd_seek(6).unwrap();
    assert_eq!(seen(&mut emu), straight(&code, &[change], 6));
    emu.ttd_seek(2).unwrap();
    steps(&mut emu, change.step - 2);
    for step in [4, 9, 3, 6, 9] {
        emu.ttd_seek(step).unwrap();
        assert_eq!(seen(&mut emu), straight(&code, &[], step));
    }
}

/// The same with a run that records a snapshot after the change: the recorder
/// must not hold the changed machine between two that never were changed.
#[test]
fn a_run_past_a_change_drops_it_before_it_records() {
    let code = one_store();
    let change = Change {
        step: 4,
        at: DATA + 8,
        value: 0x77,
    };
    let mut emu = machine(&code).with_ttd(8);
    emu.record_ttd_snapshot();
    run_to(&mut emu, change.step);
    change.make(&mut emu);
    emu.ttd_commit_hand_change();

    emu.ttd_seek(2).unwrap();
    run_to(&mut emu, 20);
    assert!(!held(&emu).contains(&change.step), "{:?}", held(&emu));
    emu.ttd_seek(6).unwrap();
    assert_eq!(seen(&mut emu), straight(&code, &[], 6));
}

/// What lies ahead of a machine that left the recording has not run yet, so a
/// seek into it stops at a breakpoint, as it does past the end of any run.
#[test]
fn a_seek_ahead_of_a_dropped_change_runs_anew() {
    let mut emu = machine(&one_store()).with_ttd(100);
    emu.record_ttd_snapshot();
    run_to(&mut emu, 4);
    emu.ttd_commit_hand_change();
    run_to(&mut emu, 20);

    emu.ttd_seek(2).unwrap();
    steps(&mut emu, 4);
    let tenth = CODE + 7 + 9;
    emu.set_breakpoint(tenth);
    assert!(emu.ttd_seek(12).is_err(), "passed a breakpoint");
    assert_eq!((emu.inst_count, emu.pc), (10, tenth));
}

/// A search for a write replays the recording up to the step of a change and
/// not the change. Coming back must not leave the machine without it.
#[test]
fn a_reverse_search_over_a_change_comes_back_with_it() {
    let code = one_store();
    let change = Change {
        step: 4,
        at: DATA + 8,
        value: 0x77,
    };
    for end in [change.step, 9] {
        let mut emu = machine(&code).with_ttd(100);
        emu.record_ttd_snapshot();
        run_to(&mut emu, change.step);
        change.make(&mut emu);
        emu.ttd_commit_hand_change();
        run_to(&mut emu, end);
        let recorded = held(&emu);
        emu.set_watchpoint(DATA + 0x20, 4, false, true);
        let outcome = emu.reverse_continue(None).unwrap();
        assert_eq!(outcome, ReverseOutcome::NoWrite { searched_from: end });
        assert_eq!(seen(&mut emu), straight(&code, &[change], end));
        assert_eq!(held(&emu), recorded, "the search changed the recording");
    }
}

struct Session {
    rng: Rng,
    code: Vec<u8>,
    emu: Emulator,
    changes: Vec<Change>,
    /// The furthest step the machine has been at.
    furthest: u64,
    log: Vec<String>,
}

impl Session {
    fn new(seed: u64) -> Self {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let code = program(&mut rng);
        let mut emu = machine(&code);
        emu.ttd = TTDRecorder::with_max_snapshots([4, 1000][rng.below(2) as usize]);
        emu = emu.with_ttd(1 + rng.below(20));
        // A place no program writes to, for the searches.
        emu.set_watchpoint(DATA + 0x800, 8, false, true);
        emu.record_ttd_snapshot();
        let log = vec![format!("seed {seed}")];
        Self {
            rng,
            code,
            emu,
            changes: Vec::new(),
            furthest: 0,
            log,
        }
    }

    /// Go forward from here. A change on the way is one this machine does not
    /// have. One beyond stays while its snapshot does.
    fn forward(&mut self, go: impl FnOnce(&mut Emulator)) {
        let from = self.emu.inst_count;
        go(&mut self.emu);
        let (now, recorder) = (self.emu.inst_count, &self.emu.ttd);
        self.changes
            .retain(|c| c.step <= from || c.step > now && recorder.get_snapshot(c.step).is_some());
        self.furthest = self.furthest.max(now);
    }

    fn change(&mut self) {
        let step = self.emu.inst_count;
        let (at, value) = (DATA + self.rng.below(WINDOW), self.rng.below(256) as u8);
        let change = Change { step, at, value };
        change.make(&mut self.emu);
        self.emu.ttd_commit_hand_change();
        self.changes.retain(|c| c.step <= step);
        self.changes.push(change);
        self.furthest = step;
    }

    /// A seek arrives, or is refused because the snapshots it needs were
    /// evicted. [`Self::check`] holds it to not moving then.
    fn seek(&mut self) {
        let target = self.rng.below(self.furthest + 10);
        self.log.push(format!("seek {target}"));
        let oldest = held(&self.emu)[0];
        match self.emu.ttd_seek(target) {
            Ok(_) => self.furthest = self.furthest.max(target),
            Err(error) => assert!(target < oldest, "{error:#}: {:#?}", self.log),
        }
    }

    fn act(&mut self) {
        let (kind, count) = (self.rng.below(8), 1 + self.rng.below(30));
        let now = self.emu.inst_count;
        self.log.push(format!("at {now}: action {kind}, {count}"));
        match kind {
            0 | 1 => self.forward(|emu| run_to(emu, now + count)),
            2 => self.forward(|emu| steps(emu, count)),
            3 => self.change(),
            4 => self.forward(|emu| emu.record_ttd_snapshot()),
            5 => drop(self.emu.reverse_continue(None).unwrap()),
            _ => self.seek(),
        }
    }

    fn check(&mut self) {
        let want = straight(&self.code, &self.changes, self.emu.inst_count);
        assert_eq!(seen(&mut self.emu), want, "{:#?}", self.log);
    }
}

#[test]
fn any_order_of_actions_gives_the_machine_of_a_straight_run() {
    for seed in 1..=60 {
        let mut session = Session::new(seed);
        for _ in 0..14 {
            session.act();
            session.check();
        }
    }
}
