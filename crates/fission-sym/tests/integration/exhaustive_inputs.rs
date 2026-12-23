//! What the explorer reports, against every input run concretely.
//!
//! Each program reads its input and exits with a code that depends on it.
//! Exploration must split the inputs into paths: every input satisfies the
//! condition of exactly one path, and that path's exit code is the one the
//! input really produces. The answer comes from the same machine with no
//! shadow at all, so an operation the shadow forgets, a stop in the middle of
//! an instruction, or a replay that kept a value of another input shows up as
//! an input on the wrong path or on none.
//!
//! The programs are x86-64 code inserted after the fixture's
//! `read(0, rsp, 1)`, so `[rsp]` is the first input byte.

use fission_emulator::arch::ArchInfo;
use fission_emulator::observe::ShadowMode;
use fission_emulator::os::LinuxEnv;
use fission_emulator::{Emulator, MachineState};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_solver::{SatResult, SymExpr, SymNodeId};
use fission_sym::{SimState, SimulationManager};

/// Where the inserted code starts in the fixture's file.
const INSERT_AT: usize = 0x96;

/// `movzx eax, byte [rsp]`
const LOAD: &[u8] = &[0x0F, 0xB6, 0x04, 0x24];
/// `mov edi, 1; jmp +5; mov edi, 2`: 1 by falling in, 2 by jumping over the
/// first seven bytes.
const ONE_OR_TWO: &[u8] = &[0xBF, 1, 0, 0, 0, 0xEB, 5, 0xBF, 2, 0, 0, 0];
/// `mov edi, 1; cmp byte [rsp], 0x30; jb +5; mov edi, 2;
/// cmp byte [rsp], 0x41; jb +3; add edi, 2`: 1, 2 and 4 (3 for no input).
const TWO_READS_OF_MEMORY: &[u8] = &[
    0xBF, 1, 0, 0, 0, 0x80, 0x3C, 0x24, 0x30, 0x72, 5, 0xBF, 2, 0, 0, 0, 0x80, 0x3C, 0x24, 0x41,
    0x72, 3, 0x83, 0xC7, 2,
];
/// `mov eax, 60; syscall`: exit with `edi`.
const EXIT: &[u8] = &[0xB8, 60, 0, 0, 0, 0x0F, 0x05];

const CONDITIONS: [&str; 16] = [
    "o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g",
];

fn machine(code: &[u8]) -> Emulator {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/x64_concolic_branch_sys.elf"
    );
    let mut bytes = std::fs::read(path).expect("fixture");
    bytes.splice(INSERT_AT..INSERT_AT, code.iter().copied());
    for size in [0x60, 0x68] {
        let old = u64::from_le_bytes(bytes[size..size + 8].try_into().unwrap());
        bytes[size..size + 8].copy_from_slice(&(old + code.len() as u64).to_le_bytes());
    }
    let binary = LoadedBinary::from_bytes(bytes, "exhaustive-inputs".into()).expect("ELF");
    let mut state = MachineState::new();
    let image = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("image");
    let spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("an x86-64 frontend");
    let arch =
        ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary)).expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(512));
    emu.apply_linux_image(image).expect("process image");
    emu
}

/// The program on real inputs, with no shadow.
struct Concrete {
    emu: Emulator,
    start: SimState,
}

impl Concrete {
    fn new(code: &[u8]) -> Self {
        let mut emu = machine(code);
        emu.set_shadow_mode(ShadowMode::Off);
        let start = SimState::capture_from_emulator(&emu).expect("checkpoint");
        Self { emu, start }
    }

    fn exit(&mut self, input: &[u8]) -> u32 {
        self.start.restore_into(&mut self.emu).expect("restore");
        self.emu.seed_stdin(input);
        self.emu.run().expect("run");
        self.emu.exit_code.expect("the program exits")
    }
}

/// The input variables the paths' conditions mention, in reading order.
fn input_variables(paths: &[SimState]) -> Vec<SymExpr> {
    let mut variables: std::collections::BTreeMap<SymNodeId, SymExpr> = Default::default();
    for condition in paths.iter().flat_map(|path| &path.history.constraints) {
        condition.visit_preorder(&mut |expr| {
            if let SymExpr::Var { id, .. } = expr {
                variables.insert(*id, expr.clone());
            }
        });
    }
    variables.into_values().collect()
}

fn exit_code(path: &SimState) -> u32 {
    let state = path.path_state.as_ref();
    let exit = state.and_then(|state| state.exit_code);
    exit.expect("every path exits")
}

/// A program explored to the end.
struct Explored {
    manager: SimulationManager,
    /// Every path, with its exit code.
    paths: Vec<(SimState, u32)>,
    /// The input variables their conditions mention.
    variables: Vec<SymExpr>,
}

impl Explored {
    /// Explore `code` on an input of `length` bytes.
    fn new(name: &str, code: &[u8], length: usize) -> Self {
        let mut emu = machine(code);
        emu.seed_stdin(&vec![b'A'; length]);
        let mut manager = SimulationManager::new(emu).with_max_steps(64);
        manager.explore().expect("explore");
        for stash in ["active", "undecided", "unverified", "errored"] {
            let left = manager.stash_len(stash);
            assert_eq!(left, 0, "{name}: {left} states in {stash}");
        }

        let paths = manager.stashes["deadended"].clone();
        let variables = input_variables(&paths);
        assert!(
            variables.len() <= length,
            "{name}: {} variables for {length} input bytes",
            variables.len()
        );
        let paths = paths
            .into_iter()
            .map(|path| (path.clone(), exit_code(&path)))
            .collect();
        Self {
            manager,
            paths,
            variables,
        }
    }

    /// The input that `path` reports.
    fn reported_input(&mut self, path: &SimState, length: usize) -> Vec<u8> {
        let mut input = vec![b'A'; length];
        let solved = self.manager.solve_inputs(path).expect("a feasible path");
        for (byte, solved) in input.iter_mut().zip(solved) {
            *byte = solved.value as u8;
        }
        input
    }

    /// Whether `input` satisfies the condition of `path`.
    fn is_on(&mut self, path: &SimState, input: &[u8]) -> bool {
        let mut claim = path.history.constraints.clone();
        claim.extend(self.variables.iter().zip(input).map(|(variable, &value)| {
            SymExpr::new_eq(variable.clone(), SymExpr::new_const(u64::from(value), 8))
        }));
        match self.manager.emu.solver.check_sat_with_oracle(None, &claim) {
            Ok(SatResult::Sat) => true,
            Ok(SatResult::Unsat) => false,
            other => panic!("the solver did not decide {input:?}: {other:?}"),
        }
    }
}

/// Explore `code` and check it against `inputs`, which are to be all of them
/// or one from every way the program can tell them apart.
fn check(name: &str, code: &[u8], inputs: &[Vec<u8>]) {
    let length = inputs[0].len();
    let mut concrete = Concrete::new(code);
    let mut explored = Explored::new(name, code, length);
    let paths = explored.paths.clone();

    // The input each path reports leads down it.
    for (path, exit) in &paths {
        let input = explored.reported_input(path, length);
        let real = concrete.exit(&input);
        assert_eq!(real, *exit, "{name}: the path to {exit} reports {input:?}");
    }

    // The conditions split the inputs, and each names its real ending.
    for input in inputs {
        let on = paths.iter().filter(|(path, _)| explored.is_on(path, input));
        let predicted: Vec<u32> = on.map(|&(_, exit)| exit).collect();
        assert_eq!(predicted, [concrete.exit(input)], "{name}: input {input:?}");
    }
}

fn check_every_byte(name: &str, parts: &[&[u8]]) {
    let inputs: Vec<Vec<u8>> = (0..=255).map(|byte| vec![byte]).collect();
    check(name, &parts.concat(), &inputs);
}

/// `cmp al, 0x30; jCC`
fn conditional_jumps(conditions: std::ops::Range<u8>) {
    for cc in conditions {
        let jump = [0x3C, 0x30, 0x70 + cc, 7];
        let name = format!("j{}", CONDITIONS[usize::from(cc)]);
        check_every_byte(&name, &[LOAD, &jump, ONE_OR_TWO, EXIT]);
    }
}

/// `mov edi, 1; mov ecx, 2; cmp al, 0x30; cmovCC edi, ecx`: the branch is in
/// the middle of the instruction.
fn conditional_moves(conditions: std::ops::Range<u8>) {
    for cc in conditions {
        let set = [0xBF, 1, 0, 0, 0, 0xB9, 2, 0, 0, 0];
        let choose = [0x3C, 0x30, 0x0F, 0x40 + cc, 0xF9];
        let name = format!("cmov{}", CONDITIONS[usize::from(cc)]);
        check_every_byte(&name, &[LOAD, &set, &choose, EXIT]);
    }
}

#[test]
fn conditional_jumps_split_the_inputs_unsigned() {
    conditional_jumps(0..8);
}

#[test]
fn conditional_jumps_split_the_inputs_signed() {
    conditional_jumps(8..16);
}

#[test]
fn conditional_moves_split_the_inputs_unsigned() {
    conditional_moves(0..8);
}

#[test]
fn conditional_moves_split_the_inputs_signed() {
    conditional_moves(8..16);
}

/// The sum's own carry and overflow, not a comparison's.
#[test]
fn carry_and_overflow_of_a_sum_split_the_inputs() {
    let carry = [0x04, 0x90, 0x72, 7];
    check_every_byte("add; jc", &[LOAD, &carry, ONE_OR_TWO, EXIT]);
    let overflow = [0x04, 0x50, 0x70, 7];
    check_every_byte("add; jo", &[LOAD, &overflow, ONE_OR_TWO, EXIT]);
}

/// Loops the lifter puts inside one instruction, and one that restarts it.
#[test]
fn loops_inside_an_instruction_split_the_inputs() {
    let scan = [0x0F, 0xBC, 0xF8, 0x83, 0xFF, 3, 0x74, 7]; // bsf edi, eax; cmp edi, 3; je
    check_every_byte("bsf", &[LOAD, &scan, ONE_OR_TWO, EXIT]);
    let fill = [
        0x89, 0xC1, 0x83, 0xE1, 3, // mov ecx, eax; and ecx, 3
        0x48, 0x8D, 0x7C, 0x24, 0xC0, // lea rdi, [rsp-64]
        0x48, 0x89, 0xFE, // mov rsi, rdi
        0xF3, 0xAA, // rep stosb
        0x48, 0x29, 0xF7, // sub rdi, rsi
    ];
    check_every_byte("rep stosb", &[LOAD, &fill, EXIT]);
}

/// Two questions about one byte. The second is answered from what the first
/// left: in a register, or in memory again.
#[test]
fn two_branches_on_one_byte_split_the_inputs() {
    let one = [0xBF, 1, 0, 0, 0]; // mov edi, 1
    let two = [0xBF, 2, 0, 0, 0]; // mov edi, 2
    let more = [0x83, 0xC7, 2]; // add edi, 2
    let held = [
        &[0x3C, 0x30, 0x72, 5][..], // cmp al, 0x30; jb
        &two,
        &[0x3C, 0x41, 0x72, 3], // cmp al, 0x41; jb
        &more,
    ]
    .concat();
    check_every_byte("held in a register", &[LOAD, &one, &held, EXIT]);
    check_every_byte("read again from memory", &[TWO_READS_OF_MEMORY, EXIT]);
}

/// A state that a caller put together is a start of its own. The branches
/// before it are behind it: a replay from there does not take them again.
#[test]
fn a_state_put_together_by_hand_is_explored_from_itself() {
    let mut emu = machine(&[TWO_READS_OF_MEMORY, EXIT].concat());
    emu.seed_stdin(b"A");
    let mut manager = SimulationManager::new(emu).with_max_steps(64);
    manager.step().expect("step");
    let active = manager.stashes.get_mut("active").expect("active");
    assert_eq!(
        active.len(),
        2,
        "one state on each side of the first branch"
    );
    for state in active {
        let always = SymExpr::new_const(1, 1);
        let machine = state.machine_state.clone();
        *state = state.with_constraint(always, state.step_index, state.pc, machine);
    }
    manager.explore().expect("explore");
    assert_eq!(manager.stash_len("unverified"), 0);
    let mut exits: Vec<u32> = manager.stashes["deadended"].iter().map(exit_code).collect();
    exits.sort_unstable();
    assert_eq!(exits, [1, 2, 4]);
}

/// `t[n] = 1; if (t[0x41] == (n == 0x41))` holds for every byte. A pointer
/// with this many targets is followed to the one of this run alone, so to the
/// solver `t[0x41]` is 1. It finds an input for `!=`, and the run on that
/// input goes the other way: where it ends is not the end of that path.
#[test]
fn a_replay_that_goes_another_way_is_not_a_path() {
    let write_and_compare = [
        &[0x3C, 0x41, 0x0F, 0x94, 0xC3][..], // cmp al, 0x41; sete bl
        &[0xC6, 0x84, 0x04, 0, 0xFE, 0xFF, 0xFF, 1], // mov byte [rsp+rax-0x200], 1
        &[0x3A, 0x9C, 0x24, 0x41, 0xFE, 0xFF, 0xFF], // cmp bl, [rsp+0x41-0x200]
        &[0x74, 7],                          // je
    ]
    .concat();
    let code = [LOAD, &write_and_compare, ONE_OR_TWO, EXIT].concat();
    let mut concrete = Concrete::new(&code);
    assert!((0..=255).all(|byte| concrete.exit(&[byte]) == 2));

    let mut emu = machine(&code);
    emu.seed_stdin(b"A");
    let mut manager = SimulationManager::new(emu).with_max_steps(64);
    manager.explore().expect("explore");
    let exits: Vec<u32> = manager.stashes["deadended"].iter().map(exit_code).collect();
    assert_eq!(exits, [2], "no input exits with 1");
    assert_eq!(manager.stash_len("unverified"), 1);
}

/// `pdep` tests every bit of its mask in a loop inside the instruction, so
/// sixteen input bits are 65,536 paths through it. One step tries a bounded
/// number and parks the rest where nothing reports them as explored.
#[test]
fn an_instruction_with_too_many_paths_is_cut_short() {
    let code = [
        &[0x31, 0xC0, 0x31, 0xFF, 0x48, 0x89, 0xE6][..], // read(0, rsp, 2)
        &[0xBA, 2, 0, 0, 0, 0x0F, 0x05],
        &[0x0F, 0xB7, 0x04, 0x24],       // movzx eax, word [rsp]
        &[0xC4, 0xE2, 0x73, 0xF5, 0xF8], // pdep edi, ecx, eax
        EXIT,
    ]
    .concat();
    let mut emu = machine(&code);
    emu.seed_stdin(b"ABC");
    let mut manager = SimulationManager::new(emu).with_max_steps(1);
    manager.step().expect("step");
    // Tried: the ones some input takes, and the ones that need a bit above the
    // sixteen that were read.
    let taken = manager.stash_len("active");
    assert_eq!(taken + manager.stash_len("unsat"), 256);
    assert!(taken > 0, "no path through the instruction was found");
    let parked = manager.stash_len("undecided");
    assert!(parked > 0, "the untried paths are dropped");
    assert_eq!(manager.reasons.get("fork_limit"), Some(&parked));
}

/// Two bytes read into the same buffer: two inputs, though they had the same
/// address. Once both are read before a branch compares them, and once the
/// second is read only on one path.
#[test]
fn two_reads_into_one_buffer_are_two_inputs() {
    let read = [
        &[0x31, 0xC0, 0x31, 0xFF, 0x48, 0x89, 0xE6][..], // read(0, rsp, 1)
        &[0xBA, 1, 0, 0, 0, 0x0F, 0x05],
    ]
    .concat();
    let bytes = [0, 0x2F, 0x30, 0x40, 0x41, 0xFF];
    let inputs: Vec<Vec<u8>> = bytes
        .iter()
        .flat_map(|&first| bytes.iter().map(move |&second| vec![first, second]))
        .collect();

    let compare = [
        &[0x0F, 0xB6, 0x1C, 0x24][..], // movzx ebx, byte [rsp]
        &read,
        &[0x3A, 0x1C, 0x24, 0x74, 7], // cmp bl, [rsp]; je
        ONE_OR_TWO,
        EXIT,
    ]
    .concat();
    check("compare two reads", &compare, &inputs);

    let depend = [
        &[0x80, 0x3C, 0x24, 0x30, 0x73, 7][..], // cmp byte [rsp], 0x30; jae
        &[0xBF, 1, 0, 0, 0, 0xEB, 30],          // mov edi, 1; jmp exit
        &read,
        &[0x80, 0x3C, 0x24, 0x41],    // cmp byte [rsp], 0x41
        &[0xBF, 2, 0, 0, 0, 0x72, 5], // mov edi, 2; jb exit
        &[0xBF, 3, 0, 0, 0],          // mov edi, 3
        EXIT,
    ]
    .concat();
    check("read again on one path", &depend, &inputs);
}
