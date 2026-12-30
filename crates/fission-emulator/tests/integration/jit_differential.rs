//! The JIT of full-system guests against the interpreter (ADR 0044).
//!
//! Every guest program here runs twice through `SystemRunner`, with a
//! [`JitSession`] and without, and must leave the same machine: registers,
//! memory, PC, instruction count, interrupts and device time, or the same
//! error. `fission-jit` has its own tests against a reference evaluator;
//! what these add is the interpreter, real x86 code and the runner.

use std::sync::{Arc, Mutex};

use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::observe::{ObserveMask, Observer, ShadowMode};
use fission_emulator::pcode::eval::{Evaluator, StepResult};
use fission_emulator::pcode::page_map::prot;
use fission_emulator::pcode::state::MachineState;
use fission_emulator::system::devices::Pit8254;
use fission_emulator::system::jit::{JitSession, JitStats};
use fission_emulator::system::x86::cr0;
use fission_emulator::system::{
    PcMachine, SystemBusRamAdapter, SystemEnv, SystemRunStats, SystemRunner,
};
use fission_jit::{GuestBlock, GuestSpaces, JitContext, JitEngine};
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode as P, Varnode};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x10_0000;
const CODE_SIZE: usize = 0x2000;
const DATA: u64 = 0x20_0000;
const DATA_SIZE: usize = 0x4000;

const NOP: u8 = 0x90;
const HLT: u8 = 0xF4;
/// `jmp` to the next instruction: ends a block and links it to the next.
const SPLIT: [u8; 2] = [0xEB, 0x00];

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }

    fn value(&mut self) -> u64 {
        match self.below(3) {
            0 => self.pick(&EDGES),
            1 => self.pick(&EDGES).wrapping_neg(),
            _ => self.next(),
        }
    }
}

const EDGES: [u64; 14] = [
    0,
    1,
    7,
    8,
    31,
    32,
    64,
    0x7F,
    0x80,
    0x8000,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFF,
    0x8000_0000_0000_0000,
];

/// A 64-bit guest in flat memory: the only kind the JIT runs.
struct Guest {
    emu: Emulator,
    machine: Arc<Mutex<PcMachine>>,
}

/// All of a guest that the choice of engine must not change.
#[derive(Debug, PartialEq)]
struct Outcome {
    result: Result<SystemRunStats, String>,
    pc: u64,
    instructions: u64,
    registers: Vec<u8>,
    vectors: Vec<u8>,
    code: Vec<u8>,
    data: Vec<u8>,
    timer_pulses: u64,
    timer_count: [u32; 2],
}

impl Guest {
    fn new() -> Self {
        let mut machine = PcMachine::new(16 << 20).unwrap();
        machine.cpu.cr0 &= !cr0::PG;
        let machine = Arc::new(Mutex::new(machine));
        let env = SystemEnv::from_shared(Arc::clone(&machine));
        let binary = LoadedBinaryBuilder::new("jit.bin".into(), DataBuffer::Heap(vec![HLT; 16]))
            .format("raw")
            .is_64bit(true)
            .image_base(CODE)
            .entry_point(CODE)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: CODE,
                virtual_size: 16,
                file_offset: 0,
                file_size: 16,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec("x86:LE:64:default")
            .build()
            .unwrap();
        let load_spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let arch = ArchInfo::from_language_id("x86:LE:64:default", Some(&binary)).unwrap();
        let mut emu =
            Emulator::new(MachineState::new(), binary, sleigh, arch, Box::new(env)).unwrap();
        let map = &mut emu.state.page_map;
        map.map_region(CODE, CODE_SIZE as u64, prot::RWX, true);
        map.map_region(DATA, DATA_SIZE as u64, prot::RW, true);
        Self { emu, machine }
    }

    /// Start over with `code` at [`CODE`] and halts after it.
    fn load(&mut self, code: &[u8], registers: &[(&str, u64)]) {
        let ram = self.emu.state.ram_space();
        let mut image = code.to_vec();
        image.resize(CODE_SIZE, HLT);
        self.emu.state.write_space(ram, CODE, &image).unwrap();
        self.emu
            .state
            .write_space(ram, DATA, &[0x5A; DATA_SIZE])
            .unwrap();
        // The program before may have ended in a halt.
        self.machine.lock().unwrap().cpu.halted = false;
        self.emu.pc = CODE;
        self.set("RSP", DATA + 0x3000);
        self.set("RSI", DATA);
        for &(name, value) in registers {
            self.set(name, value);
        }
    }

    fn set(&mut self, register: &str, value: u64) {
        self.emu.write_register_u64(register, value).unwrap();
    }

    fn get(&mut self, register: &str) -> u64 {
        self.emu.read_register_u64(register).unwrap()
    }

    /// Raise IRQ 0, vector 0x20, every `period` cycles. Nothing else is
    /// unmasked.
    fn start_timer(&mut self, period: u64) {
        let mut machine = self.machine.lock().unwrap();
        for (port, value) in [
            (0x20, 0x11),
            (0xA0, 0x11),
            (0x21, 0x20),
            (0xA1, 0x28),
            (0x21, 4),
            (0xA1, 2),
            (0x21, 1),
            (0xA1, 1),
            (0x21, 0xFE),
            (0xA1, 0xFF),
        ] {
            machine.bus.write_pio(port, 1, value);
        }
        let pit = machine.pit;
        let timer = machine.bus.device_mut::<Pit8254>(pit).unwrap();
        timer.set_cycles_per_tick(1);
        machine.bus.write_pio(0x43, 1, 0x34);
        machine.bus.write_pio(0x40, 1, period & 0xFF);
        machine.bus.write_pio(0x40, 1, period >> 8);
    }

    fn run(&mut self, jit: Option<&Arc<Mutex<JitSession>>>, steps: u64) -> Outcome {
        let mut runner = SystemRunner::new(Arc::clone(&self.machine));
        runner.cycles_per_instruction = 3;
        if let Some(jit) = jit {
            runner = runner.with_jit(Arc::clone(jit));
        }
        let result = runner
            .run(&mut self.emu, steps)
            .map(|stats| SystemRunStats {
                jit_blocks_run: 0,
                ..stats
            })
            .map_err(|error| format!("{error:#}"));
        let (timer_pulses, timer_count) = {
            let mut machine = self.machine.lock().unwrap();
            let pit = machine.pit;
            // Latch channel 0 and read its count: how far device time has come.
            machine.bus.write_pio(0x43, 1, 0x00);
            let count = [(); 2].map(|()| machine.bus.read_pio(0x40, 1) as u32);
            let pulses = machine.bus.device::<Pit8254>(pit).unwrap().irq0_pulses();
            (pulses, count)
        };
        let state = &self.emu.state;
        let read = |space, start, size| state.read_space_readonly(space, start, size).unwrap();
        let (registers, ram) = (state.register_space(), state.ram_space());
        Outcome {
            result,
            pc: self.emu.pc,
            instructions: self.emu.inst_count,
            registers: read(registers, 0, 0x400),
            vectors: read(registers, 0x1200, 0x80),
            code: read(ram, CODE, CODE_SIZE),
            data: read(ram, DATA, DATA_SIZE),
            timer_pulses,
            timer_count,
        }
    }
}

fn session(slab_bytes: usize, hot_threshold: u32) -> Option<Arc<Mutex<JitSession>>> {
    // Nothing to compare on a host without a JIT, where asking for one fails.
    let session = JitSession::new(slab_bytes, hot_threshold);
    assert_eq!(session.is_ok(), JitSession::is_supported_host());
    Some(Arc::new(Mutex::new(session.ok()?)))
}

/// Run `code` both ways, and return what the JIT did.
fn compare(name: &str, code: &[u8], registers: &[(&str, u64)], steps: u64) -> JitStats {
    compare_guests(name, steps, |guest| guest.load(code, registers))
}

fn compare_guests(name: &str, steps: u64, setup: impl Fn(&mut Guest)) -> JitStats {
    let (_, stats) = compare_from(2, name, steps, setup);
    stats
}

/// [`compare_guests`] with a block compiled when it comes up for the
/// `hot_threshold`th time. Returns what the interpreter did as well.
fn compare_from(
    hot_threshold: u32,
    name: &str,
    steps: u64,
    setup: impl Fn(&mut Guest),
) -> (Outcome, JitStats) {
    let [mut interpreted, mut compiled] = [(); 2].map(|()| {
        let mut guest = Guest::new();
        setup(&mut guest);
        guest
    });
    let expected = interpreted.run(None, steps);
    let Some(session) = session(1 << 18, hot_threshold) else {
        // The least a test asks for, so that it passes without comparing.
        let stats = JitStats {
            blocks_compiled: u64::MAX,
            instructions: u64::MAX,
            flushes: u64::MAX,
        };
        return (expected, stats);
    };
    let actual = compiled.run(Some(&session), steps);
    assert_same(name, &expected, &actual);
    let stats = session.lock().unwrap().stats();
    (expected, stats)
}

fn assert_same(name: &str, expected: &Outcome, actual: &Outcome) {
    // Registers by offset first: an `Outcome` is too long to read.
    let changed: Vec<_> = (0..expected.registers.len())
        .step_by(8)
        .filter(|&at| expected.registers[at..at + 8] != actual.registers[at..at + 8])
        .map(|at| {
            let hex = |bytes: &[u8]| {
                format!(
                    "{:#x}",
                    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
                )
            };
            (at, hex(&expected.registers), hex(&actual.registers))
        })
        .collect();
    assert!(
        changed.is_empty(),
        "{name}: registers (offset, interpreter, JIT) differ: {changed:x?}"
    );
    assert_eq!(expected.result, actual.result, "{name}");
    assert_eq!(expected.pc, actual.pc, "{name}: PC");
    assert!(expected == actual, "{name}: {expected:x?}\n{actual:x?}");
}

/// `code`, then `dec r15; jnz` back to its start, then halts.
fn repeated(code: &[u8]) -> Vec<u8> {
    let mut program = code.to_vec();
    program.extend([0x49, 0xFF, 0xCF, 0x0F, 0x85]);
    let back = -(program.len() as i32 + 4);
    program.extend(back.to_le_bytes());
    program
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

fn varnode(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

/// Every operation the JIT accepts, for every combination of operand and
/// output size it accepts, does to the registers what the interpreter's
/// evaluator does.
#[test]
fn accepted_operations_agree_with_the_evaluator() {
    const UNARY: [P; 8] = [
        P::Copy,
        P::IntZExt,
        P::IntSExt,
        P::IntNegate,
        P::Int2Comp,
        P::BoolNegate,
        P::PopCount,
        P::LzCount,
    ];
    const BINARY: [P; 23] = [
        P::IntAdd,
        P::IntSub,
        P::IntMult,
        P::IntAnd,
        P::IntOr,
        P::IntXor,
        P::IntLeft,
        P::IntRight,
        P::IntSRight,
        P::IntEqual,
        P::IntNotEqual,
        P::IntLess,
        P::IntLessEqual,
        P::IntSLess,
        P::IntSLessEqual,
        P::IntCarry,
        P::IntSCarry,
        P::IntSBorrow,
        P::BoolAnd,
        P::BoolOr,
        P::BoolXor,
        P::Piece,
        P::SubPiece,
    ];
    if !JitEngine::is_supported_host() {
        return;
    }
    let mut state = MachineState::new();
    let mut solver = fission_solver::Solver::new();
    let spaces = GuestSpaces {
        register: state.register_space(),
        unique: state.unique_space(),
        ram: state.ram_space(),
    };
    let reg = |offset, size| varnode(spaces.register, offset, size);
    let sizes = [1, 2, 4, 8];
    let mut operations = Vec::new();
    for a in sizes {
        for out in sizes {
            for opcode in UNARY {
                operations.push((opcode, vec![reg(0, a)], reg(16, out)));
            }
            for opcode in BINARY {
                for b in sizes {
                    if opcode != P::SubPiece {
                        operations.push((opcode, vec![reg(0, a), reg(8, b)], reg(16, out)));
                    }
                }
                // As the lifter writes an `imm8`: signed, whatever its size.
                for constant in [0, 1, 5, 31, 33, -1, -16, i64::from(i32::MIN)] {
                    let inputs = vec![reg(0, a), Varnode::constant(constant, a)];
                    operations.push((opcode, inputs, reg(16, out)));
                }
            }
        }
    }

    let mut engine = JitEngine::new(4096).unwrap();
    let (mut accepted, mut cases) = (std::collections::BTreeSet::new(), 0);
    for (opcode, inputs, output) in operations {
        let op = PcodeOp {
            opcode,
            inputs,
            output: Some(output),
            address: 0,
            seq_num: 0,
            asm_mnemonic: None,
        };
        let mut block = GuestBlock::new(0, spaces);
        if block
            .push_instruction(std::slice::from_ref(&op), 1)
            .is_err()
        {
            continue;
        }
        accepted.insert(format!("{opcode:?}"));
        engine.flush();
        engine.install(&block).unwrap();
        for a in EDGES.into_iter().chain(EDGES.map(u64::wrapping_neg)) {
            for b in EDGES {
                let mut context = JitContext::new(1);
                context.regs[..3].copy_from_slice(&[a, b, 0xA5A5_A5A5_A5A5_A5A5]);
                for (slot, value) in context.regs[..3].iter().enumerate() {
                    state
                        .write_space(spaces.register, 8 * slot as u64, &value.to_le_bytes())
                        .unwrap();
                }
                engine.run(0, &mut context).unwrap();
                let step = Evaluator::new(&mut state, &mut solver).step(&op).unwrap();
                assert!(matches!(step, StepResult::Next));
                for (slot, value) in context.regs[..3].iter().enumerate() {
                    let interpreted = state
                        .read_space_u64(spaces.register, 8 * slot as u64, 8)
                        .unwrap();
                    assert_eq!(*value, interpreted, "{op:?} on {a:#x} and {b:#x}");
                }
                cases += 1;
            }
        }
    }
    let expected = UNARY.len() + BINARY.len();
    assert_eq!(accepted.len(), expected, "only {accepted:?} were accepted");
    assert!(cases > 200_000, "{cases} cases");
}

// ---------------------------------------------------------------------------
// Instructions
// ---------------------------------------------------------------------------

/// Register-only instructions at each operand size, by name.
fn instruction_forms() -> Vec<(String, Vec<u8>)> {
    let mut forms = Vec::new();
    for (size, prefix) in [("16", &[0x66][..]), ("32", &[]), ("64", &[0x48])] {
        let mut add = |name: String, code: &[u8]| {
            forms.push((format!("{name}/{size}"), [prefix, code].concat()));
        };
        // op eax, ebx
        for (name, opcode) in [
            ("add", 0x01),
            ("or", 0x09),
            ("adc", 0x11),
            ("sbb", 0x19),
            ("and", 0x21),
            ("sub", 0x29),
            ("xor", 0x31),
            ("cmp", 0x39),
            ("test", 0x85),
            ("mov", 0x89),
            ("xchg", 0x87),
        ] {
            add(name.into(), &[opcode, 0xD8]);
        }
        for (index, name) in ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
            .iter()
            .enumerate()
        {
            let modrm = 0xC0 | (index as u8) << 3;
            add(format!("{name} -16"), &[0x83, modrm, 0xF0]);
            add(format!("{name} 5"), &[0x83, modrm, 5]);
        }
        for (name, modrm) in [
            ("rol", 0xC0),
            ("ror", 0xC8),
            ("rcl", 0xD0),
            ("rcr", 0xD8),
            ("shl", 0xE0),
            ("shr", 0xE8),
            ("sar", 0xF8),
        ] {
            add(format!("{name} 1"), &[0xD1, modrm]);
            add(format!("{name} 7"), &[0xC1, modrm, 7]);
            add(format!("{name} cl"), &[0xD3, modrm]);
        }
        for (name, modrm) in [("not", 0xD0), ("neg", 0xD8), ("mul", 0xE3), ("imul", 0xEB)] {
            add(name.into(), &[0xF7, modrm]);
        }
        add("inc".into(), &[0xFF, 0xC0]);
        add("dec".into(), &[0xFF, 0xC8]);
        add("imul2".into(), &[0x0F, 0xAF, 0xC3]);
        add("imul3".into(), &[0x6B, 0xC3, 0xF9]);
        add("shld cl".into(), &[0x0F, 0xA5, 0xD8]);
        add("shrd cl".into(), &[0x0F, 0xAD, 0xD8]);
        add("shld 7".into(), &[0x0F, 0xA4, 0xD8, 7]);
        add("bt".into(), &[0x0F, 0xA3, 0xD8]);
        add("bts".into(), &[0x0F, 0xAB, 0xD8]);
        add("btr 3".into(), &[0x0F, 0xBA, 0xF0, 3]);
        add("bsf".into(), &[0x0F, 0xBC, 0xC3]);
        add("bsr".into(), &[0x0F, 0xBD, 0xC3]);
        add("popcnt".into(), &[0x0F, 0xB8, 0xC3]);
        add("movzx8".into(), &[0x0F, 0xB6, 0xC3]);
        add("movsx8".into(), &[0x0F, 0xBE, 0xC3]);
        add("movsx16".into(), &[0x0F, 0xBF, 0xC3]);
        add("cwde".into(), &[0x98]);
        add("cdq".into(), &[0x99]);
        add("lea".into(), &[0x8D, 0x44, 0x8B, 0xF0]);
        add("bswap".into(), &[0x0F, 0xC8]);
        for condition in 0..16 {
            let code = [0x0F, 0x40 + condition, 0xC3];
            add(format!("cmov{condition:x}"), &code);
        }
    }
    for condition in 0..16 {
        let code = vec![0x0F, 0x90 + condition, 0xC2];
        forms.push((format!("set{condition:x}"), code));
    }
    for (name, code) in [
        ("movsxd", &[0x48, 0x63, 0xC3][..]),
        ("add al, bl", &[0x00, 0xD8]),
        ("sub ah, bl", &[0x28, 0xDC]),
        ("cmp al, -16", &[0x3C, 0xF0]),
        ("sar al, 3", &[0xC0, 0xF8, 3]),
        ("shl ah, cl", &[0xD2, 0xE4]),
        ("neg dl", &[0xF6, 0xDA]),
        ("popcnt/32 f3", &[0xF3, 0x0F, 0xB8, 0xC3]),
        ("popcnt/64 f3", &[0xF3, 0x48, 0x0F, 0xB8, 0xC3]),
        ("lzcnt/32", &[0xF3, 0x0F, 0xBD, 0xC3]),
        ("lzcnt/64", &[0xF3, 0x48, 0x0F, 0xBD, 0xC3]),
        ("tzcnt/64", &[0xF3, 0x48, 0x0F, 0xBC, 0xC3]),
        ("stc", &[0xF9]),
        ("cmc", &[0xF5]),
        ("std", &[0xFD]),
    ] {
        forms.push((name.into(), code.to_vec()));
    }
    forms
}

/// Each instruction alone in a compiled block, on several register states.
#[test]
fn x86_instructions_agree_with_the_interpreter() {
    let Some(session) = session(1 << 16, 1) else {
        return;
    };
    let (mut interpreted, mut compiled) = (Guest::new(), Guest::new());
    let mut rng = Rng(0x5EED);
    let mut native = Vec::new();
    for (name, code) in instruction_forms() {
        // The jump ends the block, so that a budget of two steps covers it.
        let program = [&code[..], &SPLIT].concat();
        interpreted.load(&program, &[]);
        compiled.load(&program, &[]);
        session.lock().unwrap().flush();
        let before = session.lock().unwrap().stats().instructions;
        for _ in 0..12 {
            let registers = [
                ("RAX", rng.value()),
                ("RBX", rng.value()),
                ("RCX", rng.value()),
                ("RDX", rng.value()),
                ("CF", rng.below(2)),
                ("PF", rng.below(2)),
                ("ZF", rng.below(2)),
                ("SF", rng.below(2)),
                ("OF", rng.below(2)),
            ];
            for guest in [&mut interpreted, &mut compiled] {
                guest.emu.pc = CODE;
                for (name, value) in registers {
                    guest.set(name, value);
                }
            }
            let expected = interpreted.run(None, 2);
            let actual = compiled.run(Some(&session), 2);
            assert_same(&format!("{name} on {registers:x?}"), &expected, &actual);
        }
        if session.lock().unwrap().stats().instructions == before + 2 * 12 {
            native.push(name);
        }
    }
    // Which instructions the JIT refuses is not a promise, but these are what
    // a loop is made of, and were compiled wrongly once.
    for name in [
        "add/32",
        "sub/64",
        "cmp/32",
        "cmp -16/32",
        "sar 7/32",
        "sar 1/64",
        "mov/32",
        "inc/32",
        "dec/64",
        "lea/64",
        "movzx8/32",
        "movsx8/64",
        "set4",
        "sar al, 3",
        "imul2/32",
    ] {
        assert!(
            native.iter().any(|n| n == name),
            "{name} was not compiled; these were: {native:?}"
        );
    }
}

/// A random instruction on registers other than `RSI`, `RSP` and `R15`, or on
/// the data page `RSI` points to.
fn random_instruction(rng: &mut Rng) -> Vec<u8> {
    // REX.W for the wide form, REX.R and REX.B for r8 to r11.
    let (dst, src) = (rng.below(4) as u8, rng.below(4) as u8);
    let rex = 0x40 | rng.pick(&[0, 8]) | rng.pick(&[0, 4]) | rng.pick(&[0, 1]);
    let registers = 0xC0 | src << 3 | dst;
    let immediate = rng.next() as u8;
    let condition = rng.below(16) as u8;
    let extension = |of: u8| 0xC0 | of << 3 | dst;
    match rng.below(18) {
        0 => vec![
            rex,
            rng.pick(&[0x01, 0x11, 0x19, 0x21, 0x29, 0x31, 0x39]),
            registers,
        ],
        1 => vec![rex, 0x83, extension(rng.below(8) as u8), immediate],
        2 => vec![rex, 0xC1, extension(rng.pick(&[0, 1, 4, 5, 7])), immediate],
        3 => vec![rex, 0xD3, extension(rng.pick(&[0, 1, 2, 3, 4, 5, 7]))],
        4 => vec![rex, 0x89, registers],
        5 => vec![rex, 0x0F, 0xAF, registers],
        6 => vec![rex, 0xF7, extension(rng.pick(&[2, 3]))],
        7 => vec![rex, 0x0F, 0x40 + condition, registers],
        8 => vec![rex, 0x0F, 0x90 + condition, 0xC0 | dst],
        9 => vec![rex, 0x0F, rng.pick(&[0xB6, 0xB7, 0xBE, 0xBF]), registers],
        10 => vec![rex, 0x8D, 0x40 | src << 3 | dst, immediate],
        11 => vec![0x66, rng.pick(&[0x01, 0x29, 0x31, 0x39]), registers],
        // The byte registers AL to BH.
        12 => vec![rng.pick(&[0x00, 0x28, 0x30, 0x38]), 0xC0 | immediate & 0x3F],
        13 => vec![rex, 0xFF, extension(rng.pick(&[0, 1]))],
        // mov [rsi + disp8], reg and back
        14 => vec![0x48, 0x89, 0x46 | src << 3, immediate],
        15 => vec![0x48, 0x8B, 0x46 | dst << 3, immediate],
        16 => SPLIT.to_vec(),
        _ => vec![rex, 0x87, registers],
    }
}

#[test]
fn random_programs_agree_with_the_interpreter() {
    let (mut interpreted, mut compiled) = (Guest::new(), Guest::new());
    let mut rng = Rng(0xF15510);
    let mut compiled_instructions = 0;
    for program in 0..150 {
        let Some(session) = session(1 << 18, 2) else {
            return;
        };
        let mut body = Vec::new();
        for _ in 0..4 + rng.below(12) {
            let next = random_instruction(&mut rng);
            if rng.below(4) == 0 {
                // jcc over the instruction
                body.extend([0x70 + rng.below(16) as u8, next.len() as u8]);
            }
            body.extend(next);
        }
        let code = repeated(&body);
        let registers = [
            ("RAX", rng.value()),
            ("RCX", rng.value()),
            ("RDX", rng.value()),
            ("RBX", rng.value()),
            ("R8", rng.value()),
            ("R9", rng.value()),
            ("R10", rng.value()),
            ("R11", rng.value()),
            ("R15", 6 + rng.below(10)),
        ];
        interpreted.load(&code, &registers);
        compiled.load(&code, &registers);
        // In two runs, so that one stops anywhere in the loop.
        for steps in [20 + rng.below(60), 200] {
            let expected = interpreted.run(None, steps);
            let actual = compiled.run(Some(&session), steps);
            let name = format!("program {program} {code:02x?} on {registers:x?}");
            assert_same(&name, &expected, &actual);
        }
        compiled_instructions += session.lock().unwrap().stats().instructions;
    }
    assert!(compiled_instructions > 1_000, "{compiled_instructions}");
}

// ---------------------------------------------------------------------------
// Control flow
// ---------------------------------------------------------------------------

/// A block's branch counts whichever of its instructions are compiled.
#[test]
fn branches_after_32_bit_arithmetic_are_taken() {
    let code = repeated(&[0x83, 0xC3, 0x01]); // add ebx, 1
    let stats = compare("32-bit loop", &code, &[("RBX", 0), ("R15", 50)], 400);
    assert!(stats.instructions >= 100, "{stats:?}");

    // cmp eax, 5; je over; mov bl, 1; over: dec r15; ...
    let code = repeated(&[0x83, 0xF8, 5, 0x74, 2, 0xB3, 1]);
    let registers = [("RAX", 5), ("RBX", 0), ("R15", 50)];
    let stats = compare("cmp eax, 5; je", &code, &registers, 400);
    assert!(stats.instructions >= 100, "{stats:?}");
}

/// A block reached through a link that must hand over to the interpreter does
/// so at its own address, not at the one the run entered by.
#[test]
fn an_interpreted_instruction_between_linked_blocks_runs_in_its_place() {
    let code = repeated(
        &[
            &[0x48, 0x83, 0xC0, 1][..], // add rax, 1
            &SPLIT,
            &[0x48, 0x83, 0xC3, 3], // add rbx, 3
            &[0x48, 0x89, 0x1E],    // mov [rsi], rbx
            &SPLIT,
            &[0x48, 0x03, 0x06], // add rax, [rsi]
        ]
        .concat(),
    );
    let registers = [("RAX", 0), ("RBX", 0), ("R15", 40)];
    let stats = compare("linked blocks", &code, &registers, 600);
    assert!(stats.instructions >= 100, "{stats:?}");
}

/// A run of any length stops where the interpreter's does: `max_steps` counts
/// instructions, not blocks or bursts.
#[test]
fn every_step_limit_stops_at_the_same_instruction() {
    let code = repeated(&[0x48, 0x01, 0xD8, 0x48, 0x83, 0xF0, 3, 0xEB, 0, 0x89, 0xC2]);
    let registers = [("RAX", 1), ("RBX", 7), ("R15", 12)];
    let Some(session) = session(1 << 18, 2) else {
        return;
    };
    let (mut interpreted, mut compiled) = (Guest::new(), Guest::new());
    for steps in 0..90 {
        interpreted.load(&code, &registers);
        compiled.load(&code, &registers);
        let expected = interpreted.run(None, steps);
        let actual = compiled.run(Some(&session), steps);
        assert_same(&format!("{steps} steps"), &expected, &actual);
    }
}

// ---------------------------------------------------------------------------
// Code that changes
// ---------------------------------------------------------------------------

#[test]
fn code_the_guest_overwrites_is_not_run_again() {
    // add rax, 1; jmp $+2; xor byte [rdi], 6, `rdi` being the add's operand
    let code = repeated(&[0x48, 0x83, 0xC0, 1, 0xEB, 0, 0x80, 0x37, 6]);
    let registers = [("RAX", 0), ("RDI", CODE + 3), ("R15", 20)];
    let stats = compare("store through a register", &code, &registers, 400);
    assert!(stats.flushes >= 1, "{stats:?}");

    // inc byte [rip - 7]: the add's operand again
    let code = repeated(&[0x48, 0x83, 0xC0, 1, 0xFE, 0x05, 0xF9, 0xFF, 0xFF, 0xFF]);
    let stats = compare("RIP-relative store", &code, &registers, 400);
    assert!(stats.flushes >= 1, "{stats:?}");
}

/// The changed block is not the one the run enters: only a link leads there.
#[test]
fn code_overwritten_behind_a_link_is_not_run_again() {
    // A: add rax, 1; jmp B    B: add rbx, 1; jmp C    C: xor byte [rdi], 6
    let code = repeated(
        &[
            &[0x48, 0x83, 0xC0, 1][..],
            &SPLIT,
            &[0x48, 0x83, 0xC3, 1],
            &SPLIT,
            &[0x80, 0x37, 6],
        ]
        .concat(),
    );
    let registers = [("RAX", 0), ("RBX", 0), ("RDI", CODE + 9), ("R15", 20)];
    let stats = compare("store behind a link", &code, &registers, 400);
    assert!(stats.flushes >= 1, "{stats:?}");
}

/// An instruction may straddle two pages, and only the second may change.
#[test]
fn code_overwritten_on_the_second_page_of_an_instruction_is_not_run_again() {
    let start = 0x1000 - 2;
    // add rax, imm8 with its last two bytes on the second page
    let mut body = vec![NOP; start];
    body.extend([0x48, 0x83, 0xC0, 1, 0xEB, 0, 0x80, 0x37, 6]);
    body.extend([0x49, 0xFF, 0xCF, 0x75, 0xF2]);
    let registers = [("RAX", 0), ("RDI", CODE + start as u64 + 3), ("R15", 20)];
    let stats = compare_guests("straddling instruction", 400, |guest| {
        guest.load(&body, &registers);
        guest.emu.pc = CODE + start as u64;
    });
    assert!(stats.flushes >= 1, "{stats:?}");
}

/// Writes that no guest instruction makes: a debugger's, or a loader's.
#[test]
fn code_the_host_overwrites_is_not_run_again() {
    let Some(session) = session(1 << 18, 2) else {
        return;
    };
    let mut guest = Guest::new();
    // add rax, 1; jmp back
    guest.load(&[0x48, 0x83, 0xC0, 1, 0xEB, 0xFA], &[("RAX", 0)]);
    guest.run(Some(&session), 100);
    assert_eq!(guest.get("RAX"), 50);
    let ram = guest.emu.state.ram_space();
    guest.emu.state.write_space(ram, CODE + 3, &[2]).unwrap();
    guest.run(Some(&session), 100);
    assert_eq!(guest.get("RAX"), 150);

    // The same addresses in another guest are other code.
    let mut other = Guest::new();
    other.load(&[0x48, 0x83, 0xC0, 9, 0xEB, 0xFA], &[("RAX", 0)]);
    other.run(Some(&session), 100);
    assert_eq!(other.get("RAX"), 450);
}

// ---------------------------------------------------------------------------
// The runner
// ---------------------------------------------------------------------------

/// A guest that can run compiled code has nowhere to take an interrupt, so the
/// run stops where one is due: after the same instruction either way, for as
/// many as the timer raises. The test acknowledges each and lets the guest go
/// on.
#[test]
fn an_interrupt_is_due_at_the_same_instruction() {
    #[rustfmt::skip]
    let code = [
        0xFB,                   // sti
        NOP,
        0x48, 0xFF, 0xC3,       // loop: inc rbx
        0x48, 0x01, 0xD9,       // add rcx, rbx
        0x48, 0x83, 0xF1, 0x55, // xor rcx, 0x55
        0xEB, 0x00,             // jmp $+2
        0x48, 0x8D, 0x51, 0x01, // lea rdx, [rcx + 1]
        0xEB, 0xEE,             // jmp loop
    ];
    let mut compiled_instructions = 0;
    for period in [70u64, 131, 1000, 3001] {
        let [mut interpreted, mut compiled] = [(); 2].map(|()| {
            let mut guest = Guest::new();
            guest.load(&code, &[("RBX", 0), ("RCX", 0), ("RDX", 0)]);
            guest.start_timer(period);
            guest
        });
        let Some(session) = session(1 << 18, 2) else {
            return;
        };
        for interrupt in 0..40 {
            let expected = interpreted.run(None, 5_000);
            let actual = compiled.run(Some(&session), 5_000);
            let name = format!("interrupt {interrupt} of a timer every {period} cycles");
            assert_same(&name, &expected, &actual);
            let refused = expected.result.unwrap_err();
            assert!(refused.contains("interrupts"), "{name}: {refused}");
            for guest in [&interpreted, &compiled] {
                let mut machine = guest.machine.lock().unwrap();
                machine.bus.write_pio(0x20, 1, 0x20);
            }
        }
        compiled_instructions += session.lock().unwrap().stats().instructions;
    }
    assert!(compiled_instructions >= 10_000, "{compiled_instructions}");
}

/// Bytes that do not decode are an error where a run gets to them and nowhere
/// else. The interpreter decoded up to eight instructions for each it ran, and
/// failed seven too early; compiled code went on to the end.
#[test]
fn undecodable_bytes_stop_a_run_where_they_are() {
    const INCREMENT: [u8; 3] = [0x48, 0xFF, 0xC0]; // inc rax
    for hot_threshold in 1..=3 {
        for count in 1..=10usize {
            let name = format!("{count} increments, compiled at {hot_threshold}");
            let mut code = INCREMENT.repeat(count);
            code.extend([0x0F, 0x04]);
            let (outcome, _) = compare_from(hot_threshold, &name, 40, |guest| {
                guest.load(&code, &[("RAX", 0)]);
            });
            assert!(outcome.result.is_err(), "{name}");
            assert_eq!(outcome.pc, CODE + 3 * count as u64, "{name}");
            assert_eq!(outcome.instructions, count as u64, "{name}");

            // Put right by the instruction before them.
            let mut code = [&INCREMENT.repeat(count)[..], &[0xC6, 0x07, NOP, 0x06]].concat();
            code.extend(INCREMENT);
            let target = CODE + 3 * count as u64 + 3;
            let (outcome, _) = compare_from(hot_threshold, &name, 40, |guest| {
                // mov byte [rdi], 0x90
                guest.load(&code, &[("RAX", 0), ("RDI", target)]);
            });
            assert!(outcome.result.is_ok(), "{name}: {:?}", outcome.result);
            assert_eq!(outcome.pc, CODE + code.len() as u64 + 1, "{name}");
        }
    }

    // An interrupt due inside a compiled block, whose instructions up to there
    // are interpreted one by one: some with the undecodable bytes in reach.
    let mut code = INCREMENT.repeat(9);
    code.extend([0x0F, 0x04]);
    for period in 2..30 {
        let name = format!("a timer after {period} cycles");
        let (outcome, stats) = compare_from(1, &name, 40, |guest| {
            guest.load(&code, &[("RAX", 0), ("IF", 1)]);
            guest.start_timer(period);
        });
        assert!(outcome.result.is_err(), "{name}");
        assert!(stats.blocks_compiled >= 1, "{name}: {stats:?}");
    }
}

/// `jmp` to -8, where nothing is mapped: a branch to an address, and not one
/// inside the instruction because of its value.
#[test]
fn a_branch_to_the_last_64_kib_leaves_the_block() {
    let (outcome, stats) = compare_from(1, "jmp -8", 2, |guest| {
        guest.load(&[], &[("RAX", 0)]);
        guest
            .emu
            .state
            .page_map
            .map_region(0, 0x1000, prot::RWX, true);
        let ram = guest.emu.state.ram_space();
        // inc rax; jmp -8
        let code = [0x48, 0xFF, 0xC0, 0xEB, 0xF3];
        guest.emu.state.write_space(ram, 0, &code).unwrap();
        guest.emu.pc = 0;
    });
    assert!(outcome.result.is_ok(), "{:?}", outcome.result);
    assert_eq!((outcome.pc, outcome.instructions), (8u64.wrapping_neg(), 2));
    assert!(stats.instructions >= 2, "{stats:?}");
}

/// What the machine refuses stays refused. Only the interpreter looked, after
/// an instruction, so compiled code ran on.
#[test]
fn a_refused_request_stops_compiled_code_too() {
    let (outcome, _) = compare_from(1, "an NMI to itself", 100, |guest| {
        guest.load(&[0x48, 0xFF, 0xC0, 0xEB, 0xFB], &[("RAX", 0)]); // inc rax; jmp back
        let mut machine = guest.machine.lock().unwrap();
        machine.bus.write_phys(0xFEE0_0300, 4, 0x4400);
    });
    let refused = outcome.result.unwrap_err();
    assert!(refused.contains("NMI"), "{refused}");
    assert_eq!((outcome.pc, outcome.instructions), (CODE, 0));
}

/// The p-code of an instruction the runner executes itself knows no exceptions
/// and no privilege, so a block that contained one would run on past them.
#[test]
fn an_instruction_the_runner_executes_is_never_compiled() {
    // mov eax, 7; xor rdx, rdx; div rsi; dec rsi. `RSI` reaches zero in round
    // nine, when the block around the division has long been compiled.
    let code = repeated(&[
        0xB8, 7, 0, 0, 0, 0x48, 0x31, 0xD2, 0x48, 0xF7, 0xF6, 0x48, 0xFF, 0xCE,
    ]);
    let stats = compare("division by zero", &code, &[("RSI", 8), ("R15", 40)], 400);
    assert!(stats.instructions >= 20, "{stats:?}");

    // SHLX is not in the CPUID the guest sees, and so undefined, although it
    // lifts to a plain shift. Compiled on first sight, it would run.
    let Some(session) = session(1 << 16, 1) else {
        return;
    };
    let outcomes = [None, Some(&session)].map(|jit| {
        let mut guest = Guest::new();
        // inc rbx; shlx rax, rbx, rcx
        let code = [0x48, 0xFF, 0xC3, 0xC4, 0xE2, 0xF1, 0xF7, 0xC3];
        guest.load(&code, &[("RAX", 0), ("RBX", 1), ("RCX", 3)]);
        guest.run(jit, 10)
    });
    assert_same("shlx", &outcomes[0], &outcomes[1]);
    assert_eq!(outcomes[1].pc, CODE + 3);
    assert_eq!(session.lock().unwrap().stats().instructions, 1);
}

/// A result worked out here, not by either engine.
#[test]
fn a_loop_of_100k_iterations_matches_an_independent_count() {
    let Some(session) = session(1 << 17, 2) else {
        return;
    };
    let mut guest = Guest::new();
    // add rax, rbx; xor rax, 3
    let code = repeated(&[0x48, 0x01, 0xD8, 0x48, 0x83, 0xF0, 3]);
    guest.load(&code, &[("RAX", 1), ("RBX", 7), ("R15", 100_000)]);
    let end = CODE + code.len() as u64;
    let mut expected = 1u64;
    for _ in 0..100_000 {
        expected = expected.wrapping_add(7) ^ 3;
    }
    // Four instructions a round, and the halt.
    let outcome = guest.run(Some(&session), 400_001);
    assert_eq!(guest.get("RAX"), expected);
    assert_eq!((outcome.pc, outcome.instructions), (end + 1, 400_001));
    assert_eq!(outcome.result.unwrap().instructions, 400_001);
    let stats = session.lock().unwrap().stats();
    assert!(stats.instructions > 399_000, "{stats:?}");
}

/// The interpreter's own errors come out, at the instruction they happen in.
#[test]
fn a_faulting_store_stops_both_the_same_way() {
    // add rsi, 0x400; jmp $+2; mov [rsi], eax: past the data page after 16
    // rounds, when the code around the store has long been compiled.
    let code = repeated(&[0x48, 0x81, 0xC6, 0, 4, 0, 0, 0xEB, 0, 0x89, 0x06]);
    let stats = compare_guests("store to an unmapped page", 400, |guest| {
        guest.load(&code, &[("R15", 40)]);
        guest.emu.state.enforce_page_faults = true;
    });
    assert!(stats.instructions >= 20, "{stats:?}");
}

/// Floating point follows `MXCSR`, which only the interpreter knows about.
#[test]
fn floating_point_keeps_the_guests_rounding_mode() {
    // divsd xmm0, xmm1; movq rax, xmm0
    let code = repeated(&[0xF2, 0x0F, 0x5E, 0xC1, 0x66, 0x48, 0x0F, 0x7E, 0xC0]);
    compare_guests("divsd rounding up", 100, |guest| {
        guest.load(&code, &[("R15", 9), ("MXCSR", 0x5F80)]);
        for (register, value) in [("XMM0", 1f64), ("XMM1", 3f64)] {
            let (space, offset, _) = guest.emu.register_map[register];
            let bytes = value.to_le_bytes();
            guest.emu.state.write_space(space, offset, &bytes).unwrap();
        }
    });
}

/// The slab holds a few dozen blocks; the program has hundreds.
#[test]
fn a_full_slab_starts_over() {
    let mut body = Vec::new();
    for value in 0..150 {
        body.extend([0x48, 0x83, 0xC0, value % 100, 0x48, 0x31, 0xC3]);
        body.extend(SPLIT);
    }
    let code = repeated(&body);
    let registers = [("RAX", 3), ("RBX", 0), ("R15", 12)];
    // The smallest slab, 4 KiB.
    let Some(session) = session(1, 2) else {
        return;
    };
    let (mut interpreted, mut compiled) = (Guest::new(), Guest::new());
    interpreted.load(&code, &registers);
    compiled.load(&code, &registers);
    let expected = interpreted.run(None, 6_000);
    let actual = compiled.run(Some(&session), 6_000);
    assert_same("a full slab", &expected, &actual);
    let stats = session.lock().unwrap().stats();
    assert!(stats.flushes >= 1 && stats.instructions >= 100, "{stats:?}");
}

struct InstructionCounter(Arc<Mutex<u64>>);

impl Observer for InstructionCounter {
    fn interest(&self) -> ObserveMask {
        ObserveMask {
            insn: true,
            ..ObserveMask::NONE
        }
    }

    fn on_insn(&mut self, _pc: u64) {
        *self.0.lock().unwrap() += 1;
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Whatever has to see every instruction, does: nothing is compiled.
#[test]
fn watched_and_paged_guests_are_interpreted() {
    let code = repeated(&[0x48, 0x83, 0xC0, 1]);
    let registers = [("RAX", 0), ("R15", 30)];
    let run = |setup: &dyn Fn(&mut Guest)| {
        let mut guest = Guest::new();
        guest.load(&code, &registers);
        setup(&mut guest);
        let session = session(1 << 18, 2)?;
        guest.run(Some(&session), 60);
        let stats = session.lock().unwrap().stats();
        Some((guest.get("RAX"), stats.instructions))
    };
    let Some(plain) = run(&|_| {}) else {
        return;
    };
    assert!(plain.0 == 20 && plain.1 > 0, "{plain:?}");

    let seen = Arc::new(Mutex::new(0));
    let observed = run(&|guest| {
        guest
            .emu
            .add_observer(Box::new(InstructionCounter(Arc::clone(&seen))));
    });
    assert_eq!(observed, Some((20, 0)));
    assert_eq!(*seen.lock().unwrap(), 60);

    let shadowed = run(&|guest| guest.emu.set_shadow_mode(ShadowMode::Taint));
    assert_eq!(shadowed, Some((20, 0)));

    let paged = run(&|guest| {
        let machine = Arc::clone(&guest.machine);
        {
            let bus = &mut machine.lock().unwrap().bus;
            bus.load_phys_bytes(CODE, &code).unwrap();
        }
        guest.emu.state.system_ram = Some(Arc::new(SystemBusRamAdapter::new(machine)));
    });
    assert_eq!(paged, Some((20, 0)));
}
