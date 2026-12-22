//! The Rust side of the Lean comparison of scalar P-code execution (FVI-16).
//!
//! Each input line is a program over small windows of register, temporary and
//! guest memory. It runs through the block interpreter, the path guest code
//! takes, and again through the evaluator one op at a time. The two must agree
//! before the answer is written. Expected results stay in the runner:
//! `formal/conformance/pcode_run.py`, which also describes the format.

use fission_emulator::block::GuestInsn;
use fission_emulator::interp::InterpExit;
use fission_emulator::pcode::eval::StepResult;
use fission_emulator::pcode::page_map::{AccessKind, PageFault, prot};
use fission_emulator::pcode::state::{HOST_REG_FILE_SIZE, UNIQUE_FILE_LIMIT};
use fission_emulator::{BareMetalEnv, Emulator, Evaluator, MachineState};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_solver::Solver;
use std::io::{BufRead, Write};

const PC: u64 = 0x10_0000;

/// An emulator to run blocks in. No byte of an image is involved: every
/// program brings its own state.
fn engine() -> Emulator {
    Emulator::from_image(
        MachineState::new(),
        "x86:LE:64:default",
        "ELF",
        Box::new(BareMetalEnv::new()),
    )
    .expect("an emulator over an empty image")
}

fn space(state: &MachineState, name: &str) -> u64 {
    match name {
        "r" => state.register_space(),
        "u" => state.unique_space(),
        "m" => state.ram_space(),
        _ => panic!("unknown space {name}"),
    }
}

fn constant(value: u64, size: u32) -> Varnode {
    Varnode::constant(value as i64, size)
}

fn slot(state: &MachineState, text: &str, size: u32) -> Varnode {
    let (kind, value) = text.split_at(1);
    let value = value.parse().expect("operand payload");
    if kind == "i" {
        return constant(value, size);
    }
    assert_ne!(kind, "m", "memory operands are addresses");
    Varnode {
        space_id: space(state, kind),
        offset: value,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: PC,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn parse_op(state: &MachineState, text: &str) -> PcodeOp {
    let fields: Vec<&str> = text.split(':').collect();
    let size: u32 = fields[1].parse().expect("operand size");
    let vn = |text: &str| slot(state, text, size);
    let pointer = |text: &str| constant(text.parse().expect("address"), 8);
    let ram = || constant(state.ram_space(), 8);
    match (fields[0], &fields[2..]) {
        ("copy", [dst, src]) => op(PcodeOpcode::Copy, Some(vn(dst)), vec![vn(src)]),
        ("add", [dst, a, b]) => op(PcodeOpcode::IntAdd, Some(vn(dst)), vec![vn(a), vn(b)]),
        ("load", [dst, at]) => op(PcodeOpcode::Load, Some(vn(dst)), vec![ram(), pointer(at)]),
        ("store", [at, src]) => op(PcodeOpcode::Store, None, vec![ram(), pointer(at), vn(src)]),
        _ => panic!("malformed op {text}"),
    }
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "odd hex string");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex byte"))
        .collect()
}

struct Program {
    state: MachineState,
    windows: Vec<(u64, u64, usize)>,
    ops: Vec<PcodeOp>,
}

/// `text` is `endian pages windows ops`.
fn parse(base: &MachineState, text: &str) -> Program {
    let fields: Vec<&str> = text.split(' ').collect();
    let [endian, pages, windows, ops] = fields[..] else {
        panic!("malformed program {text}");
    };
    let mut layout = base.spaces_layout.clone();
    layout.big_endian = match endian {
        "le" => false,
        "be" => true,
        _ => panic!("unknown byte order {endian}"),
    };
    let mut state = MachineState::with_layout(layout).with_page_faults(true);
    for page in pages.split(',').filter(|page| *page != "-") {
        map_page(&mut state, page);
    }
    let windows = windows
        .split(',')
        .map(|window| fill_window(&mut state, window))
        .collect();
    let ops = ops.split(';').map(|text| parse_op(&state, text)).collect();
    Program {
        state,
        windows,
        ops,
    }
}

fn map_page(state: &mut MachineState, page: &str) {
    let (number, permission) = page.split_once('=').expect("page=permission");
    let flags = match permission {
        "n" => prot::NONE,
        "r" => prot::READ,
        "w" => prot::WRITE,
        "rw" => prot::RW,
        _ => panic!("unknown permission {permission}"),
    };
    let start = number.parse::<u64>().expect("page number") << 12;
    state.page_map.map_region(start, 0x1000, flags, true);
}

/// Store a window's initial bytes, and return where to observe it again.
fn fill_window(state: &mut MachineState, window: &str) -> (u64, u64, usize) {
    let fields: Vec<&str> = window.split(':').collect();
    let [name, offset, bytes] = fields[..] else {
        panic!("malformed window {window}");
    };
    let id = space(state, name);
    let offset = offset.parse::<u64>().expect("window offset");
    let bytes = unhex(bytes);
    assert!(!bytes.is_empty(), "a window with nothing to observe");
    if name == "m" {
        state.write_ram_unprotected(offset, &bytes).unwrap();
    } else {
        state.write_space(id, offset, &bytes).unwrap();
    }
    (id, offset, bytes.len())
}

/// How a program ended: ops completed, the refused access if any, and every
/// observed byte.
#[derive(Debug, PartialEq)]
struct Outcome {
    completed: usize,
    stop: String,
    windows: Vec<Vec<u8>>,
}

/// Only a page fault is a stop the model knows. Anything else fails the run.
fn stop(error: &anyhow::Error) -> String {
    let (addr, kind) = match error.downcast_ref::<PageFault>() {
        Some(PageFault::NotMapped { addr, kind } | PageFault::Prot { addr, kind, .. }) => {
            (addr, kind)
        }
        None => panic!("not a page fault: {error:#}"),
    };
    match kind {
        AccessKind::Read => format!("r@{addr}"),
        AccessKind::Write => format!("w@{addr}"),
        other => panic!("unexpected {other:?} fault"),
    }
}

fn outcome(program: &Program, state: &MachineState, completed: usize, stop: String) -> Outcome {
    let windows = program
        .windows
        .iter()
        .map(|&(space, at, len)| state.read_space_readonly(space, at, len).unwrap())
        .collect();
    Outcome {
        completed,
        stop,
        windows,
    }
}

fn by_evaluator(program: &Program) -> Outcome {
    let mut state = program.state.clone();
    let mut solver = Solver::new();
    for (done, op) in program.ops.iter().enumerate() {
        let before = state.clone();
        match Evaluator::concrete(&mut state, &mut solver).step(op) {
            Ok(step) => assert!(matches!(step, StepResult::Next), "{op:?} left the block"),
            Err(error) => {
                assert!(state.exact_eq(&before), "a refused op left a trace: {op:?}");
                return outcome(program, &state, done, stop(&error));
            }
        }
    }
    outcome(program, &state, program.ops.len(), "ok".into())
}

fn by_interpreter(emu: &mut Emulator, program: &Program) -> Outcome {
    let insns: Vec<GuestInsn> = program
        .ops
        .iter()
        .zip(0u64..)
        .map(|(op, i)| GuestInsn {
            pc: PC + 4 * i,
            len: 4,
            ops: vec![op.clone()],
        })
        .collect();
    let end = PC + 4 * insns.len() as u64;
    emu.state = program.state.clone();
    let (completed, stop) = match emu.interpret_translation_block(&insns) {
        Ok(InterpExit::FallThrough(pc)) if pc == end => (insns.len(), "ok".into()),
        Ok(_) => panic!("scalar ops left the block"),
        Err(error) => ((emu.pc - PC) as usize / 4, stop(&error)),
    };
    outcome(program, &emu.state, completed, stop)
}

fn observe(emu: &mut Emulator, line: &str) -> String {
    let (id, text) = line.split_once(' ').expect("id and program");
    let program = parse(&emu.state, text);
    let seen = by_interpreter(emu, &program);
    assert_eq!(seen, by_evaluator(&program), "engines disagree on {line}");
    let bytes: Vec<String> = seen
        .windows
        .iter()
        .map(|window| window.iter().map(|b| format!("{b:02x}")).collect())
        .collect();
    format!("{id} {} {} {}", seen.completed, seen.stop, bytes.join(","))
}

/// Answers worked out by hand, so the adapter is checked without the runner.
#[test]
fn programs_report_bytes_and_stops() {
    let emu = &mut engine();
    for (line, expected) in [
        // 0x1234 + 0x00ff carries into the high byte. Constants are masked.
        (
            "0 le - r:0:3412000000 add:2:r2:r0:i16711935",
            "0 1 ok 3412331300",
        ),
        (
            "1 be - r:0:1234000000 add:2:r2:r0:i16711935",
            "1 1 ok 1234133300",
        ),
        // The second input overlaps the destination and is read first.
        (
            "2 le - u:4094:01020300 copy:2:u4095:u4094",
            "2 1 ok 01010200",
        ),
        // A store refused at its third byte writes nothing, and what ran
        // before it stays.
        (
            "3 le 1=rw,2=r m:8190:aabbccdd,r:0:0000 copy:1:r0:i7;store:4:8190:i1;copy:1:r1:i9",
            "3 1 w@8192 aabbccdd,0700",
        ),
        (
            "4 le 1=w m:4096:aa,r:0:55 load:1:r0:4096",
            "4 0 r@4096 aa,55",
        ),
        (
            "5 le - r:0:55 store:8:18446744073709551608:i1",
            "5 0 w@18446744073709551608 55",
        ),
    ] {
        assert_eq!(observe(emu, line), expected, "{line}");
    }
}

/// Where the emulator does something the Lean model excludes. These are not
/// agreements: a change here means the documented domain has to change too
/// (`formal/conformance/README.md`).
#[test]
fn behavior_outside_the_compared_domain() {
    let mut state = MachineState::new();
    let (ram, reg, uniq) = (
        state.ram_space(),
        state.register_space(),
        state.unique_space(),
    );
    let mut solver = Solver::new();
    let mut step = |state: &mut MachineState, op: PcodeOp| {
        Evaluator::concrete(state, &mut solver).step(&op).map(drop)
    };
    let vn = |space_id: u64, offset: u64, size: u32| Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };

    // The model stops with `invalidWidth`. The evaluator runs both.
    for size in [0, 9] {
        let copy = op(
            PcodeOpcode::Copy,
            Some(vn(reg, 0, size)),
            vec![constant(1, size)],
        );
        step(&mut state, copy).expect("a width the model rejects");
    }

    // The model stops with `overflow`. Without page checks the address wraps,
    // with them the last page can never be mapped.
    let past = || {
        let inputs = vec![constant(ram, 8), constant(u64::MAX, 8), constant(0x2211, 2)];
        op(PcodeOpcode::Store, None, inputs)
    };
    step(&mut state, past()).expect("wraps");
    assert_eq!(state.read_space(ram, u64::MAX, 1).unwrap(), [0x11]);
    assert_eq!(state.read_space(ram, 0, 1).unwrap(), [0x22]);
    state.enforce_page_faults = true;
    state
        .page_map
        .map_region(u64::MAX - 0xfff, 0x1000, prot::RW, true);
    let error = step(&mut state, past()).expect_err("unmapped");
    assert_eq!(stop(&error), format!("w@{}", u64::MAX));

    // A slot across the end of a flat store is kept in the paged space whole,
    // so a read of its low half alone does not see it.
    for (space, end) in [(reg, HOST_REG_FILE_SIZE as u64), (uniq, UNIQUE_FILE_LIMIT)] {
        let copy = op(
            PcodeOpcode::Copy,
            Some(vn(space, end - 1, 2)),
            vec![constant(0x2211, 2)],
        );
        step(&mut state, copy).expect("a slot across the boundary");
        assert_eq!(state.read_space(space, end - 1, 2).unwrap(), [0x11, 0x22]);
        assert_eq!(state.read_space(space, end - 1, 1).unwrap(), [0]);
    }
}

#[test]
#[ignore = "requires the program stream from formal/conformance/pcode_run.py"]
fn export_pcode_programs() -> std::io::Result<()> {
    use std::fs::File;
    use std::io::{BufReader, BufWriter};

    let dir = std::path::PathBuf::from(std::env::var_os("FISSION_FVI_DIR").expect("program dir"));
    let input = BufReader::new(File::open(dir.join("input.txt"))?);
    let mut out = BufWriter::new(File::create_new(dir.join("rust.txt"))?);
    let emu = &mut engine();
    let mut count = 0;
    for line in input.lines() {
        writeln!(out, "{}", observe(emu, &line?))?;
        count += 1;
    }
    assert!(count > 0, "empty program stream");
    out.flush()
}
