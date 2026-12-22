//! The Rust side of the Lean comparison of P-code execution (FVI-16, FVI-17).
//!
//! Each input line is a block of guest instructions over small windows of
//! register, temporary and guest memory. It runs through the block
//! interpreter, the path guest code takes, with and without threaded runs. It
//! runs again through the evaluator one op at a time. All must agree before
//! the answer is written. Expected results stay in the runner:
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

/// More than any program needs, so that a wrong branch fails and never hangs.
const LIMIT: u64 = 4096;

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

/// `@a` is guest address `a`, `+k` and `-k` are distances in ops. The lifter
/// encodes them the same way.
fn target(state: &MachineState, text: &str) -> Varnode {
    match text.strip_prefix('@') {
        Some(address) => Varnode {
            space_id: state.ram_space(),
            offset: address.parse().expect("guest address"),
            size: 8,
            is_constant: false,
            constant_val: 0,
        },
        None => Varnode::constant(text.parse().expect("distance"), 4),
    }
}

fn parse_op(state: &MachineState, text: &str) -> PcodeOp {
    let fields: Vec<&str> = text.split(':').collect();
    if let ["goto", to] = fields[..] {
        return op(PcodeOpcode::Branch, None, vec![target(state, to)]);
    }
    let size: u32 = fields[1].parse().expect("operand size");
    let vn = |text: &str| slot(state, text, size);
    let pointer = |text: &str| constant(text.parse().expect("address"), 8);
    let ram = || constant(state.ram_space(), 8);
    match (fields[0], &fields[2..]) {
        ("copy", [dst, src]) => op(PcodeOpcode::Copy, Some(vn(dst)), vec![vn(src)]),
        ("add", [dst, a, b]) => op(PcodeOpcode::IntAdd, Some(vn(dst)), vec![vn(a), vn(b)]),
        ("load", [dst, at]) => op(PcodeOpcode::Load, Some(vn(dst)), vec![ram(), pointer(at)]),
        ("store", [at, src]) => op(PcodeOpcode::Store, None, vec![ram(), pointer(at), vn(src)]),
        ("cond", [a, to]) => op(PcodeOpcode::CBranch, None, vec![target(state, to), vn(a)]),
        ("jump", [a]) => op(PcodeOpcode::BranchInd, None, vec![vn(a)]),
        ("ret", [a]) => op(PcodeOpcode::Return, None, vec![vn(a)]),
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
    insns: Vec<GuestInsn>,
}

/// `text` is `endian pages windows instructions`.
fn parse(base: &MachineState, text: &str) -> Program {
    let fields: Vec<&str> = text.split(' ').collect();
    let [endian, pages, windows, insns] = fields[..] else {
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
    let insns = insns
        .split('|')
        .zip(0u64..)
        .map(|(text, i)| GuestInsn {
            pc: PC + 4 * i,
            len: 4,
            ops: parse_insn(&state, text),
        })
        .collect();
    Program {
        state,
        windows,
        insns,
    }
}

fn parse_insn(state: &MachineState, text: &str) -> Vec<PcodeOp> {
    match text {
        "-" => Vec::new(),
        _ => text.split(';').map(|op| parse_op(state, op)).collect(),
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

/// How a program ended: ops completed, instructions ended, where control went
/// or which access was refused, and every observed byte.
#[derive(Debug, PartialEq)]
struct Outcome {
    steps: u64,
    ended: usize,
    exit: String,
    windows: Vec<Vec<u8>>,
}

/// Only a page fault is a stop the model knows. Anything else fails the run.
fn refusal(error: &anyhow::Error) -> String {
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

fn observed(program: &Program, state: &MachineState) -> Vec<Vec<u8>> {
    let read = |&(space, at, len)| state.read_space_readonly(space, at, len).unwrap();
    program.windows.iter().map(read).collect()
}

/// Where one op sends control. Distances are resolved here, apart from the
/// interpreter's own resolution: the evaluator only says whether to go.
enum Next {
    Op(usize),
    Leave(u64),
}

fn step(state: &mut MachineState, insn: &GuestInsn, i: usize) -> anyhow::Result<Next> {
    let mut solver = Solver::new();
    let op = &insn.ops[i];
    let goes = |address: Option<u64>| match address {
        Some(address) => Next::Leave(address),
        None => Next::Op((i as i64 + op.inputs[0].constant_val) as usize),
    };
    Ok(match Evaluator::concrete(state, &mut solver).step(op)? {
        StepResult::Next => Next::Op(i + 1),
        StepResult::Branch(address) => goes(Some(address)),
        StepResult::BranchRel(_) => goes(None),
        StepResult::CBranch {
            condition_val: true,
            true_addr,
            ..
        } => goes(true_addr),
        StepResult::CBranch { .. } => Next::Op(i + 1),
        StepResult::CallOther { .. } => panic!("no program has a CALLOTHER"),
    })
}

/// Run one instruction from its first op to its end. `Some` is how it ended
/// the block instead.
fn run_alone(state: &mut MachineState, insn: &GuestInsn, steps: &mut u64) -> Option<String> {
    let mut i = 0;
    while i < insn.ops.len() {
        assert!(*steps < LIMIT, "the evaluator does not end");
        let before = state.clone();
        let next = match step(state, insn, i) {
            Ok(next) => next,
            Err(error) => {
                let op = &insn.ops[i];
                assert!(state.exact_eq(&before), "a refused op left a trace: {op:?}");
                return Some(refusal(&error));
            }
        };
        *steps += 1;
        match next {
            Next::Op(next) => i = next,
            Next::Leave(address) => return Some(format!("j@{address}")),
        }
    }
    None
}

fn by_evaluator(program: &Program) -> Outcome {
    let mut state = program.state.clone();
    let (mut steps, mut ended, mut exit) = (0, 0, None);
    while exit.is_none() && ended < program.insns.len() {
        exit = run_alone(&mut state, &program.insns[ended], &mut steps);
        ended += usize::from(exit.is_none());
    }
    Outcome {
        steps,
        ended,
        exit: exit.unwrap_or("ok".into()),
        windows: observed(program, &state),
    }
}

fn by_interpreter(emu: &mut Emulator, program: &Program) -> Outcome {
    let count = program.insns.len();
    emu.state = program.state.clone();
    (emu.inst_count, emu.max_inst) = (0, Some(LIMIT));
    let before = emu.pcode_ops;
    let result = emu.interpret_translation_block(&program.insns);
    let started = emu.pcode_ops - before;
    // The instruction that left or stopped is the last one that started.
    let at = (emu.pc.wrapping_sub(PC) / 4) as usize;
    let (steps, ended, exit) = match result {
        Ok(InterpExit::FallThrough(pc)) if pc == PC + 4 * count as u64 => {
            (started, count, "ok".into())
        }
        Ok(InterpExit::Branch(address)) => (started, at, format!("j@{address}")),
        Ok(_) => panic!("the block ended in a way the model does not have"),
        Err(error) => (started - 1, at, refusal(&error)),
    };
    Outcome {
        steps,
        ended,
        exit,
        windows: observed(program, &emu.state),
    }
}

fn observe(emu: &mut Emulator, line: &str) -> String {
    let (id, text) = line.split_once(' ').expect("id and program");
    let program = parse(&emu.state, text);
    let seen = by_evaluator(&program);
    for threaded in [true, false] {
        emu.thread_blocks = threaded;
        let ran = by_interpreter(emu, &program);
        assert_eq!(
            ran, seen,
            "threaded: {threaded}, engines disagree on {line}"
        );
    }
    let hex = |window: &Vec<u8>| window.iter().map(|b| format!("{b:02x}")).collect();
    let bytes: Vec<String> = seen.windows.iter().map(hex).collect();
    let bytes = bytes.join(",");
    format!("{id} {} {} {} {bytes}", seen.steps, seen.ended, seen.exit)
}

/// Answers worked out by hand, so the adapter is checked without the runner.
#[test]
fn programs_report_bytes_and_stops() {
    let emu = &mut engine();
    for (line, expected) in [
        // 0x1234 + 0x00ff carries into the high byte. Constants are masked.
        (
            "0 le - r:0:3412000000 add:2:r2:r0:i16711935",
            "0 1 1 ok 3412331300",
        ),
        (
            "1 be - r:0:1234000000 add:2:r2:r0:i16711935",
            "1 1 1 ok 1234133300",
        ),
        // The second input overlaps the destination and is read first.
        (
            "2 le - u:4094:01020300 copy:2:u4095:u4094",
            "2 1 1 ok 01010200",
        ),
        // A store refused at its third byte writes nothing, and what ran
        // before it stays.
        (
            "3 le 1=rw,2=r m:8190:aabbccdd,r:0:0000 copy:1:r0:i7|store:4:8190:i1|copy:1:r1:i9",
            "3 1 1 w@8192 aabbccdd,0700",
        ),
        (
            "4 le 1=w m:4096:aa,r:0:55 load:1:r0:4096",
            "4 0 0 r@4096 aa,55",
        ),
        (
            "5 le - r:0:55 store:8:18446744073709551608:i1",
            "5 0 0 w@18446744073709551608 55",
        ),
        // 255 rounds down from 255, then the loop's last test falls through.
        // The empty instruction ends too, and the jump goes to address 1.
        (
            "6 le - r:0:ff00 add:1:r0:r0:i255;add:1:r1:r1:i1;cond:1:r0:-2|-|goto:@1",
            "6 766 2 j@1 00ff",
        ),
        // Any byte of the operand decides. The branch skips to the end of its
        // own instruction, and the next one leaves for a zero-extended word.
        (
            "7 be - r:0:010000 cond:2:r0:+2;copy:1:r2:i9|ret:2:r0",
            "7 2 1 j@256 010000",
        ),
        // The first round goes around the store, the second is refused there.
        // Its five completed ops stay and the instruction did not end.
        (
            "8 le 1=rw r:0:00 cond:1:r0:+2;goto:+2;store:1:8192:i3;add:1:r0:r0:i1;cond:1:r0:-4",
            "8 5 0 w@8192 01",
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
    assert_eq!(refusal(&error), format!("w@{}", u64::MAX));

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
