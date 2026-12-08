//! The request path's p-code optimizer on lifted x86-64 code.
//!
//! Whatever the optimizer rewrites, every register and memory byte must hold
//! what the un-optimized lift computes at each point the function hands
//! control to code outside it: `RETURN` (the caller reads the return value),
//! `CALL` (the callee reads register arguments) and a tail `BRANCH`. Only the
//! unique space is private to the function. A small reference interpreter
//! runs both versions and compares that state; the native-replay table below
//! checks the interpreter itself against the hardware.

use super::render::{
    build_nir_type_context_from_facts, make_nir_request, nir_options_with_recovery,
    optimizer_for_request, parse_nir_worker_pcode, production_intrinsic_capabilities,
    render_nir_request,
};
use crate::NirWorkerRequest;
use crate::PcodeFunction;
use fission_loader::loader::LoadedBinary;
use fission_pcode::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_static::analysis::decomp::facts::FactStore;
use std::collections::{BTreeMap, BTreeSet};

const LANGUAGE: &str = "x86:LE:64:default";
const ENTRY: u64 = 0x1000;

// Rust-Sleigh numbering for x86-64.
const RAM: u64 = 3;
const UNIQUE: u64 = 2;
const REGISTER: u64 = 4;
const RAX: u64 = 0x00;
const RSP: u64 = 0x20;
const RSI: u64 = 0x30;
const RDI: u64 = 0x38;

/// `mov eax, 5; ret`
const RET5: &[u8] = &[0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3];
/// gcc -O2 for `unsigned f(unsigned x, unsigned char b) { return b & x; }`:
/// `movzx eax, sil; and eax, edi; ret`
const AND_BYTE: &[u8] = &[0x40, 0x0f, 0xb6, 0xc6, 0x21, 0xf8, 0xc3];
/// `lea rax, [rdi+1]; test rax, 0xff; sete cl; mov [rsi], cl; ret` -- the
/// caller reads all of `rax`, the function only its low byte.
const LEA_LOW_BYTE_TEST: &[u8] = &[
    0x48, 0x8d, 0x47, 0x01, 0x48, 0xa9, 0xff, 0x00, 0x00, 0x00, 0x0f, 0x94, 0xc1, 0x88, 0x0e, 0xc3,
];
/// `mov rax, rdi; or rax, 0x10000; test rax, 0xff00; sete cl; mov [rsi], cl; ret`
const OR_MIDDLE_BYTE_TEST: &[u8] = &[
    0x48, 0x89, 0xf8, 0x48, 0x0d, 0x00, 0x00, 0x01, 0x00, 0x48, 0xa9, 0x00, 0xff, 0x00, 0x00, 0x0f,
    0x94, 0xc1, 0x88, 0x0e, 0xc3,
];
/// `mov edi, 5; call 0x2000; ret`
const CALL_WITH_ARGUMENT: &[u8] = &[
    0xbf, 0x05, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x0f, 0x00, 0x00, 0xc3,
];
/// gcc -O2 for `int f(void) { return sink(5); }`: `mov edi, 5; jmp 0x2000`
const TAIL_CALL_WITH_ARGUMENT: &[u8] =
    &[0xbf, 0x05, 0x00, 0x00, 0x00, 0xe9, 0xf6, 0x0f, 0x00, 0x00];
/// The same two shapes under the Microsoft x64 convention, whose first
/// argument is `rcx`: `mov ecx, 5; call 0x2000; ret` and `mov ecx, 5; jmp 0x2000`.
/// The worker's return/callee-saved live-outs for a PE name `rdi` and `rsi`
/// (callee-saved there) but no argument register.
const WIN64_CALL_WITH_ARGUMENT: &[u8] = &[
    0xb9, 0x05, 0x00, 0x00, 0x00, 0xe8, 0xf6, 0x0f, 0x00, 0x00, 0xc3,
];
const WIN64_TAIL_CALL_WITH_ARGUMENT: &[u8] =
    &[0xb9, 0x05, 0x00, 0x00, 0x00, 0xe9, 0xf6, 0x0f, 0x00, 0x00];
/// `lea r8, [r9+1]; test r8, 0xff; sete [rsi]; call 0x2000; ret` -- the
/// callee reads all of its third argument `r8`, the function only its low byte.
const WIN64_LEA_ARGUMENT_LOW_BYTE_TEST: &[u8] = &[
    0x4d, 0x8d, 0x41, 0x01, 0x49, 0xf7, 0xc0, 0xff, 0x00, 0x00, 0x00, 0x0f, 0x94, 0x06, 0xe8, 0xf6,
    0x0f, 0x00, 0x00, 0xc3,
];

const CASES: &[(&str, &[u8])] = &[
    ("ret5", RET5),
    ("and_byte", AND_BYTE),
    ("lea_low_byte_test", LEA_LOW_BYTE_TEST),
    ("or_middle_byte_test", OR_MIDDLE_BYTE_TEST),
    ("call_with_argument", CALL_WITH_ARGUMENT),
    ("tail_call_with_argument", TAIL_CALL_WITH_ARGUMENT),
    ("win64_call_with_argument", WIN64_CALL_WITH_ARGUMENT),
    (
        "win64_tail_call_with_argument",
        WIN64_TAIL_CALL_WITH_ARGUMENT,
    ),
    (
        "win64_lea_argument_low_byte_test",
        WIN64_LEA_ARGUMENT_LOW_BYTE_TEST,
    ),
];

const INPUTS: &[u64] = &[0, 1, 0xff, 0x1234, 0x7fff_ffff_ffff_ffff, u64::MAX];

fn lift(bytes: &[u8]) -> PcodeFunction {
    RuntimeSleighFrontend::new_for_language(LANGUAGE)
        .expect("x86-64 runtime frontend")
        .lift_raw_pcode_function(bytes, ENTRY)
        .expect("lift")
}

fn fixture() -> LoadedBinary {
    LoadedBinary::from_file(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-emulator/testdata/win_x64_exit.exe"),
    )
    .expect("load x86-64 PE fixture")
}

/// A worker request for `pcode` after the trip through the subprocess
/// boundary: the request serialized and parsed again, as the isolated worker
/// receives it.
fn worker_request(pcode_json: &str, name: &str) -> NirWorkerRequest {
    let binary = fixture();
    let mut request = make_nir_request(
        pcode_json,
        ENTRY,
        name,
        nir_options_with_recovery(&binary, false, false),
        build_nir_type_context_from_facts(&binary, &FactStore::default(), ENTRY),
    );
    request.language_id = Some(LANGUAGE.to_string());
    serde_json::from_str(&serde_json::to_string(&request).expect("serialize request"))
        .expect("worker request round trip")
}

/// What the worker optimizes: the p-code it parses from the request, run
/// through the optimizer it builds from the request's options.
fn optimized(pcode: &PcodeFunction) -> PcodeFunction {
    let request = worker_request(
        &serde_json::to_string(pcode).expect("serialize p-code"),
        "f",
    );
    let mut out = parse_nir_worker_pcode(&request.pcode_json).expect("worker parse");
    assert_eq!(&out, pcode, "the worker must receive the lifted p-code");
    optimizer_for_request(
        &out,
        request.language_id.as_deref(),
        &request.options,
        &production_intrinsic_capabilities(),
    )
    .optimize(&mut out);
    out
}

/// Where control left the function.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Exit {
    Return,
    Call(u64),
    Branch(u64),
}

fn width_mask(size: u32) -> u64 {
    assert!(
        (1..=8).contains(&size),
        "reference interpreter is 64-bit only"
    );
    if size == 8 {
        u64::MAX
    } else {
        (1u64 << (8 * size)) - 1
    }
}

/// Bytes nothing has written yet: distinct per location, so a dropped write
/// shows up as a different value instead of an accidental match.
fn initial_byte(space: u64, offset: u64) -> u8 {
    let x =
        (space.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ offset).wrapping_mul(0xff51_afd7_ed55_8ccd);
    (x >> 56) as u8
}

/// Byte-addressed little-endian state for the p-code subset these lifts use.
#[derive(Default)]
struct Machine {
    written: BTreeMap<(u64, u64), u8>,
}

impl Machine {
    fn byte(&self, space: u64, offset: u64) -> u8 {
        self.written
            .get(&(space, offset))
            .copied()
            .unwrap_or_else(|| initial_byte(space, offset))
    }

    fn load(&self, space: u64, offset: u64, size: u32) -> u64 {
        (0..u64::from(size)).fold(0, |acc, i| {
            acc | u64::from(self.byte(space, offset.wrapping_add(i))) << (8 * i)
        }) & width_mask(size)
    }

    fn store(&mut self, space: u64, offset: u64, size: u32, value: u64) {
        for i in 0..u64::from(size) {
            self.written
                .insert((space, offset.wrapping_add(i)), (value >> (8 * i)) as u8);
        }
    }

    fn read(&self, vn: &Varnode) -> u64 {
        if vn.is_constant {
            (vn.constant_val as u64) & width_mask(vn.size)
        } else {
            self.load(vn.space_id, vn.offset, vn.size)
        }
    }

    fn write(&mut self, vn: &Varnode, value: u64) {
        assert!(!vn.is_constant, "write to a constant");
        self.store(vn.space_id, vn.offset, vn.size, value & width_mask(vn.size));
    }

    /// Run one op; `Some` when it hands control out of the function.
    fn step(&mut self, op: &PcodeOp) -> Option<Exit> {
        let input = |i: usize| self.read(&op.inputs[i]);
        let value = match op.opcode {
            PcodeOpcode::Return => return Some(Exit::Return),
            PcodeOpcode::Call => return Some(Exit::Call(op.inputs[0].offset)),
            PcodeOpcode::Branch => {
                assert_eq!(op.inputs[0].space_id, RAM, "intra-function branch: {op:?}");
                return Some(Exit::Branch(op.inputs[0].offset));
            }
            PcodeOpcode::Store => {
                let address = input(1);
                let value = &op.inputs[2];
                self.store(RAM, address, value.size, self.read(value));
                return None;
            }
            PcodeOpcode::Load => {
                let out = op.output.as_ref().expect("load output");
                self.load(RAM, input(1), out.size)
            }
            PcodeOpcode::Copy | PcodeOpcode::IntZExt => input(0),
            PcodeOpcode::IntSExt => {
                let bits = 8 * op.inputs[0].size;
                ((input(0) << (64 - bits)) as i64 >> (64 - bits)) as u64
            }
            PcodeOpcode::IntAdd => input(0).wrapping_add(input(1)),
            PcodeOpcode::IntSub => input(0).wrapping_sub(input(1)),
            PcodeOpcode::IntAnd => input(0) & input(1),
            PcodeOpcode::IntOr => input(0) | input(1),
            PcodeOpcode::IntXor => input(0) ^ input(1),
            PcodeOpcode::IntEqual => u64::from(input(0) == input(1)),
            PcodeOpcode::IntNotEqual => u64::from(input(0) != input(1)),
            PcodeOpcode::IntLess => u64::from(input(0) < input(1)),
            PcodeOpcode::IntSLess => {
                let bits = 8 * op.inputs[0].size;
                let signed = |v: u64| (v << (64 - bits)) as i64;
                u64::from(signed(input(0)) < signed(input(1)))
            }
            PcodeOpcode::PopCount => u64::from(input(0).count_ones()),
            PcodeOpcode::SubPiece => input(0) >> (8 * input(1)),
            other => panic!("reference interpreter does not model {other:?}: {op:?}"),
        };
        self.write(op.output.as_ref().expect("value op output"), value);
        None
    }

    /// State another function can read: everything outside the unique space.
    fn observable(&self) -> BTreeMap<(u64, u64), u8> {
        self.written
            .iter()
            .filter(|((space, _), _)| *space != UNIQUE)
            .map(|(k, v)| (*k, *v))
            .collect()
    }
}

/// Run a straight-line lift from a deterministic state with `rdi = x` until
/// control leaves the function.
fn run(pcode: &PcodeFunction, x: u64) -> (Exit, Machine) {
    let mut machine = Machine::default();
    machine.store(REGISTER, RDI, 8, x);
    machine.store(REGISTER, RSI, 8, 0x7000_0000 | (x.rotate_left(8) & 0xff));
    machine.store(REGISTER, RSP, 8, 0x7fff_0000);
    for op in pcode.blocks.iter().flat_map(|block| &block.ops) {
        if let Some(exit) = machine.step(op) {
            return (exit, machine);
        }
    }
    panic!("function never left: {pcode:?}");
}

/// The first byte the two runs disagree on, outside the unique space.
fn first_difference(a: &Machine, b: &Machine) -> Option<((u64, u64), u8, u8)> {
    let (sa, sb) = (a.observable(), b.observable());
    let keys: BTreeSet<_> = sa.keys().chain(sb.keys()).copied().collect();
    keys.into_iter().find_map(|(space, offset)| {
        let (va, vb) = (a.byte(space, offset), b.byte(space, offset));
        (va != vb).then_some(((space, offset), va, vb))
    })
}

/// The optimized lift leaves every register and memory byte as the raw lift
/// does wherever control leaves the function, with the p-code and optimizer
/// the worker builds from a serialized request. With no live-outs this failed
/// on `ret5` (`rax = 5` deleted: nothing in the function reads `rax`), on
/// both argument cases (`rdi = 5` deleted before `call` and before the tail
/// `jmp`), and on `lea_low_byte_test`, where the `lea` was narrowed to a byte
/// because the function itself reads only `rax & 0xff`. With the request's
/// return and callee-saved live-outs alone it still failed on the three
/// Win64 cases (`rcx = 5` deleted, `r8` narrowed to a byte before `call`) and
/// on the flags each case writes.
#[test]
fn optimizer_preserves_state_observable_outside_the_function() {
    let mut failures = Vec::new();
    for (name, bytes) in CASES {
        let raw = lift(bytes);
        let opt = optimized(&raw);
        for &x in INPUTS {
            let (raw_exit, raw_state) = run(&raw, x);
            let (opt_exit, opt_state) = run(&opt, x);
            if raw_exit != opt_exit {
                failures.push(format!(
                    "{name}(rdi={x:#x}): exit {opt_exit:?}, raw {raw_exit:?}"
                ));
            } else if let Some(((space, offset), want, got)) =
                first_difference(&raw_state, &opt_state)
            {
                failures.push(format!(
                    "{name}(rdi={x:#x}): byte {space}:{offset:#x} is {got:#04x} after the \
                     optimizer, {want:#04x} in the raw lift"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The interpreter agrees with the hardware on the same bytes, run natively
/// (an `mmap`ed copy called as `long f(long rdi, char *rsi)`), so the state
/// compared above is the machine's, not an artefact of the interpreter.
#[test]
fn reference_interpreter_matches_native_replay() {
    // (case, rdi, rax at exit, byte stored through rsi)
    let native: &[(&[u8], u64, u64, Option<u8>)] = &[
        (RET5, 0, 5, None),
        (LEA_LOW_BYTE_TEST, 0x1234, 0x1235, Some(0)),
        (LEA_LOW_BYTE_TEST, 0xff, 0x100, Some(1)),
        (
            LEA_LOW_BYTE_TEST,
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            Some(1),
        ),
        (LEA_LOW_BYTE_TEST, u64::MAX, 0, Some(1)),
        (OR_MIDDLE_BYTE_TEST, 0x1234, 0x11234, Some(0)),
        (OR_MIDDLE_BYTE_TEST, 0xff, 0x100ff, Some(1)),
    ];
    for &(bytes, rdi, rax, stored) in native {
        for pcode in [lift(bytes), optimized(&lift(bytes))] {
            let (exit, state) = run(&pcode, rdi);
            assert_eq!(exit, Exit::Return);
            assert_eq!(state.load(REGISTER, RAX, 8), rax, "rax for rdi={rdi:#x}");
            if let Some(byte) = stored {
                let rsi = state.load(REGISTER, RSI, 8);
                assert_eq!(
                    state.load(RAM, rsi, 1),
                    u64::from(byte),
                    "*rsi for rdi={rdi:#x}"
                );
            }
        }
    }
    // `movzx eax, sil; and eax, edi` is `zext(sil) & edi`, zero-extended into rax.
    for &x in INPUTS {
        let (_, state) = run(&optimized(&lift(AND_BYTE)), x);
        let sil = state.load(REGISTER, RSI, 1);
        assert_eq!(state.load(REGISTER, RAX, 8), sil & (x & 0xffff_ffff));
    }
    // The argument is in `rdi` when control reaches the callee.
    for bytes in [CALL_WITH_ARGUMENT, TAIL_CALL_WITH_ARGUMENT] {
        let (exit, state) = run(&optimized(&lift(bytes)), 0x1234);
        assert!(matches!(exit, Exit::Call(0x2000) | Exit::Branch(0x2000)));
        assert_eq!(state.load(REGISTER, RDI, 8), 5);
    }
}

/// Ghidra-style JSON, the format the NIR worker request carries
/// (`PcodeFunction::from_json`).
fn request_json(pcode: &PcodeFunction) -> String {
    fn name(opcode: PcodeOpcode) -> &'static str {
        match opcode {
            PcodeOpcode::Copy => "COPY",
            PcodeOpcode::Load => "LOAD",
            PcodeOpcode::Store => "STORE",
            PcodeOpcode::Branch => "BRANCH",
            PcodeOpcode::Call => "CALL",
            PcodeOpcode::Return => "RETURN",
            PcodeOpcode::IntAdd => "INT_ADD",
            PcodeOpcode::IntSub => "INT_SUB",
            other => panic!("no request name for {other:?}"),
        }
    }
    let varnode = |vn: &Varnode| {
        let mut v = serde_json::json!({
            "space": vn.space_id,
            "offset": format!("{:#x}", vn.offset),
            "size": vn.size,
        });
        if vn.is_constant {
            v["const_val"] = serde_json::json!(vn.constant_val);
        }
        v
    };
    let blocks: Vec<_> = pcode
        .blocks
        .iter()
        .map(|block| {
            let ops: Vec<_> = block
                .ops
                .iter()
                .map(|op| {
                    serde_json::json!({
                        "seq": op.seq_num,
                        "opcode": name(op.opcode),
                        "addr": format!("{:#x}", op.address),
                        "output": op.output.as_ref().map(varnode),
                        "inputs": op.inputs.iter().map(varnode).collect::<Vec<_>>(),
                        "asm": op.asm_mnemonic,
                    })
                })
                .collect();
            serde_json::json!({
                "index": block.index,
                "start_addr": format!("{:#x}", block.start_address),
                "successors": block.successors,
                "ops": ops,
            })
        })
        .collect();
    serde_json::json!({ "blocks": blocks }).to_string()
}

/// The NIR worker's entry point -- parse, optimize, render -- keeps the
/// returned constant, for the native serde JSON the isolated worker is sent
/// and the Ghidra-style JSON. It rendered `return;` before the fix.
#[test]
fn worker_request_renders_the_returned_constant() {
    let pcode = lift(RET5);
    let legacy = request_json(&pcode);
    assert_eq!(PcodeFunction::from_json(&legacy).expect("parse"), pcode);
    let native = serde_json::to_string(&pcode).expect("serialize p-code");
    for json in [native, legacy] {
        let request = worker_request(&json, "ret5");
        let (code, _, _) = render_nir_request(&request).expect("render");
        assert!(code.contains("return 5;"), "{code}");
    }
}
