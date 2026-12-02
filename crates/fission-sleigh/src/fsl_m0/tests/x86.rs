//! An x86-64 ALU subset, four ways: the FSL evaluator, the FSL projection
//! to p-code, the existing SLEIGH lift (`x86-64.sla`) of the same
//! instruction bytes, and the instruction executed on this machine. Native
//! execution is the oracle; SLEIGH is a differential reference (ADR 0017).
//!
//! `rbx` cannot be an inline-assembly operand on x86-64, so the operands
//! are the RAX and RCX families.

#![cfg(target_arch = "x86_64")]

use super::*;
use crate::runtime::RuntimeSleighFrontend;
use std::arch::asm;
use std::collections::BTreeMap;

/// Register values and the six status flags (in RFLAGS bit positions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct X86 {
    rax: u64,
    rcx: u64,
    flags: u64,
}

const FLAGS: [(&str, u64); 6] = [
    ("CF", 0),
    ("PF", 2),
    ("AF", 4),
    ("ZF", 6),
    ("SF", 7),
    ("OF", 11),
];
const STATUS: u64 = 1 | 1 << 2 | 1 << 4 | 1 << 6 | 1 << 7 | 1 << 11;

macro_rules! natively {
    ($text:literal, $s:expr) => {{
        let s: X86 = $s;
        let (mut rax, mut rcx) = (s.rax, s.rcx);
        // Bit 1 is always set; IF stays set; TF and the rest stay clear.
        let mut flags = 0x202 | (s.flags & STATUS);
        // SAFETY: the instruction touches only rax, rcx and the status
        // flags, all declared; the push/pop pair is balanced.
        unsafe {
            asm!(
                "push {f}",
                "popfq",
                $text,
                "pushfq",
                "pop {f}",
                f = inout(reg) flags,
                inout("rax") rax,
                inout("rcx") rcx,
            );
        }
        X86 {
            rax,
            rcx,
            flags: flags & STATUS,
        }
    }};
}

macro_rules! table {
    ($( ($op:literal, $w:literal, $same:literal, $text:literal) ),* $(,)?) => {
        fn native(op: &str, width: u32, same: bool, s: X86) -> X86 {
            match (op, width, same) {
                $( ($op, $w, $same) => natively!($text, s), )*
                other => unreachable!("{other:?}"),
            }
        }
    };
}

table! {
    ("ADD", 8, false, "add al, cl"), ("ADD", 16, false, "add ax, cx"), ("ADD", 32, false, "add eax, ecx"), ("ADD", 64, false, "add rax, rcx"),
    ("ADD", 8, true, "add al, al"), ("ADD", 16, true, "add ax, ax"), ("ADD", 32, true, "add eax, eax"), ("ADD", 64, true, "add rax, rax"),
    ("SUB", 8, false, "sub al, cl"), ("SUB", 16, false, "sub ax, cx"), ("SUB", 32, false, "sub eax, ecx"), ("SUB", 64, false, "sub rax, rcx"),
    ("SUB", 8, true, "sub al, al"), ("SUB", 16, true, "sub ax, ax"), ("SUB", 32, true, "sub eax, eax"), ("SUB", 64, true, "sub rax, rax"),
    ("CMP", 8, false, "cmp al, cl"), ("CMP", 16, false, "cmp ax, cx"), ("CMP", 32, false, "cmp eax, ecx"), ("CMP", 64, false, "cmp rax, rcx"),
    ("CMP", 8, true, "cmp al, al"), ("CMP", 16, true, "cmp ax, ax"), ("CMP", 32, true, "cmp eax, eax"), ("CMP", 64, true, "cmp rax, rax"),
    ("AND", 8, false, "and al, cl"), ("AND", 16, false, "and ax, cx"), ("AND", 32, false, "and eax, ecx"), ("AND", 64, false, "and rax, rcx"),
    ("AND", 8, true, "and al, al"), ("AND", 16, true, "and ax, ax"), ("AND", 32, true, "and eax, eax"), ("AND", 64, true, "and rax, rax"),
    ("OR", 8, false, "or al, cl"), ("OR", 16, false, "or ax, cx"), ("OR", 32, false, "or eax, ecx"), ("OR", 64, false, "or rax, rcx"),
    ("OR", 8, true, "or al, al"), ("OR", 16, true, "or ax, ax"), ("OR", 32, true, "or eax, eax"), ("OR", 64, true, "or rax, rax"),
    ("XOR", 8, false, "xor al, cl"), ("XOR", 16, false, "xor ax, cx"), ("XOR", 32, false, "xor eax, ecx"), ("XOR", 64, false, "xor rax, rcx"),
    ("XOR", 8, true, "xor al, al"), ("XOR", 16, true, "xor ax, ax"), ("XOR", 32, true, "xor eax, eax"), ("XOR", 64, true, "xor rax, rax"),
    ("NEG", 8, false, "neg al"), ("NEG", 16, false, "neg ax"), ("NEG", 32, false, "neg eax"), ("NEG", 64, false, "neg rax"),
    ("INC", 8, false, "inc al"), ("INC", 16, false, "inc ax"), ("INC", 32, false, "inc eax"), ("INC", 64, false, "inc rax"),
}

/// The instruction's bytes: `op r/m, reg` with r/m = the RAX family and
/// reg = the RCX family (or RAX again).
fn encode(op: &str, width: u32, same: bool) -> Vec<u8> {
    let mut out = Vec::new();
    match width {
        16 => out.push(0x66),
        64 => out.push(0x48),
        _ => {}
    }
    let wide = u8::from(width != 8);
    match op {
        "NEG" => out.extend([0xf6 + wide, 0xd8]),
        "INC" => out.extend([0xfe + wide, 0xc0]),
        _ => {
            let base = match op {
                "ADD" => 0x00,
                "OR" => 0x08,
                "AND" => 0x20,
                "SUB" => 0x28,
                "XOR" => 0x30,
                "CMP" => 0x38,
                other => unreachable!("{other}"),
            };
            let reg = if same { 0 } else { 1 };
            out.extend([base + wide, 0xc0 | (reg << 3)]);
        }
    }
    out
}

const OPS: [&str; 8] = ["ADD", "SUB", "CMP", "AND", "OR", "XOR", "NEG", "INC"];
const WIDTHS: [u32; 4] = [8, 16, 32, 64];

fn family(width: u32, rax: bool) -> &'static str {
    match (width, rax) {
        (8, true) => "AL",
        (16, true) => "AX",
        (32, true) => "EAX",
        (64, true) => "RAX",
        (8, false) => "CL",
        (16, false) => "CX",
        (32, false) => "ECX",
        _ => "RCX",
    }
}

fn bindings(isa: &Isa, op: &str, width: u32, same: bool) -> Vec<Binding> {
    let storage = |name: &str| Binding::Storage(isa.storage(name).expect("declared"));
    let dst = storage(family(width, true));
    match op {
        "NEG" | "INC" => vec![dst],
        _ => vec![dst, storage(family(width, same))],
    }
}

fn register_index(isa: &Isa, name: &str) -> usize {
    match isa.storage(name) {
        Some(Storage::Register(i)) => i,
        _ => panic!("{name} is a register"),
    }
}

fn to_machine(isa: &Isa, s: X86) -> Machine {
    let mut m = Machine::new(isa);
    m.registers[register_index(isa, "RAX")] = s.rax;
    m.registers[register_index(isa, "RCX")] = s.rcx;
    for (name, bit) in FLAGS {
        m.registers[register_index(isa, name)] = (s.flags >> bit) & 1;
    }
    m
}

fn from_registers(isa: &Isa, registers: &[u64]) -> X86 {
    let mut flags = 0;
    for (name, bit) in FLAGS {
        flags |= (registers[register_index(isa, name)] & 1) << bit;
    }
    X86 {
        rax: registers[register_index(isa, "RAX")],
        rcx: registers[register_index(isa, "RCX")],
        flags,
    }
}

thread_local! {
    static SLEIGH: RuntimeSleighFrontend =
        RuntimeSleighFrontend::new_for_language("x86:LE:64:default").expect("x86-64 runtime");
}

fn sleigh_ops(bytes: &[u8]) -> Vec<PcodeOp> {
    SLEIGH.with(|frontend| {
        let (ops, length) = frontend
            .decode_and_lift_with_len(bytes, 0x1000)
            .unwrap_or_else(|e| panic!("lift {bytes:02x?}: {e}"));
        assert_eq!(length as usize, bytes.len());
        ops
    })
}

/// Storage that differs between `got` and `expected`, ignoring what the
/// spec leaves undefined.
fn differences(got: X86, expected: X86, ignore: &[&str]) -> Vec<&'static str> {
    let mut out = Vec::new();
    if got.rax != expected.rax {
        out.push("RAX");
    }
    if got.rcx != expected.rcx {
        out.push("RCX");
    }
    for (name, bit) in FLAGS {
        if !ignore.contains(&name) && (got.flags >> bit) & 1 != (expected.flags >> bit) & 1 {
            out.push(name);
        }
    }
    out
}

fn inputs(width: u32, rng: &mut Rng) -> Vec<(u64, u64)> {
    if width == 8 {
        // Every pair, with arbitrary upper bits to show what is preserved.
        return (0..=0xffffu64)
            .map(|v| {
                let high = rng.next() & !0xff;
                (high | (v & 0xff), (rng.next() & !0xff) | (v >> 8))
            })
            .collect();
    }
    let m = eval::mask(width);
    let edges = [0, 1, 0xf, 0x10, m >> 1, (m >> 1) + 1, m - 1, m];
    let mut out = Vec::new();
    for &a in &edges {
        for &b in &edges {
            out.push(((rng.next() & !m) | a, (rng.next() & !m) | b));
        }
    }
    for _ in 0..4000 {
        out.push((rng.next(), rng.next()));
    }
    out
}

type Disagreements = BTreeMap<(&'static str, &'static str, u32, &'static str), u64>;

/// Run every form of the subset under `isa` four ways; `full` uses the
/// whole input set, otherwise a sample. Returns the runs and, per
/// (implementation, op, width, storage), how many runs differ from native.
fn compare(isa: &Isa, full: bool, sleigh: bool) -> (u64, Disagreements) {
    let mut rng = Rng(0x1235);
    let mut disagreements = Disagreements::new();
    let mut runs = 0u64;
    for op in OPS {
        let op_index = isa.op(op).expect("declared");
        for width in WIDTHS {
            let forms: &[bool] = if matches!(op, "NEG" | "INC") {
                &[false]
            } else {
                &[false, true]
            };
            for &same in forms {
                let bytes = encode(op, width, same);
                let lifted = sleigh.then(|| sleigh_ops(&bytes));
                let binding = bindings(isa, op, width, same);
                let projection = lower::lower(
                    isa,
                    op_index,
                    Some(width),
                    &binding,
                    0x1000,
                    LowerConfig::default(),
                )
                .unwrap_or_else(|r| panic!("{op}<{width}> refused: {r:?}"));
                let mut all = inputs(width, &mut rng);
                if !full {
                    all.truncate(600);
                }
                for (rax, rcx) in all {
                    for flags in [0, STATUS] {
                        let start = X86 { rax, rcx, flags };
                        let expected = native(op, width, same, start);
                        let machine = to_machine(isa, start);

                        let (evaluated, outcome) =
                            run_eval(isa, op_index, Some(width), &binding, &machine);
                        assert_eq!(outcome, Outcome::Completed);
                        let ignore: Vec<&str> = evaluated
                            .undefined
                            .iter()
                            .map(|s| match s {
                                Storage::Register(i) => isa.registers[*i].name.as_str(),
                                Storage::Alias(i) => isa.aliases[*i].name.as_str(),
                            })
                            .collect();
                        let mut record = |who: &'static str, got: X86| {
                            for storage in differences(got, expected, &ignore) {
                                *disagreements.entry((who, op, width, storage)).or_default() += 1;
                            }
                        };
                        record("fsl-eval", from_registers(isa, &evaluated.registers));

                        let mut state = to_bytes(isa, &machine);
                        assert_eq!(run(&projection.ops, &mut state), Ok(Ended::Completed));
                        record("fsl-pcode", from_registers(isa, &from_bytes(isa, &state)));

                        if let Some(lifted) = &lifted {
                            let mut state = to_bytes(isa, &machine);
                            assert_eq!(
                                run(lifted, &mut state),
                                Ok(Ended::Completed),
                                "{op}<{width}>"
                            );
                            record("sleigh", from_registers(isa, &from_bytes(isa, &state)));
                        }
                        runs += 1;
                    }
                }
            }
        }
    }
    (runs, disagreements)
}

#[test]
fn the_subset_four_ways() {
    let isa = isa(X86_ALU);
    let (runs, disagreements) = compare(&isa, true, true);
    eprintln!("x86 subset: {runs} runs over 8 instructions x 4 widths (+ same-register forms), native execution as the oracle");
    if disagreements.is_empty() {
        eprintln!("  every implementation agrees with native execution on every compared storage");
    }
    for ((who, op, width, storage), count) in &disagreements {
        eprintln!("  {who:<9} {op}<{width}> {storage}: {count} runs differ from native");
    }
    assert!(disagreements.is_empty(), "{disagreements:?}");
}

/// Wrong specs the comparison must notice. Each edit is a mistake a spec
/// author could plausibly make; each must show as a disagreement with the
/// processor in both the evaluator and the projection.
#[test]
fn a_wrong_spec_is_caught_by_the_processor() {
    let controls: [(&str, &str, &str); 10] = [
        ("32-bit writes do not zero-extend", "alias EAX = RAX[31:0] zero_extend;", "alias EAX = RAX[31:0];"),
        ("8-bit writes zero-extend", "alias AL = RAX[7:0];", "alias AL = RAX[7:0] zero_extend;"),
        ("carry from the signed test", "  CF := carry(a, b);\n  OF := scarry(a, b);", "  CF := scarry(a, b);\n  OF := scarry(a, b);"),
        ("borrow as signed comparison", "  CF := a <u b;\n  OF := sborrow(a, b);\n  AF := ((a ^ b ^ r) & 0x10) != 0;\n  dst := r;", "  CF := a <s b;\n  OF := sborrow(a, b);\n  AF := ((a ^ b ^ r) & 0x10) != 0;\n  dst := r;"),
        ("parity of the wrong sense", "op ADD<W: 8|16|32|64>(dst: inout bits<W>, src: in bits<W>) {\n  let a = dst;\n  let b = src;\n  let r = a + b;\n  CF := carry(a, b);\n  OF := scarry(a, b);\n  AF := ((a ^ b ^ r) & 0x10) != 0;\n  dst := r;\n  ZF := r == 0;\n  SF := r[W-1:W-1];\n  PF := ~(", "op ADD<W: 8|16|32|64>(dst: inout bits<W>, src: in bits<W>) {\n  let a = dst;\n  let b = src;\n  let r = a + b;\n  CF := carry(a, b);\n  OF := scarry(a, b);\n  AF := ((a ^ b ^ r) & 0x10) != 0;\n  dst := r;\n  ZF := r == 0;\n  SF := r[W-1:W-1];\n  PF := ("),
        ("INC writes the carry", "  let r = a + 1;\n  OF := scarry(a, 1);", "  let r = a + 1;\n  CF := carry(a, 1);\n  OF := scarry(a, 1);"),
        ("AND's auxiliary carry treated as defined", "op AND<W: 8|16|32|64>(dst: inout bits<W>, src: in bits<W>) {\n  let r = dst & src;\n  dst := r;\n  CF := 0;\n  OF := 0;\n  AF := undefined;", "op AND<W: 8|16|32|64>(dst: inout bits<W>, src: in bits<W>) {\n  let r = dst & src;\n  dst := r;\n  CF := 0;\n  OF := 0;\n  AF := 1;"),
        ("flags read the operands after the write", "  let a = dst;\n  let b = src;\n  let r = a - b;", "  let a = src;\n  let b = src;\n  let r = dst - b;"),
        ("NEG overflow on the wrong value", "  OF := sborrow(0, a);", "  OF := scarry(0, a);"),
        ("sign from the wrong bit", "op OR<W: 8|16|32|64>(dst: inout bits<W>, src: in bits<W>) {\n  let r = dst | src;\n  dst := r;\n  CF := 0;\n  OF := 0;\n  AF := undefined;\n  ZF := r == 0;\n  SF := r[W-1:W-1];", "op OR<W: 8|16|32|64>(dst: inout bits<W>, src: in bits<W>) {\n  let r = dst | src;\n  dst := r;\n  CF := 0;\n  OF := 0;\n  AF := undefined;\n  ZF := r == 0;\n  SF := r[W-2:W-2];"),
    ];
    for (name, from, to) in controls {
        assert_eq!(
            X86_ALU.matches(from).count(),
            1,
            "{name}: edit anchor must be unique"
        );
        let wrong = X86_ALU.replace(from, to);
        let isa = super::isa(&wrong);
        let (_, disagreements) = compare(&isa, false, false);
        for who in ["fsl-eval", "fsl-pcode"] {
            assert!(
                disagreements.keys().any(|k| k.0 == who),
                "{name}: {who} did not disagree with the processor"
            );
        }
        let total: u64 = disagreements.values().sum();
        eprintln!("negative control `{name}`: {total} disagreements with the processor");
    }
}

/// What the projection costs next to the existing lift of the same bytes.
#[test]
fn projected_and_lifted_operation_counts() {
    let isa = isa(X86_ALU);
    let mut rows = Vec::new();
    let (mut ours_total, mut theirs_total) = (0usize, 0usize);
    for op in OPS {
        let op_index = isa.op(op).expect("declared");
        for width in WIDTHS {
            let binding = bindings(&isa, op, width, false);
            let ours = lower::lower(
                &isa,
                op_index,
                Some(width),
                &binding,
                0x1000,
                LowerConfig::default(),
            )
            .expect("projects")
            .ops
            .len();
            let theirs = sleigh_ops(&encode(op, width, false)).len();
            ours_total += ours;
            theirs_total += theirs;
            rows.push(format!("{op}<{width}> {ours}/{theirs}"));
        }
    }
    eprintln!("p-code operations, projection/SLEIGH: {}", rows.join(", "));
    eprintln!("total: projection {ours_total}, SLEIGH {theirs_total}");
}
