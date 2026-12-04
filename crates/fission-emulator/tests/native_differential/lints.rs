//! Invariant lints over the lifted p-code of every SLEIGH constructor.
//!
//! Most spec bugs the native differential found fall into a few classes
//! that hold for every constructor, not one instruction: a 32-bit register
//! write in 64-bit mode that keeps the old upper half (#1059, #1060, #1057,
//! #1067, the RDTSC fix), a flag the manual says an instruction writes that
//! the lift leaves alone (AF #1048, OF #1051), and a float-to-integer
//! conversion without its NaN / out-of-range case (#1050, #1056). Each
//! check here runs on one encoding per constructor (`directed.rs`), lifted
//! but not executed, so it needs no CPU of that ISA and covers constructors
//! the differential cannot compare (branches, system instructions, VEX).
//!
//! The check is on p-code bound from an encoding rather than on the raw
//! `ConstructTpl`: an x86 destination is an operand handle (`Reg32`,
//! `Rmr32`) whose register is known only after binding, and the zero
//! extension lives in a separate `check_*_dest` subtable. Binding one
//! encoding per constructor checks what the lift emits, with no naming
//! convention to rely on.
//!
//! `template_lints.txt` lists the known violators, each with an issue. The
//! test fails on a violation not listed there and on a listed one that no
//! longer occurs. The architecture manual is the oracle for each rule (ADR
//! 0017), cited at the rule.

use std::collections::{BTreeMap, BTreeSet};

use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::{ConstructorKey, ConstructorTracer};

use crate::Target;
use crate::fission::{FissionMachine, Lifted};

/// One violation: which rule, which instruction, and what is wrong.
#[derive(Clone, Debug)]
pub struct Violation {
    pub lint: &'static str,
    pub mnemonic: String,
    pub detail: String,
    pub text: String,
    pub bytes: Vec<u8>,
    pub source: String,
}

type RegLoc = (u64, u64, u32);

fn reg(machine: &FissionMachine, name: &str) -> RegLoc {
    *machine
        .emu
        .register_map
        .get(name)
        .or_else(|| {
            machine
                .emu
                .register_map
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
        .unwrap_or_else(|| panic!("register {name} missing from the register map"))
}

fn writes(op: &PcodeOp, (space, offset, size): RegLoc) -> bool {
    op.output
        .as_ref()
        .is_some_and(|o| o.space_id == space && o.offset == offset && o.size == size)
}

// ── Rule 1: a 32-bit GPR write zero-extends ────────────────────────────────
//
// x86-64: "32-bit operands generate a 32-bit result, zero-extended to a
// 64-bit result in the destination general-purpose register" (SDM Vol. 1,
// 3.4.1.1). AArch64: the `X[n, 32]` setter stores `ZeroExtend(value, 64)`
// (Arm ARM, J1 `X[]`). So the last 4-byte write to the low half of a 64-bit
// GPR must leave the upper half zero: a later write of the whole register,
// a later zero store to the upper half (how the AArch64 spec does it), or
// an earlier whole-register write whose upper half is known zero (a
// zero-extension or a small constant) with nothing writing the upper half
// in between (how the x86 CMOVcc spec clears it even when the move is not
// taken).
fn zero_extend(machine: &FissionMachine, target: &Target, ops: &[PcodeOp]) -> Vec<String> {
    let mut out = Vec::new();
    for name in target.isa.gpr {
        let (space, offset, size) = reg(machine, name);
        if size != 8 {
            continue;
        }
        let low = (space, offset, 4);
        let whole = (space, offset, 8);
        let high = (space, offset + 4, 4);
        let Some(last) = ops.iter().rposition(|op| writes(op, low)) else {
            continue;
        };
        let zero_high = |op: &PcodeOp| {
            writes(op, high)
                && op.opcode == PcodeOpcode::Copy
                && op
                    .inputs
                    .first()
                    .is_some_and(|v| v.is_constant && v.offset == 0)
        };
        let cleared_after = ops[last..]
            .iter()
            .any(|op| writes(op, whole) || zero_high(op));
        // The latest earlier write that touches the upper half.
        let earlier = ops[..last]
            .iter()
            .rev()
            .find(|op| writes(op, whole) || writes(op, high));
        let cleared_before = earlier.is_some_and(|op| {
            zero_high(op)
                || (writes(op, whole)
                    && match op.opcode {
                        PcodeOpcode::IntZExt => op.inputs.first().is_some_and(|v| v.size <= 4),
                        PcodeOpcode::Copy => op
                            .inputs
                            .first()
                            .is_some_and(|v| v.is_constant && v.offset >> 32 == 0),
                        _ => false,
                    })
        });
        if !cleared_after && !cleared_before {
            out.push(format!("{name}[31:0] written, {name}[63:32] kept"));
        }
    }
    out
}

// ── Rule 2: flags the manual says an instruction writes ────────────────────
//
// x86: Intel SDM Vol. 1, Appendix A, Table A-2 (EFLAGS cross-reference) and
// each instruction's "Flags Affected": every flag marked modified, set or
// cleared. Undefined flags are not required. A write on some paths only (a
// shift by a masked count of 0 leaves the flags) still counts.
const X86_FLAGS: &[(&[&str], &[&str])] = &[
    (
        &[
            "ADD", "ADC", "SUB", "SBB", "CMP", "NEG", "XADD", "CMPXCHG", "CMPSB", "CMPSW", "CMPSQ",
            "SCASB", "SCASW", "SCASD", "SCASQ", "POPCNT",
        ],
        &["CF", "PF", "AF", "ZF", "SF", "OF"],
    ),
    (&["INC", "DEC"], &["PF", "AF", "ZF", "SF", "OF"]),
    (
        &["AND", "OR", "XOR", "TEST"],
        &["CF", "PF", "ZF", "SF", "OF"],
    ),
    (
        &["SHL", "SAL", "SHR", "SAR", "SHLD", "SHRD"],
        &["CF", "PF", "ZF", "SF", "OF"],
    ),
    (&["ROL", "ROR", "RCL", "RCR", "MUL", "IMUL"], &["CF", "OF"]),
    (
        &["BT", "BTS", "BTR", "BTC", "CLC", "STC", "CMC", "ADCX"],
        &["CF"],
    ),
    (&["ADOX"], &["OF"]),
    (&["BSF", "BSR", "CMPXCHG8B", "CMPXCHG16B"], &["ZF"]),
    (&["LZCNT", "TZCNT"], &["CF", "ZF"]),
    (&["BEXTR"], &["CF", "ZF", "OF"]),
    (
        &["ANDN", "BLSI", "BLSMSK", "BLSR", "BZHI"],
        &["CF", "ZF", "SF", "OF"],
    ),
    (
        &[
            "COMISS", "COMISD", "UCOMISS", "UCOMISD", "VCOMISS", "VCOMISD", "VUCOMISS", "VUCOMISD",
            "PTEST", "VPTEST", "VTESTPS", "VTESTPD",
        ],
        &["CF", "PF", "AF", "ZF", "SF", "OF"],
    ),
    (&["SAHF"], &["CF", "PF", "AF", "ZF", "SF"]),
];
const X86_STATUS: &[&str] = &["CF", "PF", "AF", "ZF", "SF", "OF"];

// AArch64: an instruction that sets the condition flags sets all four
// (Arm ARM: `PSTATE.<N,Z,C,V> = nzcv`), except those whose pseudocode
// writes fewer: SETF8/SETF16 leave C (C6.2 SETF), CFINV writes only C, and
// RMIF writes the flags its mask selects.
const AARCH64_SUBSETS: &[(&str, &[&str])] = &[
    ("SETF8", &["NG", "ZR", "OV"]),
    ("SETF16", &["NG", "ZR", "OV"]),
    ("CFINV", &["CY"]),
    ("RMIF", &[]),
];
const AARCH64_STATUS: &[&str] = &["NG", "ZR", "CY", "OV"];

fn flags(
    machine: &FissionMachine,
    target: &Target,
    mnemonic: &str,
    ops: &[PcodeOp],
) -> Vec<String> {
    let written = |name: &str| {
        let loc = reg(machine, name);
        ops.iter().any(|op| {
            op.output
                .as_ref()
                .is_some_and(|o| o.space_id == loc.0 && o.offset == loc.1)
        })
    };
    let required: Vec<&str> = match target.isa.name {
        "x86_64" => match X86_FLAGS.iter().find(|(ms, _)| ms.contains(&mnemonic)) {
            Some((_, fl)) => fl.to_vec(),
            None => return Vec::new(),
        },
        _ => {
            if let Some((_, subset)) = AARCH64_SUBSETS.iter().find(|(m, _)| *m == mnemonic) {
                subset.to_vec()
            } else if AARCH64_STATUS.iter().any(|f| written(f)) {
                AARCH64_STATUS.to_vec()
            } else {
                return Vec::new();
            }
        }
    };
    let missing: Vec<&str> = required.into_iter().filter(|f| !written(f)).collect();
    if missing.is_empty() {
        Vec::new()
    } else {
        vec![format!("does not write {}", missing.join(","))]
    }
}

/// x86 instructions outside `X86_FLAGS` whose lift writes a status flag:
/// the table's own coverage gap, reported but not gated.
fn unclassified_flag_writer(machine: &FissionMachine, mnemonic: &str, ops: &[PcodeOp]) -> bool {
    !X86_FLAGS.iter().any(|(ms, _)| ms.contains(&mnemonic))
        && X86_STATUS.iter().any(|f| {
            let loc = reg(machine, f);
            ops.iter().any(|op| {
                op.output
                    .as_ref()
                    .is_some_and(|o| o.space_id == loc.0 && o.offset == loc.1)
            })
        })
}

// ── Rule 3: float-to-integer conversions handle NaN and out-of-range ───────
//
// x86: CVT*2SI/CVTT*2SI/FIST* return the integer indefinite for a NaN, an
// infinity or an out-of-range value (SDM Vol. 1, 4.8.3.7 and 8.2.1;
// Vol. 2A CVTTSD2SI). AArch64: FPToFixed saturates and returns 0 for a NaN
// (Arm ARM, shared/functions/float/fptofixed). P-code `TRUNC` is undefined
// there, so each `TRUNC` operand must also reach an ordered float compare
// or a NaN test (false for a NaN, so it can select the special result).
fn float_to_int(ops: &[PcodeOp]) -> Vec<String> {
    let key = |v: &Varnode| (v.space_id, v.offset, v.size);
    let mut out = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        if op.opcode != PcodeOpcode::FloatTrunc {
            continue;
        }
        // The operand and the float values it was computed from.
        let mut sources: BTreeSet<(u64, u64, u32)> = op
            .inputs
            .iter()
            .filter(|v| !v.is_constant)
            .map(key)
            .collect();
        for prev in ops[..i].iter().rev() {
            let Some(o) = &prev.output else { continue };
            if !sources.contains(&key(o)) {
                continue;
            }
            if matches!(
                prev.opcode,
                PcodeOpcode::Copy
                    | PcodeOpcode::FloatFloor
                    | PcodeOpcode::FloatCeil
                    | PcodeOpcode::FloatRound
                    | PcodeOpcode::FloatFloat2Float
                    | PcodeOpcode::FloatAdd
                    | PcodeOpcode::FloatSub
                    | PcodeOpcode::FloatMult
                    | PcodeOpcode::FloatDiv
                    | PcodeOpcode::FloatNeg
                    | PcodeOpcode::FloatAbs
                    | PcodeOpcode::SubPiece
            ) {
                sources.extend(prev.inputs.iter().filter(|v| !v.is_constant).map(key));
            }
        }
        let guarded = ops.iter().any(|g| {
            matches!(
                g.opcode,
                PcodeOpcode::FloatLess
                    | PcodeOpcode::FloatLessEqual
                    | PcodeOpcode::FloatNan
                    | PcodeOpcode::FloatEqual
                    | PcodeOpcode::FloatNotEqual
            ) && g.inputs.iter().any(|v| sources.contains(&key(v)))
        });
        if !guarded {
            out.push(format!(
                "TRUNC of {} bytes with no NaN/range test",
                op.inputs.first().map_or(0, |v| v.size)
            ));
        }
    }
    out.dedup();
    out
}

/// Every lint over every directed encoding of `target`, plus the x86 flag
/// writers outside the flag table.
pub fn run(target: &Target, machine: &FissionMachine) -> (Vec<Violation>, BTreeSet<String>, usize) {
    let d = crate::directed::directed(target, machine);
    let compiled = machine.emu.sleigh.compiled_frontend().expect("compiled");
    let mut out = Vec::new();
    let mut unclassified = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let mut checked = 0usize;
    let tracer = ConstructorTracer::new(&machine.emu.sleigh).expect("tracer");
    for bytes in d.found.values() {
        if !seen.insert(bytes.clone()) {
            continue;
        }
        let Some(lifted) = machine.lift(bytes, crate::coverage::LIFT_ONLY_PC) else {
            continue;
        };
        checked += 1;
        let root: Option<ConstructorKey> = tracer
            .trace(bytes, crate::coverage::LIFT_ONLY_PC)
            .ok()
            .and_then(|(t, _)| t.into_iter().next().map(|(k, _)| k));
        let source = root
            .as_ref()
            .and_then(|k| k.resolve(compiled))
            .and_then(|c| c.sla_identity.as_ref())
            .map(|i| {
                format!(
                    "{}:{}",
                    i.source_file.rsplit('/').next().unwrap_or(""),
                    i.source_line
                )
            })
            .unwrap_or_default();
        let mn = base_mnemonic(&lifted);
        if is_invalid_encoding(&mn) {
            continue;
        }
        let mut add = |lint: &'static str, details: Vec<String>| {
            for detail in details {
                out.push(Violation {
                    lint,
                    mnemonic: mn.clone(),
                    detail,
                    text: lifted.text.clone(),
                    bytes: bytes.clone(),
                    source: source.clone(),
                });
            }
        };
        add("zero-extend", zero_extend(machine, target, &lifted.ops));
        add("flags", flags(machine, target, &mn, &lifted.ops));
        add("float-to-int", float_to_int(&lifted.ops));
        if target.isa.name == "x86_64" && unclassified_flag_writer(machine, &mn, &lifted.ops) {
            unclassified.insert(mn.clone());
        }
    }
    (out, unclassified, checked)
}

/// The mnemonic without a LOCK/REP prefix, whether the spec prints it as a
/// leading word or as a `.LOCK` / `.REP*` suffix.
fn base_mnemonic(lifted: &Lifted) -> String {
    let mut m = lifted.mnemonic.trim();
    for p in ["LOCK ", "REP ", "REPE ", "REPNE ", "REPZ ", "REPNZ "] {
        if let Some(rest) = m.strip_prefix(p) {
            m = rest.trim();
        }
    }
    for s in [".LOCK", ".REPNE", ".REPNZ", ".REPE", ".REPZ", ".REP"] {
        if let Some(rest) = m.strip_suffix(s) {
            m = rest;
        }
    }
    m.to_string()
}

/// The spec's marker for an encoding the CPU rejects (#UD): its lift is a
/// placeholder, so no rule about results applies.
fn is_invalid_encoding(mnemonic: &str) -> bool {
    mnemonic.starts_with("BAD_")
}

/// A varnode with register names, for triage output.
fn show_varnode(machine: &FissionMachine, v: &Varnode) -> String {
    if v.is_constant {
        return format!("{:#x}:{}", v.offset, v.size);
    }
    let name = machine
        .emu
        .register_map
        .iter()
        .filter(|(_, r)| **r == (v.space_id, v.offset, v.size))
        .map(|(k, _)| k.as_str())
        .min();
    match name {
        Some(n) => n.to_string(),
        None => format!("s{}[{:#x}]:{}", v.space_id, v.offset, v.size),
    }
}

/// The lifted p-code of one encoding, one op per line with register names.
pub fn pcode_listing(machine: &FissionMachine, bytes: &[u8]) -> String {
    let Some(lifted) = machine.lift(bytes, crate::coverage::LIFT_ONLY_PC) else {
        return "does not lift".into();
    };
    let mut out = format!("{} ({})\n", lifted.text, lifted.mnemonic);
    for (i, op) in lifted.ops.iter().enumerate() {
        let ins: Vec<String> = op.inputs.iter().map(|v| show_varnode(machine, v)).collect();
        let lhs = op
            .output
            .as_ref()
            .map(|o| format!("{} = ", show_varnode(machine, o)))
            .unwrap_or_default();
        out.push_str(&format!(
            "  {i:>3}: {lhs}{:?} {}\n",
            op.opcode,
            ins.join(", ")
        ));
    }
    out
}

/// Triage aid: `FISSION_LINT_PCODE=<isa>:<hex>[,<hex>...]` prints the
/// lifted p-code of each encoding, register names resolved.
#[test]
#[ignore = "triage: FISSION_LINT_PCODE=x86_64:0f44c1 cargo nextest run -p fission-emulator --test native_differential --run-ignored only lint_pcode --no-capture"]
fn lint_pcode() {
    let spec = std::env::var("FISSION_LINT_PCODE").expect("set FISSION_LINT_PCODE=<isa>:<hex>,...");
    let (isa, list) = spec.split_once(':').expect("<isa>:<hex>,...");
    let target = [
        &crate::target_x86_64::TARGET,
        &crate::target_aarch64::TARGET,
    ]
    .into_iter()
    .find(|t| t.isa.name == isa)
    .expect("isa is x86_64 or aarch64");
    let machine = crate::coverage::lift_only_machine(target);
    for hex in list.split(',') {
        let bytes = crate::parse_hex(hex.trim()).expect("hex bytes");
        println!("{}", pcode_listing(&machine, &bytes));
    }
}

// ── The allowlist and the gate ─────────────────────────────────────────────

struct Allowed {
    isa: String,
    lint: String,
    mnemonic: String,
    issue: String,
}

fn load_allowlist() -> Vec<Allowed> {
    let text = include_str!("template_lints.txt");
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut w = l.split_whitespace();
            let (isa, lint, mnemonic, issue) = (w.next(), w.next(), w.next(), w.next());
            match (isa, lint, mnemonic, issue) {
                (Some(isa), Some(lint), Some(mnemonic), Some(issue)) if issue.starts_with('#') => {
                    Allowed {
                        isa: isa.into(),
                        lint: lint.into(),
                        mnemonic: mnemonic.into(),
                        issue: issue.into(),
                    }
                }
                _ => panic!("template_lints.txt: malformed line `{l}` (want: isa lint MNEMONIC #issue reason)"),
            }
        })
        .collect()
}

#[test]
fn template_lints() {
    let allow = load_allowlist();
    let mut used = vec![false; allow.len()];
    let mut failures = Vec::new();
    for target in [
        &crate::target_x86_64::TARGET,
        &crate::target_aarch64::TARGET,
    ] {
        let isa = target.isa.name;
        let machine = crate::coverage::lift_only_machine(target);
        let (violations, unclassified, checked) = run(target, &machine);
        let d = crate::directed::directed(target, &machine);
        println!(
            "== template lints: {isa}: {checked} encodings checked ({} constructors reached, {:.1}s search, {} decodes)",
            d.found.len(),
            d.seconds,
            d.decodes
        );
        let mut by: BTreeMap<(&str, &str), Vec<&Violation>> = BTreeMap::new();
        for v in &violations {
            by.entry((v.lint, v.mnemonic.as_str())).or_default().push(v);
        }
        for ((lint, mn), vs) in &by {
            let hit: Vec<usize> = allow
                .iter()
                .enumerate()
                .filter(|(_, a)| {
                    a.isa == isa && a.lint == *lint && crate::mnemonic_matches(&a.mnemonic, mn)
                })
                .map(|(i, _)| i)
                .collect();
            for &i in &hit {
                used[i] = true;
            }
            let status = if hit.is_empty() {
                "NEW".to_string()
            } else {
                hit.iter()
                    .map(|&i| allow[i].issue.clone())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let details: BTreeSet<&str> = vs.iter().map(|v| v.detail.as_str()).collect();
            println!(
                "   [{status}] {lint} {mn}: {} encoding(s), {details:?}",
                vs.len()
            );
            for v in vs.iter().take(2) {
                println!("      {} | {} | {}", crate::hex(&v.bytes), v.text, v.source);
            }
            if hit.is_empty() {
                failures.push(format!("{isa} {lint} {mn}: {details:?}"));
            }
        }
        if !unclassified.is_empty() {
            println!(
                "   x86 flag writers outside the flag table (not checked): {:?}",
                unclassified
            );
        }
    }
    for (i, a) in allow.iter().enumerate() {
        if !used[i] {
            failures.push(format!(
                "stale allowlist entry: {} {} {} {}",
                a.isa, a.lint, a.mnemonic, a.issue
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "template lints: {} failure(s):\n  {}",
        failures.len(),
        failures.join("\n  ")
    );
}
