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

/// Register lookup by name: the frontend's register map in a run, a small
/// table in the fixtures below.
type Regs<'a> = &'a dyn Fn(&str) -> RegLoc;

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

fn loc(v: &Varnode) -> RegLoc {
    (v.space_id, v.offset, v.size)
}

/// Whether `op` produces a value whose bits 63:32 are zero: a zero
/// extension of at most 32 bits, a constant below 2^32, an AND with one, or
/// a copy of a value already known to be such (`known`).
fn upper_half_zero(op: &PcodeOp, known: &BTreeSet<RegLoc>) -> bool {
    let small = |v: &Varnode| v.is_constant && v.offset >> 32 == 0;
    let known_in = |v: &Varnode| !v.is_constant && known.contains(&loc(v));
    match op.opcode {
        PcodeOpcode::IntZExt => op.inputs.first().is_some_and(|v| v.size <= 4),
        PcodeOpcode::Copy => op.inputs.first().is_some_and(|v| small(v) || known_in(v)),
        PcodeOpcode::IntAnd => op.inputs.iter().any(|v| small(v) || known_in(v)),
        _ => false,
    }
}

// ── Rule 1: a 32-bit GPR write zero-extends ────────────────────────────────
//
// x86-64: "32-bit operands generate a 32-bit result, zero-extended to a
// 64-bit result in the destination general-purpose register" (SDM Vol. 1,
// 3.4.1.1). AArch64: the `X[n, 32]` setter stores `ZeroExtend(value, 64)`
// (Arm ARM, J1 `X[]`). So after the last 4-byte write to the low half of a
// 64-bit GPR the upper half must end up zero. The last write after it that
// touches the upper half decides: a zero store to the upper half (how the
// AArch64 spec does it) clears it; a whole-register write clears it when
// its value is a zero extension (`upper_half_zero`) or does not come from
// the new low half at all (the 32-bit write was an intermediate), and does
// not when it widens the low half any other way (a sign extension). With no
// such write after it, an earlier whole-register write whose upper half is
// known zero, with nothing writing the upper half in between, clears it
// (how the x86 CMOVcc spec clears it even when the move is not taken).
fn zero_extend(regs: Regs, gprs: &[&str], ops: &[PcodeOp]) -> Vec<String> {
    let mut out = Vec::new();
    for name in gprs {
        let (space, offset, size) = regs(name);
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
        // Values with a zero upper half, and values computed from the low
        // half written at `last`.
        let mut known_zero: BTreeSet<RegLoc> = BTreeSet::new();
        let mut from_low: BTreeSet<RegLoc> = BTreeSet::from([low]);
        let mut after: Option<bool> = None;
        let mut before: Option<bool> = None;
        for (i, op) in ops.iter().enumerate() {
            let Some(o) = &op.output else { continue };
            let zero = upper_half_zero(op, &known_zero);
            let reads_low = op
                .inputs
                .iter()
                .any(|v| !v.is_constant && from_low.contains(&loc(v)));
            let touches_high = writes(op, whole) || writes(op, high);
            if i < last && touches_high {
                before = Some(zero_high(op) || (writes(op, whole) && zero));
            }
            if i > last {
                if touches_high {
                    after = Some(zero_high(op) || (writes(op, whole) && (zero || !reads_low)));
                }
                if reads_low {
                    from_low.insert(loc(o));
                }
            }
            if zero {
                known_zero.insert(loc(o));
            } else {
                known_zero.remove(&loc(o));
            }
        }
        if !after.or(before).unwrap_or(false) {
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

// The A64 base and FP instructions (and their aliases) whose pseudocode
// ends in `PSTATE.<N,Z,C,V> = nzcv` (Arm ARM C6/C7): they must write all
// four even when the lift writes none, which the any-flag-written rule
// below cannot see. FJCVTZS sets `'0':Z:'00'` (C7.2 FJCVTZS). The SVE
// flag-setting predicate instructions end in `PSTATE.<N,Z,C,V> =
// PredTest(...)` (Arm ARM, SVE chapter; shared/functions/predicate).
const AARCH64_SETTERS: &[&str] = &[
    "ADDS", "ADCS", "SUBS", "SBCS", "ANDS", "BICS", "NEGS", "NGCS", "CMP", "CMN", "TST", "CCMP",
    "CCMN", "FCMP", "FCMPE", "FCCMP", "FCCMPE", "FJCVTZS", // SVE:
    "EORS", "NANDS", "NORS", "ORNS", "ORRS", "BRKAS", "BRKBS", "BRKNS", "BRKPAS", "BRKPBS",
    "CMPEQ", "CMPNE", "CMPGT", "CMPGE", "CMPHI", "CMPHS", "CMPLT", "CMPLE", "CMPLO", "CMPLS",
    "PTEST", "PTRUES", "RDFFRS", "PFIRST", "PNEXT", "MATCH", "NMATCH",
];

fn flags(regs: Regs, isa: &str, mnemonic: &str, ops: &[PcodeOp]) -> Vec<String> {
    let written = |name: &str| {
        let loc = regs(name);
        ops.iter().any(|op| {
            op.output
                .as_ref()
                .is_some_and(|o| o.space_id == loc.0 && o.offset == loc.1)
        })
    };
    let required: Vec<&str> = match isa {
        "x86_64" => match X86_FLAGS.iter().find(|(ms, _)| ms.contains(&mnemonic)) {
            Some((_, fl)) => fl.to_vec(),
            None => return Vec::new(),
        },
        _ => {
            if let Some((_, subset)) = AARCH64_SUBSETS
                .iter()
                .find(|(m, _)| m.eq_ignore_ascii_case(mnemonic))
            {
                subset.to_vec()
            } else if AARCH64_SETTERS
                .iter()
                .any(|m| m.eq_ignore_ascii_case(mnemonic))
                || AARCH64_STATUS.iter().any(|f| written(f))
            {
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
fn unclassified_flag_writer(regs: Regs, mnemonic: &str, ops: &[PcodeOp]) -> bool {
    !X86_FLAGS.iter().any(|(ms, _)| ms.contains(&mnemonic))
        && X86_STATUS.iter().any(|f| {
            let loc = regs(f);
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
// or a NaN test (false for a NaN, so it can select the special result),
// and that test must decide something: its result (or a value computed
// from it) reaches a branch, or meets the `TRUNC` result (or a value
// computed from it) in one op, which is where the special result is
// selected. A test whose result nothing uses guards nothing.
fn float_to_int(ops: &[PcodeOp]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        if op.opcode != PcodeOpcode::FloatTrunc {
            continue;
        }
        // The operand and the float values it was computed from.
        let mut sources: BTreeSet<RegLoc> = op
            .inputs
            .iter()
            .filter(|v| !v.is_constant)
            .map(loc)
            .collect();
        for prev in ops[..i].iter().rev() {
            let Some(o) = &prev.output else { continue };
            if !sources.contains(&loc(o)) {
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
                sources.extend(prev.inputs.iter().filter(|v| !v.is_constant).map(loc));
            }
        }
        let is_test = |g: &PcodeOp| {
            matches!(
                g.opcode,
                PcodeOpcode::FloatLess
                    | PcodeOpcode::FloatLessEqual
                    | PcodeOpcode::FloatNan
                    | PcodeOpcode::FloatEqual
                    | PcodeOpcode::FloatNotEqual
            ) && g.inputs.iter().any(|v| sources.contains(&loc(v)))
        };
        // Values computed from a test, and from the TRUNC result.
        let mut from_test: BTreeSet<RegLoc> = BTreeSet::new();
        let mut from_trunc: BTreeSet<RegLoc> = BTreeSet::new();
        let mut guarded = false;
        for (j, g) in ops.iter().enumerate() {
            let has = |set: &BTreeSet<RegLoc>| {
                g.inputs
                    .iter()
                    .any(|v| !v.is_constant && set.contains(&loc(v)))
            };
            let (t, r) = (has(&from_test), has(&from_trunc));
            if t && (r || g.opcode == PcodeOpcode::CBranch) {
                guarded = true;
                break;
            }
            if let Some(o) = &g.output {
                if is_test(g) || t {
                    from_test.insert(loc(o));
                }
                if j == i || r {
                    from_trunc.insert(loc(o));
                }
            }
        }
        if !guarded {
            out.push(format!(
                "TRUNC of {} bytes with no NaN/range test that selects the result",
                op.inputs.first().map_or(0, |v| v.size)
            ));
        }
    }
    out.dedup();
    out
}

// ── Rule 4: a SIMD&FP scalar or 64-bit vector write zeroes the rest ────────
//
// AArch64: `V[n, width] = value` stores `ZeroExtend(value, MaxVL)` into
// `Z[n]` (Arm ARM, shared/functions/registers `V[]`), so an instruction
// whose destination is named `Bd`, `Hd`, `Sd`, `Dd` or a 64-bit vector
// arrangement clears every byte of the Z register above that width. An
// element destination (`Vd.B[i]`, `{Vt.B}[i]`) keeps the other elements and
// is not checked, nor is a destination the lift does not write (a store, a
// compare).

/// The width in bytes a destination operand names, with its register number.
fn narrow_vector_operand(operand: &str) -> Option<(u64, u32)> {
    let operand = operand.trim().to_ascii_lowercase();
    if operand.contains('[') {
        return None;
    }
    if let Some(rest) = operand.strip_prefix('v') {
        let (number, arrangement) = rest.split_once('.')?;
        return matches!(arrangement, "8b" | "4h" | "2s" | "1d")
            .then(|| number.parse().ok())
            .flatten()
            .map(|n| (n, 8));
    }
    let width = match operand.chars().next()? {
        'b' => 1,
        'h' => 2,
        's' => 4,
        'd' => 8,
        _ => return None,
    };
    operand[1..].parse().ok().map(|n| (n, width))
}

/// The narrow SIMD&FP destinations of one disassembled instruction.
fn narrow_vector_destinations(text: &str) -> Vec<(u64, u32)> {
    let Some((mnemonic, operands)) = text.trim().split_once(char::is_whitespace) else {
        return Vec::new();
    };
    let operands = operands.trim();
    if let Some(list) = operands.strip_prefix('{') {
        let Some((list, after)) = list.split_once('}') else {
            return Vec::new();
        };
        if after.starts_with('[') {
            return Vec::new();
        }
        return list.split(',').filter_map(narrow_vector_operand).collect();
    }
    let count = if mnemonic.to_ascii_lowercase().starts_with("ld") && mnemonic.contains('p') {
        2
    } else {
        1
    };
    operands
        .split(',')
        .take(count)
        .filter_map(narrow_vector_operand)
        .collect()
}

fn vector_zero_extend(z0: RegLoc, text: &str, ops: &[PcodeOp]) -> Vec<String> {
    let (space, offset, size) = z0;
    let mut out = Vec::new();
    for (number, width) in narrow_vector_destinations(text) {
        let base = offset + number * u64::from(size);
        let covers = |op: &PcodeOp, byte: u64| {
            op.output.as_ref().is_some_and(|o| {
                o.space_id == space && o.offset <= byte && byte < o.offset + u64::from(o.size)
            })
        };
        let low = base..base + u64::from(width);
        if !low.clone().any(|b| ops.iter().any(|op| covers(op, b))) {
            continue;
        }
        let zero_at = |byte: u64| {
            let Some(op) = ops.iter().rev().find(|op| covers(op, byte)) else {
                return false;
            };
            let at = byte - op.output.as_ref().map_or(0, |o| o.offset);
            match op.opcode {
                PcodeOpcode::Copy => op
                    .inputs
                    .first()
                    .is_some_and(|v| v.is_constant && v.offset == 0),
                PcodeOpcode::IntZExt => op.inputs.first().is_some_and(|v| u64::from(v.size) <= at),
                _ => false,
            }
        };
        if !(low.end..base + u64::from(size)).all(zero_at) {
            out.push(format!(
                "{width}-byte destination written, the rest of its Z register kept"
            ));
        }
    }
    out.dedup();
    out
}

/// What [`run`] found over one ISA's directed encodings.
pub struct LintRun {
    pub violations: Vec<Violation>,
    /// x86 flag writers outside the flag table (reported, not checked).
    pub unclassified: BTreeSet<String>,
    /// Encodings lifted and checked.
    pub checked: usize,
    /// Encodings the search decoded but that do not lift: each is also a
    /// `lift` violation, since no rule can check them.
    pub lift_failures: usize,
    /// Mnemonics of the constructors the spec declares `unimpl`: they have no
    /// p-code to check, and the lift refuses them.
    pub declared_unimpl: BTreeSet<String>,
}

/// The `unimpl` constructors each spec is known to have. A new one, or one
/// that gains semantics, fails the lint run.
const DECLARED_UNIMPL: &[(&str, &[&str])] = &[
    ("x86_64", &[]),
    (
        "aarch64",
        &[
            "NOTYETIMPLEMENTED_UNK1",
            "NOTYETIMPLEMENTED_UNK2",
            "NOTYETIMPLEMENTED_UNK3",
            "SETFFR",
        ],
    ),
];

/// Every lint over every directed encoding of `target`, plus the x86 flag
/// writers outside the flag table.
pub fn run(target: &Target, machine: &FissionMachine) -> LintRun {
    let d = crate::directed::directed(target, machine);
    let compiled = machine.emu.sleigh.compiled_frontend().expect("compiled");
    let regs = |name: &str| reg(machine, name);
    let mut result = LintRun {
        violations: Vec::new(),
        unclassified: BTreeSet::new(),
        checked: 0,
        lift_failures: 0,
        declared_unimpl: BTreeSet::new(),
    };
    let mut seen = BTreeSet::new();
    let tracer = ConstructorTracer::new(&machine.emu.sleigh).expect("tracer");
    for insn in d.found.values() {
        if !seen.insert(insn.clone()) {
            continue;
        }
        // The search keeps exactly the instruction's bytes, but a decode can
        // read past them (x86 `9B` tests the next byte for FSTENV and kin),
        // so decode with zero padding to the search's length, as the search
        // did with its own trailing bytes.
        let mut padded = insn.clone();
        if padded.len() < target.directed_len {
            padded.resize(target.directed_len, 0);
        }
        let bytes = &padded;
        let root: Option<ConstructorKey> = tracer
            .trace(bytes, crate::coverage::LIFT_ONLY_PC)
            .ok()
            .and_then(|(t, _)| t.into_iter().next().map(|(k, _)| k));
        let constructor = root.as_ref().and_then(|k| k.resolve(compiled));
        let source = constructor
            .and_then(|c| c.sla_identity.as_ref())
            .map(|i| {
                format!(
                    "{}:{}",
                    i.source_file.rsplit('/').next().unwrap_or(""),
                    i.source_line
                )
            })
            .unwrap_or_else(|| "?".into());
        let lifted = match machine.try_lift(bytes, crate::coverage::LIFT_ONLY_PC) {
            Ok(lifted) => lifted,
            Err(why) => {
                let mn = constructor
                    .map(|c| c.mnemonic.trim().to_ascii_uppercase())
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| "?".into());
                if why.starts_with("UnimplementedPcode: ") {
                    result.declared_unimpl.insert(mn);
                } else if !is_invalid_encoding(&mn) {
                    result.lift_failures += 1;
                    result.violations.push(Violation {
                        lint: "lift",
                        mnemonic: mn,
                        detail: why,
                        text: String::new(),
                        bytes: insn.clone(),
                        source,
                    });
                }
                continue;
            }
        };
        let mn = base_mnemonic(&lifted);
        if is_invalid_encoding(&mn) {
            continue;
        }
        result.checked += 1;
        let mut add = |lint: &'static str, details: Vec<String>| {
            for detail in details {
                result.violations.push(Violation {
                    lint,
                    mnemonic: mn.clone(),
                    detail,
                    text: lifted.text.clone(),
                    bytes: insn[..lifted.len.min(insn.len())].to_vec(),
                    source: source.clone(),
                });
            }
        };
        add(
            "zero-extend",
            zero_extend(&regs, target.isa.gpr, &lifted.ops),
        );
        add("flags", flags(&regs, target.isa.name, &mn, &lifted.ops));
        add("float-to-int", float_to_int(&lifted.ops));
        if target.isa.name == "aarch64" {
            add(
                "vector-zero-extend",
                vector_zero_extend(regs("z0"), &lifted.text, &lifted.ops),
            );
        }
        if target.isa.name == "x86_64" && unclassified_flag_writer(&regs, &mn, &lifted.ops) {
            result.unclassified.insert(mn.clone());
        }
    }
    result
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
//
// An entry names one root constructor by its source line, so a new form of
// an instruction (another constructor with the same mnemonic) is a new
// violation, not one hidden under an old entry. A spec edit that moves the
// constructor's line makes the entry stale and the violation new; the test
// output then pairs them so the entry can be re-keyed.

struct Allowed {
    isa: String,
    lint: String,
    mnemonic: String,
    source: String,
    issue: String,
}

fn parse_allowlist(text: &str) -> Vec<Allowed> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            match w.as_slice() {
                [isa, lint, mnemonic, source, issue, ..]
                    if issue.starts_with('#') && source.contains(':') =>
                {
                    Allowed {
                        isa: (*isa).into(),
                        lint: (*lint).into(),
                        mnemonic: (*mnemonic).into(),
                        source: (*source).into(),
                        issue: (*issue).into(),
                    }
                }
                _ => panic!(
                    "template_lints.txt: malformed line `{l}` (want: isa lint MNEMONIC file:line #issue reason)"
                ),
            }
        })
        .collect()
}

/// The gate over one run's violations: the allowlist entries they used and
/// the failures (violations no entry covers).
fn gate(
    isa: &str,
    violations: &[Violation],
    allow: &[Allowed],
    used: &mut [bool],
    verbose: bool,
) -> Vec<String> {
    let mut failures = Vec::new();
    let mut by: BTreeMap<(&str, &str, &str), Vec<&Violation>> = BTreeMap::new();
    for v in violations {
        by.entry((v.lint, v.mnemonic.as_str(), v.source.as_str()))
            .or_default()
            .push(v);
    }
    for ((lint, mn, source), vs) in &by {
        let hit: Vec<usize> = allow
            .iter()
            .enumerate()
            .filter(|(_, a)| {
                a.isa == isa
                    && a.lint == *lint
                    && a.source == *source
                    && crate::mnemonic_matches(&a.mnemonic, mn)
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
        if verbose {
            println!(
                "   [{status}] {lint} {mn} {source}: {} encoding(s), {details:?}",
                vs.len()
            );
            for v in vs.iter().take(2) {
                println!("      {} | {}", crate::hex(&v.bytes), v.text);
            }
        }
        if hit.is_empty() {
            failures.push(format!("{isa} {lint} {mn} {source}: {details:?}"));
        }
    }
    failures
}

#[test]
fn template_lints() {
    let allow = parse_allowlist(include_str!("template_lints.txt"));
    let mut used = vec![false; allow.len()];
    let mut failures = Vec::new();
    for target in [
        &crate::target_x86_64::TARGET,
        &crate::target_aarch64::TARGET,
    ] {
        let isa = target.isa.name;
        let machine = crate::coverage::lift_only_machine(target);
        let r = run(target, &machine);
        let d = crate::directed::directed(target, &machine);
        println!(
            "== template lints: {isa}: {} encodings checked, {} decode but do not lift ({} constructors reached, {:.1}s search, {} decodes)",
            r.checked,
            r.lift_failures,
            d.found.len(),
            d.seconds,
            d.decodes
        );
        failures.extend(gate(isa, &r.violations, &allow, &mut used, true));
        let declared = DECLARED_UNIMPL
            .iter()
            .find(|(name, _)| *name == isa)
            .map_or(&[][..], |(_, mnemonics)| *mnemonics);
        if !r.declared_unimpl.iter().eq(declared.iter()) {
            failures.push(format!(
                "{isa}: constructors declared unimpl are {:?}, expected {declared:?}",
                r.declared_unimpl
            ));
        }
        if !r.unclassified.is_empty() {
            println!(
                "   x86 flag writers outside the flag table (not checked): {:?}",
                r.unclassified
            );
        }
    }
    for (i, a) in allow.iter().enumerate() {
        if !used[i] {
            let moved: Vec<&String> = failures
                .iter()
                .filter(|f| f.starts_with(&format!("{} {} {} ", a.isa, a.lint, a.mnemonic)))
                .collect();
            let hint = if moved.is_empty() {
                String::new()
            } else {
                format!(" (constructor moved? same mnemonic now fails at {moved:?})")
            };
            failures.push(format!(
                "stale allowlist entry: {} {} {} {} {}{hint}",
                a.isa, a.lint, a.mnemonic, a.source, a.issue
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

// ── Fixtures: each rule flags the defect it is for ─────────────────────────
//
// Hand-built p-code, so a rule that stops seeing its defect fails here even
// when no constructor in today's specs has it.
#[cfg(test)]
mod fixtures {
    use super::*;

    const REG: u64 = 4;
    const UNIQUE: u64 = 2;

    fn regs(name: &str) -> RegLoc {
        match name {
            "RAX" => (REG, 0x0, 8),
            "NG" => (REG, 0x100, 1),
            "ZR" => (REG, 0x101, 1),
            "CY" => (REG, 0x102, 1),
            "OV" => (REG, 0x103, 1),
            "z0" => (REG, 0x5000, 32),
            _ => panic!("fixture register {name}"),
        }
    }

    fn vn(space: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: space,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address: 0,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    const EAX: (u64, u64, u32) = (REG, 0x0, 4);
    const RAX: (u64, u64, u32) = (REG, 0x0, 8);

    fn r(l: RegLoc) -> Varnode {
        vn(l.0, l.1, l.2)
    }

    fn src() -> Varnode {
        vn(REG, 0x40, 4)
    }

    fn zx(ops: &[PcodeOp]) -> Vec<String> {
        zero_extend(&regs, &["RAX"], ops)
    }

    #[test]
    fn zero_extend_flags_a_sign_extension_of_the_low_half() {
        let ops = [
            op(PcodeOpcode::Copy, Some(r(EAX)), vec![src()]),
            op(PcodeOpcode::IntSExt, Some(r(RAX)), vec![r(EAX)]),
        ];
        assert_eq!(zx(&ops), ["RAX[31:0] written, RAX[63:32] kept"]);
    }

    #[test]
    fn zero_extend_flags_a_sign_extension_through_a_temporary() {
        let t = vn(UNIQUE, 0x80, 8);
        let ops = [
            op(PcodeOpcode::Copy, Some(r(EAX)), vec![src()]),
            op(PcodeOpcode::IntSExt, Some(t.clone()), vec![r(EAX)]),
            op(PcodeOpcode::Copy, Some(r(RAX)), vec![t]),
        ];
        assert_eq!(zx(&ops).len(), 1);
    }

    #[test]
    fn zero_extend_accepts_the_zero_extensions_the_specs_use() {
        let t = vn(UNIQUE, 0x80, 8);
        let zext = [
            op(PcodeOpcode::Copy, Some(r(EAX)), vec![src()]),
            op(PcodeOpcode::IntZExt, Some(r(RAX)), vec![r(EAX)]),
        ];
        let via_temp = [
            op(PcodeOpcode::Copy, Some(r(EAX)), vec![src()]),
            op(PcodeOpcode::IntZExt, Some(t.clone()), vec![r(EAX)]),
            op(PcodeOpcode::Copy, Some(r(RAX)), vec![t]),
        ];
        let high_zero = [
            op(PcodeOpcode::Copy, Some(r(EAX)), vec![src()]),
            op(
                PcodeOpcode::Copy,
                Some(vn(REG, 0x4, 4)),
                vec![Varnode::constant(0, 4)],
            ),
        ];
        let independent = [
            op(PcodeOpcode::Copy, Some(r(EAX)), vec![src()]),
            op(PcodeOpcode::Copy, Some(r(RAX)), vec![vn(REG, 0x48, 8)]),
        ];
        for ops in [&zext[..], &via_temp, &high_zero, &independent] {
            assert!(zx(ops).is_empty(), "{ops:?}");
        }
    }

    #[test]
    fn zero_extend_flags_a_low_write_with_nothing_after() {
        let ops = [op(PcodeOpcode::Copy, Some(r(EAX)), vec![src()])];
        assert_eq!(zx(&ops).len(), 1);
    }

    #[test]
    fn flags_requires_all_four_from_a_setter_that_writes_none() {
        let ops = [op(
            PcodeOpcode::IntAnd,
            Some(vn(REG, 0x0, 8)),
            vec![vn(REG, 0x8, 8), vn(REG, 0x10, 8)],
        )];
        assert_eq!(
            flags(&regs, "aarch64", "ANDS", &ops),
            ["does not write NG,ZR,CY,OV"]
        );
        assert!(flags(&regs, "aarch64", "AND", &ops).is_empty());
    }

    fn nan_test_fixture(use_the_test: Option<PcodeOpcode>) -> Vec<PcodeOp> {
        let x = vn(REG, 0x200, 8);
        let t = vn(UNIQUE, 0x10, 8);
        let nan = vn(UNIQUE, 0x20, 1);
        let mut ops = vec![
            op(PcodeOpcode::FloatNan, Some(nan.clone()), vec![x.clone()]),
            op(PcodeOpcode::FloatTrunc, Some(t.clone()), vec![x]),
        ];
        match use_the_test {
            Some(PcodeOpcode::CBranch) => ops.insert(
                1,
                op(
                    PcodeOpcode::CBranch,
                    None,
                    vec![Varnode::constant(2, 8), nan],
                ),
            ),
            Some(select) => {
                let z = vn(UNIQUE, 0x30, 8);
                ops.push(op(PcodeOpcode::IntZExt, Some(z.clone()), vec![nan]));
                ops.push(op(select, Some(r(RAX)), vec![t, z]));
            }
            None => ops.push(op(PcodeOpcode::Copy, Some(r(RAX)), vec![t])),
        }
        ops
    }

    #[test]
    fn float_to_int_flags_a_nan_test_nothing_uses() {
        assert_eq!(float_to_int(&nan_test_fixture(None)).len(), 1);
    }

    #[test]
    fn float_to_int_accepts_a_test_that_branches_or_selects() {
        assert!(float_to_int(&nan_test_fixture(Some(PcodeOpcode::CBranch))).is_empty());
        assert!(float_to_int(&nan_test_fixture(Some(PcodeOpcode::IntMult))).is_empty());
    }

    /// `CallOther` writing the low `width` bytes of `Z1`, then `tail`.
    fn narrow_write(width: u32, tail: &[PcodeOp]) -> Vec<PcodeOp> {
        let mut ops = vec![op(
            PcodeOpcode::CallOther,
            Some(vn(REG, 0x5020, width)),
            vec![src()],
        )];
        ops.extend_from_slice(tail);
        ops
    }

    fn zero(offset: u64, size: u32) -> PcodeOp {
        let constant = Varnode {
            space_id: 0,
            offset: 0,
            size,
            is_constant: true,
            constant_val: 0,
        };
        op(
            PcodeOpcode::Copy,
            Some(vn(REG, offset, size)),
            vec![constant],
        )
    }

    fn vzx(text: &str, ops: &[PcodeOp]) -> Vec<String> {
        vector_zero_extend(regs("z0"), text, ops)
    }

    #[test]
    fn vector_zero_extend_flags_a_narrow_write_that_keeps_the_rest() {
        for (text, width) in [
            ("fmax s1, s2, s3", 4),
            ("cls v1.8B, v2.8B", 8),
            ("uaddlv h1, v2.8B", 2),
            ("ld1 {v1.8B}, [x0]", 8),
        ] {
            assert_eq!(vzx(text, &narrow_write(width, &[])).len(), 1, "{text}");
        }
        // Zeroing only up to the Q register still keeps the SVE bytes.
        let q_only = narrow_write(8, &[zero(0x5028, 8)]);
        assert_eq!(vzx("cls v1.8B, v2.8B", &q_only).len(), 1);
    }

    #[test]
    fn vector_zero_extend_accepts_zeroed_element_and_wider_destinations() {
        let zeroed = narrow_write(8, &[zero(0x5028, 8), zero(0x5030, 8), zero(0x5038, 8)]);
        assert!(vzx("cls v1.8B, v2.8B", &zeroed).is_empty());
        let extended = [op(
            PcodeOpcode::IntZExt,
            Some(vn(REG, 0x5020, 32)),
            vec![vn(UNIQUE, 0x80, 4)],
        )];
        assert!(vzx("fmax s1, s2, s3", &extended).is_empty());
        for text in [
            "ins v1.b[0], w2",
            "ld1 {v1.b}[0], [x0]",
            "cls v1.16B, v2.16B",
            "add z1.b, z2.b, z3.b",
            // Writes nothing to Z1.
            "str d0, [x1]",
        ] {
            assert!(vzx(text, &narrow_write(1, &[])).is_empty(), "{text}");
        }
    }

    fn violation(lint: &'static str, mnemonic: &str, source: &str) -> Violation {
        Violation {
            lint,
            mnemonic: mnemonic.into(),
            detail: "d".into(),
            text: String::new(),
            bytes: Vec::new(),
            source: source.into(),
        }
    }

    #[test]
    fn allowlist_entry_covers_one_constructor_not_the_mnemonic() {
        let allow = parse_allowlist("x86_64 zero-extend POP ia.sinc:100 #1 reason");
        let mut used = vec![false];
        let same = [violation("zero-extend", "POP", "ia.sinc:100")];
        assert!(gate("x86_64", &same, &allow, &mut used, false).is_empty());
        assert!(used[0]);
        let other_form = [violation("zero-extend", "POP", "ia.sinc:200")];
        let mut used = vec![false];
        assert_eq!(
            gate("x86_64", &other_form, &allow, &mut used, false).len(),
            1
        );
        assert!(!used[0]);
    }
}
