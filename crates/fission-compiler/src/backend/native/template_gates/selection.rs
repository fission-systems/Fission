//! Derive register ALU selection from the effects of encoded words. No
//! mnemonic, form name or instruction bits participate in matching.

use std::fmt::Write as _;
use std::path::Path;

use fission_pcode_ir::pcode::{PcodeOp, PcodeOpcode, Varnode};

use fission_sleigh::instruction_form::{Domain, Form};
use fission_sleigh::runtime::{Operand, RuntimeSleighFrontend};

use super::super::asm::{Alu, Reg};
use super::{PROOF_ADDRESS, TARGETS, Target};

/// The only intermediate values admitted by this selector. In particular
/// a shift takes a count reduced modulo 64, unlike an unmasked P-code shift.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    Input(u64),
    Literal(u64),
    Count(u64),
    Result(Alu),
}

fn binary(op: PcodeOpcode, a: Value, b: Value, inputs: (u64, u64)) -> Option<Value> {
    use PcodeOpcode::*;
    use Value::*;
    match (op, a, b) {
        (IntSub, Literal(x), Literal(y)) => Some(Literal(x.wrapping_sub(y))),
        (IntAnd, Input(x), Literal(63)) => Some(Count(x)),
        (_, Input(x), Input(y)) if (x, y) == inputs => Some(Result(match op {
            IntAdd => Alu::Add,
            IntSub => Alu::Sub,
            IntAnd => Alu::And,
            IntOr => Alu::Or,
            IntXor => Alu::Xor,
            _ => return None,
        })),
        (_, Input(x), Count(y)) if (x, y) == inputs => Some(Result(match op {
            IntLeft => Alu::Shl,
            IntRight => Alu::Shr,
            IntSRight => Alu::Sar,
            _ => return None,
        })),
        _ => None,
    }
}

enum Write {
    ScratchFlag,
    Data(Value),
}

struct Effects {
    unique: u64,
    scratch_flags: Vec<Varnode>,
}

struct Inputs<'a> {
    lhs: &'a Varnode,
    rhs: &'a Varnode,
    temps: Vec<(&'a Varnode, Value)>,
}

impl<'a> Inputs<'a> {
    fn read(&self, v: &Varnode) -> Option<Value> {
        if v.size != 8 {
            return None;
        }
        if v.is_constant {
            return Some(Value::Literal(v.constant_val as u64));
        }
        if v == self.lhs || v == self.rhs {
            return Some(Value::Input(v.offset));
        }
        self.temps
            .iter()
            .find(|(key, _)| *key == v)
            .map(|(_, value)| *value)
    }

    fn define(&mut self, out: &'a Varnode, unique: u64, value: Value) -> Option<()> {
        if out.is_constant || out.space_id != unique {
            return None;
        }
        if out.size != 8 {
            return None;
        }
        if self.temps.iter().any(|(v, _)| v.overlaps(out)) {
            return None;
        }
        self.temps.push((out, value));
        Some(())
    }
}

impl Effects {
    fn scratch_write(&self, out: &Varnode, opcode: PcodeOpcode) -> bool {
        self.scratch_flags.contains(out)
            && matches!(
                opcode,
                PcodeOpcode::IntCarry
                    | PcodeOpcode::IntSCarry
                    | PcodeOpcode::IntSLess
                    | PcodeOpcode::IntEqual
            )
    }

    fn write(&self, op: &PcodeOp, inputs: &Inputs<'_>) -> Option<Write> {
        let out = op.output.as_ref()?;
        match op.inputs.as_slice() {
            [v] if op.opcode == PcodeOpcode::Copy => inputs.read(v).map(Write::Data),
            [a, b] => {
                let (a, b) = (inputs.read(a)?, inputs.read(b)?);
                if self.scratch_write(out, op.opcode) {
                    return Some(Write::ScratchFlag);
                }
                binary(op.opcode, a, b, (inputs.lhs.offset, inputs.rhs.offset)).map(Write::Data)
            }
            _ => None,
        }
    }

    /// Read the two original inputs until the single, final destination
    /// write. This also covers rd == lhs, rd == rhs and lhs == rhs.
    fn classify(&self, ops: &[PcodeOp], [rd, lhs, rhs]: [&Varnode; 3]) -> Option<Alu> {
        let mut inputs = Inputs {
            lhs,
            rhs,
            temps: Vec::new(),
        };
        let (last, setup) = ops.split_last()?;
        for op in setup {
            if let Write::Data(value) = self.write(op, &inputs)? {
                inputs.define(op.output.as_ref()?, self.unique, value)?;
            }
        }
        if last.output.as_ref()? != rd {
            return None;
        }
        match self.write(last, &inputs)? {
            Write::Data(Value::Result(alu)) => Some(alu),
            _ => None,
        }
    }
}

struct Register {
    operand: Operand,
    node: Varnode,
}

fn register(frontend: &RuntimeSleighFrontend, operand: &Operand, width: u32) -> Varnode {
    let Operand::Register(name) = operand else {
        panic!("expected a register")
    };
    let spec = frontend.compiled_frontend().expect("compiled spec");
    let &(space_id, offset, size, _) = spec
        .sla_register_names
        .iter()
        .find(|(_, _, _, n)| n.as_ref() == name)
        .unwrap_or_else(|| panic!("unknown register {name}"));
    assert_eq!((space_id, size), (spec.sla_register_space_index, width));
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn registers(target: &Target, frontend: &RuntimeSleighFrontend) -> (Effects, Vec<Register>) {
    let effects = Effects {
        unique: frontend
            .compiled_frontend()
            .expect("compiled spec")
            .sla_unique_space_index,
        scratch_flags: target
            .scratch_flags
            .iter()
            .map(|name| register(frontend, &Operand::Register((*name).into()), 1))
            .collect(),
    };
    let regs: Vec<_> = [Reg::T0, Reg::T1, Reg::T2]
        .into_iter()
        .chain((0..8).map(Reg::Arg))
        .map(|reg| {
            let operand = (target.alu_operand)(reg);
            Register {
                node: register(frontend, &operand, 8),
                operand,
            }
        })
        .collect();
    for (i, reg) in regs.iter().enumerate() {
        assert!(regs[..i].iter().all(|r| !r.node.overlaps(&reg.node)));
        assert!(effects.scratch_flags.iter().all(|v| !v.overlaps(&reg.node)));
    }

    (effects, regs)
}

/// A form must be defined for every register in all three positions.
fn accepts_registers(form: &Form, regs: &[Register]) -> bool {
    form.domains.len() == 3
        && form.domains.iter().all(|domain| {
            let Domain::Registers(names) = domain else {
                return false;
            };
            regs.iter().all(|reg| match &reg.operand {
                Operand::Register(name) => names.contains(&name.as_str()),
                _ => false,
            })
        })
}

/// Enumerate ordered triples including every operand alias.
fn triples(regs: &[Register]) -> impl Iterator<Item = [&Register; 3]> {
    regs.iter().flat_map(move |rd| {
        regs.iter()
            .flat_map(move |lhs| regs.iter().map(move |rhs| [rd, lhs, rhs]))
    })
}

fn derive(target: &Target, source: &mut String) {
    let frontend = RuntimeSleighFrontend::new_uncached(target.language).expect("the spec");
    let (effects, regs) = registers(target, &frontend);
    let classify = |id: usize, tuple: [&Register; 3]| {
        let operands = tuple.map(|r| r.operand.clone());
        let word = target.templates[id]
            .encode(&operands, PROOF_ADDRESS)
            .expect("in-domain tuple");
        let (ops, len) = frontend
            .decode_and_lift_with_len(&word.to_le_bytes(), PROOF_ADDRESS)
            .unwrap_or_else(|err| panic!("{} {word:#x}: {err}", target.language));
        assert_eq!(len, 4);
        effects.classify(&ops, tuple.map(|r| &r.node))
    };
    // Discover with distinct registers, then check even the aliasing
    // cases before writing a rule. Never resolve ambiguity by declaration order.
    let candidates: Vec<_> = target
        .forms
        .iter()
        .enumerate()
        .filter(|(_, form)| accepts_registers(form, &regs))
        .filter_map(|(id, _)| classify(id, [&regs[0], &regs[1], &regs[2]]).map(|alu| (alu, id)))
        .collect();

    writeln!(source, "\nimpl {} {{", target.form_type).unwrap();
    source.push_str("    pub(super) fn alu(op: Alu) -> Self {\n        match op {\n");
    for alu in Alu::ALL {
        let mut matches = candidates.iter().filter(|(op, _)| *op == alu);
        let &(_, id) = matches
            .next()
            .unwrap_or_else(|| panic!("{}: no form for {alu:?}", target.language));
        assert!(
            matches.next().is_none(),
            "{}: ambiguous {alu:?}",
            target.language
        );
        let form = target.forms[id].name;
        for tuple in triples(&regs) {
            assert_eq!(
                classify(id, tuple),
                Some(alu),
                "{form} {:?}",
                tuple.map(|r| &r.operand)
            );
        }
        writeln!(source, "            Alu::{alu:?} => Self::{form},").unwrap();
    }
    source.push_str("        }\n    }\n}\n");
}

#[test]
fn alu_selection_matches_lifted_semantics() {
    let mut source = String::from(
        "// Generated by alu_selection_matches_lifted_semantics. Do not edit.\n\nuse super::asm::Alu;\nuse super::declared::{A64, Rv64};\n",
    );
    for target in TARGETS {
        derive(&target, &mut source);
    }
    let manifest = std::env::var("CARGO_MANIFEST_DIR").expect("run by cargo");
    let path = Path::new(&manifest).join("src/backend/native/selection.rs");
    if std::env::var_os("UPDATE_ALU_SELECTION").is_some() {
        std::fs::write(&path, &source).expect("write selection");
    }
    assert_eq!(
        std::fs::read_to_string(path).expect("read ALU selection"),
        source,
        "regenerate with UPDATE_ALU_SELECTION=1"
    );
}

/// Force effects the current candidate set need not contain. An arithmetic
/// result alone must never hide a write, branch, or wrong shift count.
#[test]
fn rejects_extra_effects_and_incorrect_operands() {
    use PcodeOpcode::*;
    let node = |space_id, offset, size| Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let [rd, lhs, rhs] = [0, 8, 16].map(|offset| node(1, offset, 8));
    let tuple = [&rd, &lhs, &rhs];
    let tmp = node(2, 0, 8);
    let scratch = node(1, 24, 1);
    let effects = Effects {
        unique: 2,
        scratch_flags: vec![scratch.clone()],
    };
    let op = |opcode, out: &Varnode, a: &Varnode, b: &Varnode| PcodeOp {
        seq_num: 0,
        opcode,
        address: 0,
        output: Some(out.clone()),
        inputs: vec![a.clone(), b.clone()],
        asm_mnemonic: None,
    };
    let sub = op(IntSub, &rd, &lhs, &rhs);
    let flag = op(IntCarry, &scratch, &lhs, &rhs);
    assert_eq!(
        effects.classify(&[flag.clone(), sub.clone()], tuple),
        Some(Alu::Sub)
    );
    let mut real_flag = flag;
    real_flag.output = Some(node(1, 25, 1));
    assert_eq!(effects.classify(&[real_flag, sub.clone()], tuple), None);
    let mut store = op(Store, &tmp, &lhs, &rhs);
    store.inputs.insert(0, Varnode::constant(3, 4));
    let branch = op(CBranch, &tmp, &Varnode::constant(2, 4), &scratch);
    for mut effect in [store, branch] {
        effect.output = None;
        effect.validate_shape().expect("well-formed side effect");
        assert_eq!(effects.classify(&[effect, sub.clone()], tuple), None);
    }
    assert_eq!(effects.classify(&[sub], [&rd, &rhs, &lhs]), None);

    let shift = op(IntSRight, &rd, &lhs, &tmp);
    let mask = |n| op(IntAnd, &tmp, &rhs, &Varnode::constant(n, 8));
    assert_eq!(
        effects.classify(&[mask(63), shift.clone()], tuple),
        Some(Alu::Sar)
    );
    assert_eq!(effects.classify(&[mask(31), shift], tuple), None);
    assert_eq!(
        effects.classify(&[op(IntSRight, &rd, &lhs, &rhs)], tuple),
        None
    );
}
