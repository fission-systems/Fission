//! `rax:rdx` is a 16-byte result only where `rdx` is written for the caller.
//! It is a scratch register too, and most functions leave something in it.

use super::*;
use fission_midend_core::ir::NirStructTypeHint;

const RAX: u64 = 0x0;
const RCX: u64 = 0x8;
const RDX: u64 = 0x10;
const RSP: u64 = 0x20;
const RSI: u64 = 0x30;
const RDI: u64 = 0x38;
const ZF: u64 = 0x206;

/// The address of a global with a symbol.
const GLOBAL: u64 = 0x402000;

/// The p-code of one instruction.
type Instruction = Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>;

fn set(output: Varnode, opcode: PcodeOpcode, inputs: Vec<Varnode>) -> Instruction {
    vec![(opcode, Some(output), inputs)]
}

fn mov(to: u64, from: u64) -> Instruction {
    set(reg(to, 8), PcodeOpcode::Copy, vec![reg(from, 8)])
}

fn load(to: u64, address: Varnode) -> Instruction {
    set(reg(to, 8), PcodeOpcode::Load, vec![cst(3, 8), address])
}

fn store(address: u64, value: u64) -> Instruction {
    let inputs = vec![cst(3, 8), reg(address, 8), reg(value, 8)];
    vec![(PcodeOpcode::Store, None, inputs)]
}

/// Read the top of the stack and release its slot, as `pop` and `ret` do.
fn pop(to: Varnode) -> Instruction {
    let rsp = reg(RSP, 8);
    vec![
        (PcodeOpcode::Load, Some(to), vec![cst(3, 8), rsp.clone()]),
        (PcodeOpcode::IntAdd, Some(rsp.clone()), vec![rsp, cst(8, 8)]),
    ]
}

/// `rax / rsi`, whose remainder goes to `rdx`.
fn div() -> Instruction {
    let (quotient, remainder) = (uniq(0x100, 8), uniq(0x108, 8));
    let inputs = vec![reg(RAX, 8), reg(RSI, 8)];
    [
        set(quotient.clone(), PcodeOpcode::IntDiv, inputs.clone()),
        set(remainder.clone(), PcodeOpcode::IntRem, inputs),
        set(reg(RAX, 8), PcodeOpcode::Copy, vec![quotient]),
        set(reg(RDX, 8), PcodeOpcode::Copy, vec![remainder]),
    ]
    .concat()
}

/// `xor edx, edx`
fn clear_edx() -> Instruction {
    let edx = reg(RDX, 4);
    let mut ops = set(
        edx.clone(),
        PcodeOpcode::IntXor,
        vec![edx.clone(), edx.clone()],
    );
    ops.extend(set(reg(RDX, 8), PcodeOpcode::IntZExt, vec![edx]));
    ops
}

/// Where the blocks of `f` start.
const STARTS: [u64; 3] = [0x1000, 0x2000, 0x3000];

/// The code of `f`, whose blocks these are. A lone one returns; of three, the
/// first goes to the third if `rdi` is zero, and the other two return.
fn render(blocks: &[Vec<Instruction>], context: Option<&PreviewTypeContext>) -> String {
    let mut func = PcodeFunction { blocks: vec![] };
    let mut seq_num = 0;
    for (index, instructions) in blocks.iter().enumerate() {
        let branches = blocks.len() == 3 && index == 0;
        let last = if branches {
            let is_zero = uniq(0x200, 1);
            let to = cst(STARTS[2] as i64, 8);
            let zero = vec![reg(RDI, 8), cst(0, 8)];
            let mut jump = set(is_zero.clone(), PcodeOpcode::IntEqual, zero);
            jump.push((PcodeOpcode::CBranch, None, vec![to, is_zero]));
            jump
        } else {
            let mut ret = pop(uniq(0x300, 8));
            ret.push((PcodeOpcode::Return, None, vec![uniq(0x300, 8)]));
            ret
        };
        let mut ops = Vec::new();
        for (position, instruction) in instructions.iter().chain([&last]).enumerate() {
            for (opcode, output, inputs) in instruction.clone() {
                ops.push(PcodeOp {
                    seq_num,
                    opcode,
                    address: STARTS[index] + 4 * position as u64,
                    output,
                    inputs,
                    asm_mnemonic: None,
                });
                seq_num += 1;
            }
        }
        func.blocks.push(PcodeBasicBlock {
            index: index as u32,
            start_address: STARTS[index],
            successors: if branches { vec![1, 2] } else { vec![] },
            ops,
        });
    }
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF64".to_string();
    options.global_names.insert(GLOBAL, "first".to_string());
    render_mlil_preview_with_context(&func, "f", STARTS[0], &options, context)
        .expect("preview render")
}

fn returns_two_halves(code: &str) -> bool {
    code.contains("unsigned __int128 f(")
}

/// What ordinary functions leave in `rdx`. Each of these printed
/// `return (unsigned __int128)<that> << 64 | <the result>;`.
#[test]
fn a_register_left_over_from_the_computation_is_no_half() {
    let (rax, rdx) = (reg(RAX, 8), reg(RDX, 8));
    let zero_flag = reg(ZF, 1);
    let mut test_through_rdx = set(
        rdx.clone(),
        PcodeOpcode::IntOr,
        vec![rdx.clone(), reg(RCX, 8)],
    );
    test_through_rdx.extend(set(
        zero_flag.clone(),
        PcodeOpcode::IntEqual,
        vec![rdx.clone(), cst(0, 8)],
    ));
    let triple = vec![reg(RDI, 8), cst(3, 8)];
    let cases: [(&str, Vec<Instruction>); 7] = [
        (
            "the remainder of a division whose quotient is updated",
            vec![
                mov(RAX, RDI),
                div(),
                set(
                    rax.clone(),
                    PcodeOpcode::IntAdd,
                    vec![rax.clone(), cst(5, 8)],
                ),
            ],
        ),
        ("a division itself", vec![mov(RAX, RDI), div()]),
        (
            "a stack slot released into it",
            vec![mov(RAX, RDI), pop(rdx.clone())],
        ),
        (
            "a value only a flag is wanted of",
            vec![
                test_through_rdx,
                set(rax, PcodeOpcode::IntZExt, vec![zero_flag]),
            ],
        ),
        (
            "a scratch value from before a store",
            vec![
                set(rdx.clone(), PcodeOpcode::IntMult, triple),
                store(RSI, RDI),
                mov(RAX, RDI),
            ],
        ),
        ("a cleared register", vec![mov(RAX, RDI), clear_edx()]),
        (
            "a constant zero",
            vec![mov(RAX, RDI), set(rdx, PcodeOpcode::Copy, vec![cst(0, 8)])],
        ),
    ];
    for (what, instructions) in cases {
        let code = render(&[instructions], None);
        assert!(!code.contains("__int128"), "{what}:\n{code}");
        assert!(code.contains("return "), "{what}:\n{code}");
    }
}

#[test]
fn a_register_written_for_the_caller_is_the_high_half() {
    let below_seven = uniq(0x400, 1);
    let mut set_dl = set(
        below_seven.clone(),
        PcodeOpcode::IntLess,
        vec![reg(RDI, 8), cst(7, 8)],
    );
    set_dl.extend(set(reg(RDX, 1), PcodeOpcode::Copy, vec![below_seven]));
    let constant = |to, value| set(reg(to, 8), PcodeOpcode::Copy, vec![cst(value, 8)]);
    let cases: [(&str, Vec<Instruction>); 6] = [
        ("two moves", vec![mov(RAX, RDI), mov(RDX, RSI)]),
        (
            "an address and a length",
            vec![constant(RDX, 5), constant(RAX, GLOBAL as i64)],
        ),
        ("the high half first", vec![mov(RDX, RSI), mov(RAX, RDI)]),
        (
            "after the last store",
            vec![store(RCX, RDI), mov(RAX, RDI), mov(RDX, RSI)],
        ),
        (
            "a remainder without its quotient",
            vec![mov(RAX, RDI), div(), mov(RAX, RSI)],
        ),
        (
            "a flag set into a cleared register",
            vec![clear_edx(), mov(RAX, RDI), set_dl],
        ),
    ];
    for (what, instructions) in cases {
        let code = render(&[instructions], None);
        assert!(returns_two_halves(&code), "{what}:\n{code}");
        assert!(code.contains("<< 64"), "{what}:\n{code}");
    }
}

/// Every path returns both halves, wherever these come from. One loaded from a
/// global used to count as an address on its way to something else, and the
/// function lost its high half.
#[test]
fn every_path_returns_both_halves() {
    let code = render(
        &[
            vec![],
            vec![mov(RAX, RDI), mov(RDX, RSI)],
            vec![load(RAX, cst(GLOBAL as i64, 8)), mov(RDX, RSI)],
        ],
        None,
    );
    assert!(returns_two_halves(&code), "{code}");
    assert_eq!(code.matches("<< 64").count(), 2, "{code}");
}

/// `if (!p) return {p, 0}; return {p, q};`: a zero half is one where another
/// path returns more.
#[test]
fn a_zero_is_a_half_where_another_path_returns_more() {
    let code = render(
        &[
            vec![],
            vec![mov(RAX, RDI), mov(RDX, RSI)],
            vec![mov(RAX, RDI), clear_edx()],
        ],
        None,
    );
    assert!(returns_two_halves(&code), "{code}");
}

/// A declared type decides over the registers: two moves are no pair where the
/// type fits `rax`, or is so large that `rax` holds its address.
#[test]
fn a_declared_type_of_one_register_wins() {
    let render_declared = |name: &str| {
        let layout = |name: &str, size| {
            let hint = NirStructTypeHint {
                name: name.to_string(),
                size,
                ..Default::default()
            };
            (name.to_string(), hint)
        };
        let context = PreviewTypeContext {
            function_hints: Some(PreviewFunctionHints {
                return_type_name: Some(name.to_string()),
                ..Default::default()
            }),
            struct_types: [layout("One", 8), layout("Two", 16), layout("Three", 24)]
                .into_iter()
                .collect(),
            typedef_aliases: [("handle_t", "id_t"), ("id_t", "long unsigned int")]
                .map(|(alias, target)| (alias.to_string(), target.to_string()))
                .into_iter()
                .collect(),
            ..Default::default()
        };
        render(&[vec![mov(RAX, RDI), mov(RDX, RSI)]], Some(&context))
    };
    for one_register in [
        "int64_t",
        "long unsigned int",
        "_Bool",
        "const char *",
        "handle_t",
        "One",
        "struct Three",
    ] {
        let code = render_declared(one_register);
        assert!(!code.contains("<< 64"), "{one_register}:\n{code}");
    }
    for two_registers in ["Two", "unsigned __int128", "a_type_nothing_describes"] {
        let code = render_declared(two_registers);
        assert!(code.contains("<< 64"), "{two_registers}:\n{code}");
    }
}
