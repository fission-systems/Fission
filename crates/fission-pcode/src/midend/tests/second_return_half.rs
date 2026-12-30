//! `rax:rdx` is a 16-byte result only where `rdx` is written for the caller.
//! It is a scratch register too, and most functions leave something in it.

use super::*;
use fission_midend_core::ir::NirStructTypeHint;

const RAX: u64 = 0x0;
const RCX: u64 = 0x8;
const RDX: u64 = 0x10;
const RBX: u64 = 0x18;
const RSP: u64 = 0x20;
const RBP: u64 = 0x28;
const RSI: u64 = 0x30;
const RDI: u64 = 0x38;
const R8: u64 = 0x80;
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

/// `mov rsp, rbp; pop rbp`, as one instruction.
fn leave() -> Instruction {
    let mut ops = mov(RSP, RBP);
    ops.extend(pop(reg(RBP, 8)));
    ops
}

/// Call another function.
fn call() -> Instruction {
    let rsp = reg(RSP, 8);
    let below = vec![rsp.clone(), cst(8, 8)];
    let push = vec![cst(3, 8), rsp.clone(), cst(0x1234, 8)];
    let mut ops = set(rsp, PcodeOpcode::IntSub, below);
    ops.push((PcodeOpcode::Store, None, push));
    ops.push((PcodeOpcode::Call, None, vec![cst(OTHER as i64, 8)]));
    ops
}

/// `mov [rbp - below], from`
fn spill(below: i64, from: u64) -> Instruction {
    let slot = uniq(0x500, 8);
    let address = vec![reg(RBP, 8), cst(-below, 8)];
    let mut ops = set(slot.clone(), PcodeOpcode::IntAdd, address);
    let store = vec![cst(3, 8), slot, reg(from, 8)];
    ops.push((PcodeOpcode::Store, None, store));
    ops
}

/// `mov to, [rbp - below]`
fn reload(to: u64, below: i64) -> Instruction {
    let slot = uniq(0x500, 8);
    let address = vec![reg(RBP, 8), cst(-below, 8)];
    let mut ops = set(slot.clone(), PcodeOpcode::IntAdd, address);
    ops.extend(load(to, slot));
    ops
}

/// `add register, value`
fn add(register: u64, value: i64) -> Instruction {
    let register = reg(register, 8);
    let sum = vec![register.clone(), cst(value, 8)];
    set(register, PcodeOpcode::IntAdd, sum)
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

/// Another function.
const OTHER: u64 = 0x9000;

/// How a block of `f` ends.
#[derive(Clone, Copy)]
enum End {
    Return,
    /// To the block of this index if `rdi` is zero, and else to the next.
    IfZero(usize),
    /// Into the next block.
    Next,
    /// A jump to another function.
    TailCall,
}

/// The code of `f`, whose blocks these are. A lone one returns; of three, the
/// first goes to the third if `rdi` is zero, and the other two return.
fn render(blocks: &[Vec<Instruction>], context: Option<&PreviewTypeContext>) -> String {
    let ends = match blocks.len() {
        3 => vec![End::IfZero(2), End::Return, End::Return],
        _ => vec![End::Return; blocks.len()],
    };
    let blocks: Vec<_> = blocks.iter().cloned().zip(ends).collect();
    render_flow(&blocks, context)
}

fn render_flow(blocks: &[(Vec<Instruction>, End)], context: Option<&PreviewTypeContext>) -> String {
    let mut func = PcodeFunction { blocks: vec![] };
    let mut seq_num = 0;
    for (index, (instructions, end)) in blocks.iter().enumerate() {
        let next = index as u32 + 1;
        let (last, successors) = match *end {
            End::IfZero(target) => {
                let is_zero = uniq(0x200, 1);
                let to = cst(STARTS[target] as i64, 8);
                let zero = vec![reg(RDI, 8), cst(0, 8)];
                let mut jump = set(is_zero.clone(), PcodeOpcode::IntEqual, zero);
                jump.push((PcodeOpcode::CBranch, None, vec![to, is_zero]));
                (jump, vec![next, target as u32])
            }
            End::Return => {
                let mut ret = pop(uniq(0x300, 8));
                ret.push((PcodeOpcode::Return, None, vec![uniq(0x300, 8)]));
                (ret, vec![])
            }
            End::Next => (vec![], vec![next]),
            End::TailCall => {
                let jump = vec![(PcodeOpcode::Branch, None, vec![cst(OTHER as i64, 8)])];
                (jump, vec![])
            }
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
            successors,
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

/// `pop rax; pop rdx; leave` drops two stack arguments of the last call. The
/// frame sets the stack pointer anew, so nothing reads what `pop` made of it,
/// and the two unwritten slots came out as the halves of a result.
#[test]
fn stack_slots_released_before_the_frame_are_no_halves() {
    let frame = set(
        reg(RSP, 8),
        PcodeOpcode::IntAdd,
        vec![reg(RBP, 8), cst(-0x28, 8)],
    );
    for release in [leave(), frame] {
        let (rax, rdx) = (reg(RAX, 8), reg(RDX, 8));
        let body = vec![mov(RBP, RSP), call(), pop(rax), pop(rdx), release];
        let code = render(&[body], None);
        assert!(!code.contains("__int128"), "{code}");
    }
}

/// Only the first return register of a call has a value here. The second one
/// read as what it held before the call: `return g(x);` of a `g` that returns
/// two registers printed `return (unsigned __int128)param_3 << 64 | g(x);`.
#[test]
fn what_a_callee_left_in_the_second_register_is_no_half() {
    let keep_unless_zero = {
        let skip = uniq(0x600, 1);
        let mut ops = set(
            skip.clone(),
            PcodeOpcode::IntEqual,
            vec![reg(RBX, 8), cst(0, 8)],
        );
        // The third instruction of the block, which this skips the rest of.
        let next = cst(STARTS[0] as i64 + 3 * 4, 8);
        ops.push((PcodeOpcode::CBranch, None, vec![next, skip]));
        ops.extend(mov(RDX, RBX));
        ops
    };
    let cases: [(&str, Vec<Instruction>); 6] = [
        (
            "copied through registers",
            vec![
                call(),
                mov(RCX, RAX),
                mov(RBX, RDX),
                mov(RAX, RCX),
                mov(RDX, RBX),
            ],
        ),
        (
            "copied through the stack",
            vec![
                mov(RBP, RSP),
                call(),
                spill(16, RAX),
                spill(8, RDX),
                reload(RAX, 16),
                reload(RDX, 8),
            ],
        ),
        (
            "copied through memory",
            vec![
                mov(RBX, RSI),
                call(),
                store(RBX, RDX),
                add(RAX, 1),
                load(RDX, reg(RBX, 8)),
            ],
        ),
        ("computed with", vec![call(), add(RAX, 1), add(RDX, 1)]),
        (
            "as the first half",
            vec![
                call(),
                mov(RCX, RAX),
                mov(RBX, RDX),
                mov(RAX, RBX),
                mov(RDX, RCX),
            ],
        ),
        (
            "kept where a conditional move is skipped",
            vec![mov(RBX, RSI), call(), keep_unless_zero, add(RAX, 1)],
        ),
    ];
    for (what, instructions) in cases {
        let code = render(&[instructions], None);
        assert!(!code.contains("__int128"), "{what}:\n{code}");
        assert!(code.contains("return "), "{what}:\n{code}");
    }
}

/// `if (x) p = g(x); return p;`: one way into the `ret` is enough.
#[test]
fn a_callee_half_of_one_path_is_no_half_of_any() {
    let code = render_flow(
        &[
            (vec![mov(RCX, RDI), mov(RBX, RSI)], End::IfZero(2)),
            (vec![call(), mov(RCX, RAX), mov(RBX, RDX)], End::Next),
            (vec![mov(RAX, RCX), mov(RDX, RBX)], End::Return),
        ],
        None,
    );
    assert!(!code.contains("__int128"), "{code}");
}

/// A call takes only its own second register: a half the function kept over it,
/// or wrote after it, is still one.
#[test]
fn a_half_a_callee_did_not_touch_stays_one() {
    let all_ones = set(
        reg(RDX, 8),
        PcodeOpcode::IntOr,
        vec![reg(RDX, 8), cst(-1, 8)],
    );
    let cases: [(&str, Vec<Instruction>); 4] = [
        (
            "kept in a register",
            vec![mov(RBX, RSI), call(), add(RAX, 1), mov(RDX, RBX)],
        ),
        (
            "kept on the stack",
            vec![
                mov(RBP, RSP),
                spill(8, RSI),
                call(),
                add(RAX, 1),
                reload(RDX, 8),
            ],
        ),
        (
            "written over the callee's",
            vec![
                mov(RBP, RSP),
                mov(RBX, RSI),
                call(),
                spill(8, RDX),
                spill(8, RBX),
                add(RAX, 1),
                reload(RDX, 8),
            ],
        ),
        ("a constant", vec![call(), add(RAX, 1), all_ones]),
    ];
    for (what, instructions) in cases {
        let code = render(&[instructions], None);
        assert!(returns_two_halves(&code), "{what}:\n{code}");
        assert!(code.contains("<< 64"), "{what}:\n{code}");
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

/// `rcx` and `r8` hold the result and one `ret` moves them into place. Each way
/// into it once had a `return` of its own with the first half alone:
/// `return v1;`, of a function declared `unsigned __int128`.
#[test]
fn each_way_into_a_shared_return_carries_both_halves() {
    let moves = vec![mov(RAX, RCX), mov(RDX, R8)];
    let code = render_flow(
        &[
            (vec![mov(RCX, RDI), mov(R8, RSI)], End::IfZero(2)),
            (
                vec![load(RCX, reg(RSI, 8)), load(R8, reg(RDI, 8))],
                End::Next,
            ),
            (moves, End::Return),
        ],
        None,
    );
    assert!(returns_two_halves(&code), "{code}");
    let returns = code.matches("return ").count();
    assert_eq!(code.matches("<< 64").count(), returns, "{code}");
}

/// `mov ebx, esi; mov eax, esi; if (x) call g; movsxd rcx, ebx; mov edx, eax;
/// mov rax, rcx; ret`. The way past the call has a copy of the `ret`, and there
/// `ebx` read as all of `rbx`: a cast of that to 64 bits extended nothing, and
/// `(long long)(int)param_2` came out as `param_2`.
#[test]
fn a_shared_return_extends_its_halves_on_every_way() {
    let mov_32 = |to, from| {
        let mut ops = set(reg(to, 4), PcodeOpcode::Copy, vec![reg(from, 4)]);
        ops.extend(set(reg(to, 8), PcodeOpcode::IntZExt, vec![reg(to, 4)]));
        ops
    };
    for (extension, by_sign) in [(PcodeOpcode::IntSExt, true), (PcodeOpcode::IntZExt, false)] {
        let widen = set(reg(RCX, 8), extension, vec![reg(RBX, 4)]);
        let code = render_flow(
            &[
                (vec![mov_32(RBX, RSI), mov_32(RAX, RSI)], End::IfZero(2)),
                (vec![call()], End::Next),
                (vec![widen, mov_32(RDX, RAX), mov(RAX, RCX)], End::Return),
            ],
            None,
        );
        assert!(returns_two_halves(&code), "{code}");
        let returns: Vec<_> = code.lines().filter(|line| line.contains("<< 64")).collect();
        assert_eq!(returns.len(), 2, "{code}");
        for line in returns {
            let (_, low) = line.split_once("<< 64").unwrap();
            assert_eq!(low.contains("(int)"), by_sign, "{code}");
        }
    }
}

/// `mov rax, rdi; mov al, cl` leaves seven bytes of `rdi` in `rax`, and the
/// same goes for `rdx`. The byte alone was returned as the whole half.
#[test]
fn a_byte_written_into_a_half_keeps_the_others() {
    let set_byte = |to| set(reg(to, 1), PcodeOpcode::Copy, vec![reg(RCX, 1)]);
    for changed in [RAX, RDX] {
        let body = vec![mov(RAX, RDI), mov(RDX, RSI), set_byte(changed)];
        let code = render(&[body], None);
        assert!(returns_two_halves(&code), "{code}");
        for part in ["param_1", "param_2", "param_4"] {
            assert!(code.matches(part).count() >= 2, "{part} is lost:\n{code}");
        }
    }
}

/// The same in an earlier block, where only the plan of composed reads sees
/// the two writes. It took the bytes `rdx` has at a `ret` for unread.
#[test]
fn a_byte_written_before_a_branch_keeps_the_others() {
    let set_byte = set(reg(RSI, 1), PcodeOpcode::Copy, vec![reg(RCX, 1)]);
    let code = render_flow(
        &[
            (vec![set_byte], End::IfZero(2)),
            (vec![mov(RAX, RDI), mov(RDX, RSI)], End::Return),
            (vec![mov(RAX, RDI), clear_edx()], End::Return),
        ],
        None,
    );
    assert!(returns_two_halves(&code), "{code}");
    for part in ["param_2", "param_4"] {
        assert!(code.matches(part).count() >= 2, "{part} is lost:\n{code}");
    }
}

/// `if (!x) return g(x); return {x, y};`: nothing says that `g` returns two
/// registers, and its result was one half of a function that does.
#[test]
fn a_tail_call_leaves_the_second_register_unknown() {
    let code = render_flow(
        &[
            (vec![], End::IfZero(2)),
            (vec![mov(RAX, RDI), mov(RDX, RSI)], End::Return),
            (vec![], End::TailCall),
        ],
        None,
    );
    assert!(!code.contains("__int128"), "{code}");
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
            struct_types: [
                layout("One", 8),
                layout("Two", 16),
                layout("Three", 24),
                // A Rust tuple, which is no C pointer to anything.
                layout("(*const u8, usize)", 16),
            ]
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
    for two_registers in [
        "Two",
        "unsigned __int128",
        "(*const u8, usize)",
        "a_type_nothing_describes",
    ] {
        let code = render_declared(two_registers);
        assert!(code.contains("<< 64"), "{two_registers}:\n{code}");
    }
}
