//! A function returns a value only if the ABI return register is written on
//! every path to a `ret`. A path that reaches `ret` with the register
//! untouched returns nothing, however the other paths use the register.

use super::*;

const BASE: u64 = 0x5000;

fn op(
    seq: u32,
    address: u64,
    opcode: PcodeOpcode,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

/// `ret`: the operand is the return address, popped off the stack on x86-64
/// and held in the link register on AArch64. A `ret` that took a value
/// operand would hand that value back itself and say nothing about the
/// return register.
fn ret(seq: u32, address: u64, abi: CallingConvention) -> Vec<PcodeOp> {
    if abi == CallingConvention::AArch64 {
        return vec![op(
            seq,
            address,
            PcodeOpcode::Return,
            None,
            vec![aarch64_link()],
        )];
    }
    vec![
        op(
            seq,
            address,
            PcodeOpcode::Load,
            Some(uniq(0x100, 8)),
            vec![cst(3, 8), reg(0x20, 8)],
        ),
        op(
            seq,
            address,
            PcodeOpcode::Return,
            None,
            vec![uniq(0x100, 8)],
        ),
    ]
}

/// `x30`, AArch64's link register.
fn aarch64_link() -> Varnode {
    reg(0x40f0, 8)
}

/// `if (flag) return;` over a block that writes the return register and
/// returns: entry (optionally writing it first), then an early-exit `ret`
/// and a `rax = 7; ret` arm.
fn early_exit_over_writing_arm(
    entry_writes_return_register: bool,
    abi: CallingConvention,
) -> PcodeFunction {
    let entry_address = BASE;
    let writing_arm = BASE + 0x8;
    let early_exit = BASE + 0x10;
    let mut entry_ops = Vec::new();
    if entry_writes_return_register {
        entry_ops.push(op(
            0,
            entry_address,
            PcodeOpcode::Copy,
            Some(reg(0x0, 8)),
            vec![cst(1, 8)],
        ));
    }
    entry_ops.push(op(
        1,
        entry_address,
        PcodeOpcode::CBranch,
        None,
        vec![cst(early_exit as i64, 8), reg(0x206, 1)],
    ));
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: entry_address,
                successors: vec![],
                ops: entry_ops,
            },
            PcodeBasicBlock {
                index: 1,
                start_address: writing_arm,
                successors: vec![],
                ops: [
                    vec![op(
                        2,
                        writing_arm,
                        PcodeOpcode::Copy,
                        Some(reg(0x0, 8)),
                        vec![cst(7, 8)],
                    )],
                    ret(3, writing_arm, abi),
                ]
                .concat(),
            },
            PcodeBasicBlock {
                index: 2,
                start_address: early_exit,
                successors: vec![],
                ops: ret(4, early_exit, abi),
            },
        ],
    }
}

fn render(func: &PcodeFunction, abi: CallingConvention) -> String {
    crate::midend::render_mechanical_preview(func, "f", BASE, &preview_options_for(abi))
        .expect("preview render")
}

#[test]
fn a_path_to_ret_that_never_writes_the_return_register_makes_the_function_void() {
    let code = render(
        &early_exit_over_writing_arm(false, CallingConvention::SystemVAmd64),
        CallingConvention::SystemVAmd64,
    );
    assert!(!code.contains("return 7"), "{code}");
    assert!(
        code.lines().any(|line| line.starts_with("void ")),
        "the early exit leaves the return register untouched, so nothing is returned:\n{code}"
    );
}

#[test]
fn the_return_register_written_before_the_split_keeps_the_value_return() {
    let code = render(
        &early_exit_over_writing_arm(true, CallingConvention::SystemVAmd64),
        CallingConvention::SystemVAmd64,
    );
    assert!(
        !code.lines().any(|line| line.starts_with("void ")),
        "every path to a ret has written the register:\n{code}"
    );
}

#[test]
fn an_argument_register_left_untouched_is_the_argument_handed_back() {
    // On AArch64 the return register `x0` is also the first argument
    // register: a path that never writes it returns the argument.
    assert!(
        crate::midend::cspec::register_namer_for_abi(CallingConvention::AArch64)
            .is_return_target_register(&aarch64_link()),
        "the fixture's `ret` operand is the link register"
    );
    let code = render(
        &early_exit_over_writing_arm(false, CallingConvention::AArch64),
        CallingConvention::AArch64,
    );
    assert!(
        !code.lines().any(|line| line.starts_with("void ")),
        "{code}"
    );
}

/// `*rdi = 1`, then a return whose target is put together from the two popped
/// halves, as AVR's `RET` does, whose return address is big-endian on a
/// little-endian machine.
#[test]
fn a_return_address_put_together_from_popped_bytes_is_not_a_result() {
    let (rdi, rsp) = (reg(0x38, 8), reg(0x20, 8));
    let store = op(
        0,
        BASE,
        PcodeOpcode::Store,
        None,
        vec![cst(3, 8), rdi, cst(1, 1)],
    );
    let leave = [
        (
            PcodeOpcode::Load,
            Some(uniq(0x100, 8)),
            vec![cst(3, 8), rsp.clone()],
        ),
        (PcodeOpcode::IntAdd, Some(rsp.clone()), vec![rsp, cst(8, 8)]),
        (
            PcodeOpcode::IntLeft,
            Some(uniq(0x108, 8)),
            vec![uniq(0x100, 8), cst(32, 4)],
        ),
        (
            PcodeOpcode::IntRight,
            Some(uniq(0x110, 8)),
            vec![uniq(0x100, 8), cst(32, 4)],
        ),
        (
            PcodeOpcode::IntOr,
            Some(uniq(0x118, 8)),
            vec![uniq(0x108, 8), uniq(0x110, 8)],
        ),
        (PcodeOpcode::Return, None, vec![uniq(0x118, 8)]),
    ];
    let ops = std::iter::once(store)
        .chain(
            (1..)
                .zip(leave)
                .map(|(seq, (opcode, output, inputs))| op(seq, BASE + 4, opcode, output, inputs)),
        )
        .collect();
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: BASE,
            successors: vec![],
            ops,
        }],
    };
    let code = render(&func, CallingConvention::SystemVAmd64);
    assert!(
        code.lines().any(|line| line.starts_with("void ")),
        "nothing here writes `rax`, and the popped address is no result:\n{code}"
    );
    assert!(!code.contains("<<"), "{code}");
}

/// `xmm0`, SysV's floating-point return register and first float argument.
fn xmm0() -> Varnode {
    reg(0x1100, 8)
}

#[test]
fn a_float_return_register_that_is_also_an_argument_register_is_not_judged_by_rax() {
    // One arm computes a result in `rax` and `xmm0`; the early exit leaves
    // everything alone. `xmm0` carries the first float argument in, so the early exit
    // may be handing that argument back: the integer register being
    // unwritten there proves nothing.
    let abi = CallingConvention::SystemVAmd64;
    let mut func = early_exit_over_writing_arm(false, abi);
    let arm_address = func.blocks[1].start_address;
    func.blocks[1].ops.insert(
        1,
        op(
            9,
            arm_address,
            PcodeOpcode::Copy,
            Some(xmm0()),
            vec![cst(7, 8)],
        ),
    );
    let mut options = preview_options_for(abi);
    options.cspec_float_return_offset = Some(0x1100);
    let code = crate::midend::render_mechanical_preview(&func, "f", BASE, &options)
        .expect("preview render");
    assert!(
        !code.lines().any(|line| line.starts_with("void ")),
        "a function that works in xmm0 may return it on every path:\n{code}"
    );
}

const TAIL_TARGET: u64 = 0x6000;

/// `if (flag) return; goto ext;` -- the second arm leaves by a jump to an
/// import, so its result is the import's. The entry optionally writes the
/// return register first.
fn early_exit_over_tail_call(entry_writes_return_register: bool) -> PcodeFunction {
    let abi = CallingConvention::SystemVAmd64;
    let tail_arm = BASE + 0x8;
    let early_exit = BASE + 0x10;
    let mut entry_ops = Vec::new();
    if entry_writes_return_register {
        entry_ops.push(op(
            0,
            BASE,
            PcodeOpcode::Copy,
            Some(reg(0x0, 8)),
            vec![cst(1, 8)],
        ));
    }
    entry_ops.push(op(
        1,
        BASE,
        PcodeOpcode::CBranch,
        None,
        vec![cst(early_exit as i64, 8), reg(0x206, 1)],
    ));
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: BASE,
                successors: vec![],
                ops: entry_ops,
            },
            PcodeBasicBlock {
                index: 1,
                start_address: tail_arm,
                successors: vec![],
                ops: vec![op(
                    2,
                    tail_arm,
                    PcodeOpcode::Branch,
                    None,
                    vec![cst(TAIL_TARGET as i64, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: early_exit,
                successors: vec![],
                ops: ret(3, early_exit, abi),
            },
        ],
    }
}

fn render_with_import(func: &PcodeFunction) -> String {
    render_with_import_for(func, CallingConvention::SystemVAmd64)
}

fn render_with_import_for(func: &PcodeFunction, abi: CallingConvention) -> String {
    render_with_import_returning(func, abi, false)
}

fn render_with_import_returning(
    func: &PcodeFunction,
    abi: CallingConvention,
    returns_void: bool,
) -> String {
    let mut context = PreviewTypeContext::default();
    context
        .call_targets
        .insert(TAIL_TARGET, "ext_call".to_string());
    context.call_target_refs.insert(
        TAIL_TARGET,
        CallTargetRef {
            address: Some(TAIL_TARGET),
            symbol: "ext_call".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );
    context.call_prototype_summaries.insert(
        "ext_call".to_string(),
        NirCallPrototypeSummary {
            min_arity: 0,
            max_arity: 0,
            locked_exact_arity: Some(0),
            returns_void,
            ..Default::default()
        },
    );
    render_mlil_preview_with_context(func, "f", BASE, &preview_options_for(abi), Some(&context))
        .expect("preview render")
}

#[test]
fn a_tail_call_in_a_function_that_returns_nothing_is_a_call_statement() {
    let code = render_with_import(&early_exit_over_tail_call(false));
    assert!(
        !code.contains("return ext_call"),
        "the function returns nothing on its early exit, so the jump's result is not its result:\n{code}"
    );
    assert!(code.contains("ext_call("), "the call stays:\n{code}");
    assert!(code.lines().any(|line| line.starts_with("void ")), "{code}");
}

#[test]
fn a_tail_call_in_a_function_that_returns_a_value_keeps_the_value() {
    let code = render_with_import(&early_exit_over_tail_call(true));
    assert!(code.contains("return ext_call("), "{code}");
}

/// `if (flag) goto ext; ext(); return;` -- no instruction here writes the
/// return register, and the callee the calling arm uses is `call_target`.
fn call_beside_tail_call(call_target: u64, abi: CallingConvention) -> PcodeFunction {
    let calling_arm = BASE + 0x8;
    let tail_arm = BASE + 0x10;
    let mut calling_ops = vec![op(
        1,
        calling_arm,
        PcodeOpcode::Call,
        None,
        vec![cst(call_target as i64, 8)],
    )];
    calling_ops.extend(ret(2, calling_arm + 0x4, abi));
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: BASE,
                successors: vec![],
                ops: vec![op(
                    0,
                    BASE,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(tail_arm as i64, 8), reg(0x206, 1)],
                )],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: calling_arm,
                successors: vec![],
                ops: calling_ops,
            },
            PcodeBasicBlock {
                index: 2,
                start_address: tail_arm,
                successors: vec![],
                ops: vec![op(
                    3,
                    tail_arm,
                    PcodeOpcode::Branch,
                    None,
                    vec![cst(TAIL_TARGET as i64, 8)],
                )],
            },
        ],
    }
}

/// One arm hands `ext`'s result out by jumping to it, so the arm that calls it
/// and returns hands that result out too.
#[test]
fn a_call_beside_a_tail_call_to_the_same_callee_is_returned() {
    for abi in [CallingConvention::SystemVAmd64, CallingConvention::AArch64] {
        let code = render_with_import_for(&call_beside_tail_call(TAIL_TARGET, abi), abi);
        assert!(code.contains("return ext_call("), "{code}");
        assert!(
            !code.lines().any(|line| line.trim() == "return;"),
            "the calling arm returns what the callee left:\n{code}"
        );
    }
}

/// A callee declared to return nothing leaves no value to hand on.
#[test]
fn a_void_callee_beside_its_tail_call_has_no_result_to_return() {
    for abi in [CallingConvention::SystemVAmd64, CallingConvention::AArch64] {
        let code =
            render_with_import_returning(&call_beside_tail_call(TAIL_TARGET, abi), abi, true);
        assert!(!code.contains("= ext_call("), "{code}");
    }
}

/// `if (flag) { rax = 1 }` falling into one shared `ret`: the arm that skips
/// the write reaches the `ret` with the register untouched, so the shared
/// return -- and the edge of the arm that wrote it -- returns nothing.
fn diamond_into_shared_ret() -> PcodeFunction {
    let writing_arm = BASE + 0x8;
    let join = BASE + 0x10;
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: BASE,
                successors: vec![],
                ops: vec![op(
                    0,
                    BASE,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(join as i64, 8), reg(0x206, 1)],
                )],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: writing_arm,
                successors: vec![],
                ops: vec![
                    op(
                        1,
                        writing_arm,
                        PcodeOpcode::Copy,
                        Some(reg(0x0, 8)),
                        vec![cst(1, 8)],
                    ),
                    op(
                        2,
                        writing_arm,
                        PcodeOpcode::Branch,
                        None,
                        vec![cst(join as i64, 8)],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: join,
                successors: vec![],
                ops: ret(3, join, CallingConvention::SystemVAmd64),
            },
        ],
    }
}

#[test]
fn a_shared_ret_one_arm_reaches_without_writing_the_register_returns_nothing() {
    let code = render(&diamond_into_shared_ret(), CallingConvention::SystemVAmd64);
    assert!(
        !code.contains("return 1"),
        "the arm that skips the write reaches the same `ret`:\n{code}"
    );
    assert!(code.lines().any(|line| line.starts_with("void ")), "{code}");
}

/// A user operation is a call to the builder, and the value of a call that is
/// not the ABI's is not returned. One that only computes a value is an
/// ordinary definition of the return register.
#[test]
fn a_pure_user_operation_defines_the_returned_value() {
    let abi = CallingConvention::AArch64;
    let d = |n: u64| reg(0x5000 + n * 0x20, 8);
    for (name, inputs, want) in [
        ("roundeven", vec![d(0)], "return roundeven("),
        ("lane_add", vec![d(0), d(1), cst(2, 1)], "return lane_add("),
        ("fused_multiply_add", vec![d(0), d(1), d(2)], " * "),
        ("negate_unless_nan", vec![d(0)], "return -"),
    ] {
        let mut ops = vec![op(
            0,
            BASE,
            PcodeOpcode::CallOther,
            Some(d(0)),
            [vec![cst(9, 4)], inputs].concat(),
        )];
        ops.extend(ret(1, BASE + 4, abi));
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: BASE,
                successors: vec![],
                ops,
            }],
        };
        let mut options = preview_options_for(abi);
        options.userops.insert(9, name.to_string());
        let code = crate::midend::render_mechanical_preview(&func, "f", BASE, &options)
            .expect("preview render");
        assert!(code.contains(want), "{name}:\n{code}");
        assert!(
            name == "lane_add" || code.contains("double f("),
            "{name}:\n{code}"
        );
        assert!(!code.contains("fused"), "{name}:\n{code}");
        assert!(!code.contains("negate"), "{name}:\n{code}");
    }
}

/// One AArch64 block: `before`, a user operation named `name` that writes
/// `x3` (through a temporary when `through_unique`, as a specification that
/// computes into one does), `after`, `ret`.
fn around_a_user_operation(
    name: &str,
    through_unique: bool,
    before: Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>,
    after: Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>,
) -> String {
    let abi = CallingConvention::AArch64;
    let x = |n: u64| reg(0x4000 + n * 8, 8);
    let value = if through_unique { uniq(0x900, 8) } else { x(3) };
    let mut body = before;
    body.push((
        PcodeOpcode::CallOther,
        Some(value.clone()),
        vec![cst(9, 4), x(4), x(5), cst(2, 4)],
    ));
    if through_unique {
        body.push((PcodeOpcode::Copy, Some(x(3)), vec![value]));
    }
    body.extend(after);
    let mut ops: Vec<PcodeOp> = body
        .into_iter()
        .zip(0u32..)
        .map(|((opcode, output, inputs), seq)| {
            op(seq, BASE + u64::from(seq) * 4, opcode, output, inputs)
        })
        .collect();
    let seq = ops.len() as u32;
    ops.extend(ret(seq, BASE + u64::from(seq) * 4, abi));
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: BASE,
            successors: vec![],
            ops,
        }],
    };
    let mut options = preview_options_for(abi);
    options.userops.insert(9, name.to_string());
    crate::midend::render_mechanical_preview(&func, "f", BASE, &options).expect("preview render")
}

/// `name` with each local replaced by what its one assignment gives it.
fn assigned_value<'a>(code: &'a str, mut name: &'a str) -> &'a str {
    for _ in 0..code.lines().count() {
        let value = code.lines().find_map(|line| {
            let line = line.trim().strip_prefix(name)?;
            line.strip_prefix(" = ")?.strip_suffix(';')
        });
        match value {
            Some(value) => name = value,
            None => break,
        }
    }
    name
}

/// What `code` returns.
fn returned_value(code: &str) -> Option<&str> {
    let value = code
        .lines()
        .find_map(|line| line.trim().strip_prefix("return ")?.strip_suffix(';'))?;
    Some(assigned_value(code, value))
}

/// The arguments `code` passes to the function at `0x401100`.
fn passed_arguments(code: &str) -> Vec<&str> {
    let call = code
        .lines()
        .filter(|line| !line.starts_with("extern "))
        .find_map(|line| line.split_once("sub_401100(")?.1.split_once(");"));
    let Some((arguments, _)) = call else {
        return Vec::new();
    };
    arguments
        .split(", ")
        .map(|argument| assigned_value(code, argument))
        .collect()
}

/// The names that stand for a value and nothing else.
const VALUE_USEROPS: [&str; 4] = ["lane_add", "lane_zext", "roundeven", "round_to_integral"];

/// `{ r0 = add(r0, r1); r3 = memubh(r2) } jumpr r31`: the sum is returned,
/// whatever a later operation computes into another register.
#[test]
fn a_value_user_operation_does_not_clobber_the_return_register() {
    let x = |n: u64| reg(0x4000 + n * 8, 8);
    let render = |name: &str, through_unique: bool| {
        let sum = (PcodeOpcode::IntAdd, Some(x(0)), vec![x(0), x(1)]);
        around_a_user_operation(name, through_unique, vec![sum], vec![])
    };
    for name in VALUE_USEROPS {
        for through_unique in [false, true] {
            let code = render(name, through_unique);
            assert_eq!(
                returned_value(&code),
                Some("param_1 + param_2"),
                "{name} (through a temporary: {through_unique}):\n{code}"
            );
        }
    }
    // A user operation that nothing defines may do what a call does.
    let code = render("mystery_op", false);
    assert!(code.lines().any(|line| line.starts_with("void ")), "{code}");
}

/// The arguments staged before a value operation still reach the call after
/// it.
#[test]
fn a_value_user_operation_does_not_end_the_argument_scan() {
    let x = |n: u64| reg(0x4000 + n * 8, 8);
    let render = |name: &str, through_unique: bool| {
        let arguments = vec![
            (PcodeOpcode::Copy, Some(x(0)), vec![cst(5, 8)]),
            (PcodeOpcode::Copy, Some(x(1)), vec![cst(7, 8)]),
        ];
        let call = (PcodeOpcode::Call, None, vec![cst(0x40_1100, 8)]);
        around_a_user_operation(name, through_unique, arguments, vec![call])
    };
    for name in VALUE_USEROPS {
        for through_unique in [false, true] {
            let code = render(name, through_unique);
            assert_eq!(
                passed_arguments(&code),
                ["5", "7"],
                "{name} (through a temporary: {through_unique}):\n{code}"
            );
        }
    }
    let code = render("mystery_op", false);
    assert_ne!(passed_arguments(&code), ["5", "7"], "{code}");
}

/// One instruction of a single-block function.
type Instruction = Vec<(PcodeOpcode, Varnode, Vec<Varnode>)>;

/// One block on a 32-bit ABI with two integer return registers, followed by a
/// `ret`.
fn render_return_block(
    abi: CallingConvention,
    big_endian: bool,
    instructions: Vec<Instruction>,
) -> String {
    let mut options = preview_options_for(abi);
    options.is_big_endian = big_endian;
    let mut ops = Vec::new();
    for (index, instruction) in instructions.into_iter().enumerate() {
        for (opcode, output, inputs) in instruction {
            let address = BASE + 4 * index as u64;
            ops.push(op(ops.len() as u32, address, opcode, Some(output), inputs));
        }
    }
    let address = BASE + 0x100;
    ops.push(op(
        ops.len() as u32,
        address,
        PcodeOpcode::Return,
        None,
        vec![cst(0, 4)],
    ));
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: BASE,
            successors: vec![],
            ops,
        }],
    };
    crate::midend::render_mechanical_preview(&func, "f", BASE, &options).expect("preview render")
}

fn assert_one_register_result(shape: &str, code: &str) {
    assert!(
        !code.contains("unsigned long long") && !code.contains("<< 32"),
        "{shape}: a dead value in the second return register is not a high or low word:\n{code}"
    );
}

/// PPC32 `subfc` writes a difference only for its carry. The `r4` it leaves
/// behind is never read, like the low word of a wide result.
#[test]
fn a_dead_ppc32_difference_is_not_half_of_the_result() {
    let abi = CallingConvention::PowerPc32;
    let [r3, r4, r5, r9] = [0xc, 0x10, 0x14, 0x24].map(|offset| reg(offset, 4));
    let carry = uniq(0x100, 1);
    let bit = uniq(0x108, 4);
    let subfc = |minuend: &Varnode| {
        vec![
            (
                PcodeOpcode::IntLessEqual,
                carry.clone(),
                vec![r4.clone(), minuend.clone()],
            ),
            (
                PcodeOpcode::IntSub,
                r4.clone(),
                vec![minuend.clone(), r4.clone()],
            ),
        ]
    };
    let carry_bit = || (PcodeOpcode::IntZExt, bit.clone(), vec![carry.clone()]);
    let shapes: [(&str, Vec<Instruction>); 4] = [
        (
            "a < b",
            vec![
                subfc(&r3),
                vec![
                    carry_bit(),
                    (
                        PcodeOpcode::IntAdd,
                        r3.clone(),
                        vec![r5.clone(), bit.clone()],
                    ),
                ],
            ],
        ),
        (
            "c - (a < b)",
            vec![
                subfc(&r3),
                vec![
                    carry_bit(),
                    (
                        PcodeOpcode::IntSub,
                        r3.clone(),
                        vec![bit.clone(), cst(1, 4)],
                    ),
                ],
                vec![(
                    PcodeOpcode::IntAdd,
                    r3.clone(),
                    vec![r5.clone(), r3.clone()],
                )],
            ],
        ),
        (
            "s = a + b; (s < b) + c",
            vec![
                vec![(
                    PcodeOpcode::IntAdd,
                    r9.clone(),
                    vec![r3.clone(), r4.clone()],
                )],
                subfc(&r9),
                vec![
                    carry_bit(),
                    (
                        PcodeOpcode::IntSub,
                        r3.clone(),
                        vec![r5.clone(), bit.clone()],
                    ),
                ],
            ],
        ),
        (
            "gtty",
            vec![
                subfc(&cst(0, 4)),
                vec![(
                    PcodeOpcode::Copy,
                    r3.clone(),
                    vec![cst(i64::from(u32::MAX), 4)],
                )],
                vec![carry_bit()],
            ],
        ),
    ];
    for (shape, instructions) in shapes {
        assert_one_register_result(shape, &render_return_block(abi, true, instructions));
    }
}

/// `u32 r = p[0]; (void)p[1]; return r;` with a volatile `p`: the second load
/// is for its effect, and nothing reads `v1`.
#[test]
fn a_dead_mips32_load_is_not_half_of_the_result() {
    let abi = CallingConvention::Mips32;
    let [v0, v1] = [0x8, 0xc].map(|offset| reg(offset, 4));
    let a0 = reg(int_params_for(abi)[0], 4);
    let next = uniq(0x100, 4);
    for big_endian in [true, false] {
        let code = render_return_block(
            abi,
            big_endian,
            vec![
                vec![(PcodeOpcode::Load, v0.clone(), vec![cst(0, 4), a0.clone()])],
                vec![
                    (
                        PcodeOpcode::IntAdd,
                        next.clone(),
                        vec![a0.clone(), cst(4, 4)],
                    ),
                    (PcodeOpcode::Load, v1.clone(), vec![cst(0, 4), next.clone()]),
                ],
            ],
        );
        assert_one_register_result("volatile load", &code);
    }
}

/// `-O0` `((u64)a * b) >> 32`: `multu` leaves the low product in `v1`, and
/// only the high word is moved on to `v0`.
#[test]
fn a_dead_mips32_low_product_is_not_half_of_the_result() {
    let abi = CallingConvention::Mips32;
    let [v0, v1, t1] = [0x8, 0xc, 0x24].map(|offset| reg(offset, 4));
    let params = int_params_for(abi);
    let [a0, a1] = [reg(params[0], 4), reg(params[1], 4)];
    for big_endian in [true, false] {
        let code = render_return_block(
            abi,
            big_endian,
            vec![
                vec![(
                    PcodeOpcode::IntMult,
                    v1.clone(),
                    vec![a0.clone(), a1.clone()],
                )],
                vec![(
                    PcodeOpcode::IntXor,
                    v0.clone(),
                    vec![a0.clone(), a1.clone()],
                )],
                vec![(PcodeOpcode::Copy, t1.clone(), vec![v0.clone()])],
                vec![(PcodeOpcode::Copy, v0.clone(), vec![t1.clone()])],
            ],
        );
        assert_one_register_result("high product", &code);
    }
}
