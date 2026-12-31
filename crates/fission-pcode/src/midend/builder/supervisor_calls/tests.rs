//! Supervisor calls in functions built from p-code.
use super::*;
use crate::PcodeBasicBlock;
use crate::midend::orchestrate::builder_names::render_mlil_preview;
use crate::midend::support::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};

const RAX: u64 = 0x00;
const RCX: u64 = 0x08;
const RDX: u64 = 0x10;
const RBX: u64 = 0x18;
const RSP: u64 = 0x20;
const RSI: u64 = 0x30;
const RDI: u64 = 0x38;
const R8: u64 = 0x80;
const R9: u64 = 0x88;
const R10: u64 = 0x90;
const R12: u64 = 0xa0;
/// The carry flag.
const CARRY: u64 = 0x200;

type Op = (PcodeOpcode, Option<Varnode>, Vec<Varnode>);

fn sized(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn register(offset: u64) -> Varnode {
    sized(offset, 8)
}

fn condition() -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
        ..sized(0x9000, 1)
    }
}

fn set(offset: u64, value: i64) -> Op {
    (
        PcodeOpcode::Copy,
        Some(register(offset)),
        vec![Varnode::constant(value, 8)],
    )
}

fn copy(to: u64, from: u64) -> Op {
    (PcodeOpcode::Copy, Some(register(to)), vec![register(from)])
}

fn call() -> Op {
    (PcodeOpcode::Call, None, vec![Varnode::constant(0x9000, 8)])
}

fn syscall() -> Op {
    (PcodeOpcode::CallOther, None, vec![Varnode::constant(5, 4)])
}

fn ret() -> Op {
    (PcodeOpcode::Return, None, vec![Varnode::constant(0, 8)])
}

fn branch(block: u64) -> Op {
    (
        PcodeOpcode::Branch,
        None,
        vec![Varnode::constant(0x1000 + block as i64 * 0x100, 8)],
    )
}

/// Go to `block` when `offset` is zero.
fn branch_if_zero(offset: u64, block: u64) -> [Op; 2] {
    [
        (
            PcodeOpcode::IntEqual,
            Some(condition()),
            vec![register(offset), Varnode::constant(0, 8)],
        ),
        (
            PcodeOpcode::CBranch,
            None,
            vec![
                Varnode::constant(0x1000 + block as i64 * 0x100, 8),
                condition(),
            ],
        ),
    ]
}

/// `op`, unless `offset` is zero: one instruction with the branch around it.
fn unless_zero(offset: u64, op: Op) -> [Op; 3] {
    let [is_zero, (opcode, output, inputs)] = branch_if_zero(offset, 0);
    let mut inputs = inputs;
    inputs[0] = Varnode::constant(NEXT, 8);
    [is_zero, (opcode, output, inputs), op]
}

/// A supervisor call as x86-64 lifts it: the address to return to is in `rcx`.
fn syscall_and_return() -> [Op; 2] {
    [set(RCX, NEXT), syscall()]
}

/// Stands for the address of the next instruction. The operation that has it
/// belongs to the instruction of the one behind it.
const NEXT: i64 = -1;

/// Render the blocks, each with its successors, as one System V function. An
/// operation is an instruction, but for those with [`NEXT`].
fn render(blocks: Vec<(Vec<Op>, Vec<u32>)>) -> String {
    let mut seq = 0;
    let blocks = (0u32..)
        .zip(blocks)
        .map(|(index, (ops, successors))| {
            let start = 0x1000 + u64::from(index) * 0x100;
            let mut next = start;
            let ops = (ops.into_iter())
                .map(|(opcode, output, mut inputs)| {
                    seq += 1;
                    let address = next;
                    match inputs.first_mut() {
                        Some(input) if input.constant_val == NEXT => {
                            input.constant_val = address as i64 + 4;
                        }
                        _ => next += 4,
                    }
                    PcodeOp {
                        seq_num: seq,
                        opcode,
                        address,
                        output,
                        inputs,
                        asm_mnemonic: None,
                    }
                })
                .collect();
            PcodeBasicBlock {
                index,
                start_address: start,
                successors,
                ops,
            }
        })
        .collect();
    let mut options = MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        format: "ELF64".to_string(),
        calling_convention: CallingConvention::SystemVAmd64,
        sections: vec![(0x1000, 0x2000)],
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options.userops.insert(5, "syscall".to_string());
    let code =
        render_mlil_preview(&PcodeFunction { blocks }, "enters", 0x1000, &options).expect("render");
    code
}

/// What `code` has between `before` and `after`.
fn the_argument<'c>(code: &'c str, before: &str, after: &str) -> &'c str {
    code.split_once(before)
        .and_then(|(_, rest)| rest.split_once(after))
        .map_or_else(|| panic!("{code}"), |(argument, _)| argument)
}

#[test]
fn a_register_one_path_writes_is_not_printed_as_its_entry_value() {
    // if (rdi) rsi = f(); write(1, rsi, 3);
    let code = render(vec![
        (branch_if_zero(RDI, 2).to_vec(), vec![2, 1]),
        (vec![call(), copy(RSI, RAX)], vec![2]),
        (
            vec![set(RAX, 1), set(RDI, 1), set(RDX, 3), syscall(), ret()],
            vec![],
        ),
    ]);
    let argument = the_argument(&code, "syscall(1, 1, ", ", 3)");
    assert!(code.contains(&format!("{argument} = param_2;")), "{code}");
    let (_, on_the_path) = code.split_once("if (param_1) {").expect(&code);
    let (on_the_path, _) = on_the_path.split_once('}').expect(&code);
    assert!(on_the_path.contains(&format!(" {argument} = ")), "{code}");
}

#[test]
fn writes_on_every_path_reach_the_call_through_one_variable() {
    // rsi = rdi ? rdx + 8 : 77
    let code = render(vec![
        (branch_if_zero(RDI, 2).to_vec(), vec![2, 1]),
        (
            vec![
                (
                    PcodeOpcode::IntAdd,
                    Some(register(RSI)),
                    vec![register(RDX), Varnode::constant(8, 8)],
                ),
                branch(3),
            ],
            vec![3],
        ),
        (vec![set(RSI, 77)], vec![3]),
        (
            vec![set(RAX, 1), set(RDI, 1), set(RDX, 3), syscall(), ret()],
            vec![],
        ),
    ]);
    let argument = the_argument(&code, "syscall(1, 1, ", ", 3)");
    assert!(
        code.contains(&format!("{argument} = 77;")) || argument.contains('?'),
        "{code}"
    );
    assert!(!argument.contains("param_2"), "{code}");
}

#[test]
fn a_register_a_loop_advances_is_its_parameter() {
    // do { write(1, rsi, 3); rsi += 3; } while (!r8);
    let code = render(vec![
        (vec![set(RDX, 3)], vec![1]),
        (vec![set(RAX, 1), set(RDI, 1), syscall()], vec![2]),
        (
            [
                vec![(
                    PcodeOpcode::IntAdd,
                    Some(register(RSI)),
                    vec![register(RSI), Varnode::constant(3, 8)],
                )],
                branch_if_zero(R8, 1).to_vec(),
            ]
            .concat(),
            vec![1, 3],
        ),
        (vec![ret()], vec![]),
    ]);
    assert!(code.contains("syscall(1, 1, param_2, "), "{code}");
    assert!(code.contains("param_2 += "), "{code}");
}

#[test]
fn a_loop_back_to_the_first_block_also_brings_the_entry_value() {
    // do { close(rdi); rdi = rsi; } while (!rdx);
    let code = render(vec![
        (vec![set(RAX, 3), syscall(), branch(1)], vec![1]),
        (
            [vec![copy(RDI, RSI)], branch_if_zero(RDX, 0).to_vec()].concat(),
            vec![0, 2],
        ),
        (vec![ret()], vec![]),
    ]);
    assert!(!code.contains("syscall(3, param_2)"), "{code}");
    assert!(
        code.contains("syscall(3, UNRECOVERED_ARG())")
            || (code.contains("syscall(3, param_1)") && code.contains("param_1 = param_2")),
        "{code}"
    );
}

#[test]
fn a_register_an_earlier_call_clobbered_is_no_argument() {
    let code = render(vec![(
        vec![
            set(RDI, 3),
            set(RSI, 5),
            call(),
            set(RAX, 39),
            syscall(),
            ret(),
        ],
        vec![],
    )]);
    assert!(code.contains("syscall(39)"), "{code}");
}

#[test]
fn an_earlier_supervisor_call_hands_its_arguments_back() {
    let code = render(vec![(
        vec![
            set(RAX, 1),
            set(RDI, 1),
            set(RSI, 77),
            set(RDX, 3),
            syscall(),
            set(RAX, 1),
            set(RDI, 2),
            syscall(),
            ret(),
        ],
        vec![],
    )]);
    assert!(code.contains("syscall(1, 1, 77, 3)"), "{code}");
    assert!(code.contains("syscall(1, 2, 77, 3)"), "{code}");
}

#[test]
fn untouched_registers_below_a_loaded_one_are_arguments() {
    let code = render(vec![(
        vec![copy(R10, RCX), set(RAX, 9), syscall(), ret()],
        vec![],
    )]);
    assert!(
        code.contains("syscall(9, param_1, param_2, param_3, param_4)"),
        "{code}"
    );
}

#[test]
fn a_register_another_operation_reads_is_not_loaded_for_the_call() {
    // `rdx` is set early for the call after `getpid`.
    let code = render(vec![(
        vec![set(RDX, 3), set(RAX, 39), syscall(), call(), ret()],
        vec![],
    )]);
    assert!(code.contains("syscall(39)"), "{code}");
}

#[test]
fn a_byte_of_a_register_is_not_the_register() {
    let code = render(vec![(
        vec![
            (
                PcodeOpcode::Copy,
                Some(sized(RDI, 1)),
                vec![Varnode::constant(3, 1)],
            ),
            set(RAX, 60),
            syscall(),
            ret(),
        ],
        vec![],
    )]);
    assert!(code.contains("syscall(60, UNRECOVERED_ARG())"), "{code}");
}

#[test]
fn a_copy_of_a_register_one_path_wrote_is_not_its_entry_value() {
    // if (rdi) rdi = f(); setuid(rdi); setresuid(rdi, rdi, rdi);
    let code = render(vec![
        (branch_if_zero(RDI, 2).to_vec(), vec![2, 1]),
        (vec![call(), copy(RDI, RAX)], vec![2]),
        (
            vec![
                set(RAX, 105),
                syscall(),
                copy(RSI, RDI),
                copy(RDX, RDI),
                set(RAX, 117),
                syscall(),
                ret(),
            ],
            vec![],
        ),
    ]);
    let argument = the_argument(&code, "syscall(105, ", ")");
    assert_ne!(argument, "param_1", "{code}");
    assert!(code.contains(&format!("{argument} = param_1;")), "{code}");
    assert!(
        code.contains(&format!("syscall(117, {argument}, {argument}, {argument})")),
        "{code}"
    );
}

#[test]
fn a_register_is_read_where_its_copy_was_made() {
    // rdx = edi; rdx += rdi; rsi = rdi + rdx; rax = rdi; syscall
    let code = render(vec![(
        vec![
            (
                PcodeOpcode::IntSExt,
                Some(register(RDX)),
                vec![sized(RDI, 4)],
            ),
            (
                PcodeOpcode::IntAdd,
                Some(register(RDX)),
                vec![register(RDX), register(RDI)],
            ),
            (
                PcodeOpcode::IntAdd,
                Some(register(RSI)),
                vec![register(RDI), register(RDX)],
            ),
            copy(RAX, RDI),
            syscall(),
            ret(),
        ],
        vec![],
    )]);
    let sum = the_argument(&code, ", param_1 + ", ", ");
    assert!(
        code.contains(&format!("{sum} = (long long)(int)param_1 + param_1;")),
        "{code}"
    );
    assert!(
        code.contains(&format!(
            "syscall(param_1, param_1, param_1 + {sum}, {sum})"
        )),
        "{code}"
    );
}

#[test]
fn an_argument_is_read_after_what_the_instruction_writes_first() {
    // rcx ^= rdi; rdi = rcx; rsi = rdx;
    // if (rdx) { syscall(237, rdi); syscall(33); } else rsi = 3;
    // syscall(19, rdi, rsi);
    //
    // The body has the return address of the second call in the variable of
    // the first `rcx`.
    let code = render(vec![
        (
            [
                vec![
                    (
                        PcodeOpcode::IntXor,
                        Some(register(RCX)),
                        vec![register(RCX), register(RDI)],
                    ),
                    copy(RSI, RDX),
                    copy(RDI, RCX),
                ],
                branch_if_zero(RDX, 3).to_vec(),
            ]
            .concat(),
            vec![3, 1],
        ),
        (
            [
                vec![set(RAX, 237)],
                syscall_and_return().to_vec(),
                vec![set(RAX, 33)],
                syscall_and_return().to_vec(),
            ]
            .concat(),
            vec![2],
        ),
        (
            [
                vec![set(RAX, 19)],
                syscall_and_return().to_vec(),
                vec![ret()],
            ]
            .concat(),
            vec![],
        ),
        (vec![set(RSI, 3), branch(2)], vec![2]),
    ]);
    let arguments = the_argument(&code, "syscall(33, ", ")");
    let is_number = arguments.starts_with(|first: char| first.is_ascii_digit());
    assert!(!is_number, "{code}");
}

#[test]
fn the_result_of_a_call_is_not_the_number_of_the_next() {
    // r = syscall(12, 0); if (r) r = syscall(12, 1); syscall(3, r);
    let code = render(vec![
        (
            [
                vec![set(RDI, 0), set(RAX, 12), syscall()],
                branch_if_zero(RAX, 2).to_vec(),
            ]
            .concat(),
            vec![2, 1],
        ),
        (vec![set(RDI, 1), set(RAX, 12), syscall()], vec![2]),
        (vec![copy(RDI, RAX), set(RAX, 3), syscall(), ret()], vec![]),
    ]);
    let result = the_argument(&code, "syscall(3, ", ")");
    assert!(
        code.contains(&format!("{result} = syscall(12, 0);")),
        "{code}"
    );
    let if_not_zero = the_argument(&code, &format!("if ({result}) {{"), "}");
    let second = the_argument(if_not_zero, "", " = syscall(12, 1);").trim();
    assert!(
        if_not_zero.contains(&format!("{result} = {second};")),
        "{code}"
    );
}

#[test]
fn a_call_number_chosen_on_two_paths_is_not_a_result() {
    // r = syscall(rsi ? 32 : 33); syscall(3, r);
    let code = render(vec![
        (branch_if_zero(RSI, 2).to_vec(), vec![2, 1]),
        (vec![set(RAX, 32), branch(3)], vec![3]),
        (vec![set(RAX, 33)], vec![3]),
        (
            vec![syscall(), copy(RDI, RAX), set(RAX, 3), syscall(), ret()],
            vec![],
        ),
    ]);
    let result = the_argument(&code, "syscall(3, ", ")");
    assert!(
        code.contains(&format!("{result} = syscall(param_2 ? 32 : 33);")),
        "{code}"
    );
}

#[test]
fn the_body_is_the_one_lowered_without_arguments() {
    // do { n = read(rdi, rsi, rdx); if (n) { rsi += n; rdx -= n } } while (rdx); return n;
    let code = render(vec![
        (vec![set(R8, 0)], vec![1]),
        (
            [
                vec![set(RAX, 0), syscall()],
                branch_if_zero(RAX, 3).to_vec(),
            ]
            .concat(),
            vec![3, 2],
        ),
        (
            [
                vec![
                    (
                        PcodeOpcode::IntAdd,
                        Some(register(R8)),
                        vec![register(R8), register(RAX)],
                    ),
                    (
                        PcodeOpcode::IntAdd,
                        Some(register(RSI)),
                        vec![register(RSI), register(RAX)],
                    ),
                    (
                        PcodeOpcode::IntSub,
                        Some(register(RDX)),
                        vec![register(RDX), register(RAX)],
                    ),
                ],
                vec![(
                    PcodeOpcode::IntNotEqual,
                    Some(condition()),
                    vec![register(RDX), Varnode::constant(0, 8)],
                )],
                vec![(
                    PcodeOpcode::CBranch,
                    None,
                    vec![Varnode::constant(0x1100, 8), condition()],
                )],
            ]
            .concat(),
            vec![1, 3],
        ),
        (vec![copy(RAX, R8), ret()], vec![]),
    ]);
    let count = the_argument(&code, "if (!", ")");
    for line in [
        format!("{count} = syscall(0, param_1, param_2, param_3);"),
        format!("param_2 += {count};"),
        format!("param_3 -= {count};"),
    ] {
        assert!(code.contains(&line), "{line}: {code}");
    }
}

#[test]
fn a_loop_of_calls_keeps_the_count_it_returns() {
    // for (n = 0; 0 < rdx; ) { r = read(rdi, rsi + n, rdx - n); if (r <= 0) break;
    //     n += r; if (rdx <= n) break; } close(rdi); return n;
    let branch_if = |opcode: PcodeOpcode, a: Varnode, b: Varnode, block: u64| {
        let [(_, output, _), branch] = branch_if_zero(RAX, block);
        vec![(opcode, output, vec![a, b]), branch]
    };
    let zero = || Varnode::constant(0, 8);
    let code = render(vec![
        (
            branch_if(PcodeOpcode::IntSLessEqual, register(RDX), zero(), 5),
            vec![5, 1],
        ),
        (
            vec![copy(R10, RSI), copy(R9, RDX), set(R8, 0), set(RBX, 0)],
            vec![2],
        ),
        (
            [
                vec![
                    (
                        PcodeOpcode::IntAdd,
                        Some(register(RSI)),
                        vec![register(R10), register(R8)],
                    ),
                    copy(RDX, R9),
                    (
                        PcodeOpcode::IntSub,
                        Some(register(RDX)),
                        vec![register(RDX), register(R8)],
                    ),
                    copy(RAX, RBX),
                    syscall(),
                ],
                branch_if(PcodeOpcode::IntSLessEqual, register(RAX), zero(), 4),
            ]
            .concat(),
            vec![4, 3],
        ),
        (
            [
                vec![(
                    PcodeOpcode::IntAdd,
                    Some(register(R8)),
                    vec![register(R8), register(RAX)],
                )],
                branch_if(PcodeOpcode::IntSLess, register(R8), register(R9), 2),
            ]
            .concat(),
            vec![2, 4],
        ),
        (vec![set(RAX, 3), syscall(), copy(RAX, R8), ret()], vec![]),
        (vec![set(R8, 0), branch(4)], vec![4]),
    ]);
    let count = the_argument(&code, "return ", ";");
    let starts = code.matches(&format!("{count} = 0;")).count();
    assert_eq!(starts, 2, "{code}");
    assert!(code.contains("syscall(3, param_1, "), "{code}");
}

#[test]
fn a_choice_by_a_condition_of_the_branch_is_not_made_after_it() {
    // r10 = rcx; if (r10) r9 = syscall(39); else r10 = syscall(41);
    // rdi = r9 - rsi; r8 = r10; syscall(3, rdi, rsi, rdx, r10, r8, r9);
    //
    // The body chooses between the values of r10 by r10 itself.
    let code = render(vec![
        (
            [vec![copy(R10, RCX)], branch_if_zero(R10, 2).to_vec()].concat(),
            vec![2, 1],
        ),
        (
            vec![set(RAX, 39), syscall(), copy(R9, RAX), branch(3)],
            vec![3],
        ),
        (vec![set(RAX, 41), syscall(), copy(R10, RAX)], vec![3]),
        (
            vec![
                copy(RDI, R9),
                (
                    PcodeOpcode::IntSub,
                    Some(register(RDI)),
                    vec![register(RDI), register(RSI)],
                ),
                copy(R8, R10),
                set(RAX, 3),
                syscall(),
                ret(),
            ],
            vec![],
        ),
    ]);
    for call in code.split("syscall(3, ").skip(1) {
        let (arguments, _) = call.split_once(");").expect(&code);
        let arguments: Vec<&str> = arguments.split(", ").collect();
        assert_eq!(arguments[3], arguments[4], "{code}");
    }
    assert!(code.contains("syscall(3, "), "{code}");
}

#[test]
fn a_variable_a_guarded_write_assigns_is_followed_around_the_loop() {
    // r8 = rsi; if (rdx) r8 = rcx; do { rdi = r8; r8 = syscall(3, rdi); } while (!r9);
    let code = render(vec![
        (
            [
                vec![copy(R8, RSI)],
                unless_zero(RDX, copy(R8, RCX)).to_vec(),
            ]
            .concat(),
            vec![1],
        ),
        (
            [
                vec![copy(RDI, R8), set(RAX, 3), syscall(), copy(R8, RAX)],
                branch_if_zero(R9, 1).to_vec(),
            ]
            .concat(),
            vec![1, 2],
        ),
        (vec![ret()], vec![]),
    ]);
    let followed = the_argument(&code, "syscall(3, ", ")");
    assert!(
        code.contains(&format!("{followed} = param_3 ? param_4 : param_2;")),
        "{code}"
    );
    let in_the_loop = the_argument(&code, "do {", "}");
    let result = the_argument(in_the_loop, "", " = syscall(3, ").trim();
    assert!(
        in_the_loop.contains(&format!("{followed} = {result};")),
        "{code}"
    );
}

#[test]
fn a_flag_of_a_register_one_path_wrote_is_not_of_its_entry_value() {
    // if (!rdi) rdi = f(); rsi = carry(rdi, 5); if (rdx) rdi = 7;
    // do { rdi = syscall(3, rdi, rsi); } while (!r8);
    let code = render(vec![
        (branch_if_zero(RDI, 3).to_vec(), vec![3, 1]),
        (
            [
                vec![
                    (
                        PcodeOpcode::IntCarry,
                        Some(sized(CARRY, 1)),
                        vec![register(RDI), Varnode::constant(5, 8)],
                    ),
                    (
                        PcodeOpcode::IntZExt,
                        Some(register(RSI)),
                        vec![sized(CARRY, 1)],
                    ),
                ],
                unless_zero(RDX, set(RDI, 7)).to_vec(),
            ]
            .concat(),
            vec![2],
        ),
        (
            [
                vec![set(RAX, 3), syscall(), copy(RDI, RAX)],
                branch_if_zero(R8, 2).to_vec(),
            ]
            .concat(),
            vec![2, 4],
        ),
        (vec![call(), copy(RDI, RAX), branch(1)], vec![1]),
        (vec![ret()], vec![]),
    ]);
    assert!(code.contains("syscall(3, UNRECOVERED_ARG())"), "{code}");
}

#[test]
fn a_value_from_a_block_the_prelude_lowered_reaches_the_call() {
    // rsi = 7; if (rdi) { rsi = 9; rdi = r8; } rdx = rdi + 5; syscall(3, rdi, rsi, rdx);
    let code = render(vec![
        (
            [vec![set(RSI, 7)], branch_if_zero(RDI, 2).to_vec()].concat(),
            vec![2, 1],
        ),
        (vec![set(RSI, 9), copy(RDI, R8)], vec![2]),
        (
            vec![
                (
                    PcodeOpcode::IntAdd,
                    Some(register(RDX)),
                    vec![register(RDI), Varnode::constant(5, 8)],
                ),
                set(RAX, 3),
                syscall(),
                ret(),
            ],
            vec![],
        ),
    ]);
    let arguments = the_argument(&code, "syscall(3, ", ")");
    let followed = arguments.split(", ").nth(1).expect(&code);
    for value in [7, 9] {
        assert!(code.contains(&format!("{followed} = {value};")), "{code}");
    }
}

#[test]
fn a_value_pushed_before_a_call_is_not_read_back() {
    // The body takes the push for an argument of the call and leaves the
    // store out.
    //
    // push(syscall(39)); f(); pop(rdi); syscall(3, rdi);
    let space = || Varnode::constant(3, 8);
    let push = |value: Varnode| -> [Op; 2] {
        [
            (
                PcodeOpcode::IntSub,
                Some(register(RSP)),
                vec![register(RSP), Varnode::constant(8, 8)],
            ),
            (
                PcodeOpcode::Store,
                None,
                vec![space(), register(RSP), value],
            ),
        ]
    };
    let code = render(vec![(
        [
            vec![set(RAX, 39), syscall()],
            push(register(RAX)).to_vec(),
            // The call returns to the load.
            push(Varnode::constant(0x101c, 8)).to_vec(),
            vec![
                call(),
                (
                    PcodeOpcode::Load,
                    Some(register(RDI)),
                    vec![space(), register(RSP)],
                ),
                (
                    PcodeOpcode::IntAdd,
                    Some(register(RSP)),
                    vec![register(RSP), Varnode::constant(8, 8)],
                ),
                set(RAX, 3),
                syscall(),
                ret(),
            ],
        ]
        .concat(),
        vec![],
    )]);
    assert!(code.contains("syscall(3, UNRECOVERED_ARG())"), "{code}");
}

#[test]
fn a_variable_nothing_assigns_is_worth_nothing() {
    // r12 = rbx; f(); syscall(3, r12);
    let code = render(vec![(
        vec![
            copy(R12, RBX),
            call(),
            copy(RDI, R12),
            set(RAX, 3),
            syscall(),
            ret(),
        ],
        vec![],
    )]);
    assert!(code.contains("syscall(3, UNRECOVERED_ARG())"), "{code}");
}

#[test]
fn a_choice_by_a_branch_not_every_path_takes_is_not_made() {
    // if (rdi && rcx >= 0) r8 = rdx; else { r8 = syscall(39); syscall(40); }
    // syscall(3, r8);
    //
    // The body takes the value `rcx < 0` stands for, whatever `rdi` is.
    let is_negative = [
        (
            PcodeOpcode::IntSLess,
            Some(condition()),
            vec![register(RCX), Varnode::constant(0, 8)],
        ),
        (
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(0x1300, 8), condition()],
        ),
    ];
    let code = render(vec![
        (branch_if_zero(RDI, 3).to_vec(), vec![3, 1]),
        (is_negative.to_vec(), vec![3, 2]),
        (vec![copy(R8, RDX), branch(4)], vec![4]),
        (
            vec![
                set(RAX, 39),
                syscall(),
                copy(R8, RAX),
                set(RAX, 40),
                syscall(),
            ],
            vec![4],
        ),
        (vec![copy(RDI, R8), set(RAX, 3), syscall(), ret()], vec![]),
    ]);
    let followed = the_argument(&code, "syscall(3, ", ")");
    assert!(code.contains(&format!("{followed} = param_3;")), "{code}");
    let (before, _) = code.split_once(" = syscall(39);").expect(&code);
    let result = before.rsplit(char::is_whitespace).next().expect(&code);
    assert!(code.contains(&format!("{followed} = {result};")), "{code}");
}
