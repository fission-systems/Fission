//! A user operation that only computes a value, and one that keeps every
//! register but its output while touching memory or ordering, are not calls:
//! the return value set before them and the arguments staged before them
//! survive, and an ordered one stays where it was.

use super::*;

const BASE: u64 = 0x5000;
const CALLEE: i64 = 0x40_1100;
const AARCH64: &str = "AARCH64:LE:64:v8A";
const X86_64: &str = "x86:LE:64:default";

type Op = (PcodeOpcode, Option<Varnode>, Vec<Varnode>);

/// One block of `body` and a `ret`, rendered with the userop table `userops`
/// of `language`, classed when `classify` as the decompiler classes it.
fn render_with(
    abi: CallingConvention,
    language: &str,
    userops: &[(u32, &str)],
    body: &[Op],
    classify: bool,
) -> String {
    let mut ops: Vec<PcodeOp> = body
        .iter()
        .zip(0u32..)
        .map(|((opcode, output, inputs), seq)| PcodeOp {
            seq_num: seq,
            opcode: *opcode,
            address: BASE + u64::from(seq) * 4,
            output: output.clone(),
            inputs: inputs.clone(),
            asm_mnemonic: None,
        })
        .collect();
    let mut seq = ops.len() as u32;
    let mut push = |opcode, output, inputs| {
        ops.push(PcodeOp {
            seq_num: seq,
            opcode,
            address: BASE + u64::from(body.len() as u32) * 4,
            output,
            inputs,
            asm_mnemonic: None,
        });
        seq += 1;
    };
    if abi == CallingConvention::AArch64 {
        push(PcodeOpcode::Return, None, vec![reg(0x40f0, 8)]);
    } else {
        push(
            PcodeOpcode::Load,
            Some(uniq(0x100, 8)),
            vec![cst(3, 8), reg(0x20, 8)],
        );
        push(PcodeOpcode::Return, None, vec![uniq(0x100, 8)]);
    }
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: BASE,
            successors: vec![],
            ops,
        }],
    };
    let mut options = preview_options_for(abi);
    options.sections = vec![(0x60_1000, 0x60_2000)];
    for &(index, name) in userops {
        options.userops.insert(index, name.to_string());
    }
    if classify {
        options.userop_classes =
            fission_sleigh::runtime::userop_classes(language, &options.userops).into();
    }
    crate::midend::render_mechanical_preview(&func, "f", BASE, &options).expect("preview render")
}

fn aarch64(userops: &[(u32, &str)], body: &[Op]) -> String {
    render_with(CallingConvention::AArch64, AARCH64, userops, body, true)
}

fn x86_64(userops: &[(u32, &str)], body: &[Op]) -> String {
    render_with(CallingConvention::SystemVAmd64, X86_64, userops, body, true)
}

/// AArch64 `x0..`.
fn x(n: u64) -> Varnode {
    reg(0x4000 + n * 8, 8)
}

const RAX: u64 = 0x0;
const RDX: u64 = 0x10;
const RBX: u64 = 0x18;
const RSI: u64 = 0x30;
const RDI: u64 = 0x38;

fn copy(output: Varnode, value: i64) -> Op {
    let size = output.size;
    (PcodeOpcode::Copy, Some(output), vec![cst(value, size)])
}

/// The four bytes of `value` at `offset`.
fn half(output: Varnode, value: Varnode, offset: i64) -> Op {
    (
        PcodeOpcode::SubPiece,
        Some(output),
        vec![value, cst(offset, 4)],
    )
}

fn add(output: Varnode, a: Varnode, b: Varnode) -> Op {
    (PcodeOpcode::IntAdd, Some(output), vec![a, b])
}

fn load(output: Varnode, address: Varnode) -> Op {
    (PcodeOpcode::Load, Some(output), vec![cst(3, 8), address])
}

fn store(address: Varnode, value: Varnode) -> Op {
    (PcodeOpcode::Store, None, vec![cst(3, 8), address, value])
}

fn userop(index: i64, output: Option<Varnode>, args: Vec<Varnode>) -> Op {
    let mut inputs = vec![cst(index, 4)];
    inputs.extend(args);
    (PcodeOpcode::CallOther, output, inputs)
}

fn call() -> Op {
    (PcodeOpcode::Call, None, vec![cst(CALLEE, 8)])
}

/// The lines of the body that mention `needle`, by number.
fn lines_with(code: &str, needle: &str) -> Vec<usize> {
    code.lines()
        .enumerate()
        .filter(|(_, line)| !line.starts_with("extern ") && line.contains(needle))
        .map(|(n, _)| n)
        .collect()
}

#[track_caller]
fn line_of(code: &str, needle: &str) -> usize {
    match lines_with(code, needle)[..] {
        [line] => line,
        ref lines => panic!("`{needle}` is on lines {lines:?}, not once:\n{code}"),
    }
}

/// The one line that is the statement `statement`.
#[track_caller]
fn statement_line(code: &str, statement: &str) -> usize {
    let lines: Vec<usize> = code
        .lines()
        .enumerate()
        .filter(|(_, line)| line.trim() == statement)
        .map(|(n, _)| n)
        .collect();
    match lines[..] {
        [line] => line,
        ref lines => panic!("`{statement}` is on lines {lines:?}, not once:\n{code}"),
    }
}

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

fn returned_value(code: &str) -> Option<&str> {
    let value = code
        .lines()
        .find_map(|line| line.trim().strip_prefix("return ")?.strip_suffix(';'))?;
    Some(assigned_value(code, value))
}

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

/// AArch64 ordered operations with no output, and one with an output, each as
/// its userop name and call arguments.
fn aarch64_ordered() -> [(&'static str, Option<Varnode>, Vec<Varnode>); 5] {
    [
        ("DataMemoryBarrier", None, vec![cst(2, 4), cst(3, 4)]),
        ("Yield", None, vec![]),
        ("Hint_Prefetch", None, vec![x(4), cst(0, 4)]),
        ("ExclusiveMonitorPass", Some(x(3)), vec![x(4), cst(8, 4)]),
        ("SVE_ld1w", Some(x(3)), vec![x(4), x(5)]),
    ]
}

#[test]
fn an_ordered_user_operation_keeps_the_return_value() {
    for (name, output, args) in aarch64_ordered() {
        let body = [add(x(0), x(0), x(1)), userop(9, output, args)];
        let code = aarch64(&[(9, name)], &body);
        assert_eq!(
            returned_value(&code),
            Some("param_1 + param_2"),
            "{name}:\n{code}"
        );
        line_of(&code, &format!("{name}("));
    }
}

#[test]
fn an_ordered_user_operation_keeps_the_call_arguments() {
    for (name, output, args) in aarch64_ordered() {
        let body = [
            copy(x(0), 5),
            copy(x(1), 7),
            userop(9, output, args),
            call(),
        ];
        let code = aarch64(&[(9, name)], &body);
        assert_eq!(passed_arguments(&code), ["5", "7"], "{name}:\n{code}");
        assert!(
            line_of(&code, &format!("{name}(")) < line_of(&code, "sub_401100("),
            "{name}:\n{code}"
        );
    }
}

/// Between two stores, and between a store and the load after it: the order
/// of the program is the order printed.
#[test]
fn an_ordered_user_operation_stays_between_the_accesses_around_it() {
    for (name, output, args) in aarch64_ordered() {
        let body = [
            store(x(0), cst(0x11, 4)),
            userop(9, output, args),
            store(x(1), cst(0x22, 4)),
        ];
        let code = aarch64(&[(9, name)], &body);
        let barrier = line_of(&code, &format!("{name}("));
        assert!(
            line_of(&code, "= 17;") < barrier && barrier < line_of(&code, "= 34;"),
            "{name}:\n{code}"
        );
    }
}

/// A value loaded before an ordering operation is the value loaded then: it
/// is not loaded again after it, to return it or to pass it on.
#[test]
fn a_value_loaded_before_an_ordered_user_operation_stays_loaded_before_it() {
    let barrier = || userop(9, None, vec![cst(2, 4), cst(3, 4)]);
    let table = [(9, "DataMemoryBarrier")];
    let loaded = |address: Varnode| load(reg(0x4000, 4), address);
    for (what, address) in [("a parameter", x(4)), ("a global", cst(0x60_1000, 8))] {
        for (use_, body) in [
            ("returned", vec![loaded(address.clone()), barrier()]),
            ("passed", vec![loaded(address.clone()), barrier(), call()]),
        ] {
            let code = aarch64(&table, &body);
            let barrier_line = line_of(&code, "DataMemoryBarrier(");
            let read = code
                .lines()
                .position(|line| !line.starts_with("extern ") && line.contains(" = *"))
                .or_else(|| {
                    code.lines()
                        .position(|line| line.contains(" = ") && line.contains("601000"))
                });
            assert!(
                read.is_some_and(|read| read < barrier_line),
                "{what}, {use_}:\n{code}"
            );
            let after: Vec<&str> = code.lines().skip(barrier_line + 1).collect();
            assert!(
                after
                    .iter()
                    .all(|line| !line.contains('*') && !line.contains("601000")),
                "{what}, {use_}: read again after the barrier:\n{code}"
            );
        }
    }
}

/// A global read as a register operand prints as the global's name, which is
/// a load wherever it lands: it is read before an ordered operation, not
/// after it.
#[test]
fn a_global_read_before_an_ordered_user_operation_is_not_read_after_it() {
    // A temporary in the runtime's numbering, so that space 3 is memory.
    let temporary = Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID,
        ..uniq(0x900, 8)
    };
    for (use_, register, tail) in [("returned", RAX, None), ("passed", RDI, Some(call()))] {
        let mut body = vec![
            copy(temporary.clone(), 0),
            (
                PcodeOpcode::Copy,
                Some(reg(register, 8)),
                vec![uniq(0x60_1000, 8)],
            ),
            userop(9, None, vec![]),
        ];
        body.extend(tail);
        let code = x86_64(&[(9, "LOCK")], &body);
        let lock = line_of(&code, "LOCK(");
        assert!(
            code.lines()
                .take(lock)
                .any(|line| line.contains(" = ") && line.contains("601000")),
            "{use_}:\n{code}"
        );
        assert!(
            code.lines()
                .skip(lock + 1)
                .all(|line| !line.contains("601000")),
            "{use_}: read again after the operation:\n{code}"
        );
    }
}

/// What was stored to a global before an ordered operation is not forwarded
/// past it: the operation may write memory or let another writer's store be
/// seen, so the global is read again.
#[test]
fn a_global_stored_before_an_ordered_user_operation_is_read_again_after_it() {
    let temporary = Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID,
        ..uniq(0x900, 8)
    };
    let global = || uniq(0x60_1000, 8);
    let copy_of = |output: Varnode, value: Varnode| (PcodeOpcode::Copy, Some(output), vec![value]);
    let returned = vec![copy_of(reg(RAX, 8), global())];
    let passed = vec![
        copy_of(reg(RSI, 8), global()),
        copy_of(reg(RDI, 8), reg(RSI, 8)),
        call(),
    ];
    for read in [returned, passed] {
        let mut body = vec![
            copy(temporary.clone(), 0),
            copy_of(global(), reg(RDI, 8)),
            userop(9, None, vec![]),
        ];
        body.extend(read);
        let code = x86_64(&[(9, "LOCK")], &body);
        let lock = line_of(&code, "LOCK(");
        assert!(
            code.lines()
                .skip(lock + 1)
                .any(|line| line.contains("601000")),
            "{code}"
        );
    }
}

#[test]
fn a_value_user_operation_of_the_table_is_a_value() {
    let tbl = |output: Varnode| userop(9, Some(output), vec![cst(0, 4), x(4), x(5)]);
    let table = [(9, "a64_TBL")];

    // Its result is returned, or the sum set before it is.
    let code = aarch64(&table, &[tbl(x(0))]);
    assert!(
        returned_value(&code).is_some_and(|value| value.starts_with("a64_TBL(")),
        "{code}"
    );
    let code = aarch64(&table, &[add(x(0), x(0), x(1)), tbl(x(3))]);
    assert_eq!(returned_value(&code), Some("param_1 + param_2"), "{code}");

    let code = aarch64(&table, &[copy(x(0), 5), copy(x(1), 7), tbl(x(3)), call()]);
    assert_eq!(passed_arguments(&code), ["5", "7"], "{code}");

    // Its result, stored, is computed once.
    let code = aarch64(
        &table,
        &[tbl(x(3)), store(x(0), x(3)), add(x(0), x(1), x(2))],
    );
    line_of(&code, "a64_TBL(");
}

/// Every name the family does not list keeps the output it has today, and so
/// does a name another family lists.
#[test]
fn an_unlisted_user_operation_is_still_a_call() {
    let cases: [(&str, CallingConvention, &str); 12] = [
        ("mystery_op", CallingConvention::AArch64, AARCH64),
        ("LOCK", CallingConvention::AArch64, AARCH64),
        ("crc32", CallingConvention::AArch64, AARCH64),
        ("CallSupervisor", CallingConvention::AArch64, AARCH64),
        ("UnkSytemRegRead", CallingConvention::AArch64, AARCH64),
        ("SVE_ptest", CallingConvention::AArch64, AARCH64),
        ("SoftwareBreakpoint", CallingConvention::AArch64, AARCH64),
        ("cpuid", CallingConvention::SystemVAmd64, X86_64),
        ("rdtscp", CallingConvention::SystemVAmd64, X86_64),
        ("syscall", CallingConvention::SystemVAmd64, X86_64),
        ("swi", CallingConvention::SystemVAmd64, X86_64),
        ("DataMemoryBarrier", CallingConvention::SystemVAmd64, X86_64),
    ];
    for (name, abi, language) in cases {
        let (result, a, b) = if abi == CallingConvention::AArch64 {
            (x(0), x(0), x(1))
        } else {
            (reg(RAX, 8), reg(RDI, 8), reg(RSI, 8))
        };
        for body in [
            vec![
                add(result.clone(), a.clone(), b.clone()),
                userop(9, None, vec![]),
            ],
            vec![
                copy(a.clone(), 5),
                copy(b.clone(), 7),
                userop(9, None, vec![]),
                call(),
            ],
        ] {
            let table = [(9, name)];
            assert_eq!(
                render_with(abi, language, &table, &body, true),
                render_with(abi, language, &table, &body, false),
                "{name}"
            );
        }
    }
}

/// `lock add [rdi], 1` as the SLEIGH constructor spells it, between the value
/// computed or staged and its use.
#[test]
fn a_locked_update_keeps_the_return_value_and_the_arguments() {
    let table = [(1, "LOCK"), (2, "UNLOCK")];
    let locked = || {
        vec![
            userop(1, None, vec![]),
            load(uniq(0x200, 4), reg(RDI, 8)),
            add(uniq(0x208, 4), uniq(0x200, 4), cst(1, 4)),
            store(reg(RDI, 8), uniq(0x208, 4)),
            userop(2, None, vec![]),
        ]
    };

    let mut body = vec![add(reg(RAX, 8), reg(RSI, 8), reg(RDX, 8))];
    body.extend(locked());
    let code = x86_64(&table, &body);
    assert_eq!(returned_value(&code), Some("param_2 + param_3"), "{code}");
    let update = line_of(&code, "+ 1");
    assert!(
        statement_line(&code, "LOCK();") < update && update < statement_line(&code, "UNLOCK();"),
        "{code}"
    );

    let mut body = vec![copy(reg(RSI, 8), 7), copy(reg(RDI, 8), 0x1000)];
    body.extend(locked());
    body.push(call());
    let code = x86_64(&table, &body);
    assert_eq!(passed_arguments(&code), ["(int *)(4096)", "7"], "{code}");
}

/// `crc32 eax, esi`: a value, so what it computes reaches the return and the
/// other registers keep what they had.
#[test]
fn an_x86_value_user_operation_is_returned() {
    let table = [(9, "crc32")];
    let code = x86_64(
        &table,
        &[userop(9, Some(reg(RAX, 4)), vec![reg(RDI, 4), reg(RSI, 4)])],
    );
    assert!(
        returned_value(&code).is_some_and(|value| value.starts_with("crc32(")),
        "{code}"
    );
}

/// `rdtsc` writes a temporary that registers take halves from: it is printed
/// once, and the arguments staged before it still reach the call.
#[test]
fn an_ordered_user_operation_with_an_output_keeps_the_arguments() {
    let body = [
        copy(reg(RDI, 8), 5),
        copy(reg(RSI, 8), 7),
        userop(9, Some(uniq(0x300, 8)), vec![]),
        half(reg(RBX, 4), uniq(0x300, 8), 4),
        half(reg(RAX, 4), uniq(0x300, 8), 0),
        call(),
    ];
    let code = x86_64(&[(9, "rdtsc")], &body);
    assert_eq!(passed_arguments(&code), ["5", "7"], "{code}");
    assert!(
        line_of(&code, "rdtsc()") < line_of(&code, "sub_401100("),
        "{code}"
    );
}

/// What an ordered operation reads out of the machine is read where the
/// operation is, not where its result is used.
#[test]
fn the_result_of_an_ordered_user_operation_is_computed_where_it_is() {
    let body = [
        userop(9, Some(uniq(0x300, 8)), vec![]),
        half(reg(RBX, 4), uniq(0x300, 8), 4),
        store(reg(RDI, 8), cst(0x11, 4)),
        (PcodeOpcode::IntZExt, Some(reg(RAX, 8)), vec![reg(RBX, 4)]),
    ];
    let code = x86_64(&[(9, "rdtsc")], &body);
    assert!(
        line_of(&code, "rdtsc()") < line_of(&code, "= 17;"),
        "{code}"
    );
}

/// Nor is it moved past a later ordering operation, whether it writes a
/// temporary or a register.
#[test]
fn the_result_of_an_ordered_user_operation_is_not_moved_past_another() {
    let barrier = || userop(10, None, vec![cst(2, 4), cst(3, 4)]);
    let table = [(9, "SVE_ld1w"), (10, "DataMemoryBarrier")];
    let through_temporary = vec![
        userop(9, Some(uniq(0x300, 8)), vec![x(4), x(5)]),
        (PcodeOpcode::Copy, Some(x(3)), vec![uniq(0x300, 8)]),
    ];
    let direct = vec![userop(9, Some(x(3)), vec![x(4), x(5)])];
    for mut body in [through_temporary, direct] {
        body.push(barrier());
        body.push((PcodeOpcode::Copy, Some(x(0)), vec![x(3)]));
        let code = aarch64(&table, &body);
        assert!(
            line_of(&code, "SVE_ld1w(") < line_of(&code, "DataMemoryBarrier("),
            "{code}"
        );
        assert!(
            returned_value(&code).is_some_and(|value| value.starts_with("SVE_ld1w(")),
            "{code}"
        );
    }
}

/// What an ordered operation writes to the return register is returned, and
/// the operation is performed once.
#[test]
fn an_ordered_user_operation_writing_the_return_register_is_performed_once() {
    let body = [userop(9, Some(x(0)), vec![x(4), x(5)])];
    let code = aarch64(&[(9, "SVE_ld1w")], &body);
    line_of(&code, "SVE_ld1w(");
    assert!(
        returned_value(&code).is_some_and(|value| value.starts_with("SVE_ld1w(")),
        "{code}"
    );
}

/// A RAM code address, as the lifter spells a branch target.
fn ram(offset: u64) -> Varnode {
    Varnode {
        space_id: 3,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

/// Where block `index` of [`render_blocks`] starts.
fn block_at(index: u32) -> u64 {
    BASE + u64::from(index) * 0x100
}

/// `blocks` of successors and ops, one instruction per op, rendered with the
/// userop table `userops` of `language`, classed when `classify` as the
/// decompiler classes it.
fn render_blocks(
    abi: CallingConvention,
    language: &str,
    userops: &[(u32, &str)],
    blocks: Vec<(Vec<u32>, Vec<Op>)>,
    classify: bool,
) -> String {
    let mut seq = 0;
    let blocks = blocks
        .into_iter()
        .zip(0u32..)
        .map(|((successors, body), index)| PcodeBasicBlock {
            index,
            start_address: block_at(index),
            successors,
            ops: body
                .into_iter()
                .zip(0u32..)
                .map(|((opcode, output, inputs), at)| {
                    seq += 1;
                    PcodeOp {
                        seq_num: seq - 1,
                        opcode,
                        address: block_at(index) + u64::from(at) * 4,
                        output,
                        inputs,
                        asm_mnemonic: None,
                    }
                })
                .collect(),
        })
        .collect();
    let func = PcodeFunction { blocks };
    let mut options = preview_options_for(abi);
    for &(index, name) in userops {
        options.userops.insert(index, name.to_string());
    }
    if classify {
        options.userop_classes =
            fission_sleigh::runtime::userop_classes(language, &options.userops).into();
    }
    crate::midend::render_mechanical_preview(&func, "f", BASE, &options).expect("preview render")
}

/// Every `return` has a line containing `needle` on the way to it: one
/// before it that is not inside a block already closed.
#[track_caller]
fn assert_before_every_return(code: &str, needle: &str) {
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    let returns: Vec<usize> = (0..lines.len())
        .filter(|&at| lines[at].starts_with("return"))
        .collect();
    assert!(!returns.is_empty(), "no return:\n{code}");
    for at in returns {
        let mut closed = 0usize;
        let found = lines[..at].iter().rev().any(|line| {
            if closed == 0 && !line.starts_with("extern ") && line.contains(needle) {
                return true;
            }
            for c in line.chars().rev() {
                match c {
                    '}' => closed += 1,
                    '{' => closed = closed.saturating_sub(1),
                    _ => {}
                }
            }
            false
        });
        assert!(
            found,
            "no `{needle}` before the return on line {at}:\n{code}"
        );
    }
}

/// `lock cmpxchg [rdi], edx`, whose two ends meet at the `UNLOCK` in the
/// block that returns: what is returned is the value compared with (`mov eax,
/// esi` before it), or the flag (`sete al; movzx eax, al` after it).
#[test]
fn a_locked_compare_exchange_is_unlocked_on_every_path() {
    let old = || uniq(0x200, 4);
    let equal = || uniq(0x208, 1);
    let zf = || reg(0x206, 1);
    let zext = |output: Varnode, input: Varnode| (PcodeOpcode::IntZExt, Some(output), vec![input]);
    for flag in [false, true] {
        let entry = vec![
            zext(reg(RAX, 8), reg(RSI, 4)),
            userop(1, None, vec![]),
            load(old(), reg(RDI, 8)),
            (PcodeOpcode::IntEqual, Some(zf()), vec![reg(RAX, 4), old()]),
            (PcodeOpcode::Copy, Some(equal()), vec![zf()]),
            (PcodeOpcode::CBranch, None, vec![ram(block_at(2)), equal()]),
        ];
        let different = vec![
            zext(reg(RAX, 8), old()),
            (PcodeOpcode::Branch, None, vec![ram(block_at(3))]),
        ];
        let same = vec![store(reg(RDI, 8), reg(RDX, 4))];
        let mut exit = vec![userop(2, None, vec![])];
        if flag {
            exit.push((PcodeOpcode::Copy, Some(reg(RAX, 1)), vec![zf()]));
            exit.push(zext(reg(RAX, 4), reg(RAX, 1)));
        }
        exit.push((
            PcodeOpcode::Load,
            Some(uniq(0x100, 8)),
            vec![cst(3, 8), reg(0x20, 8)],
        ));
        exit.push((PcodeOpcode::Return, None, vec![uniq(0x100, 8)]));
        let code = render_blocks(
            CallingConvention::SystemVAmd64,
            X86_64,
            &[(1, "LOCK"), (2, "UNLOCK")],
            vec![
                (vec![2, 1], entry),
                (vec![3], different),
                (vec![3], same),
                (vec![], exit),
            ],
            true,
        );
        assert_before_every_return(&code, "LOCK();");
        assert_before_every_return(&code, "UNLOCK();");
    }
}

/// `for (; a != end && *a; a++) clflush(a); return a;` as gcc -O1 lifts it
/// (flags nothing reads left out). Every returned value is copied after the
/// loop, so call and return recovery have nothing to recover across the
/// operation and classing it changes nothing. Scalar SSA emission in
/// particular still takes it for a barrier: admitting the registers live
/// across it gives the walked pointer a variable of the plan's own.
#[test]
fn an_ordered_user_operation_in_a_loop_does_not_change_how_the_loop_reads() {
    let (rdi, rsi, rsp) = (|| reg(RDI, 8), || reg(RSI, 8), || reg(0x20, 8));
    let zf = || reg(0x206, 1);
    let op = |opcode, output: Varnode, inputs: Vec<Varnode>| (opcode, Some(output), inputs);
    let branch =
        |to: u32, when: Varnode| (PcodeOpcode::CBranch, None, vec![ram(block_at(to)), when]);
    // `cmp a, b`: what is left in ZF.
    let compare = |a: Varnode, b: Varnode, size: u32, at: u64| {
        let (left, difference) = (uniq(at, size), uniq(at + 0x10, size));
        vec![
            op(PcodeOpcode::Copy, left.clone(), vec![a]),
            op(PcodeOpcode::IntSub, difference.clone(), vec![left, b]),
            op(PcodeOpcode::IntEqual, zf(), vec![difference, cst(0, size)]),
        ]
    };
    let ret = |value: Varnode| {
        vec![
            op(PcodeOpcode::Copy, reg(RAX, 8), vec![value]),
            load(uniq(0x100, 8), rsp()),
            add(rsp(), rsp(), cst(8, 8)),
            (PcodeOpcode::Return, None, vec![uniq(0x100, 8)]),
        ]
    };

    let mut entry = compare(rdi(), rsi(), 8, 0x200);
    entry.push(branch(4, zf()));
    let mut test_element = vec![load(uniq(0x300, 4), rdi())];
    test_element.extend(compare(uniq(0x300, 4), cst(0, 4), 4, 0x400));
    test_element.push(branch(5, zf()));
    let mut body = vec![
        load(uniq(0x500, 1), rdi()),
        userop(1, None, vec![uniq(0x500, 1)]),
        add(rdi(), rdi(), cst(4, 8)),
    ];
    body.extend(compare(rsi(), rdi(), 8, 0x600));
    body.push(op(PcodeOpcode::BoolNegate, uniq(0x700, 1), vec![zf()]));
    body.push(branch(1, uniq(0x700, 1)));
    let blocks = vec![
        (vec![4, 1], entry),
        (vec![5, 2], test_element),
        (vec![1, 3], body),
        (vec![], ret(rdi())),
        (vec![], ret(rsi())),
        (vec![], ret(rdi())),
    ];

    let render = |classify| {
        render_blocks(
            CallingConvention::SystemVAmd64,
            X86_64,
            &[(1, "clflush")],
            blocks.clone(),
            classify,
        )
    };
    let code = render(true);
    assert!(code.contains("clflush("), "{code}");
    assert_eq!(code, render(false));
}

/// Two value operations with the same name and inputs may compute different
/// values (an SVE `.b` and `.d` add lift alike), so each is performed.
#[test]
fn value_user_operations_with_the_same_inputs_are_not_merged() {
    let sum = |output: Varnode| userop(9, Some(output), vec![x(4), x(5)]);
    let body = [sum(x(2)), store(x(0), x(2)), sum(x(3)), store(x(1), x(3))];
    let code = aarch64(&[(9, "SVE_add")], &body);
    assert_eq!(lines_with(&code, "SVE_add(").len(), 2, "{code}");
}

const X86_32: &str = "x86:LE:32:default";
const ESP: u64 = 0x10;
const EBP: u64 = 0x14;

/// One 32-bit x86 block of `body`, each op at the address of its instruction,
/// with `LOCK` as userop 1.
fn x86_32(body: &[(u64, Op)]) -> String {
    let ops = body
        .iter()
        .zip(0u32..)
        .map(|((address, (opcode, output, inputs)), seq)| PcodeOp {
            seq_num: seq,
            opcode: *opcode,
            address: *address,
            output: output.clone(),
            inputs: inputs.clone(),
            asm_mnemonic: None,
        })
        .collect();
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x40_1000,
            successors: vec![],
            ops,
        }],
    };
    let mut options = preview_options_for(CallingConvention::X86_32);
    options.userops.insert(1, "LOCK".to_string());
    options.userop_classes =
        fission_sleigh::runtime::userop_classes(X86_32, &options.userops).into();
    crate::midend::render_mechanical_preview(&func, "f", 0x40_1000, &options)
        .expect("preview render")
}

fn store32(address: Varnode, value: Varnode) -> Op {
    (PcodeOpcode::Store, None, vec![cst(3, 4), address, value])
}

/// `add esp, k`.
fn add_esp(k: i64) -> Op {
    add(reg(ESP, 4), reg(ESP, 4), cst(k, 4))
}

/// `sub esp, k`.
fn sub_esp(k: i64) -> Op {
    (
        PcodeOpcode::IntSub,
        Some(reg(ESP, 4)),
        vec![reg(ESP, 4), cst(k, 4)],
    )
}

/// `push value` at `address`.
fn push32(address: u64, value: Varnode) -> [(u64, Op); 2] {
    [
        (address, sub_esp(4)),
        (address, store32(reg(ESP, 4), value)),
    ]
}

/// `call` at `address`: the return address stored, then the transfer.
fn call32(address: u64) -> [(u64, Op); 2] {
    [
        (address, store32(reg(ESP, 4), cst((address + 5) as i64, 4))),
        (address, (PcodeOpcode::Call, None, vec![cst(CALLEE, 4)])),
    ]
}

fn ret32(address: u64) -> (u64, Op) {
    (address, (PcodeOpcode::Return, None, vec![cst(0, 4)]))
}

/// `mov [esp], 17; mov [esp+4], 34; lock ...; call`.
#[test]
fn an_ordered_user_operation_keeps_x86_32_staged_stack_arguments() {
    let mut body = vec![
        (0x40_1000, store32(reg(ESP, 4), cst(17, 4))),
        (0x40_1004, add(uniq(0x300, 4), reg(ESP, 4), cst(4, 4))),
        (0x40_1004, store32(uniq(0x300, 4), cst(34, 4))),
        (0x40_100c, userop(1, None, vec![])),
    ];
    body.extend(call32(0x40_100f));
    body.push(ret32(0x40_1014));
    let code = x86_32(&body);
    assert_eq!(passed_arguments(&code), ["17", "34"], "{code}");
}

/// Arguments written into the incoming parameter slots before an indirect
/// call: `push ebp; mov ebp, esp; sub esp, 8; mov [ebp+8], 17; mov
/// [ebp+12], 34; lock ...; call eax`.
#[test]
fn an_ordered_user_operation_keeps_x86_32_restaged_arguments() {
    let slot = |offset: i64, temporary: u64| add(uniq(temporary, 4), reg(EBP, 4), cst(offset, 4));
    let mut body = push32(0x40_1000, reg(EBP, 4)).to_vec();
    body.extend([
        (
            0x40_1001,
            (PcodeOpcode::Copy, Some(reg(EBP, 4)), vec![reg(ESP, 4)]),
        ),
        (0x40_1003, sub_esp(8)),
        (0x40_1006, slot(8, 0x300)),
        (0x40_1006, store32(uniq(0x300, 4), cst(17, 4))),
        (0x40_100d, slot(12, 0x304)),
        (0x40_100d, store32(uniq(0x304, 4), cst(34, 4))),
        (0x40_1014, userop(1, None, vec![])),
        (0x40_1017, store32(reg(ESP, 4), cst(0x40_1019, 4))),
        (0x40_1017, (PcodeOpcode::CallInd, None, vec![reg(RAX, 4)])),
        ret32(0x40_1019),
    ]);
    let code = x86_32(&body);
    assert!(code.contains("(17, 34)"), "{code}");
}

/// `push 34; mov [g], 1; push 17; call; lock ...; add esp, 8`: the store
/// ends the run of pushes, and the cleanup past the operation says the call
/// reads two slots.
#[test]
fn an_ordered_user_operation_keeps_the_x86_32_caller_cleanup() {
    let mut body = push32(0x40_1000, cst(34, 4)).to_vec();
    body.push((0x40_1002, store32(cst(0x40_2000, 4), cst(1, 4))));
    body.extend(push32(0x40_100c, cst(17, 4)));
    body.extend(call32(0x40_100e));
    body.push((0x40_1013, userop(1, None, vec![])));
    body.push((0x40_1016, add_esp(8)));
    body.push(ret32(0x40_1019));
    let code = x86_32(&body);
    assert_eq!(passed_arguments(&code), ["17", "34"], "{code}");
}
