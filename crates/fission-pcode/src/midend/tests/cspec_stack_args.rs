//! Outgoing stack arguments on 32-bit ABIs, read from the cspec's stack
//! parameter base.
//!
//! ARM, MIPS O32 and PowerPC pass the arguments their registers cannot hold
//! in stack slots the caller fills before the call: ARM from `[sp]`, MIPS
//! O32 from `[sp+16]` (above the home area of `a0`-`a3`), PowerPC from
//! `[r1+8]` (above the back chain and LR save word). x86-32 keeps its own
//! path (`recover_x86_32_stack_args_from_block`); a convention whose cspec
//! names no stack base recovers no stack argument at all.
use super::*;
use crate::midend::AbiState;

fn op(address: u64, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

/// `tmp = sp + offset; *tmp = value`, both at `address`, as SLEIGH lowers a
/// register-plus-immediate store.
fn stack_store(
    address: u64,
    sp: &Varnode,
    offset: i64,
    value: Varnode,
    tmp: Varnode,
) -> Vec<PcodeOp> {
    vec![
        op(
            address,
            PcodeOpcode::IntAdd,
            Some(tmp.clone()),
            vec![sp.clone(), cst(offset, sp.size)],
        ),
        op(
            address,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), tmp, value],
        ),
    ]
}

fn ram4(offset: u64) -> Varnode {
    Varnode {
        space_id: 3,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    }
}

/// Renders a one-block caller whose body ends with `CALL 0x2000; RETURN`,
/// and returns the line that calls `sub_2000`.
fn render_call(options: &MlilPreviewOptions, body: Vec<PcodeOp>, call_address: u64) -> String {
    render_call_then(options, body, call_address, Vec::new())
}

/// [`render_call`] with `after` between the call and the `RETURN`.
fn render_call_then(
    options: &MlilPreviewOptions,
    mut body: Vec<PcodeOp>,
    call_address: u64,
    after: Vec<PcodeOp>,
) -> String {
    body.push(op(
        call_address,
        PcodeOpcode::Call,
        None,
        vec![ram4(0x2000)],
    ));
    body.extend(after);
    body.push(op(
        call_address + 8,
        PcodeOpcode::Return,
        None,
        vec![cst(0, 4)],
    ));
    for (seq, op) in body.iter_mut().enumerate() {
        op.seq_num = seq as u32;
    }
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: body,
        }],
    };
    let code = render_mlil_preview(&func, "caller", 0x1000, options).expect("preview render");
    code.lines()
        .find(|line| line.contains("sub_2000(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call to sub_2000 in:\n{code}"))
        .to_string()
}

fn set_registers(address: u64, offsets: &[u64], first_value: i64) -> Vec<PcodeOp> {
    offsets
        .iter()
        .enumerate()
        .map(|(index, &offset)| {
            op(
                address + index as u64 * 4,
                PcodeOpcode::Copy,
                Some(reg(offset, 4)),
                vec![cst(first_value + index as i64, 4)],
            )
        })
        .collect()
}

#[test]
fn abi_state_recovers_arm32_stack_arg_index_from_cspec() {
    let abi = AbiState::new_with_cspec(
        CallingConvention::Arm32,
        false,
        4,
        0,
        None,
        Some(0),
        Some(0),
    );
    assert_eq!(abi.stack_argument_index(0), Some(0));
    assert_eq!(abi.stack_argument_index(4), Some(1));
    assert_eq!(abi.stack_argument_index(2), None);
}

#[test]
fn abi_state_recovers_mips_o32_stack_arg_index_from_cspec() {
    let abi = AbiState::new_with_cspec(
        CallingConvention::Mips32,
        false,
        4,
        0,
        None,
        Some(16),
        Some(0),
    );
    assert_eq!(abi.stack_argument_index(16), Some(0));
    assert_eq!(abi.stack_argument_index(20), Some(1));
    assert_eq!(abi.stack_argument_index(12), None);
}

#[test]
fn generic_without_stack_base_recovers_no_stack_args() {
    let abi =
        AbiState::new_with_cspec(CallingConvention::Generic, false, 4, 0, None, None, Some(0));
    assert_eq!(abi.stack_argument_index(0), None);
    assert_eq!(abi.stack_argument_index(4), None);
}

/// x86-32 stack arguments belong to `recover_x86_32_stack_args_from_block`;
/// the generic cspec mapping must not start answering for them.
#[test]
fn x86_32_stack_args_still_use_the_x86_32_path() {
    let abi = AbiState::new_with_cspec(
        CallingConvention::X86_32,
        false,
        4,
        0,
        None,
        Some(4),
        Some(0),
    );
    assert_eq!(abi.stack_argument_index(4), None);
}

/// `sub sp, sp, #8; str r?, [sp]; str r?, [sp, #4]; bl f` after r0-r3 hold
/// the first four arguments: the stores are `f`'s fifth and sixth.
#[test]
fn arm32_call_recovers_fifth_and_sixth_stack_arguments() {
    let options = preview_options_for(CallingConvention::Arm32);
    assert_eq!(options.cspec_stack_arg_base, Some(0));
    let sp = reg(0x54, 4);
    let mut body = vec![op(
        0x1000,
        PcodeOpcode::IntSub,
        Some(sp.clone()),
        vec![sp.clone(), cst(8, 4)],
    )];
    body.extend(set_registers(0x1004, &[0x20, 0x24, 0x28, 0x2c], 1));
    body.extend(stack_store(0x1014, &sp, 0, cst(5, 4), uniq(0x100, 4)));
    body.extend(stack_store(0x1018, &sp, 4, cst(6, 4), uniq(0x110, 4)));
    let call = render_call(&options, body, 0x101c);
    assert!(call.contains("sub_2000(1, 2, 3, 4, 5, 6)"), "{call}");
}

/// `strd r2, r3, [sp]` lowers to two stores in one instruction, the second
/// through `tmp = tmp + 4`; r2 and r3 are then reloaded with the third and
/// fourth arguments before the call.
#[test]
fn arm32_strd_pair_supplies_fifth_and_sixth_arguments() {
    let options = preview_options_for(CallingConvention::Arm32);
    let sp = reg(0x54, 4);
    let tmp = uniq(0x200, 4);
    let mut body = vec![op(
        0x1000,
        PcodeOpcode::IntSub,
        Some(sp.clone()),
        vec![sp.clone(), cst(8, 4)],
    )];
    body.extend(set_registers(0x1004, &[0x28, 0x2c], 5));
    body.extend([
        op(
            0x100c,
            PcodeOpcode::IntAdd,
            Some(uniq(0x100, 4)),
            vec![sp.clone(), cst(0, 4)],
        ),
        op(
            0x100c,
            PcodeOpcode::Copy,
            Some(tmp.clone()),
            vec![uniq(0x100, 4)],
        ),
        op(
            0x100c,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), tmp.clone(), reg(0x28, 4)],
        ),
        op(
            0x100c,
            PcodeOpcode::IntAdd,
            Some(tmp.clone()),
            vec![tmp.clone(), cst(4, 4)],
        ),
        op(
            0x100c,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), tmp, reg(0x2c, 4)],
        ),
    ]);
    body.extend(set_registers(0x1010, &[0x20, 0x24, 0x28, 0x2c], 1));
    let call = render_call(&options, body, 0x1020);
    assert!(call.contains("sub_2000(1, 2, 3, 4, 5, 6)"), "{call}");
}

/// MIPS O32 reserves `[sp]`..`[sp+15]` for the callee to home `a0`-`a3`;
/// the fifth and sixth arguments are at `[sp+16]` and `[sp+20]`.
#[test]
fn mips32_call_recovers_stack_arguments_above_the_home_area() {
    let options = preview_options_for(CallingConvention::Mips32);
    assert_eq!(options.cspec_stack_arg_base, Some(16));
    let sp = reg(0x74, 4);
    let mut body = vec![op(
        0x1000,
        PcodeOpcode::IntAdd,
        Some(sp.clone()),
        vec![sp.clone(), cst(-32, 4)],
    )];
    body.extend(set_registers(0x1004, &[0x10, 0x14, 0x18, 0x1c], 1));
    body.extend(stack_store(0x1014, &sp, 16, cst(5, 4), uniq(0x100, 4)));
    body.extend(stack_store(0x1018, &sp, 20, cst(6, 4), uniq(0x110, 4)));
    let call = render_call(&options, body, 0x101c);
    assert!(call.contains("sub_2000(1, 2, 3, 4, 5, 6)"), "{call}");
}

/// SLEIGH lowers a `jal`'s delay-slot instruction inside the `jal` itself,
/// so a store in the delay slot carries the call's address. MIPS `jal`
/// pushes nothing: that store is an argument, not a return-address push.
#[test]
fn mips32_delay_slot_stack_argument_is_recovered() {
    let options = preview_options_for(CallingConvention::Mips32);
    let sp = reg(0x74, 4);
    let mut body = vec![op(
        0x1000,
        PcodeOpcode::IntAdd,
        Some(sp.clone()),
        vec![sp.clone(), cst(-32, 4)],
    )];
    body.extend(set_registers(0x1004, &[0x10, 0x14, 0x18, 0x1c], 1));
    body.extend(stack_store(0x1014, &sp, 16, cst(5, 4), uniq(0x100, 4)));
    body.extend(stack_store(0x1018, &sp, 20, cst(6, 4), uniq(0x110, 4)));
    for op in body.iter_mut().rev().take(2) {
        op.address = 0x101c;
    }
    let call = render_call(&options, body, 0x101c);
    assert!(call.contains("sub_2000(1, 2, 3, 4, 5, 6)"), "{call}");
}

/// `stwu r1, -16(r1)` stores the back chain at the new `[r1]`; with r3-r10
/// holding eight arguments, the ninth is at `[r1+8]`, above the back chain
/// and the LR save word.
#[test]
fn ppc32_call_recovers_ninth_argument_from_its_stack_slot() {
    let options = preview_options_for(CallingConvention::PowerPc32);
    assert_eq!(options.cspec_stack_arg_base, Some(8));
    let r1 = reg(0x04, 4);
    let mut body = vec![
        op(
            0x1000,
            PcodeOpcode::Copy,
            Some(uniq(0x80, 4)),
            vec![r1.clone()],
        ),
        op(
            0x1000,
            PcodeOpcode::IntAdd,
            Some(r1.clone()),
            vec![r1.clone(), cst(-16, 4)],
        ),
        op(
            0x1000,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), r1.clone(), uniq(0x80, 4)],
        ),
    ];
    body.extend(set_registers(
        0x1004,
        &[0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28],
        1,
    ));
    body.extend(stack_store(0x1024, &r1, 8, cst(9, 4), uniq(0x100, 4)));
    let call = render_call(&options, body, 0x1028);
    assert!(
        call.contains("sub_2000(1, 2, 3, 4, 5, 6, 7, 8, 9)"),
        "{call}"
    );
}

/// GCC's MIPS O32 PIC code keeps `gp` at `16(sp)` (`.cprestore 16`) and
/// reloads it after every call. With `a0`-`a3` all set, that slot is where a
/// fifth argument would be, but a caller never reads an argument slot back
/// after the call (the callee owns it): the slot is the caller's.
#[test]
fn mips32_pic_gp_save_reloaded_after_the_call_is_not_an_argument() {
    let options = preview_options_for(CallingConvention::Mips32);
    assert_eq!(options.cspec_stack_arg_base, Some(16));
    let (sp, gp) = (reg(0x74, 4), reg(0x70, 4));
    let mut body = vec![
        op(
            0x1000,
            PcodeOpcode::IntAdd,
            Some(sp.clone()),
            vec![sp.clone(), cst(-32, 4)],
        ),
        op(
            0x1004,
            PcodeOpcode::Copy,
            Some(gp.clone()),
            vec![cst(0x48000, 4)],
        ),
    ];
    body.extend(stack_store(0x1008, &sp, 16, gp.clone(), uniq(0x100, 4)));
    body.extend(set_registers(0x100c, &[0x10, 0x14, 0x18, 0x1c], 1));
    let reload_into = |register: Varnode| {
        vec![
            op(
                0x1024,
                PcodeOpcode::IntAdd,
                Some(uniq(0x200, 4)),
                vec![sp.clone(), cst(16, 4)],
            ),
            op(
                0x1024,
                PcodeOpcode::Load,
                Some(register),
                vec![cst(3, 8), uniq(0x200, 4)],
            ),
        ]
    };
    let call = render_call_then(&options, body.clone(), 0x101c, reload_into(gp));
    assert!(call.contains("sub_2000(1, 2, 3, 4)"), "{call}");
    // Control: read back into another register, the slot is not restored
    // from, and the store stays the fifth argument.
    let call = render_call_then(&options, body, 0x101c, reload_into(reg(0x64, 4)));
    assert!(call.contains("sub_2000(1, 2, 3, 4, 294912)"), "{call}");
}

/// ARM `f(&s, 1, 2, 3)` with `s` at `[sp]`: its fields are stored where a
/// fifth and sixth argument would be, but `r0` holds their address, so they
/// are the caller's object, not stack arguments.
#[test]
fn arm32_local_passed_by_address_is_not_a_stack_argument() {
    let options = preview_options_for(CallingConvention::Arm32);
    assert_eq!(options.cspec_stack_arg_base, Some(0));
    let sp = reg(0x54, 4);
    let mut body = vec![op(
        0x1000,
        PcodeOpcode::IntSub,
        Some(sp.clone()),
        vec![sp.clone(), cst(16, 4)],
    )];
    body.extend(stack_store(0x1004, &sp, 0, cst(5, 4), uniq(0x100, 4)));
    body.extend(stack_store(0x1008, &sp, 4, cst(6, 4), uniq(0x110, 4)));
    body.push(op(
        0x100c,
        PcodeOpcode::Copy,
        Some(reg(0x20, 4)),
        vec![sp.clone()],
    ));
    body.extend(set_registers(0x1010, &[0x24, 0x28, 0x2c], 1));
    let call = render_call(&options, body, 0x101c);
    assert!(
        call.trim_end().ends_with("1, 2, 3);") && !call.contains(", 5") && !call.contains(", 6"),
        "{call}"
    );
}

/// A big-endian `stb` of the ninth argument: a `char` widened to its word
/// slot sits in the slot's last byte, `[r1+8+3]`, so the store names the
/// slot at `[r1+8]`, not a slot that does not exist.
#[test]
fn ppc32_be_byte_store_maps_to_its_stack_slot() {
    let mut options = preview_options_for(CallingConvention::PowerPc32);
    options.is_big_endian = true;
    let r1 = reg(0x04, 4);
    let mut body = vec![
        op(
            0x1000,
            PcodeOpcode::Copy,
            Some(uniq(0x80, 4)),
            vec![r1.clone()],
        ),
        op(
            0x1000,
            PcodeOpcode::IntAdd,
            Some(r1.clone()),
            vec![r1.clone(), cst(-16, 4)],
        ),
        op(
            0x1000,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), r1.clone(), uniq(0x80, 4)],
        ),
    ];
    body.extend(set_registers(
        0x1004,
        &[0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28],
        1,
    ));
    body.extend(stack_store(0x1024, &r1, 8 + 3, cst(9, 1), uniq(0x100, 4)));
    let call = render_call(&options, body, 0x1028);
    assert!(
        call.contains("sub_2000(1, 2, 3, 4, 5, 6, 7, 8, 9)"),
        "{call}"
    );
}

/// Where a narrow value sits in its slot follows the byte order: last on
/// big-endian, first on little-endian. A slot-aligned access names its slot
/// as before; an unaligned one names a slot only where it ends that slot on
/// a big-endian target, and never when it crosses into the next slot.
#[test]
fn sub_word_stack_access_maps_to_its_slot_by_byte_order() {
    let eight_registers = Some(vec![0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20, 0x24, 0x28]);
    let big = AbiState::new_with_cspec(
        CallingConvention::PowerPc32,
        false,
        4,
        0,
        eight_registers.clone(),
        Some(8),
        Some(0),
    )
    .with_big_endian(true);
    assert_eq!(big.stack_argument_index_of_access(8 + 3, 1), Some(0));
    assert_eq!(big.stack_argument_index_of_access(12 + 2, 2), Some(1));
    assert_eq!(big.stack_argument_index_of_access(8, 4), Some(0));
    assert_eq!(big.stack_argument_index_of_access(8 + 1, 1), None);
    assert_eq!(big.stack_argument_index_of_access(8 + 3, 2), None);
    assert_eq!(
        big.incoming_stack_parameter_index_of_access(8 + 3, 1),
        Some(8)
    );
    assert_eq!(big.incoming_stack_parameter_index_of_access(8 + 1, 1), None);
    let little = AbiState::new_with_cspec(
        CallingConvention::PowerPc32,
        false,
        4,
        0,
        eight_registers,
        Some(8),
        Some(0),
    );
    assert_eq!(little.stack_argument_index_of_access(8, 1), Some(0));
    assert_eq!(little.stack_argument_index_of_access(8 + 3, 1), None);
    assert_eq!(
        little.incoming_stack_parameter_index_of_access(8 + 3, 1),
        None
    );
}

/// AArch64 saves its frame record and callee-saved registers with `stp` at
/// the stack pointer a large frame leaves (`sub sp, sp, #0xa0`,
/// `stp x29, x30, [sp]`, `stp x19, x20, [sp, #0x10]`): the slots an outgoing
/// stack argument would use, but each value is its register's entry value,
/// and no stack pointer moves by the saved width the way a `push` does.
#[test]
fn aarch64_prologue_register_saves_are_not_stack_arguments() {
    let options = preview_options_for(CallingConvention::AArch64);
    assert_eq!(options.cspec_stack_arg_base, Some(0));
    let sp = reg(0x8, 8);
    let (x0, x1, x19, x20, x29, x30) = (
        reg(0x4000, 8),
        reg(0x4008, 8),
        reg(0x4098, 8),
        reg(0x40a0, 8),
        reg(0x40e8, 8),
        reg(0x40f0, 8),
    );
    let (first, second) = (uniq(0x77a00, 8), uniq(0x77b00, 8));
    // `stp a, b, [sp, #offset]` as SLEIGH lowers it.
    let store_pair = |address: u64, a: &Varnode, b: &Varnode, offset: i64| {
        let mut ops = vec![
            op(
                address,
                PcodeOpcode::Copy,
                Some(first.clone()),
                vec![a.clone()],
            ),
            op(
                address,
                PcodeOpcode::Copy,
                Some(second.clone()),
                vec![b.clone()],
            ),
        ];
        ops.extend(stack_store(
            address,
            &sp,
            offset,
            first.clone(),
            uniq(0xf000, 8),
        ));
        ops.extend([
            op(
                address,
                PcodeOpcode::IntAdd,
                Some(uniq(0x77c00, 8)),
                vec![uniq(0xf000, 8), cst(8, 8)],
            ),
            op(
                address,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), uniq(0x77c00, 8), second.clone()],
            ),
        ]);
        ops
    };
    let mut body = vec![op(
        0x1000,
        PcodeOpcode::IntSub,
        Some(sp.clone()),
        vec![sp.clone(), cst(0xa0, 8)],
    )];
    body.extend(store_pair(0x1004, &x29, &x30, 0));
    body.extend(store_pair(0x1008, &x19, &x20, 0x10));
    body.extend([
        op(
            0x100c,
            PcodeOpcode::Copy,
            Some(x29.clone()),
            vec![sp.clone()],
        ),
        op(0x1010, PcodeOpcode::Copy, Some(x0), vec![cst(1, 8)]),
        op(0x1014, PcodeOpcode::Copy, Some(x1), vec![cst(2, 8)]),
        // bl: x30 = return address
        op(
            0x1018,
            PcodeOpcode::IntAdd,
            Some(x30),
            vec![cst(0x1018, 8), cst(4, 8)],
        ),
    ]);
    let call = render_call(&options, body, 0x1018);
    assert!(call.contains("sub_2000(1, 2)"), "{call}");
}

/// Stack slot `k` is argument `register slots + k`. A call that leaves a
/// register slot empty passes nothing on the stack: a store at its stack
/// pointer is a local the caller keeps there (`str r3, [sp]` before
/// `bl g_strfreev` with only `r0` set printed `g_strfreev(r0, local)`).
#[test]
fn arm32_stack_store_is_no_argument_while_a_register_slot_is_empty() {
    let options = preview_options_for(CallingConvention::Arm32);
    let sp = reg(0x54, 4);
    let mut body = stack_store(0x1000, &sp, 0, reg(0x2c, 4), uniq(0x100, 4));
    body.extend(stack_store(0x1004, &sp, 4, reg(0x2c, 4), uniq(0x104, 4)));
    body.extend(set_registers(0x1008, &[0x20], 1));
    let call = render_call(&options, body, 0x1010);
    assert!(call.contains("sub_2000(1)"), "{call}");
}
