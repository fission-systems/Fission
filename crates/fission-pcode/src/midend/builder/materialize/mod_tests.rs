use super::*;
use crate::PcodeBasicBlock;
use crate::midend::builder::materialize::test_support::{
    block, block_at, constant, int, op, pcode_function,
};
use crate::midend::orchestrate::builder_names::render_mlil_preview;

fn register(space_id: u64, offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

/// A register-named local declared by a narrower write of the register is
/// widened when a wider read goes through it, and never narrowed.
#[test]
fn a_register_binding_is_declared_as_wide_as_its_widest_read() {
    let rbx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 8);
    let pcode = pcode_function(vec![block(vec![op(
        0,
        PcodeOpcode::Copy,
        Some(rbx.clone()),
        vec![rbx],
    )])]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.temps.insert(
        "rbx".to_string(),
        PreHirBinding {
            name: "rbx".to_string(),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        },
    );
    assert_eq!(builder.ensure_live_register_binding("rbx", 8), "rbx");
    assert!(
        matches!(builder.temps["rbx"].ty, NirType::Int { bits: 64, .. }),
        "{:?}",
        builder.temps["rbx"].ty
    );
    builder.ensure_live_register_binding("rbx", 4);
    assert!(
        matches!(builder.temps["rbx"].ty, NirType::Int { bits: 64, .. }),
        "{:?}",
        builder.temps["rbx"].ty
    );
}

#[test]
fn escaped_fixed_frame_accesses_share_one_byte_backing_object() {
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let index = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let loaded = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let frame_pointer = crate::midend::builder::materialize::test_support::varnode(0x100);
    let indexed_pointer = crate::midend::builder::materialize::test_support::varnode(0x108);
    let pcode = pcode_function(vec![block(vec![
        op(
            0,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), constant(0x100)],
        ),
        op(
            1,
            PcodeOpcode::IntAdd,
            Some(frame_pointer.clone()),
            vec![rsp.clone(), constant(0x20)],
        ),
        op(
            2,
            PcodeOpcode::PtrAdd,
            Some(indexed_pointer.clone()),
            vec![frame_pointer.clone(), index, constant(8)],
        ),
        op(
            3,
            PcodeOpcode::Load,
            Some(loaded.clone()),
            vec![constant(0), indexed_pointer.clone()],
        ),
        op(
            4,
            PcodeOpcode::Load,
            Some(register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8)),
            vec![constant(0), frame_pointer.clone()],
        ),
        op(
            5,
            PcodeOpcode::Store,
            None,
            vec![constant(0), frame_pointer.clone(), loaded],
        ),
    ])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    builder
        .run_incremental_heritage()
        .expect("fixed stack frame should be classified");

    let backing = builder
        .stack_frame_backing
        .as_ref()
        .expect("escaped stack pointer should create frame backing");
    assert_eq!(backing.size, 0x100);
    assert_eq!(builder.locals.len(), 1, "overlapping slots share the frame");

    let mut visiting = HashSet::default();
    let dynamic_address = builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 0,
                op_idx: 3,
            },
            |builder| builder.lower_memory_pointer(&indexed_pointer, &mut visiting),
        )
        .expect("dynamic stack pointer should lower");
    let dynamic_dump = format!("{dynamic_address:?}");
    assert!(dynamic_dump.contains("AddressOfLocal(\"stack_frame\")"));

    let direct_address = builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 0,
                op_idx: 4,
            },
            |builder| builder.lower_memory_pointer(&frame_pointer, &mut HashSet::default()),
        )
        .expect("direct stack pointer should lower");
    assert!(matches!(
        direct_address,
        PreHirExpr::PtrOffset { base, offset: 0x20 }
            if matches!(base.as_ref(), PreHirExpr::AddressOfLocal(name) if name == "stack_frame")
    ));
}

#[test]
fn uncovered_call_only_frame_address_uses_backing_object() {
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let buffer = crate::midend::builder::materialize::test_support::varnode(0x100);
    let pcode = pcode_function(vec![block(vec![
        op(
            0,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), constant(0x100)],
        ),
        op(
            1,
            PcodeOpcode::IntAdd,
            Some(buffer.clone()),
            vec![rsp, constant(0x20)],
        ),
        op(2, PcodeOpcode::Call, None, vec![constant(0x2000), buffer]),
    ])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    builder
        .run_incremental_heritage()
        .expect("uncovered address-only stack object should be classified");

    let backing = builder
        .stack_frame_backing
        .as_ref()
        .expect("call-only frame address should use the opaque frame object");
    assert_eq!(backing.size, 0x100);
}

#[test]
fn uncovered_frame_address_copied_to_abi_argument_register_uses_backing_object() {
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let rcx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let buffer = crate::midend::builder::materialize::test_support::varnode(0x100);
    let pcode = pcode_function(vec![block(vec![
        op(
            0,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), constant(0x100)],
        ),
        op(
            1,
            PcodeOpcode::IntAdd,
            Some(buffer.clone()),
            vec![rsp, constant(0x20)],
        ),
        op(2, PcodeOpcode::Copy, Some(rcx), vec![buffer]),
        op(
            3,
            PcodeOpcode::Call,
            None,
            vec![crate::midend::builder::materialize::test_support::varnode(
                0x2000,
            )],
        ),
    ])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    builder
        .run_incremental_heritage()
        .expect("uncovered ABI argument stack object should be classified");

    let backing = builder
        .stack_frame_backing
        .as_ref()
        .expect("ABI register argument should preserve the address-only frame object");
    assert_eq!(backing.size, 0x100);
}

#[test]
fn frame_pointer_setup_is_not_an_escaped_local_address() {
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let rbp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 8);
    let rcx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let saved_rbp = crate::midend::builder::materialize::test_support::varnode(0x118);
    let frame_base = crate::midend::builder::materialize::test_support::varnode(0x100);
    let local_address = crate::midend::builder::materialize::test_support::varnode(0x108);
    let loaded = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let mut save_rbp_stack_adjustment = op(
        1,
        PcodeOpcode::IntSub,
        Some(rsp.clone()),
        vec![rsp.clone(), constant(8)],
    );
    let mut save_rbp = op(
        2,
        PcodeOpcode::Store,
        None,
        vec![constant(3), rsp.clone(), saved_rbp.clone()],
    );
    save_rbp_stack_adjustment.address = 0x1001;
    save_rbp.address = 0x1001;
    let pcode = pcode_function(vec![block(vec![
        op(0, PcodeOpcode::Copy, Some(saved_rbp), vec![rbp.clone()]),
        save_rbp_stack_adjustment,
        save_rbp,
        op(
            3,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), constant(0x80)],
        ),
        op(
            4,
            PcodeOpcode::IntAdd,
            Some(frame_base.clone()),
            vec![rsp, constant(0x60)],
        ),
        op(5, PcodeOpcode::Copy, Some(rbp.clone()), vec![frame_base]),
        op(
            6,
            PcodeOpcode::IntSub,
            Some(local_address.clone()),
            vec![rbp, constant(0x20)],
        ),
        op(7, PcodeOpcode::Copy, Some(rcx), vec![local_address.clone()]),
        op(
            8,
            PcodeOpcode::Load,
            Some(loaded),
            vec![constant(0), local_address],
        ),
    ])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    builder
        .run_incremental_heritage()
        .expect("frame-relative local should be classified");

    assert!(
        builder.stack_frame_backing.is_none(),
        "frame-base setup must not turn covered locals into an opaque whole-frame object"
    );
}

#[test]
fn overlapping_partial_fixed_frame_access_registers_stack_frame_backing() {
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let ymm = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x1240, 32);
    let ptr8 = crate::midend::builder::materialize::test_support::varnode(0x9d00);
    let dword = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 4);

    let pcode = PcodeFunction {
        blocks: vec![block(vec![
            op(
                0,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), constant(0x50)],
            ),
            op(
                1,
                PcodeOpcode::Store,
                None,
                vec![constant(3), rsp.clone(), ymm],
            ),
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(ptr8.clone()),
                vec![rsp, constant(8)],
            ),
            op(3, PcodeOpcode::Load, Some(dword), vec![constant(3), ptr8]),
        ])],
    };
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    builder
        .run_incremental_heritage()
        .expect("overlapping fixed-frame accesses should classify");

    assert!(
        builder.stack_frame_backing.is_some(),
        "a 32-byte store at [rsp+0] overlapped by a 4-byte load at [rsp+8] requires byte-addressable stack_frame backing"
    );
}

#[test]
fn fixed_frame_call_arguments_follow_reused_unique_def_sites() {
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let rsi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let r8 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x80, 8);
    let reused_temporary = crate::midend::builder::materialize::test_support::varnode(0x9d00);
    let call_address = 0x1030;

    let mut frame_sub = op(
        0,
        PcodeOpcode::IntSub,
        Some(rsp.clone()),
        vec![rsp.clone(), constant(0x100)],
    );
    frame_sub.address = 0x1000;
    let mut timeout_address = op(
        1,
        PcodeOpcode::IntAdd,
        Some(reused_temporary.clone()),
        vec![rsp.clone(), constant(0x20)],
    );
    timeout_address.address = 0x1010;
    let mut copy_to_rdx = op(
        2,
        PcodeOpcode::Copy,
        Some(rdx.clone()),
        vec![reused_temporary.clone()],
    );
    copy_to_rdx.address = 0x1011;
    let mut copy_to_r8 = op(3, PcodeOpcode::Copy, Some(r8.clone()), vec![rdx]);
    copy_to_r8.address = 0x1012;
    let mut fd_set_address = op(
        4,
        PcodeOpcode::IntAdd,
        Some(reused_temporary.clone()),
        vec![rsp.clone(), constant(0x30)],
    );
    fd_set_address.address = 0x1020;
    let mut copy_to_rax = op(
        5,
        PcodeOpcode::Copy,
        Some(rax.clone()),
        vec![reused_temporary],
    );
    copy_to_rax.address = 0x1021;
    let mut copy_to_rsi = op(6, PcodeOpcode::Copy, Some(rsi.clone()), vec![rax]);
    copy_to_rsi.address = 0x1022;
    let mut call_sub = op(
        7,
        PcodeOpcode::IntSub,
        Some(rsp.clone()),
        vec![rsp.clone(), constant(8)],
    );
    call_sub.address = call_address;
    let mut return_address_store = op(
        8,
        PcodeOpcode::Store,
        None,
        vec![
            constant(3),
            rsp.clone(),
            constant((call_address + 5) as i64),
        ],
    );
    return_address_store.address = call_address;
    let mut call = op(
        9,
        PcodeOpcode::Call,
        None,
        vec![crate::midend::builder::materialize::test_support::varnode(
            0x2000,
        )],
    );
    call.address = call_address;

    let pcode = pcode_function(vec![block(vec![
        frame_sub,
        timeout_address,
        copy_to_rdx,
        copy_to_r8,
        fd_set_address,
        copy_to_rax,
        copy_to_rsi,
        call_sub,
        return_address_store,
        call,
    ])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.stack_frame_backing = Some(crate::midend::builder::state::StackFrameBacking {
        name: "stack_frame".to_string(),
        size: 0x100,
        base_offset: 0,
    });

    let call_site = LoweringSite {
        block_idx: 0,
        op_idx: 9,
    };
    assert_eq!(
        builder.with_lowering_site(call_site, |builder| builder.resolve_stack_address(&r8)),
        Some((StackBase::Rsp, 0x20)),
        "R8 retains the earlier rsp + 0x20 definition despite reuse of the unique varnode"
    );
    assert_eq!(
        builder.with_lowering_site(call_site, |builder| builder.resolve_stack_address(&rsi)),
        Some((StackBase::Rsp, 0x30)),
        "RSI resolves to the later rsp + 0x30 definition"
    );
}

/// AVR `push r24; rcall f; rcall .`: the call pushes its word address low byte
/// first, each byte cut out of a shifted constant. The register pushed before
/// it is a value, and so is what an instruction pushes without calling.
#[test]
fn a_call_that_pushes_its_return_address_byte_by_byte_stores_no_value() {
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let at = |mut op: PcodeOp, address: u64| {
        op.address = address;
        op
    };
    let store = |seq: u32, value: Varnode| {
        op(
            seq,
            PcodeOpcode::Store,
            None,
            vec![constant(3), rsp.clone(), value],
        )
    };
    let decrement = |seq: u32| {
        op(
            seq,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), constant(1)],
        )
    };
    let push_next = |seq: u32, temporary: u64, next: i64, shift: i64| {
        let shifted = register(RUST_SLEIGH_UNIQUE_SPACE_ID, temporary, 4);
        let byte = register(RUST_SLEIGH_UNIQUE_SPACE_ID, temporary, 1);
        [
            op(
                seq,
                PcodeOpcode::IntRight,
                Some(shifted),
                vec![Varnode::constant(next, 4), Varnode::constant(shift, 4)],
            ),
            store(seq + 1, byte),
            decrement(seq + 2),
        ]
    };
    let r24 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 1);
    let mut ops = vec![at(store(0, r24), 0x1000), at(decrement(1), 0x1000)];
    for pushed in [
        push_next(2, 0x500, 0x1004, 1),
        push_next(5, 0x800, 0x1004, 9),
    ] {
        ops.extend(pushed.map(|op| at(op, 0x1002)));
    }
    let target = crate::midend::builder::materialize::test_support::varnode(0x2000);
    ops.push(at(op(8, PcodeOpcode::Call, None, vec![target]), 0x1002));
    ops.extend(push_next(9, 0x500, 0x1006, 1).map(|op| at(op, 0x1004)));

    let pcode = pcode_function(vec![block(ops)]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let block = &pcode.blocks[0];
    let scaffold: Vec<usize> = (0..block.ops.len())
        .filter(|&idx| block.ops[idx].opcode == PcodeOpcode::Store)
        .filter(|&idx| builder.is_call_return_scaffold_store(block, idx, &block.ops[idx]))
        .collect();
    assert_eq!(scaffold, [3, 6]);
}

#[test]
fn red_zone_loop_pointer_creates_negative_base_stack_frame_backing() {
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let rcx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let al = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 1);
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 4);
    let tmp_addr = register(UNIQUE_SPACE_ID, 0x9d00, 8);
    let tmp_ptr = register(UNIQUE_SPACE_ID, 0x22300, 8);
    let tmp_cmp = register(UNIQUE_SPACE_ID, 0x26900, 1);
    let tmp_val = register(UNIQUE_SPACE_ID, 0x23d00, 4);

    let op = |seq_num: u32, address: u64, opcode: PcodeOpcode, output, inputs| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };

    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![
                    op(
                        0,
                        0x1000,
                        PcodeOpcode::IntAdd,
                        Some(tmp_addr.clone()),
                        vec![Varnode::constant(-16, 8), rsp.clone()],
                    ),
                    op(
                        1,
                        0x1000,
                        PcodeOpcode::Copy,
                        Some(rdi.clone()),
                        vec![tmp_addr.clone()],
                    ),
                    op(
                        2,
                        0x1004,
                        PcodeOpcode::Copy,
                        Some(rcx.clone()),
                        vec![Varnode::constant(8, 8)],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1009,
                successors: vec![2, 3],
                ops: vec![
                    op(
                        3,
                        0x1009,
                        PcodeOpcode::IntEqual,
                        Some(tmp_cmp.clone()),
                        vec![rcx.clone(), Varnode::constant(0, 8)],
                    ),
                    op(
                        4,
                        0x1009,
                        PcodeOpcode::CBranch,
                        None,
                        vec![Varnode::constant(0x1010, 8), tmp_cmp],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x100b,
                successors: vec![1],
                ops: vec![
                    op(
                        5,
                        0x100b,
                        PcodeOpcode::IntSub,
                        Some(rcx.clone()),
                        vec![rcx, Varnode::constant(1, 8)],
                    ),
                    op(
                        6,
                        0x100b,
                        PcodeOpcode::Copy,
                        Some(tmp_ptr.clone()),
                        vec![rdi.clone()],
                    ),
                    op(
                        7,
                        0x100b,
                        PcodeOpcode::IntAdd,
                        Some(rdi.clone()),
                        vec![rdi, Varnode::constant(1, 8)],
                    ),
                    op(
                        8,
                        0x100b,
                        PcodeOpcode::Store,
                        None,
                        vec![Varnode::constant(3, 4), tmp_ptr, al],
                    ),
                    op(
                        9,
                        0x100b,
                        PcodeOpcode::Branch,
                        None,
                        vec![Varnode::constant(0x1009, 8)],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x1010,
                successors: Vec::new(),
                ops: vec![
                    op(
                        10,
                        0x1010,
                        PcodeOpcode::IntAdd,
                        Some(tmp_addr.clone()),
                        vec![Varnode::constant(-12, 8), rsp],
                    ),
                    op(
                        11,
                        0x1010,
                        PcodeOpcode::Load,
                        Some(tmp_val.clone()),
                        vec![Varnode::constant(3, 4), tmp_addr],
                    ),
                    op(
                        12,
                        0x1010,
                        PcodeOpcode::Copy,
                        Some(eax.clone()),
                        vec![tmp_val],
                    ),
                    op(13, 0x1014, PcodeOpcode::Return, None, vec![eax]),
                ],
            },
        ],
    };

    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.format = "ELF".to_string();
    options.is_64bit = true;
    options.pointer_size = 8;
    fission_cspec::test_maps::apply_preview_cspec(&mut options);

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder
        .run_incremental_heritage()
        .expect("incremental heritage succeeds");
    let backing = builder
        .stack_frame_backing
        .as_ref()
        .expect("red-zone loop pointer must allocate stack_frame_backing");
    assert_eq!(backing.base_offset, -16);
    assert_eq!(backing.size, 16);
    assert_eq!(
        builder.fixed_frame_byte_offset(StackBase::Rsp, -16),
        Some(0)
    );
    assert_eq!(
        builder.fixed_frame_byte_offset(StackBase::Rsp, -12),
        Some(4)
    );
}

#[test]
fn defined_variadic_function_names_only_its_fixed_register_parameters() {
    let rcx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let pcode = pcode_function(vec![block(Vec::new())]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;

    let mut type_context = crate::midend::PreviewTypeContext::default();
    type_context.function_hints = Some(crate::midend::NirFunctionHints {
        variadic_fixed_arity: Some(1),
        ..Default::default()
    });
    let mut variadic = PreviewBuilder::new(&pcode, &options, Some(&type_context));
    variadic.entry_arity = 4;

    assert_eq!(variadic.named_entry_param_arity(), 1);
    assert_eq!(variadic.register_param(&rcx).as_deref(), Some("param_1"));
    assert_eq!(variadic.register_param(&rdx), None);
    let mut visiting = HashSet::default();
    let unnamed_input = variadic
        .lower_varnode(&rdx, &mut visiting)
        .expect("unnamed entry register should lower as a live register binding");
    assert!(matches!(unnamed_input, PreHirExpr::Var(ref name) if name == "rdx"));
    assert!(variadic.temps.contains_key("rdx"));
    assert!(!variadic.params.contains_key(&1));

    let mut fixed = PreviewBuilder::new(&pcode, &options, None);
    fixed.entry_arity = 4;
    assert_eq!(fixed.named_entry_param_arity(), 4);
    assert_eq!(fixed.register_param(&rdx).as_deref(), Some("param_2"));
}

#[test]
fn materialized_mapped_ram_output_keeps_global_lvalue_provenance() {
    let runtime_marker = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x80, 4);
    let mapped_ram = register(UNIQUE_SPACE_ID, 0x1400_1800, 4);
    let marker = op(
        0,
        PcodeOpcode::Copy,
        Some(runtime_marker),
        vec![Varnode::constant(0, 4)],
    );
    let write = op(
        1,
        PcodeOpcode::Copy,
        Some(mapped_ram),
        vec![Varnode::constant(7, 4)],
    );
    let pcode = pcode_function(vec![block(vec![marker, write.clone()])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options
        .global_names
        .insert(0x1400_1800, "counter".to_string());
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let stmt = builder
        .maybe_materialize_output_stmt(0x1000, &pcode.blocks[0], 1, None, &write)
        .expect("mapped RAM output should lower")
        .expect("mapped RAM write is observable");

    assert!(
        matches!(
            stmt,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Deref { ref ptr, .. },
                ..
            } if matches!(ptr.as_ref(), PreHirExpr::AddressOfGlobal(name) if name == "counter")
        ),
        "mapped RAM must remain a provenance-bearing memory lvalue: {stmt:?}"
    );
    assert!(
        !builder.used_param_local_names.contains("counter"),
        "a global must not be registered as a function local"
    );
}

#[test]
fn materialized_rhs_reentry_through_self_predecessor_fails_closed() {
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let seed = op(1, PcodeOpcode::Copy, Some(eax.clone()), vec![constant(0)]);
    let update = op(
        2,
        PcodeOpcode::IntAdd,
        Some(eax.clone()),
        vec![eax, constant(1)],
    );
    let pcode = pcode_function(vec![
        block_at(0x1000, 0, vec![seed]),
        block_at(0x1010, 1, vec![update.clone()]),
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    // The join's loop/back-edge predecessor is itself. Recovering that
    // predecessor definition therefore reaches the same unmaterialized
    // output def-site that started this RHS-recovery attempt.
    builder.predecessors[1] = vec![0, 1];

    let lowered = builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 1,
                op_idx: 0,
            },
            |builder| {
                builder.try_lower_materialized_output_rhs(pcode.blocks[1].start_address, &update)
            },
        )
        .expect("cyclic predecessor recovery should fail closed");

    assert!(lowered.is_some(), "outer RHS recovery should remain usable");
    assert!(
        builder.active_materialized_rhs_keys.is_empty(),
        "active def-site markers must be balanced after recovery"
    );
}

#[test]
fn call_result_observation_accepts_partial_return_register_reads() {
    let ret_eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let ebx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0c, 4);
    let out = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x100, 4);
    let block = block(vec![
        op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        op(2, PcodeOpcode::IntAdd, Some(out), vec![ebx, ret_eax]),
    ]);
    let pcode = pcode_function(vec![block.clone()]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(builder.call_result_is_observed(&block, 0));
}

#[test]
fn full_width_return_extension_does_not_reuse_partial_call_carrier() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let mut block = block(vec![
        op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        // Preserve the call result in a different register before EAX is
        // cleared, matching the ABI shape that exposed the stale RAX carrier.
        op(2, PcodeOpcode::Copy, Some(rdx.clone()), vec![rax.clone()]),
        op(
            3,
            PcodeOpcode::IntXor,
            Some(eax.clone()),
            vec![eax.clone(), eax.clone()],
        ),
        op(4, PcodeOpcode::IntZExt, Some(rax.clone()), vec![eax]),
    ]);
    block.successors = vec![1];
    let use_block = block_at(
        0x1010,
        1,
        vec![op(
            5,
            PcodeOpcode::IntAdd,
            Some(register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x100, 8)),
            vec![rax.clone(), rdx.clone()],
        )],
    );
    let pcode = pcode_function(vec![block.clone(), use_block.clone()]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    apply_preview_cspec(&mut options);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prime_call_result_bindings();

    // Lower the successor use first. This is the ordering that exposed the
    // real row: successor materialization can precede the predecessor's own
    // statement, so the copied return value must acquire a stable destination
    // binding before its defining Copy is visited.
    let rhs = builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 1,
                op_idx: 0,
            },
            |builder| {
                builder
                    .try_lower_materialized_output_rhs(use_block.start_address, &use_block.ops[0])
            },
        )
        .expect("lower successor arithmetic use")
        .expect("successor arithmetic should have a RHS");
    let rdx_name = builder
        .materialized_vns
        .get(&MaterializedVarnodeKey::new(&rdx, &block.ops[1]))
        .cloned()
        .expect("cross-block register copy should seed a stable binding");
    assert!(
        matches!(
            &rhs,
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                rhs: add_rhs,
                ..
            } if add_rhs.as_ref() == &PreHirExpr::Var(rdx_name.clone())
        ),
        "successor read must use the copied destination, not the reused source register: {rhs:?}"
    );

    let statements = builder
        .lower_block_stmts(&block)
        .expect("lower partial return-register carrier");
    let zext_name = builder
        .materialized_vns
        .get(&MaterializedVarnodeKey::new(&rax, &block.ops[3]))
        .cloned();

    assert_eq!(
        zext_name.as_deref(),
        Some("rax"),
        "statements: {statements:?}"
    );
    assert_eq!(
        builder
            .materialized_vns
            .get(&MaterializedVarnodeKey::new(&rdx, &block.ops[1]))
            .map(String::as_str),
        Some(rdx_name.as_str()),
        "pre-seeded successor binding must survive predecessor materialization"
    );
}

/// CALL as CFG terminator + successor `mov reg, eax` must count as observed
/// (measured recursive dual-call pattern on PE x64 O0).
#[test]
fn call_result_observation_follows_successor_copy_of_return_register() {
    let ret_eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let ebx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0c, 4);
    let mut call_block = block_at(
        0x1000,
        0,
        vec![op(1, PcodeOpcode::Call, None, vec![constant(0x2000)])],
    );
    call_block.successors = vec![1];
    let use_block = block_at(
        0x1010,
        1,
        vec![op(2, PcodeOpcode::Copy, Some(ebx), vec![ret_eax])],
    );
    let pcode = pcode_function(vec![call_block.clone(), use_block]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        builder.call_result_is_observed(&call_block, 0),
        "terminator CALL whose successor copies EAX must observe the call result"
    );
}

/// A shared epilogue can observe a call result without naming the ABI return
/// register in its `Return` p-code.  Another predecessor may write a distinct
/// value (the failure arm), so the call's carrier must remain bound on the
/// successor path that falls through to the join.
#[test]
fn call_result_observation_follows_epilogue_return_path() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let mut call_block = block_at(
        0x1000,
        0,
        vec![op(1, PcodeOpcode::Call, None, vec![constant(0x2000)])],
    );
    call_block.successors = vec![1, 2];

    let epilogue = block_at(
        0x1010,
        1,
        vec![op(2, PcodeOpcode::Return, None, vec![constant(0)])],
    );
    let mut failure = block_at(
        0x1020,
        2,
        vec![
            op(3, PcodeOpcode::Copy, Some(rax), vec![constant(-1)]),
            op(4, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
        ],
    );
    failure.successors = vec![1];

    let pcode = pcode_function(vec![call_block.clone(), epilogue, failure]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        builder.call_result_is_observed(&call_block, 0),
        "a call whose fallthrough reaches a value-bearing shared epilogue must bind its result"
    );
}

/// End-to-end: terminator CALL + successor save of return reg must bind the
/// call result into the save (`reg = f()` / `saved = ret`), not the pre-call
/// argument temp that still occupied the return register storage.
#[test]
fn terminator_call_successor_save_uses_call_result_not_precall_arg() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use crate::midend::orchestrate::builder_names::render_mlil_preview;

    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let ecx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x8, 4);
    let ebx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0c, 4);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    apply_preview_cspec(&mut options);

    // Block 0: arg = 3; call f;  (CALL terminator)
    // Block 1: ebx = eax; return ebx
    let mut call_block = block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(eax.clone()), vec![constant(3)]),
            op(1, PcodeOpcode::Copy, Some(ecx.clone()), vec![eax.clone()]),
            op(2, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        ],
    );
    call_block.successors = vec![1];
    let use_block = block_at(
        0x1010,
        1,
        vec![
            op(3, PcodeOpcode::Copy, Some(ebx.clone()), vec![eax.clone()]),
            op(4, PcodeOpcode::Return, None, vec![constant(0), ebx]),
        ],
    );
    let pcode = pcode_function(vec![call_block, use_block]);
    let code = render_mlil_preview(&pcode, "caller", 0x1000, &options).expect("preview");

    // Must not treat the pre-call arg (3 / ecx staging) as the saved return.
    let discards_result = code.contains("sub_2000")
        && !code.lines().any(|l| {
            let t = l.trim();
            // assignment form: name = sub_2000(...)
            t.contains("= sub_2000") || t.contains("=sub_2000")
        });
    assert!(
        !discards_result,
        "call result must be bound, not discarded as bare expression:\n{code}"
    );
    assert!(
        code.contains("sub_2000"),
        "expected a call to sub_2000:\n{code}"
    );
    // The saved copy should not simply re-export the literal pre-call arg.
    assert!(
        !code.contains("return 3;") && !code.contains("return 3 "),
        "must not return the pre-call argument constant as if it were the call result:\n{code}"
    );
}

#[test]
fn call_result_observation_ignores_successor_that_clobbers_return_first() {
    let ret_eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let ebx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0c, 4);
    let mut call_block = block_at(
        0x1000,
        0,
        vec![op(1, PcodeOpcode::Call, None, vec![constant(0x2000)])],
    );
    call_block.successors = vec![1];
    let use_block = block_at(
        0x1010,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Copy,
                Some(ret_eax.clone()),
                vec![constant(0)],
            ),
            op(3, PcodeOpcode::Copy, Some(ebx), vec![ret_eax]),
        ],
    );
    let pcode = pcode_function(vec![call_block.clone(), use_block]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        !builder.call_result_is_observed(&call_block, 0),
        "successor that clobbers EAX before any use must not observe the prior call"
    );
}

#[test]
fn same_block_register_binding_splits_consumed_live_intervals() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let saved = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x100, 8);
    let block = block(vec![
        op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(1)]),
        op(2, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(2)]),
        op(
            3,
            PcodeOpcode::IntAdd,
            Some(saved),
            vec![rax.clone(), constant(4)],
        ),
        op(4, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(3)]),
    ]);
    let pcode = pcode_function(vec![block.clone()]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rax, &block.ops[0]),
        "prior_value".to_string(),
    );

    assert_eq!(
        builder.same_block_prior_register_binding_name(&block, 1, &rax),
        None
    );
}

#[test]
fn same_block_register_binding_keeps_exact_self_update_chain() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let first_use = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x100, 8);
    let second_use = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x108, 8);
    let block = block(vec![
        op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(1)]),
        op(
            2,
            PcodeOpcode::IntAdd,
            Some(first_use),
            vec![rax.clone(), constant(4)],
        ),
        op(
            3,
            PcodeOpcode::IntAdd,
            Some(rax.clone()),
            vec![rax.clone(), constant(2)],
        ),
        op(
            4,
            PcodeOpcode::IntAdd,
            Some(second_use),
            vec![rax.clone(), constant(8)],
        ),
        op(5, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(3)]),
    ]);
    let pcode = pcode_function(vec![block.clone()]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rax, &block.ops[0]),
        "prior_value".to_string(),
    );

    assert_eq!(
        builder.same_block_prior_register_binding_name(&block, 2, &rax),
        Some("prior_value".to_string())
    );
}

#[test]
fn same_block_register_binding_does_not_merge_independent_call_carriers() {
    let rcx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let first = op(1, PcodeOpcode::Copy, Some(rcx.clone()), vec![constant(1)]);
    let call = op(2, PcodeOpcode::Call, None, vec![constant(0x2000)]);
    let second = op(3, PcodeOpcode::Copy, Some(rcx.clone()), vec![constant(2)]);
    let block = block(vec![first.clone(), call, second]);
    let pcode = pcode_function(vec![block.clone()]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rcx, &block.ops[0]),
        "first_carrier".to_string(),
    );

    assert_eq!(
        builder.same_block_prior_register_binding_name(&block, 2, &rcx),
        None,
        "an ABI call consumes the prior carrier even though CALL has no register operands"
    );
}

#[test]
fn same_block_register_binding_never_skips_unmaterialized_definition() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let block = block(vec![
        op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(1)]),
        op(2, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(2)]),
        op(
            3,
            PcodeOpcode::IntAdd,
            Some(rax.clone()),
            vec![rax.clone(), constant(3)],
        ),
    ]);
    let pcode = pcode_function(vec![block.clone()]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rax, &block.ops[0]),
        "stale_value".to_string(),
    );

    assert_eq!(
        builder.same_block_prior_register_binding_name(&block, 2, &rax),
        None
    );
}

fn int_temp(name: &str, bits: u32) -> PreHirBinding {
    PreHirBinding {
        name: name.to_string(),
        ty: NirType::Int { bits, signed: true },
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    }
}

#[test]
fn a_binding_a_wider_definition_joins_is_widened_to_hold_it() {
    // A name a merge or loop shares cannot be replaced by a fresh one, so a
    // wider definition joining it widens the declaration; a narrower one
    // leaves it alone.
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let al = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 1);
    let first = op(1, PcodeOpcode::Copy, Some(eax.clone()), vec![constant(1)]);
    let second = op(2, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(2)]);
    let third = op(3, PcodeOpcode::Copy, Some(al.clone()), vec![constant(3)]);
    let pcode = pcode_function(vec![block(vec![
        first.clone(),
        second.clone(),
        third.clone(),
    ])]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder
        .temps
        .insert("shared".to_string(), int_temp("shared", 32));

    builder.bind_materialized_output_to_existing_name(&first, &eax, "shared", false);
    assert!(matches!(
        builder.temps["shared"].ty,
        NirType::Int { bits: 32, .. }
    ));
    builder.bind_materialized_output_to_existing_name(&second, &rax, "shared", false);
    assert!(
        matches!(builder.temps["shared"].ty, NirType::Int { bits: 64, .. }),
        "{:?}",
        builder.temps["shared"].ty
    );
    builder.bind_materialized_output_to_existing_name(&third, &al, "shared", false);
    assert!(matches!(
        builder.temps["shared"].ty,
        NirType::Int { bits: 64, .. }
    ));
}

#[test]
fn fallback_register_materialization_never_aliases_distinct_definitions() {
    let r12 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 8);
    let first = op(1, PcodeOpcode::Copy, Some(r12.clone()), vec![constant(1)]);
    let second = op(2, PcodeOpcode::Copy, Some(r12.clone()), vec![constant(2)]);
    let pcode = pcode_function(vec![block(vec![first.clone(), second.clone()])]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let first_binding = builder.ensure_temp_binding_for_output(&first, &r12, false);
    let second_binding = builder.ensure_temp_binding_for_output(&second, &r12, false);

    assert_eq!(first_binding.name, "r12");
    assert_ne!(first_binding.name, second_binding.name);
    assert_eq!(builder.materialized_vns.len(), 2);
}

#[test]
fn return_live_out_proof_rejects_definition_killed_on_every_exit_path() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let mut definition = block_at(
        0x1000,
        0,
        vec![op(
            1,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![constant(1)],
        )],
    );
    definition.successors = vec![1];
    let mut overwrite = block_at(
        0x1010,
        1,
        vec![op(
            2,
            PcodeOpcode::IntAdd,
            Some(rax.clone()),
            vec![rax.clone(), constant(1)],
        )],
    );
    overwrite.successors = vec![2];
    let returned = block_at(
        0x1020,
        2,
        vec![op(3, PcodeOpcode::Return, None, vec![constant(0x2000)])],
    );
    let pcode = pcode_function(vec![definition, overwrite, returned]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        builder
            .prove_definition_reaches_return(0, 0, &rax)
            .is_none()
    );
}

#[test]
fn return_live_out_proof_accepts_kill_free_exit_path() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let mut definition = block_at(
        0x1000,
        0,
        vec![op(
            1,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![constant(1)],
        )],
    );
    definition.successors = vec![1];
    let returned = block_at(
        0x1010,
        1,
        vec![op(2, PcodeOpcode::Return, None, vec![constant(0x2000)])],
    );
    let pcode = pcode_function(vec![definition, returned]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let proof = builder
        .prove_definition_reaches_return(0, 0, &rax)
        .expect("definition reaches return without a kill");
    assert_eq!(proof.definition_site(), (0, 0));
    assert_eq!(proof.return_block(), 1);
}

#[test]
fn status_flag_materialization_keeps_canonical_reaching_definition_name() {
    let cf = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x200, 1);
    let first = op(1, PcodeOpcode::Copy, Some(cf.clone()), vec![constant(0)]);
    let second = op(2, PcodeOpcode::Copy, Some(cf.clone()), vec![constant(1)]);
    let pcode = pcode_function(vec![block(vec![first.clone(), second.clone()])]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let first_binding = builder.ensure_temp_binding_for_output(&first, &cf, false);
    let second_binding = builder.ensure_temp_binding_for_output(&second, &cf, false);

    assert_eq!(first_binding.name, "cf");
    assert_eq!(first_binding.name, second_binding.name);
}

#[test]
fn predecessor_assignment_accepts_predicate_merge_consumers() {
    let pcode = pcode_function(vec![block(Vec::new())]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let proof = MergeBindingCandidateProof {
        merge_block: 0x2000,
        predecessor_count: 3,
        missing_incoming_count: 0,
        conflicting_incoming_count: 1,
        incoming_value_kinds: vec![
            MergeBindingCandidateIncomingKind::VarOrConst,
            MergeBindingCandidateIncomingKind::Arithmetic,
        ],
        consumer_kind: DisallowedSingleConsumerConsumerKind::Predicate,
        rhs_kind: DisallowedSingleConsumerRhsKind::VarOrConst,
        can_synthesize_phi_like_binding: true,
        result: MergeBindingCandidateResult::PhiLikeBindingCandidate,
    };

    assert!(builder.merge_binding_proof_allows_predecessor_assignment(&proof, false,));
}

#[test]
fn direct_successor_return_register_merge_uses_shared_edge_binding() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let r12 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 4);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2],
            ops: vec![
                op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(5)]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![2],
            ops: vec![
                op(3, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(7)]),
                op(4, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1020,
            successors: Vec::new(),
            ops: vec![op(
                5,
                PcodeOpcode::IntAdd,
                Some(r12.clone()),
                vec![r12, rax.clone()],
            )],
        },
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Const(5, type_from_size(8, false));

    let name = builder
        .merge_binding_name_for_direct_successor_accumulator(&pcode.blocks[0], 0, &rax, &rhs)
        .expect("shared return register merge binding");

    assert!(
        builder
            .explicit_merge_bindings
            .contains_key(&(2, VarnodeKey::from(&rax)))
    );
    assert_eq!(
        builder
            .explicit_merge_bindings
            .get(&(2, VarnodeKey::from(&rax))),
        Some(&name)
    );
}

#[test]
fn direct_successor_accumulator_does_not_claim_primary_return_join() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let condition = register(UNIQUE_SPACE_ID, 0x300, 1);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2, 1],
            ops: vec![
                op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(1)]),
                op(
                    2,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1020), condition],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![2],
            ops: vec![
                op(3, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(2)]),
                op(4, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1020,
            successors: Vec::new(),
            ops: vec![op(
                5,
                PcodeOpcode::Return,
                None,
                vec![constant(0xdead), constant(0xbeef)],
            )],
        },
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let name = builder.merge_binding_name_for_direct_successor_accumulator(
        &pcode.blocks[1],
        0,
        &rax,
        &PreHirExpr::Const(2, type_from_size(8, false)),
    );

    assert_eq!(
        name, None,
        "edge-sensitive return recovery must own a primary-return join"
    );
    assert!(
        !builder
            .explicit_merge_bindings
            .contains_key(&(2, VarnodeKey::from(&rax))),
        "a return join must not receive a flat accumulator carrier"
    );
}

#[test]
fn direct_successor_return_register_merge_rejects_side_effect_after_def() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let r12 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 4);
    let ptr = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 8);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2],
            ops: vec![
                op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(5)]),
                op(
                    2,
                    PcodeOpcode::Store,
                    None,
                    vec![constant(3), ptr, constant(0)],
                ),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![2],
            ops: vec![
                op(4, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(7)]),
                op(5, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1020,
            successors: Vec::new(),
            ops: vec![op(
                6,
                PcodeOpcode::IntAdd,
                Some(r12.clone()),
                vec![r12, rax.clone()],
            )],
        },
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Const(5, type_from_size(8, false));

    assert!(
        builder
            .merge_binding_name_for_direct_successor_accumulator(&pcode.blocks[0], 0, &rax, &rhs,)
            .is_none()
    );
}

#[test]
fn direct_successor_accumulator_merge_uses_shared_gpr_edge_binding() {
    let r12 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 8);
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2],
            ops: vec![
                op(1, PcodeOpcode::Copy, Some(r12.clone()), vec![constant(5)]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![2],
            ops: vec![
                op(3, PcodeOpcode::Copy, Some(r12.clone()), vec![constant(7)]),
                op(4, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1020,
            successors: Vec::new(),
            ops: vec![op(
                5,
                PcodeOpcode::IntAdd,
                Some(rax),
                vec![r12.clone(), constant(1)],
            )],
        },
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Const(5, type_from_size(8, false));

    let name = builder
        .merge_binding_name_for_direct_successor_accumulator(&pcode.blocks[0], 0, &r12, &rhs)
        .expect("shared accumulator merge binding");

    assert_eq!(
        builder
            .explicit_merge_bindings
            .get(&(2, VarnodeKey::from(&r12))),
        Some(&name)
    );
}

#[test]
fn direct_successor_accumulator_merge_rejects_partial_register_output() {
    let r12d = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 4);
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2],
            ops: vec![
                op(1, PcodeOpcode::Copy, Some(r12d.clone()), vec![constant(5)]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![2],
            ops: vec![
                op(3, PcodeOpcode::Copy, Some(r12d.clone()), vec![constant(7)]),
                op(4, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1020,
            successors: Vec::new(),
            ops: vec![op(
                5,
                PcodeOpcode::IntAdd,
                Some(rax),
                vec![r12d.clone(), constant(1)],
            )],
        },
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Const(5, type_from_size(4, false));

    assert!(
        builder
            .merge_binding_name_for_direct_successor_accumulator(&pcode.blocks[0], 0, &r12d, &rhs,)
            .is_none()
    );
}

/// Mirrors `conditional_loop_exit_accumulator_merge_uses_seeded_edge_binding` but
/// uses EAX (size=4, offset=0) instead of r10 (size=8). This is the canonical
/// pattern for a C `int`-returning loop accumulator in x86-64, e.g.:
///   `int sum_array(int *arr, int n) { int s = 0; for (...) s += ...; return s; }`
/// The fix to allow `size == 4` for the primary ABI return register must accept this.
#[test]
fn conditional_loop_exit_accumulator_merge_accepts_32bit_return_register_eax() {
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 4);
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x300, 1);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![1],
            ops: vec![
                op(1, PcodeOpcode::Copy, Some(eax.clone()), vec![constant(0)]),
                op(
                    2,
                    PcodeOpcode::IntZExt,
                    Some(rax.clone()),
                    vec![eax.clone()],
                ),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![2, 3],
            ops: vec![op(
                4,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1020), cond.clone()],
            )],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1020,
            successors: Vec::new(),
            ops: vec![op(5, PcodeOpcode::Return, None, vec![rax.clone()])],
        },
        PcodeBasicBlock {
            index: 3,
            start_address: 0x1030,
            successors: vec![1, 2],
            ops: vec![
                op(
                    6,
                    PcodeOpcode::IntAdd,
                    Some(eax.clone()),
                    vec![eax.clone(), constant(1)],
                ),
                op(7, PcodeOpcode::CBranch, None, vec![constant(0x1010), cond]),
            ],
        },
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.successors[3] = vec![1, 2];
    builder.predecessors[1] = vec![0, 3];
    builder.predecessors[2] = vec![1, 3];
    builder.loop_bodies = vec![crate::midend::structuring::loop_analysis::LoopBody {
        head: 1,
        tails: vec![3],
        body: vec![1, 3],
        exit_idx: Some(2),
        all_exits: vec![2],
    }];
    let rhs = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Var("rax".to_string())),
        rhs: Box::new(PreHirExpr::Const(1, type_from_size(4, false))),
        ty: type_from_size(4, false),
    };

    assert_eq!(
        builder.canonical_x86_gpr64_name_for_value(&eax),
        Some(("rax", 0))
    );
    assert!(builder.loop_header_external_predecessors_seed_zero(
        1,
        &builder.loop_bodies[0],
        0,
        false
    ));
    assert!(builder.block_reads_merge_input_before_redefinition(&pcode.blocks[2], &eax));
    assert!(!builder.loop_body_has_side_entry_or_irreducible_edge(&builder.loop_bodies[0]));
    assert!(
        builder
            .last_redefinition_index_before_terminator(&pcode.blocks[3], &eax)
            .is_some()
    );

    let name = builder.with_lowering_site(
        LoweringSite {
            block_idx: 3,
            op_idx: 0,
        },
        |builder| {
            builder
                .merge_binding_name_for_direct_successor_accumulator(
                    &pcode.blocks[3],
                    0,
                    &eax,
                    &rhs,
                )
                .expect("EAX (32-bit return register) must be accepted as a loop accumulator")
        },
    );

    assert_eq!(
        builder
            .explicit_merge_bindings
            .get(&(2, VarnodeKey::from(&eax))),
        Some(&name)
    );
    // Initializer must be 32-bit zero (output.size=4), not 64-bit (pointer_size=8)
    assert_eq!(
        builder
            .temps
            .get(&name)
            .and_then(|b| b.initializer.as_ref()),
        Some(&PreHirExpr::Const(0, type_from_size(4, false)))
    );
}

#[test]
fn conditional_loop_exit_accumulator_merge_uses_seeded_edge_binding() {
    let r10d = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x90, 4);
    let r10 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x90, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x300, 1);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![1],
            ops: vec![
                op(1, PcodeOpcode::Copy, Some(r10d.clone()), vec![constant(0)]),
                op(
                    2,
                    PcodeOpcode::IntZExt,
                    Some(r10.clone()),
                    vec![r10d.clone()],
                ),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![2, 3],
            ops: vec![op(
                4,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1020), cond.clone()],
            )],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1020,
            successors: Vec::new(),
            ops: vec![op(5, PcodeOpcode::Return, None, vec![r10.clone()])],
        },
        PcodeBasicBlock {
            index: 3,
            start_address: 0x1030,
            successors: vec![1, 2],
            ops: vec![
                op(6, PcodeOpcode::IntZExt, Some(r10.clone()), vec![r10d]),
                op(7, PcodeOpcode::CBranch, None, vec![constant(0x1010), cond]),
            ],
        },
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.successors[3] = vec![1, 2];
    builder.predecessors[1] = vec![0, 3];
    builder.predecessors[2] = vec![1, 3];
    builder.loop_bodies = vec![crate::midend::structuring::loop_analysis::LoopBody {
        head: 1,
        tails: vec![3],
        body: vec![1, 3],
        exit_idx: Some(2),
        all_exits: vec![2],
    }];
    let rhs = PreHirExpr::Const(7, type_from_size(8, false));
    assert_eq!(
        builder.canonical_x86_gpr64_name_for_value(&r10),
        Some(("r10", 10))
    );
    assert!(builder.loop_header_external_predecessors_seed_zero(
        1,
        &builder.loop_bodies[0],
        10,
        false
    ));
    assert!(builder.block_reads_merge_input_before_redefinition(&pcode.blocks[2], &r10));
    assert!(!builder.block_reads_merge_input_before_redefinition(&pcode.blocks[1], &r10));
    assert!(!builder.loop_body_has_side_entry_or_irreducible_edge(&builder.loop_bodies[0]));
    assert_eq!(builder.predecessors[2], vec![1, 3]);
    assert!(
        builder
            .last_redefinition_index_before_terminator(&pcode.blocks[3], &r10)
            .is_some()
    );

    let name = builder.with_lowering_site(
        LoweringSite {
            block_idx: 3,
            op_idx: 0,
        },
        |builder| {
            builder
                .merge_binding_name_for_direct_successor_accumulator(
                    &pcode.blocks[3],
                    0,
                    &r10,
                    &rhs,
                )
                .expect("conditional loop-exit accumulator merge binding")
        },
    );

    assert_eq!(
        builder
            .explicit_merge_bindings
            .get(&(2, VarnodeKey::from(&r10))),
        Some(&name)
    );
    assert_eq!(
        builder
            .temps
            .get(&name)
            .and_then(|binding| binding.initializer.as_ref()),
        Some(&PreHirExpr::Const(0, type_from_size(8, false)))
    );
}

#[test]
fn conditional_loop_exit_accumulator_merge_uses_external_seed_binding() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x300, 1);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2, 1],
            ops: vec![
                op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(10)]),
                op(
                    2,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1020), cond.clone()],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![3],
            ops: vec![op(3, PcodeOpcode::Branch, None, vec![constant(0x1030)])],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1020,
            successors: Vec::new(),
            ops: vec![op(4, PcodeOpcode::Return, None, vec![rax.clone()])],
        },
        PcodeBasicBlock {
            index: 3,
            start_address: 0x1030,
            successors: vec![1, 2],
            ops: vec![
                op(5, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(7)]),
                op(6, PcodeOpcode::CBranch, None, vec![constant(0x1010), cond]),
            ],
        },
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.successors[3] = vec![1, 2];
    builder.predecessors[2] = vec![0, 3];
    builder.loop_bodies = vec![crate::midend::structuring::loop_analysis::LoopBody {
        head: 1,
        tails: vec![3],
        body: vec![1, 3],
        exit_idx: Some(2),
        all_exits: vec![2],
    }];
    let external_rhs = PreHirExpr::Const(10, type_from_size(8, false));
    let latch_rhs = PreHirExpr::Const(7, type_from_size(8, false));

    let external_name = builder.with_lowering_site(
        LoweringSite {
            block_idx: 0,
            op_idx: 0,
        },
        |builder| {
            builder
                .merge_binding_name_for_direct_successor_accumulator(
                    &pcode.blocks[0],
                    0,
                    &rax,
                    &external_rhs,
                )
                .expect("external seed merge binding")
        },
    );
    let latch_name = builder.with_lowering_site(
        LoweringSite {
            block_idx: 3,
            op_idx: 0,
        },
        |builder| {
            builder
                .merge_binding_name_for_direct_successor_accumulator(
                    &pcode.blocks[3],
                    0,
                    &rax,
                    &latch_rhs,
                )
                .expect("loop latch merge binding")
        },
    );

    assert_eq!(external_name, latch_name);
    assert_eq!(
        builder
            .explicit_merge_bindings
            .get(&(2, VarnodeKey::from(&rax))),
        Some(&external_name)
    );
    assert!(
        builder
            .temps
            .get(&external_name)
            .and_then(|binding| binding.initializer.as_ref())
            .is_none(),
        "external seed path is assigned by its predecessor, not by a broad initializer"
    );
}

#[test]
fn stack_home_accumulator_store_uses_seeded_live_gpr_binding() {
    // x86-64 `EBP` is the low half of `RBP` at 0x28; 0x14 is the high half of `RDX`.
    let ebp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 4);
    let rbp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 8);
    let rsp_addr = register(UNIQUE_SPACE_ID, 0x200, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x300, 1);
    let mut store = op(
        2,
        PcodeOpcode::Store,
        None,
        vec![constant(0), rsp_addr, ebp.clone()],
    );
    store.asm_mnemonic = Some("MOV dword ptr [RSP+0x4c], EBP".to_string());
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(1, PcodeOpcode::Copy, Some(ebp.clone()), vec![constant(0)]),
                op(10, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                store.clone(),
                op(3, PcodeOpcode::CBranch, None, vec![constant(0x1030), cond]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    4,
                    PcodeOpcode::IntAdd,
                    Some(rbp.clone()),
                    vec![rbp.clone(), constant(1)],
                ),
                op(5, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1030,
            3,
            vec![op(6, PcodeOpcode::Return, None, vec![constant(0)])],
        ),
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let rhs = builder
        .stack_home_accumulator_store_rhs(&pcode.blocks[1], 0, &store, "home_4c", &ebp)
        .expect("stack-home accumulator merge");

    assert_eq!(rhs, PreHirExpr::Var("rbp".to_string()));
    assert!(builder.params.is_empty(), "must not promote rbp to a param");
    assert_eq!(
        builder
            .temps
            .get("rbp")
            .and_then(|binding| binding.initializer.as_ref()),
        Some(&PreHirExpr::Const(0, type_from_size(8, false)))
    );
}

#[test]
fn stack_home_accumulator_store_accepts_joined_backedge_defs() {
    let ebp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 4);
    let rbp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 8);
    let rsp_addr = register(UNIQUE_SPACE_ID, 0x200, 8);
    let store_value = register(UNIQUE_SPACE_ID, 0xd400, 4);
    let cond = register(UNIQUE_SPACE_ID, 0x300, 1);
    let mut store = op(
        3,
        PcodeOpcode::Store,
        None,
        vec![constant(0), rsp_addr, store_value.clone()],
    );
    store.asm_mnemonic = Some("MOV dword ptr [RSP+0x4c], EBP".to_string());
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(1, PcodeOpcode::Copy, Some(ebp.clone()), vec![constant(0)]),
                op(10, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::Copy,
                    Some(store_value.clone()),
                    vec![ebp.clone()],
                ),
                store.clone(),
                op(
                    4,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x1060), cond.clone()],
                ),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![op(
                5,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1040), cond.clone()],
            )],
        ),
        block_at(
            0x1030,
            3,
            vec![
                op(
                    6,
                    PcodeOpcode::IntAdd,
                    Some(rbp.clone()),
                    vec![rbp.clone(), constant(1)],
                ),
                op(7, PcodeOpcode::Branch, None, vec![constant(0x1050)]),
            ],
        ),
        block_at(
            0x1040,
            4,
            vec![
                op(
                    8,
                    PcodeOpcode::IntAdd,
                    Some(rbp.clone()),
                    vec![rbp.clone(), constant(2)],
                ),
                op(9, PcodeOpcode::Branch, None, vec![constant(0x1050)]),
            ],
        ),
        block_at(
            0x1050,
            5,
            vec![op(11, PcodeOpcode::Branch, None, vec![constant(0x1010)])],
        ),
        block_at(
            0x1060,
            6,
            vec![op(12, PcodeOpcode::Return, None, vec![constant(0)])],
        ),
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let rhs = builder.with_lowering_site(
        LoweringSite {
            block_idx: 1,
            op_idx: 1,
        },
        |builder| {
            builder
                .stack_home_accumulator_store_rhs(
                    &pcode.blocks[1],
                    1,
                    &store,
                    "home_4c",
                    &store_value,
                )
                .expect("stack-home accumulator merge across joined backedge")
        },
    );

    assert_eq!(rhs, PreHirExpr::Var("rbp".to_string()));
    assert!(builder.params.is_empty(), "must not promote rbp to a param");
}

#[test]
fn block_entry_accumulator_read_uses_joined_live_gpr_binding() {
    let rbp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 8);
    let tmp = register(UNIQUE_SPACE_ID, 0x8f00, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x300, 1);
    let read_op = op(
        10,
        PcodeOpcode::IntAdd,
        Some(tmp),
        vec![rbp.clone(), constant(1)],
    );
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(1, PcodeOpcode::Copy, Some(rbp.clone()), vec![constant(0)]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(
                3,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1060), cond.clone()],
            )],
        ),
        block_at(
            0x1020,
            2,
            vec![op(
                4,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1030), cond.clone()],
            )],
        ),
        block_at(
            0x1030,
            3,
            vec![
                op(
                    5,
                    PcodeOpcode::IntAdd,
                    Some(rbp.clone()),
                    vec![rbp.clone(), constant(1)],
                ),
                op(6, PcodeOpcode::Branch, None, vec![constant(0x1050)]),
            ],
        ),
        block_at(
            0x1040,
            4,
            vec![
                op(
                    7,
                    PcodeOpcode::IntAdd,
                    Some(rbp.clone()),
                    vec![rbp.clone(), constant(2)],
                ),
                op(8, PcodeOpcode::Branch, None, vec![constant(0x1050)]),
            ],
        ),
        block_at(
            0x1050,
            5,
            vec![
                read_op.clone(),
                op(11, PcodeOpcode::Branch, None, vec![constant(0x1060)]),
            ],
        ),
        block_at(
            0x1060,
            6,
            vec![op(12, PcodeOpcode::Return, None, vec![constant(0)])],
        ),
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.predecessors[5] = vec![3, 4];
    builder.loop_bodies = vec![crate::midend::structuring::loop_analysis::LoopBody {
        head: 1,
        tails: vec![5],
        body: vec![1, 2, 3, 4, 5],
        exit_idx: Some(6),
        all_exits: vec![6],
    }];
    let stale_rhs = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Var("xVar53".to_string())),
        rhs: Box::new(PreHirExpr::Const(1, int(64))),
        ty: int(64),
    };

    let rewritten = builder.with_lowering_site(
        LoweringSite {
            block_idx: 5,
            op_idx: 0,
        },
        |builder| {
            builder.rewrite_block_entry_accumulator_rhs_with_live_gpr(
                pcode.blocks[5].start_address,
                &read_op,
                stale_rhs,
            )
        },
    );

    assert_eq!(
        rewritten,
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("rbp".to_string())),
            rhs: Box::new(PreHirExpr::Const(1, int(64))),
            ty: int(64),
        }
    );
    assert!(builder.params.is_empty(), "must not promote rbp to a param");
}

#[test]
fn block_entry_accumulator_read_projects_full_width_explicit_merge_for_partial_read() {
    let rsi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 8);
    let esi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 4);
    let rbx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 8);
    let tmp = register(UNIQUE_SPACE_ID, 0x9400, 4);
    let read_op = op(
        30,
        PcodeOpcode::IntSub,
        Some(tmp),
        vec![rbx.clone(), esi.clone()],
    );
    let pcode = pcode_function(vec![block_at(0x1000, 0, vec![read_op.clone()])]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let binding = builder.ensure_explicit_merge_binding_for_block(0, &rsi);
    let stale_rhs = PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs: Box::new(PreHirExpr::Var("rbx".to_string())),
        rhs: Box::new(PreHirExpr::Var("xVar49".to_string())),
        ty: int(32),
    };

    let rewritten = builder.with_lowering_site(
        LoweringSite {
            block_idx: 0,
            op_idx: 0,
        },
        |builder| {
            builder.rewrite_block_entry_accumulator_rhs_with_live_gpr(
                pcode.blocks[0].start_address,
                &read_op,
                stale_rhs,
            )
        },
    );

    assert_eq!(
        rewritten,
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs: Box::new(PreHirExpr::Var("rbx".to_string())),
            rhs: Box::new(PreHirExpr::Cast {
                ty: int(32),
                expr: Box::new(PreHirExpr::Var(binding.name)),
            }),
            ty: int(32),
        }
    );
}

/// The merge binding is a join block's entry value. An accumulator updated
/// twice in that block must read the first update at the second, not
/// restart from the entry value: `eax += ecx; eax += C` lost `+ ecx`.
#[test]
fn block_entry_accumulator_read_after_a_local_write_keeps_that_write() {
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 4);
    let ecx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x8, 4);
    let first = op(
        1,
        PcodeOpcode::IntAdd,
        Some(eax.clone()),
        vec![eax.clone(), ecx.clone()],
    );
    let second = op(
        2,
        PcodeOpcode::IntAdd,
        Some(eax.clone()),
        vec![eax.clone(), constant(0x3f80_0000)],
    );
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![first.clone(), second.clone()],
    )]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let binding = builder.ensure_explicit_merge_binding_for_block(0, &eax);
    let rewrite_at = |builder: &mut PreviewBuilder<'_>, op_idx: usize, op: &PcodeOp| {
        let lowered = PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("iVar7".to_string())),
            rhs: Box::new(PreHirExpr::Var("ecx".to_string())),
            ty: int(32),
        };
        builder.with_lowering_site(
            LoweringSite {
                block_idx: 0,
                op_idx,
            },
            |builder| {
                builder.rewrite_block_entry_accumulator_rhs_with_live_gpr(
                    pcode.blocks[0].start_address,
                    op,
                    lowered,
                )
            },
        )
    };
    let lhs_of = |expr: &PreHirExpr| match expr {
        PreHirExpr::Binary { lhs, .. } => (**lhs).clone(),
        other => panic!("expected a binary rhs, got {other:?}"),
    };

    // The first update reads the entry value: the merge.
    let entry = rewrite_at(&mut builder, 0, &first);
    assert_eq!(lhs_of(&entry), PreHirExpr::Var(binding.name.clone()));
    // The second reads the first update, whatever it was lowered to.
    let after_write = rewrite_at(&mut builder, 1, &second);
    assert_eq!(
        lhs_of(&after_write),
        PreHirExpr::Var("iVar7".to_string()),
        "a read after the block's own write restarted from the merge"
    );
}

#[test]
fn block_entry_partial_gpr_read_uses_pred_restore_binding() {
    let rsi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 8);
    let esi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 4);
    let r14 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xd0, 8);
    let rbx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 8);
    let tmp = register(UNIQUE_SPACE_ID, 0x9500, 4);
    let read_op = op(
        30,
        PcodeOpcode::IntSub,
        Some(tmp),
        vec![rbx.clone(), esi.clone()],
    );
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(1, PcodeOpcode::Copy, Some(rsi.clone()), vec![r14.clone()]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(3, PcodeOpcode::Branch, None, vec![constant(0x1030)])],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(4, PcodeOpcode::Copy, Some(rsi.clone()), vec![r14.clone()]),
                op(5, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ],
        ),
        block_at(0x1030, 3, vec![read_op.clone()]),
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.predecessors[1] = vec![0];
    builder.predecessors[3] = vec![1, 2];
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rsi, &pcode.blocks[0].ops[0]),
        "limit".to_string(),
    );
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rsi, &pcode.blocks[2].ops[0]),
        "limit".to_string(),
    );
    builder.temps.insert(
        "limit".to_string(),
        PreHirBinding {
            name: "limit".to_string(),
            ty: int(64),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        },
    );
    let stale_rhs = PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs: Box::new(PreHirExpr::Var("rbx".to_string())),
        rhs: Box::new(PreHirExpr::Var("xVar49".to_string())),
        ty: int(32),
    };

    let rewritten = builder.with_lowering_site(
        LoweringSite {
            block_idx: 3,
            op_idx: 0,
        },
        |builder| {
            builder.rewrite_block_entry_accumulator_rhs_with_live_gpr(
                pcode.blocks[3].start_address,
                &read_op,
                stale_rhs,
            )
        },
    );

    assert_eq!(
        rewritten,
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs: Box::new(PreHirExpr::Var("rbx".to_string())),
            rhs: Box::new(PreHirExpr::Cast {
                ty: int(32),
                expr: Box::new(PreHirExpr::Var("limit".to_string())),
            }),
            ty: int(32),
        }
    );
    assert!(builder.params.is_empty(), "must not promote rsi to a param");
}

#[test]
fn block_entry_partial_gpr_read_rejects_side_effect_after_pred_def() {
    let rsi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 8);
    let esi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 4);
    let r14 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xd0, 8);
    let rbx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 8);
    let tmp = register(UNIQUE_SPACE_ID, 0x9600, 4);
    let read_op = op(
        30,
        PcodeOpcode::IntSub,
        Some(tmp),
        vec![rbx.clone(), esi.clone()],
    );
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(1, PcodeOpcode::Copy, Some(rsi.clone()), vec![r14.clone()]),
                op(2, PcodeOpcode::Call, None, vec![constant(0x2000)]),
                op(3, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                op(4, PcodeOpcode::Copy, Some(rsi.clone()), vec![r14.clone()]),
                op(5, PcodeOpcode::Branch, None, vec![constant(0x1020)]),
            ],
        ),
        block_at(0x1020, 2, vec![read_op.clone()]),
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.predecessors[2] = vec![0, 1];
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rsi, &pcode.blocks[0].ops[0]),
        "limit".to_string(),
    );
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rsi, &pcode.blocks[1].ops[0]),
        "limit".to_string(),
    );
    let stale_rhs = PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs: Box::new(PreHirExpr::Var("rbx".to_string())),
        rhs: Box::new(PreHirExpr::Var("xVar49".to_string())),
        ty: int(32),
    };

    let rewritten = builder.with_lowering_site(
        LoweringSite {
            block_idx: 2,
            op_idx: 0,
        },
        |builder| {
            builder.rewrite_block_entry_accumulator_rhs_with_live_gpr(
                pcode.blocks[2].start_address,
                &read_op,
                stale_rhs.clone(),
            )
        },
    );

    assert_eq!(rewritten, stale_rhs);
}

#[test]
fn block_entry_accumulator_read_accepts_loop_exit_zero_seed() {
    let rbp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 8);
    let tmp = register(UNIQUE_SPACE_ID, 0x9300, 8);
    let read_op = op(
        20,
        PcodeOpcode::IntMult,
        Some(tmp),
        vec![rbp.clone(), constant(1)],
    );
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(1, PcodeOpcode::Copy, Some(rbp.clone()), vec![constant(0)]),
                op(2, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![op(3, PcodeOpcode::Branch, None, vec![constant(0x1020)])],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    4,
                    PcodeOpcode::IntAdd,
                    Some(rbp.clone()),
                    vec![rbp.clone(), constant(1)],
                ),
                op(5, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
            ],
        ),
        block_at(
            0x1030,
            3,
            vec![
                read_op.clone(),
                op(21, PcodeOpcode::Branch, None, vec![constant(0x1040)]),
            ],
        ),
        block_at(
            0x1040,
            4,
            vec![op(22, PcodeOpcode::Return, None, vec![constant(0)])],
        ),
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.ensure_live_register_binding("rbp", 8);
    builder.predecessors[3] = vec![0, 2];
    builder.loop_bodies = vec![crate::midend::structuring::loop_analysis::LoopBody {
        head: 1,
        tails: vec![2],
        body: vec![1, 2],
        exit_idx: Some(3),
        all_exits: vec![3],
    }];
    let stale_rhs = PreHirExpr::Binary {
        op: PreHirBinaryOp::Mul,
        lhs: Box::new(PreHirExpr::Var("xVar53".to_string())),
        rhs: Box::new(PreHirExpr::Const(1, int(64))),
        ty: int(64),
    };

    let rewritten = builder.with_lowering_site(
        LoweringSite {
            block_idx: 3,
            op_idx: 0,
        },
        |builder| {
            builder.rewrite_block_entry_accumulator_rhs_with_live_gpr(
                pcode.blocks[3].start_address,
                &read_op,
                stale_rhs,
            )
        },
    );

    assert_eq!(
        rewritten,
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs: Box::new(PreHirExpr::Var("rbp".to_string())),
            rhs: Box::new(PreHirExpr::Const(1, int(64))),
            ty: int(64),
        }
    );
    assert!(builder.params.is_empty(), "must not promote rbp to a param");
}

#[test]
fn stack_home_accumulator_store_rejects_side_effect_after_live_def() {
    // x86-64 `EBP` is the low half of `RBP` at 0x28; 0x14 is the high half of `RDX`.
    let ebp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 4);
    let rbp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x28, 8);
    let rsp_addr = register(UNIQUE_SPACE_ID, 0x200, 8);
    let load_tmp = register(UNIQUE_SPACE_ID, 0x208, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x300, 1);
    let mut store = op(
        2,
        PcodeOpcode::Store,
        None,
        vec![constant(0), rsp_addr.clone(), ebp.clone()],
    );
    store.asm_mnemonic = Some("MOV dword ptr [RSP+0x4c], EBP".to_string());
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(1, PcodeOpcode::Copy, Some(ebp.clone()), vec![constant(0)]),
                op(10, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                store.clone(),
                op(3, PcodeOpcode::CBranch, None, vec![constant(0x1030), cond]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![
                op(
                    4,
                    PcodeOpcode::IntAdd,
                    Some(rbp.clone()),
                    vec![rbp.clone(), constant(1)],
                ),
                op(
                    5,
                    PcodeOpcode::Load,
                    Some(load_tmp),
                    vec![constant(0), rsp_addr],
                ),
                op(6, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1030,
            3,
            vec![op(7, PcodeOpcode::Return, None, vec![constant(0)])],
        ),
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        builder
            .stack_home_accumulator_store_rhs(&pcode.blocks[1], 0, &store, "home_4c", &ebp)
            .is_none()
    );
}

#[test]
fn stack_home_accumulator_store_rejects_partial_register_value() {
    let bp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x14, 2);
    let rsp_addr = register(UNIQUE_SPACE_ID, 0x200, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x300, 1);
    let mut store = op(
        2,
        PcodeOpcode::Store,
        None,
        vec![constant(0), rsp_addr, bp.clone()],
    );
    store.asm_mnemonic = Some("MOV word ptr [RSP+0x4c], BP".to_string());
    let pcode = pcode_function(vec![
        block_at(
            0x1000,
            0,
            vec![
                op(1, PcodeOpcode::Copy, Some(bp.clone()), vec![constant(0)]),
                op(10, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
            ],
        ),
        block_at(
            0x1010,
            1,
            vec![
                store.clone(),
                op(3, PcodeOpcode::CBranch, None, vec![constant(0x1030), cond]),
            ],
        ),
        block_at(
            0x1020,
            2,
            vec![op(4, PcodeOpcode::Branch, None, vec![constant(0x1010)])],
        ),
        block_at(
            0x1030,
            3,
            vec![op(5, PcodeOpcode::Return, None, vec![constant(0)])],
        ),
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(
        builder
            .stack_home_accumulator_store_rhs(&pcode.blocks[1], 0, &store, "home_4c", &bp)
            .is_none()
    );
}

#[test]
fn explicit_merge_select_materializes_store_value_diamond() {
    fn op_at(
        seq_num: u32,
        address: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    let param = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4000, 4);
    let lhs = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4008, 4);
    let rhs = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4010, 4);
    let merge_value = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4028, 4);
    let ptr = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4030, 8);
    let first = PcodeBasicBlock {
        index: 0,
        start_address: 0x1000,
        successors: vec![2, 1],
        ops: vec![
            op_at(
                0,
                0x1000,
                PcodeOpcode::IntSub,
                Some(merge_value.clone()),
                vec![lhs.clone(), rhs.clone()],
            ),
            op_at(
                1,
                0x1004,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x1020, 8), param],
            ),
        ],
    };
    let alternate = PcodeBasicBlock {
        index: 1,
        start_address: 0x1010,
        successors: vec![2],
        ops: vec![op_at(
            2,
            0x1010,
            PcodeOpcode::IntSub,
            Some(merge_value.clone()),
            vec![rhs, lhs],
        )],
    };
    let merge = PcodeBasicBlock {
        index: 2,
        start_address: 0x1020,
        successors: Vec::new(),
        ops: vec![op_at(
            3,
            0x1020,
            PcodeOpcode::Store,
            None,
            vec![Varnode::constant(3, 8), ptr, merge_value.clone()],
        )],
    };
    let pcode = pcode_function(vec![first.clone(), alternate.clone(), merge.clone()]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let stmts = builder
        .synthesize_explicit_merge_bindings_for_block(&merge)
        .expect("synthesize merge binding");

    assert!(
        matches!(
            stmts.as_slice(),
            [PreHirStmt::Assign {
                rhs: PreHirExpr::Select { .. },
                ..
            }]
        ),
        "{stmts:?}"
    );
}

/// Regression for the `___chkstk_ms` miscompile found while wiring
/// `synthesize_explicit_merge_bindings_for_block` to fall back to
/// `scalar_ssa`'s own phi facts: a merge block downstream of a loop must
/// never synthesize an eager select/binding from an operand whose defining
/// op lives *inside* that loop's body, because "the op that defines this
/// value" is only a one-iteration delta, not the value that actually
/// reaches the merge after however many iterations really ran.
///
/// Shape: `v = 100;` then either skip straight to the merge, or enter a
/// self-loop that repeatedly does `v = v - 1;` before eventually falling
/// through to the same merge, which reads `v`. `v`'s value at the merge
/// depends on how many iterations ran -- there is no flat expression for
/// it, so no synthesis should fire here at all (for either predecessor).
#[test]
fn merge_bindings_decline_operand_defined_inside_a_loop_reaching_a_post_loop_merge() {
    let v = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4000, 4);
    let skip_cond = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4010, 4);
    let loop_cond = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4018, 4);
    let result = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4020, 4);

    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(v.clone()), vec![constant(100)]),
            op(
                1,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x1020, 8), skip_cond],
            ),
        ],
    );
    entry.successors = vec![2, 1];

    let mut loop_block = block_at(
        0x1010,
        1,
        vec![
            op(
                2,
                PcodeOpcode::IntSub,
                Some(v.clone()),
                vec![v.clone(), constant(1)],
            ),
            op(
                3,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x1010, 8), loop_cond],
            ),
        ],
    );
    loop_block.successors = vec![1, 2];

    let mut merge = block_at(
        0x1020,
        2,
        vec![op(
            4,
            PcodeOpcode::IntAdd,
            Some(result),
            vec![v, constant(1)],
        )],
    );
    merge.successors = Vec::new();

    let pcode = pcode_function(vec![entry, loop_block, merge.clone()]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let stmts = builder
        .synthesize_explicit_merge_bindings_for_block(&merge)
        .expect("synthesize merge binding");

    assert!(
        stmts.iter().all(|stmt| !matches!(
            stmt,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Select { .. },
                ..
            }
        )),
        "a post-loop merge must never synthesize a select from an operand \
         defined inside the loop body -- it only captures one iteration's \
         delta, not the value after however many iterations really ran: \
         {stmts:?}"
    );
}

#[test]
fn missing_merge_aarch64_zero_extend_uses_low_live_register_binding_for_safe_rhs() {
    let x12 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4060, 8);
    let w12 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4060, 4);
    let w8 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 4);
    let def_op = op(1, PcodeOpcode::IntZExt, Some(x12.clone()), vec![w8]);
    let mut def_block = block_at(0x1000, 0, vec![def_op.clone()]);
    def_block.successors = vec![1];
    let merge_block = block_at(
        0x2000,
        1,
        vec![op(
            2,
            PcodeOpcode::IntEqual,
            Some(register(UNIQUE_SPACE_ID, 0x100, 1)),
            vec![w12, constant(0)],
        )],
    );
    let pcode = pcode_function(vec![def_block.clone(), merge_block]);
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::AArch64,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Cast {
        ty: int(64),
        expr: Box::new(PreHirExpr::Cast {
            ty: int(32),
            expr: Box::new(PreHirExpr::Var("xVar7".to_string())),
        }),
    };

    assert_eq!(
        builder.live_register_lhs_name_for_safe_missing_merge(
            &def_block,
            0,
            &def_op,
            &x12,
            &rhs,
            ReplacementValuePlan::incomplete(
                ReplacementReadClass::Merge,
                MaterializationRejectionReason::MissingMergeBinding,
            ),
        ),
        Some(("w12".to_string(), 4))
    );
}

#[test]
fn missing_join_store_value_uses_low_live_register_binding_for_safe_rhs() {
    let x0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4000, 8);
    let w0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4000, 4);
    let ptr = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 8);
    let value = register(UNIQUE_SPACE_ID, 0x100, 4);
    let def_op = op(1, PcodeOpcode::IntZExt, Some(x0.clone()), vec![value]);
    let def_block = block_at(
        0x1000,
        0,
        vec![
            def_op.clone(),
            op(
                4,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x2000), register(UNIQUE_SPACE_ID, 0x200, 1)],
            ),
        ],
    );
    let other_pred = block_at(
        0x1800,
        1,
        vec![op(3, PcodeOpcode::Branch, None, vec![constant(0x2000)])],
    );
    let merge_block = block_at(
        0x2000,
        2,
        vec![op(2, PcodeOpcode::Store, None, vec![constant(0), ptr, w0])],
    );
    let pcode = pcode_function(vec![def_block.clone(), other_pred, merge_block]);
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::AArch64,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Cast {
        ty: int(64),
        expr: Box::new(PreHirExpr::Var("uVar1".to_string())),
    };

    assert_eq!(
        builder.live_register_lhs_name_for_safe_missing_merge(
            &def_block,
            0,
            &def_op,
            &x0,
            &rhs,
            ReplacementValuePlan::incomplete(
                ReplacementReadClass::Merge,
                MaterializationRejectionReason::MissingMergeBinding,
            ),
        ),
        Some(("w0".to_string(), 4))
    );
}

#[test]
fn passthrough_join_store_producer_uses_low_live_register_binding() {
    let x0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4000, 8);
    let w0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4000, 4);
    let ptr = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 8);
    let add_out = register(UNIQUE_SPACE_ID, 0x100, 4);
    let add_op = op(
        1,
        PcodeOpcode::IntAdd,
        Some(add_out.clone()),
        vec![w0.clone(), constant(1)],
    );
    let zext_op = op(
        2,
        PcodeOpcode::IntZExt,
        Some(x0.clone()),
        vec![add_out.clone()],
    );
    let def_block = block_at(
        0x1000,
        0,
        vec![
            add_op,
            zext_op,
            op(
                4,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x2000), register(UNIQUE_SPACE_ID, 0x200, 1)],
            ),
        ],
    );
    let other_pred = block_at(
        0x1800,
        1,
        vec![op(3, PcodeOpcode::Branch, None, vec![constant(0x2000)])],
    );
    let merge_block = block_at(
        0x2000,
        2,
        vec![op(5, PcodeOpcode::Store, None, vec![constant(0), ptr, w0])],
    );
    let pcode = pcode_function(vec![def_block.clone(), other_pred, merge_block]);
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::AArch64,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Var("w0".to_string())),
        rhs: Box::new(PreHirExpr::Const(1, int(32))),
        ty: int(32),
    };

    assert_eq!(
        builder.live_register_lhs_name_for_passthrough_join_store_producer(
            &def_block, 0, &add_out, &rhs,
        ),
        Some(("w0".to_string(), 4))
    );
}

#[test]
fn loop_header_missing_merge_uses_x64_live_register_binding() {
    let r14d = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xb0, 4);
    let r15d = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xb8, 4);
    let store_ptr = register(UNIQUE_SPACE_ID, 0x100, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x108, 1);
    let def_op = op(1, PcodeOpcode::Copy, Some(r15d.clone()), vec![r14d.clone()]);
    let mut entry = block_at(
        0x1000,
        0,
        vec![op(0, PcodeOpcode::Branch, None, vec![constant(0x1010)])],
    );
    entry.successors = vec![1];
    let mut header = block_at(
        0x1010,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Store,
                None,
                vec![constant(0), store_ptr, r15d.clone()],
            ),
            op(3, PcodeOpcode::CBranch, None, vec![constant(0x1030), cond]),
        ],
    );
    header.successors = vec![3, 2];
    let mut body = block_at(
        0x1020,
        2,
        vec![
            def_op.clone(),
            op(5, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
        ],
    );
    body.successors = vec![1];
    let exit = block_at(
        0x1030,
        3,
        vec![op(
            4,
            PcodeOpcode::Return,
            None,
            vec![constant(0), r15d.clone()],
        )],
    );
    let pcode = pcode_function(vec![entry, header, body.clone(), exit]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Var("r14".to_string());
    let proof = builder
        .describe_missing_merge_binding_proof(&body, 0, &r15d, &rhs)
        .expect("missing merge proof");
    assert_eq!(
        proof.relation,
        MissingMergeBindingRelation::LoopHeaderMergeMissing
    );
    assert_eq!(
        proof.consumer_kind,
        DisallowedSingleConsumerConsumerKind::StoreValue
    );
    assert_eq!(
        crate::midend::cspec::RegisterNamer::from_options(&options)
            .hw_name_at(r15d.offset, r15d.size),
        Some("r15".to_string())
    );

    assert_eq!(
        builder.live_register_lhs_name_for_safe_missing_merge(
            &body,
            0,
            &def_op,
            &r15d,
            &rhs,
            ReplacementValuePlan::incomplete(
                ReplacementReadClass::Merge,
                MaterializationRejectionReason::MissingMergeBinding,
            ),
        ),
        Some(("r15".to_string(), 4))
    );
}

#[test]
fn loop_header_missing_merge_uses_entry_owned_parameter_binding() {
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 4);
    let r14d = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xb0, 4);
    let store_ptr = register(UNIQUE_SPACE_ID, 0x100, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x108, 1);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            // An entry read proves that the ABI-owned RDX slot is param_2.
            op(
                0,
                PcodeOpcode::IntEqual,
                Some(cond.clone()),
                vec![rdx.clone(), Varnode::constant(0, 4)],
            ),
            op(
                1,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1010), cond.clone()],
            ),
        ],
    );
    entry.successors = vec![1];
    let mut header = block_at(
        0x1010,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Store,
                None,
                vec![constant(0), store_ptr, rdx.clone()],
            ),
            op(3, PcodeOpcode::CBranch, None, vec![constant(0x1030), cond]),
        ],
    );
    header.successors = vec![3, 2];
    let mut body = block_at(
        0x1020,
        2,
        vec![
            // The backedge update is the same physical ABI register, but its
            // first loop-head value is the incoming param_2.
            op(4, PcodeOpcode::Copy, Some(rdx.clone()), vec![r14d]),
            op(5, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
        ],
    );
    body.successors = vec![1];
    let exit = block_at(
        0x1030,
        3,
        vec![op(
            6,
            PcodeOpcode::Return,
            None,
            vec![constant(0), rdx.clone()],
        )],
    );
    let pcode = pcode_function(vec![entry, header, body.clone(), exit]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Var("r14".to_string());

    assert_eq!(builder.entry_arity, 2, "RDX entry read must prove param_2");
    assert_eq!(
        builder.live_register_lhs_name_for_safe_missing_merge(
            &body,
            0,
            &body.ops[0],
            &rdx,
            &rhs,
            ReplacementValuePlan::incomplete(
                ReplacementReadClass::Merge,
                MaterializationRejectionReason::MissingMergeBinding,
            ),
        ),
        Some(("param_2".to_string(), 4)),
        "an entry-owned loop carrier must retain the formal parameter seed"
    );
}

#[test]
fn loop_body_parameter_passthrough_uses_source_formal_before_carrier_write() {
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 4);
    let rcx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 4);
    let r14d = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xb0, 4);
    let cond = register(UNIQUE_SPACE_ID, 0x108, 1);
    let mut entry = block_at(
        0x2000,
        0,
        vec![
            // The entry read proves RDX is the second Windows x64 parameter.
            op(
                0,
                PcodeOpcode::IntEqual,
                Some(cond.clone()),
                vec![rdx.clone(), Varnode::constant(0, 4)],
            ),
            op(
                1,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x2030), cond.clone()],
            ),
        ],
    );
    entry.successors = vec![1, 3];
    let mut preheader = block_at(0x2010, 1, vec![]);
    preheader.successors = vec![2];
    let mut body = block_at(
        0x2020,
        2,
        vec![
            // The loop carrier is RCX, but its first value comes from RDX.
            op(2, PcodeOpcode::Copy, Some(rcx.clone()), vec![rdx.clone()]),
            op(3, PcodeOpcode::Copy, Some(rdx.clone()), vec![r14d]),
            op(4, PcodeOpcode::CBranch, None, vec![constant(0x2020), cond]),
        ],
    );
    body.successors = vec![2, 3];
    let exit = block_at(
        0x2030,
        3,
        vec![op(
            5,
            PcodeOpcode::Return,
            None,
            vec![constant(0), rcx.clone()],
        )],
    );
    let pcode = pcode_function(vec![entry, preheader, body, exit]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    assert_eq!(builder.entry_arity, 2, "RDX entry read must prove param_2");
    assert!(
        {
            builder.current_lowering_site = Some(LoweringSite {
                block_idx: 2,
                op_idx: 0,
            });
            builder.loop_body_carried_register_read_name(&rdx)
        } == Some("param_2".to_string()),
        "the first loop-body read must use the entry formal, not bare RDX"
    );
}

#[test]
fn loop_body_parameter_passthrough_keeps_dominating_seed_definition() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 4);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 4);
    let rdx_wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x120, 1);
    let mut entry = block_at(
        0x2100,
        0,
        vec![
            // RDX is an ABI-capable parameter, but the loop consumes the
            // derived upper bound, not the caller's original `n`.
            op(
                0,
                PcodeOpcode::IntSub,
                Some(rdx.clone()),
                vec![rdx.clone(), Varnode::constant(1, 4)],
            ),
            // Register lookup may see this wider alias as the dominating
            // definition for the narrow loop-carried view.
            op(1, PcodeOpcode::IntZExt, Some(rdx_wide), vec![rdx.clone()]),
            op(2, PcodeOpcode::Branch, None, vec![constant(0x2120)]),
        ],
    );
    entry.successors = vec![1];
    let mut body = block_at(
        0x2120,
        1,
        vec![
            // This passthrough is the loop-head read that used to be
            // incorrectly named `param_2`.
            op(3, PcodeOpcode::Copy, Some(rax), vec![rdx.clone()]),
            op(
                4,
                PcodeOpcode::IntAdd,
                Some(rdx.clone()),
                vec![rdx.clone(), Varnode::constant(1, 4)],
            ),
            op(5, PcodeOpcode::CBranch, None, vec![constant(0x2120), cond]),
        ],
    );
    body.successors = vec![1, 2];
    let exit = block_at(0x2130, 2, vec![op(6, PcodeOpcode::Return, None, vec![])]);
    let pcode = pcode_function(vec![entry, body, exit]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 1,
        op_idx: 0,
    });

    assert_eq!(builder.entry_arity, 2, "RDX must remain ABI-visible input");
    assert_ne!(
        builder.loop_body_carried_register_read_name(&rdx),
        Some("param_2".to_string()),
        "a dominating RDX seed must not be replaced by the original parameter"
    );
}

#[test]
fn shared_loop_exit_uses_entry_alias_carrier_binding() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 4);
    let rcx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 4);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 4);
    let seed = op(0, PcodeOpcode::Copy, Some(rax.clone()), vec![rcx.clone()]);
    let mut entry = block_at(
        0x3000,
        0,
        vec![
            seed.clone(),
            op(1, PcodeOpcode::Branch, None, vec![constant(0x3010)]),
        ],
    );
    entry.successors = vec![1, 2];
    let mut body = block_at(
        0x3010,
        1,
        vec![
            // The loop tail transfers the value read at the shared exit into
            // the entry-owned RAX alias carrier.
            op(2, PcodeOpcode::Copy, Some(rax.clone()), vec![rcx.clone()]),
            op(3, PcodeOpcode::Branch, None, vec![constant(0x3010)]),
        ],
    );
    body.successors = vec![1, 2];
    let exit = block_at(0x3030, 2, vec![op(4, PcodeOpcode::Return, None, vec![rdx])]);
    let pcode = pcode_function(vec![entry, body, exit]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.predecessors[2] = vec![0, 1];
    // These are the entry-analysis facts supplied by the real x64 prologue:
    // RAX is an alias carrier for the first ABI register, and the loop tail's
    // RAX copy is therefore the stable binding for the shared exit.
    builder.register_param_aliases.insert(rax.offset, 0);
    builder.entry_arity = 1;
    builder.loop_bodies = vec![crate::midend::structuring::loop_analysis::LoopBody {
        head: 1,
        tails: vec![1],
        body: vec![1],
        exit_idx: Some(2),
        all_exits: vec![2],
    }];
    builder
        .materialized_vns
        .insert(MaterializedVarnodeKey::new(&rax, &seed), "rax".to_string());
    builder.temps.insert(
        "rax".to_string(),
        PreHirBinding {
            name: "rax".to_string(),
            ty: type_from_size(4, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        },
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });

    let binding = builder.loop_exit_materialized_register_binding(&rcx);
    assert!(
        matches!(binding, Some(PreHirExpr::Var(ref name)) if name == "rax"),
        "shared exit must use the loop-tail's entry-alias carrier, got {binding:?}"
    );
}

#[test]
fn loop_header_missing_merge_rejects_side_effect_rhs() {
    let r14d = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xb0, 4);
    let r15d = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xb8, 4);
    let store_ptr = register(UNIQUE_SPACE_ID, 0x100, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x108, 1);
    let def_op = op(1, PcodeOpcode::Copy, Some(r15d.clone()), vec![r14d]);
    let mut entry = block_at(
        0x1000,
        0,
        vec![op(0, PcodeOpcode::Branch, None, vec![constant(0x1010)])],
    );
    entry.successors = vec![1];
    let mut header = block_at(
        0x1010,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Store,
                None,
                vec![constant(0), store_ptr, r15d.clone()],
            ),
            op(3, PcodeOpcode::CBranch, None, vec![constant(0x1030), cond]),
        ],
    );
    header.successors = vec![3, 2];
    let mut body = block_at(
        0x1020,
        2,
        vec![
            def_op.clone(),
            op(5, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
        ],
    );
    body.successors = vec![1];
    let exit = block_at(
        0x1030,
        3,
        vec![op(
            4,
            PcodeOpcode::Return,
            None,
            vec![constant(0), r15d.clone()],
        )],
    );
    let pcode = pcode_function(vec![entry, header, body.clone(), exit]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Call {
        origin: None,
        target: "may_call".to_string(),
        args: vec![PreHirExpr::Var("r14".to_string())],
        ty: int(32),
    };

    assert_eq!(
        builder.live_register_lhs_name_for_safe_missing_merge(
            &body,
            0,
            &def_op,
            &r15d,
            &rhs,
            ReplacementValuePlan::incomplete(
                ReplacementReadClass::Merge,
                MaterializationRejectionReason::MissingMergeBinding,
            ),
        ),
        None
    );
}

#[test]
fn missing_merge_live_register_binding_rejects_call_or_aggregate_rhs() {
    let x8 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 8);
    let w8 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 4);
    let input = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x5020, 16);
    let def_op = op(1, PcodeOpcode::IntZExt, Some(x8.clone()), vec![input]);
    let mut def_block = block_at(0x1000, 0, vec![def_op.clone()]);
    def_block.successors = vec![1];
    let merge_block = block_at(
        0x2000,
        1,
        vec![op(
            2,
            PcodeOpcode::IntEqual,
            Some(register(UNIQUE_SPACE_ID, 0x100, 1)),
            vec![w8, constant(0)],
        )],
    );
    let pcode = pcode_function(vec![def_block.clone(), merge_block]);
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::AArch64,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let rhs = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Call {
            origin: None,
            target: "__pcodeop_294".to_string(),
            args: vec![PreHirExpr::Var("reg".to_string())],
            ty: NirType::Aggregate {
                size: 16,
                fields: Vec::new(),
            },
        }),
        rhs: Box::new(PreHirExpr::Const(4, int(32))),
        ty: int(32),
    };

    assert_eq!(
        builder.live_register_lhs_name_for_safe_missing_merge(
            &def_block,
            0,
            &def_op,
            &x8,
            &rhs,
            ReplacementValuePlan::incomplete(
                ReplacementReadClass::Merge,
                MaterializationRejectionReason::MissingMergeBinding,
            ),
        ),
        None
    );
}

#[test]
fn call_result_observation_stops_at_partial_return_register_clobber() {
    let ret_eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let out = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x100, 4);
    let block = block(vec![
        op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        op(
            2,
            PcodeOpcode::Copy,
            Some(ret_eax.clone()),
            vec![constant(1)],
        ),
        op(
            3,
            PcodeOpcode::IntAdd,
            Some(out),
            vec![ret_eax, constant(2)],
        ),
    ]);
    let pcode = pcode_function(vec![block.clone()]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    assert!(!builder.call_result_is_observed(&block, 0));
}

#[test]
fn partial_return_register_reads_resolve_to_live_call_result_binding() {
    let ret_eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let ebx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0c, 4);
    let out = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x100, 4);
    let block = block(vec![
        op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        op(
            2,
            PcodeOpcode::IntAdd,
            Some(out),
            vec![ebx, ret_eax.clone()],
        ),
    ]);
    let pcode = pcode_function(vec![block]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.call_result_bindings.insert(
        LoweringSite {
            block_idx: 0,
            op_idx: 0,
        },
        "xVarCall".to_string(),
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 1,
    });

    assert_eq!(
        builder.live_call_result_binding_for_return_register(&ret_eax),
        Some("xVarCall".to_string())
    );
}

#[test]
fn call_result_width_uses_all_reachable_reads_before_full_overwrite() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let low = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let copied = register(UNIQUE_SPACE_ID, 0x100, 4);
    for (later_read, expected) in [(low.clone(), 4), (wide.clone(), 8)] {
        let pcode = pcode_function(vec![block(vec![
            op(0, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(
                1,
                PcodeOpcode::Copy,
                Some(copied.clone()),
                vec![low.clone()],
            ),
            op(
                2,
                PcodeOpcode::Store,
                None,
                vec![constant(0), constant(0x3000), later_read],
            ),
            op(3, PcodeOpcode::Copy, Some(wide.clone()), vec![constant(0)]),
        ])]);
        let options = crate::midend::builder::materialize::test_support::test_options();
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let site = LoweringSite {
            block_idx: 0,
            op_idx: 0,
        };
        assert_eq!(
            builder.observed_call_result_use_width(site, &wide),
            expected
        );
        let name = builder.ensure_call_result_binding(site, &pcode.blocks[0].ops[0]);
        assert_eq!(builder.temps[&name].ty, type_from_size(expected, false));
        if expected == 4 {
            builder.irreducible_edges.insert((0, 0));
            assert_eq!(builder.observed_call_result_use_width(site, &wide), 8);
        }
    }
}

#[test]
fn call_result_width_preserves_register_argument_projection() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let low = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let argument = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x88, 4);
    let pcode = pcode_function(vec![block(vec![
        op(0, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        op(1, PcodeOpcode::Copy, Some(argument), vec![low]),
        op(2, PcodeOpcode::Call, None, vec![constant(0x3000)]),
    ])]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert_eq!(
        builder.observed_call_result_use_width(
            LoweringSite {
                block_idx: 0,
                op_idx: 0
            },
            &wide,
        ),
        8,
    );
}

#[test]
fn call_result_width_preserves_nondominated_carrier_join() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let low = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let mut entry = block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::CBranch,
            None,
            vec![constant(0x1200), register(UNIQUE_SPACE_ID, 0x200, 1)],
        )],
    );
    entry.successors = vec![1, 2];
    let mut call_block = block_at(
        0x1100,
        1,
        vec![
            op(0, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(
                1,
                PcodeOpcode::Copy,
                Some(register(UNIQUE_SPACE_ID, 0x100, 4)),
                vec![low.clone()],
            ),
            op(2, PcodeOpcode::Branch, None, vec![constant(0x1300)]),
        ],
    );
    call_block.successors = vec![3];
    let mut other = block_at(
        0x1200,
        2,
        vec![op(
            0,
            PcodeOpcode::Copy,
            Some(wide.clone()),
            vec![constant(42)],
        )],
    );
    other.successors = vec![3];
    let join = block_at(
        0x1300,
        3,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(register(UNIQUE_SPACE_ID, 0x104, 4)),
                vec![low],
            ),
            op(1, PcodeOpcode::Copy, Some(wide.clone()), vec![constant(0)]),
        ],
    );
    let pcode = pcode_function(vec![entry, call_block, other, join]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert_eq!(
        builder.observed_call_result_use_width(
            LoweringSite {
                block_idx: 1,
                op_idx: 0
            },
            &wide,
        ),
        8,
    );
}

#[test]
fn call_result_width_preserves_partial_overwrites_and_live_returns() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let low = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    for last in [
        op(2, PcodeOpcode::Copy, Some(low.clone()), vec![constant(0)]),
        op(2, PcodeOpcode::Return, None, vec![constant(0)]),
        op(2, PcodeOpcode::Call, None, vec![constant(0x3000)]),
        op(2, PcodeOpcode::CallInd, None, vec![constant(0x3000)]),
    ] {
        let pcode = pcode_function(vec![block(vec![
            op(0, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(
                1,
                PcodeOpcode::Copy,
                Some(register(UNIQUE_SPACE_ID, 0x100, 4)),
                vec![low.clone()],
            ),
            last,
            op(3, PcodeOpcode::Return, None, vec![constant(0)]),
        ])]);
        let options = crate::midend::builder::materialize::test_support::test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);
        assert_eq!(
            builder.observed_call_result_use_width(
                LoweringSite {
                    block_idx: 0,
                    op_idx: 0
                },
                &wide
            ),
            8
        );
    }
}

#[test]
fn call_result_width_does_not_ignore_a_wider_successor() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let low = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(
                1,
                PcodeOpcode::Copy,
                Some(register(UNIQUE_SPACE_ID, 0x100, 4)),
                vec![low.clone()],
            ),
            op(
                2,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1200), register(UNIQUE_SPACE_ID, 0x200, 1)],
            ),
        ],
    );
    entry.successors = vec![1, 2];
    let successors = [low, wide.clone()]
        .into_iter()
        .enumerate()
        .map(|(index, read)| {
            block_at(
                0x1100 + index as u64 * 0x100,
                index as u32 + 1,
                vec![
                    op(
                        1,
                        PcodeOpcode::Copy,
                        Some(register(UNIQUE_SPACE_ID, 0x108, read.size)),
                        vec![read],
                    ),
                    op(2, PcodeOpcode::Copy, Some(wide.clone()), vec![constant(0)]),
                ],
            )
        });
    let pcode = pcode_function(std::iter::once(entry).chain(successors).collect());
    let options = crate::midend::builder::materialize::test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert_eq!(
        builder.observed_call_result_use_width(
            LoweringSite {
                block_idx: 0,
                op_idx: 0
            },
            &wide
        ),
        8
    );
}

#[test]
fn call_result_width_preserves_implicit_argument_reads_on_shared_abi_carriers() {
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::AArch64,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let empty = pcode_function(vec![block(Vec::new())]);
    let model = PreviewBuilder::new(&empty, &options, None);
    let carrier = model
        .call_result_registers()
        .into_iter()
        .find(|reg| !model.register_namer().is_float_return_register(reg))
        .expect("integer return carrier");
    assert!(
        model
            .register_namer()
            .int_param_offsets
            .contains(&carrier.offset)
    );
    let mut low = carrier.clone();
    low.size = 4;
    let pcode = pcode_function(vec![block(vec![
        op(0, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        op(
            1,
            PcodeOpcode::Copy,
            Some(register(UNIQUE_SPACE_ID, 0x100, 4)),
            vec![low],
        ),
        op(2, PcodeOpcode::Call, None, vec![constant(0x4000)]),
    ])]);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert_eq!(
        builder.observed_call_result_use_width(
            LoweringSite {
                block_idx: 0,
                op_idx: 0
            },
            &carrier
        ),
        carrier.size
    );
}

#[test]
fn call_result_width_preserves_float_carrier_policy() {
    let options = crate::midend::builder::materialize::test_support::test_options();
    let empty = pcode_function(vec![block(Vec::new())]);
    let model = PreviewBuilder::new(&empty, &options, None);
    let carrier = model
        .call_result_registers()
        .into_iter()
        .find(|reg| model.register_namer().is_float_return_register(reg))
        .expect("floating return carrier");
    let mut low = carrier.clone();
    low.size = 4;
    let pcode = pcode_function(vec![block(vec![
        op(0, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        op(
            1,
            PcodeOpcode::Store,
            None,
            vec![constant(0), constant(0x3000), low],
        ),
        op(
            2,
            PcodeOpcode::Copy,
            Some(carrier.clone()),
            vec![constant(0)],
        ),
    ])]);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert_eq!(
        builder.observed_call_result_use_width(
            LoweringSite {
                block_idx: 0,
                op_idx: 0
            },
            &carrier
        ),
        carrier.size
    );
}

#[test]
fn cross_block_return_register_reads_resolve_to_live_call_result_binding() {
    let ret_eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let ebx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0c, 4);
    let out = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x100, 4);
    let mut call_block = block_at(
        0x1000,
        0,
        vec![op(1, PcodeOpcode::Call, None, vec![constant(0x2000)])],
    );
    call_block.successors = vec![1];
    let use_block = block_at(
        0x1010,
        1,
        vec![op(
            2,
            PcodeOpcode::IntAdd,
            Some(out),
            vec![ebx, ret_eax.clone()],
        )],
    );
    let pcode = pcode_function(vec![call_block, use_block]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.call_result_bindings.insert(
        LoweringSite {
            block_idx: 0,
            op_idx: 0,
        },
        "xVarCall".to_string(),
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 1,
        op_idx: 0,
    });

    assert_eq!(
        builder.live_call_result_binding_for_return_register(&ret_eax),
        Some("xVarCall".to_string())
    );
}

#[test]
fn cross_block_return_register_binding_stops_at_redefinition() {
    let ret_eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let ebx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0c, 4);
    let out = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x100, 4);
    let mut call_block = block_at(
        0x1000,
        0,
        vec![
            op(1, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(ret_eax.clone()),
                vec![ret_eax.clone(), constant(1)],
            ),
        ],
    );
    call_block.successors = vec![1];
    let use_block = block_at(
        0x1010,
        1,
        vec![op(
            3,
            PcodeOpcode::IntAdd,
            Some(out),
            vec![ebx, ret_eax.clone()],
        )],
    );
    let pcode = pcode_function(vec![call_block, use_block]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.call_result_bindings.insert(
        LoweringSite {
            block_idx: 0,
            op_idx: 0,
        },
        "xVarCall".to_string(),
    );
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 1,
        op_idx: 0,
    });

    assert_eq!(
        builder.live_call_result_binding_for_return_register(&ret_eax),
        None
    );
}

/// A loop whose latch and preheader both end in a call bound to one name,
/// with `ret_eax` written in `write_block` and read at `use_site`. The write
/// dominates the latch, so until the walk stopped at the write, the
/// dominance check let the latch call's result reach the read around the
/// back edge.
fn call_result_loop_with_redefinition(
    write_block: usize,
    use_site: LoweringSite,
) -> Option<String> {
    let ret_eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let ebx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0c, 4);
    let out = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x100, 4);
    let write = op(
        2,
        PcodeOpcode::IntAdd,
        Some(ret_eax.clone()),
        vec![ebx.clone(), constant(1)],
    );
    let read = op(
        3,
        PcodeOpcode::IntAdd,
        Some(out),
        vec![ebx, ret_eax.clone()],
    );
    let latch_call = op(4, PcodeOpcode::Call, None, vec![constant(0x2000)]);
    let back_edge = op(5, PcodeOpcode::Branch, None, vec![constant(0x1010)]);
    let (head_ops, latch_ops) = if write_block == 1 {
        (vec![write, read], vec![latch_call, back_edge])
    } else {
        (vec![write], vec![read, latch_call, back_edge])
    };
    let mut preheader = block_at(
        0x1000,
        0,
        vec![op(1, PcodeOpcode::Call, None, vec![constant(0x2000)])],
    );
    preheader.successors = vec![1];
    let mut head = block_at(0x1010, 1, head_ops);
    head.successors = vec![2];
    let mut latch = block_at(0x1020, 2, latch_ops);
    latch.successors = vec![1];
    let latch_call_idx = latch.ops.len() - 2;
    let pcode = pcode_function(vec![preheader, head, latch]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    for site in [
        LoweringSite {
            block_idx: 0,
            op_idx: 0,
        },
        LoweringSite {
            block_idx: 2,
            op_idx: latch_call_idx,
        },
    ] {
        builder
            .call_result_bindings
            .insert(site, "xVarCall".to_string());
    }
    builder.current_lowering_site = Some(use_site);
    builder.live_call_result_binding_for_return_register(&ret_eax)
}

#[test]
fn return_register_written_earlier_in_the_block_hides_back_edge_call_result() {
    // head: eax = ebx + 1; out = ebx + eax   (the read sees the write)
    assert_eq!(
        call_result_loop_with_redefinition(
            1,
            LoweringSite {
                block_idx: 1,
                op_idx: 1,
            },
        ),
        None
    );
}

#[test]
fn return_register_written_in_a_predecessor_hides_older_call_result() {
    // head: eax = ebx + 1
    // latch: out = ebx + eax; call       (the read sees the head's write)
    assert_eq!(
        call_result_loop_with_redefinition(
            2,
            LoweringSite {
                block_idx: 2,
                op_idx: 0,
            },
        ),
        None
    );
}

#[test]
fn same_instruction_callother_does_not_steal_arm_call_args_or_result() {
    fn op_at(
        seq_num: u32,
        address: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    let r0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 32, 4);
    let r1 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 36, 4);
    let out = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x4000, 4);
    let block = block_at(
        0x1000,
        0,
        vec![
            op_at(
                0,
                0x1000,
                PcodeOpcode::Copy,
                Some(r0.clone()),
                vec![Varnode::constant(7, 4)],
            ),
            op_at(
                1,
                0x1002,
                PcodeOpcode::CallOther,
                None,
                vec![Varnode::constant(62, 4)],
            ),
            op_at(
                2,
                0x1002,
                PcodeOpcode::Call,
                None,
                vec![Varnode::constant(0x2000, 4)],
            ),
            op_at(3, 0x1004, PcodeOpcode::IntAdd, Some(out), vec![r1, r0]),
        ],
    );
    let pcode = pcode_function(vec![block.clone()]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.is_64bit = false;
    options.pointer_size = 4;
    options.calling_convention = CallingConvention::Arm32;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let stmts = builder
        .lower_block_stmts(&block)
        .expect("lower ARM call block");

    let call_result = stmts.iter().find_map(|stmt| match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(result),
            rhs: PreHirExpr::Call { args, .. },
            ..
        } if matches!(args.as_slice(), [PreHirExpr::Const(7, _)]) => Some(result.as_str()),
        _ => None,
    });
    let call_result =
        call_result.unwrap_or_else(|| panic!("missing call with r0 argument: {stmts:?}"));
    assert!(
        stmts.iter().any(|stmt| matches!(
            stmt,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Binary { lhs, rhs, .. },
                ..
            } if matches!(lhs.as_ref(), PreHirExpr::Var(name) if name == call_result)
                || matches!(rhs.as_ref(), PreHirExpr::Var(name) if name == call_result)
        )),
        "call result was not used by the following instruction: {stmts:?}"
    );
}

#[test]
fn lower_block_stmts_uses_block_index_for_duplicate_start_addresses() {
    let x0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let w0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let ptr = Varnode::constant(0x3000, 8);
    let first_duplicate = block_at(
        0x2000,
        1,
        vec![op(
            1,
            PcodeOpcode::Copy,
            Some(x0.clone()),
            vec![constant(3)],
        )],
    );
    let second_duplicate = block_at(
        0x2000,
        2,
        vec![
            op(2, PcodeOpcode::Copy, Some(x0), vec![constant(7)]),
            op(3, PcodeOpcode::Store, None, vec![constant(3), ptr, w0]),
        ],
    );
    let pcode = pcode_function(vec![
        block_at(0x1000, 0, Vec::new()),
        first_duplicate,
        second_duplicate.clone(),
    ]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let stmts = builder
        .lower_block_stmts(&second_duplicate)
        .expect("lower duplicate block");

    assert!(
        matches!(
            stmts.as_slice(),
            [
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(def),
                    rhs: PreHirExpr::Const(7, _), .. },
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Deref { .. },
                    rhs: PreHirExpr::Cast { expr, .. }, .. },
            ] if matches!(expr.as_ref(), PreHirExpr::Var(used) if used == def)
        ),
        "duplicate-address block did not retain its own definition: {stmts:?}"
    );
}

#[test]
fn lookup_def_site_allows_unique_low_view_of_wide_temp() {
    let wide = Varnode {
        space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
        offset: 0x40b00,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let low = Varnode {
        size: 4,
        ..wide.clone()
    };
    let x8 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x40, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(wide), vec![constant(7)]),
            op(1, PcodeOpcode::IntZExt, Some(x8), vec![low.clone()]),
        ],
    )]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 1,
    });

    let (site, producer) = builder
        .lookup_def_site(&low)
        .expect("wide unique def covers low view");

    assert_eq!(site.block_idx, 0);
    assert_eq!(site.op_idx, 0);
    assert_eq!(producer.seq_num, 0);
}

#[test]
fn recursive_stack_address_uses_producer_site() {
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let r12 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 8);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // Preserve the incoming output pointer in a callee-saved register.
            op(0, PcodeOpcode::Copy, Some(r12.clone()), vec![rdi.clone()]),
            // Reuse the argument register later as a local stack address.
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(rdi.clone()),
                vec![rsp, Varnode::constant(0x30, 8)],
            ),
            op(
                2,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 4),
                    r12.clone(),
                    Varnode::constant(0, 16),
                ],
            ),
            op(
                3,
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(3, 4),
                    rdi.clone(),
                    Varnode::constant(0, 16),
                ],
            ),
        ],
    )]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.selection_axis = fission_midend_core::ir::SelectionAxis::Jumps;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.frame.stack_frame_size = 0x40;
    builder.frame.rsp_prologue_delta_table.insert(
        LoweringSite {
            block_idx: 0,
            op_idx: 1,
        },
        -0x10,
    );
    builder.frame.rsp_prologue_delta_table.insert(
        LoweringSite {
            block_idx: 0,
            op_idx: 3,
        },
        -0x20,
    );

    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 2,
    });
    assert_eq!(
        builder.resolve_stack_address(&r12),
        None,
        "the preserved output pointer must not inherit the argument register's later stack value"
    );

    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 3,
    });
    assert_eq!(
        builder
            .resolve_stack_address(&rdi)
            .map(|(_, offset)| offset),
        Some(0x60),
        "the copied stack address must use the RSP value at its producer operation"
    );
}

#[test]
fn arm_immediate_through_unique_temp_recovers_stack_local_address() {
    // ARM lifts `add.w r3,sp,#0x6` as `Copy u <- const(6)` followed by
    // `IntAdd r3 <- sp, u`, so the displacement reaches the add as a
    // unique-space temp rather than a literal. `resolve_constant_operand`
    // gated on a bare `UNIQUE_SPACE_ID` (3) while Rust-Sleigh emits unique
    // temps in space 2, so the add never resolved to a stack address and an
    // escaping local's address printed as raw `sp + 6` with the slot itself
    // left undefined. x86's `lea` carries the literal inline, which is why
    // only ARM ever saw this.
    let sp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x54, 4);
    let store_addr = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x143600, 4);
    let stored = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 1);
    let imm = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x12f000, 4);
    let r3 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x2c, 4);
    let r0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 4);

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            // `strb.w r0,[sp,#0x6]` -- the memory-access form, whose literal
            // displacement is what registers the slot at offset 6.
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(store_addr.clone()),
                vec![sp.clone(), constant(6)],
            ),
            op(
                1,
                PcodeOpcode::Store,
                None,
                vec![constant(3), store_addr, stored],
            ),
            // `add.w r3,sp,#0x6` -- the address-computation form under test.
            op(2, PcodeOpcode::Copy, Some(imm.clone()), vec![constant(6)]),
            op(
                3,
                PcodeOpcode::IntAdd,
                Some(r3.clone()),
                vec![sp.clone(), imm],
            ),
            // The address has to be read as a value, or the guard declines it.
            op(4, PcodeOpcode::Copy, Some(r0), vec![r3]),
        ],
    )]);

    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::Arm32;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.format = "ELF".to_string();
    options.pe_x64_only = false;

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder
        .run_incremental_heritage()
        .expect("heritage registers the stack slot the store touches");
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 0,
        op_idx: 3,
    });

    let address = builder.stack_local_address_expr(&pcode.blocks[0].ops[3]);

    assert!(
        matches!(
            address,
            Some(PreHirExpr::AddressOfLocal(_) | PreHirExpr::PtrOffset { .. })
        ),
        "an immediate routed through a unique temp must still resolve to a \
         stack local's address, got {address:?}"
    );
}

#[test]
fn duplicate_start_join_uses_shared_merge_binding_for_conflicting_defs() {
    fn op_at(
        seq_num: u32,
        address: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    let merge = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x82b00, 4);
    let param = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4000, 4);
    let denom = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 4);
    let cond = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x82c00, 1);
    let w0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4000, 4);
    let x30 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x40f0, 8);
    let ret_target = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2, 1],
            ops: vec![
                op_at(
                    0,
                    0x1000,
                    PcodeOpcode::Copy,
                    Some(merge.clone()),
                    vec![Varnode::constant(0, 4)],
                ),
                op_at(
                    1,
                    0x1000,
                    PcodeOpcode::CBranch,
                    None,
                    vec![Varnode::constant(2, 8), cond],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![2],
            ops: vec![op_at(
                2,
                0x1010,
                PcodeOpcode::IntDiv,
                Some(merge.clone()),
                vec![param, denom],
            )],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1010,
            successors: Vec::new(),
            ops: vec![
                op_at(
                    3,
                    0x1010,
                    PcodeOpcode::IntAdd,
                    Some(w0),
                    vec![merge, Varnode::constant(5, 4)],
                ),
                op_at(
                    4,
                    0x1014,
                    PcodeOpcode::Copy,
                    Some(ret_target),
                    vec![x30.clone()],
                ),
                op_at(5, 0x1014, PcodeOpcode::Return, None, vec![x30]),
            ],
        },
    ]);
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::AArch64,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);

    let code = render_mlil_preview(&pcode, "duplicate_merge", 0x1000, &options).expect("render");
    assert!(code.contains("if ("), "{code}");
    assert!(code.contains(" / "), "{code}");
    assert!(code.contains(" + 5"), "{code}");
}

#[test]
fn duplicate_start_join_preserves_register_addend_after_zero_extend() {
    fn op_at(
        seq_num: u32,
        address: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    let merge = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x82b00, 4);
    let cond = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x82c00, 1);
    let dividend = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4048, 4);
    let denom = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 4);
    let param = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4000, 4);
    let factor = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4050, 4);
    let w8 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 4);
    let x8 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 8);
    let product = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x51200, 4);
    let madd_sum = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x51400, 4);
    let ret = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4000, 4);
    let x30 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x40f0, 8);
    let ret_target = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2, 1],
            ops: vec![
                op_at(
                    0,
                    0x1000,
                    PcodeOpcode::Copy,
                    Some(merge.clone()),
                    vec![Varnode::constant(0, 4)],
                ),
                op_at(
                    2,
                    0x1010,
                    PcodeOpcode::CBranch,
                    None,
                    vec![Varnode::constant(2, 8), cond],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![2],
            ops: vec![op_at(
                3,
                0x1010,
                PcodeOpcode::IntDiv,
                Some(merge.clone()),
                vec![dividend, denom],
            )],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1010,
            successors: Vec::new(),
            ops: vec![
                op_at(
                    4,
                    0x1010,
                    PcodeOpcode::IntZExt,
                    Some(x8.clone()),
                    vec![merge],
                ),
                op_at(
                    5,
                    0x1014,
                    PcodeOpcode::IntMult,
                    Some(product.clone()),
                    vec![param.clone(), factor],
                ),
                op_at(
                    6,
                    0x1014,
                    PcodeOpcode::IntAdd,
                    Some(madd_sum.clone()),
                    vec![w8, product],
                ),
                op_at(7, 0x1014, PcodeOpcode::IntZExt, Some(x8), vec![madd_sum]),
                op_at(
                    8,
                    0x1018,
                    PcodeOpcode::IntXor,
                    Some(ret),
                    vec![param, register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 4)],
                ),
                op_at(
                    9,
                    0x101c,
                    PcodeOpcode::Copy,
                    Some(ret_target),
                    vec![x30.clone()],
                ),
                op_at(10, 0x101c, PcodeOpcode::Return, None, vec![x30]),
            ],
        },
    ]);
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::AArch64,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);

    let code = render_mlil_preview(&pcode, "madd_addend", 0x1000, &options).expect("render");
    assert!(code.contains(" * "), "{code}");
    assert!(code.contains(" + "), "{code}");
    assert!(code.contains(" / "), "{code}");
    assert!(!code.contains("{\n    }"), "{code}");
}

#[test]
fn sat_o2_cmov_block_probe_materialize() {
    use crate::midend::PreviewBuilder;
    use crate::midend::ir::{MlilPreviewOptions, StructuringEngineKind};
    use crate::midend::support::{CallingConvention, RUST_SLEIGH_REGISTER_SPACE_ID};
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_midend_prehir::PreHirStmt;

    let eax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ecx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let edx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 8,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let of = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20b,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let sf = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x207,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let uniq_a = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x66a00,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let uniq_b = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x64d00,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ne = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x18700,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let neg = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x64e00,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let next = Varnode {
        space_id: 3,
        offset: 0x4016a2,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };

    // Minimal: cmp ecx,eax; mov edx,INT_MIN; cmovl eax,edx  (as pcode)
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401698,
            successors: vec![1],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x401698,
                    output: Some(uniq_a.clone()),
                    inputs: vec![ecx.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntSBorrow,
                    address: 0x401698,
                    output: Some(of.clone()),
                    inputs: vec![uniq_a.clone(), eax.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntSLess,
                    address: 0x401698,
                    output: Some(sf.clone()),
                    inputs: vec![
                        Varnode {
                            space_id: crate::midend::UNIQUE_SPACE_ID,
                            offset: 0x66c00,
                            size: 4,
                            is_constant: false,
                            constant_val: 0,
                        },
                        Varnode::constant(0, 4),
                    ],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Copy,
                    address: 0x40169a,
                    output: Some(edx.clone()),
                    inputs: vec![Varnode::constant(i64::from(i32::MIN), 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::IntNotEqual,
                    address: 0x40169f,
                    output: Some(ne.clone()),
                    inputs: vec![of, sf],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Copy,
                    address: 0x40169f,
                    output: Some(uniq_b.clone()),
                    inputs: vec![edx.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::BoolNegate,
                    address: 0x40169f,
                    output: Some(neg.clone()),
                    inputs: vec![ne],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 7,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x40169f,
                    output: None,
                    inputs: vec![next, neg],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 8,
                    opcode: PcodeOpcode::Copy,
                    address: 0x40169f,
                    output: Some(eax),
                    inputs: vec![uniq_b],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        pointer_size: 4,
        format: "PE32".to_string(),
        image_base: 0x401000,
        sections: vec![(0x401000, 0x402000)],
        calling_convention: CallingConvention::X86_32,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    // The instruction-local CBranch is not a block terminator; materialize
    // must still wrap the tail body so INT_MIN is not dropped or applied
    // unconditionally.
    assert_eq!(
        builder.block_terminator_index(&pcode.blocks[0]),
        None,
        "instruction-local CBranch must stay in the op stream"
    );
    let stmts = builder.lower_block_stmts(&pcode.blocks[0]).expect("lower");
    let dump = format!("{stmts:?}");
    assert!(
        stmts.iter().any(|s| matches!(s, PreHirStmt::If { .. })),
        "need if from terminator cmov, got {dump}"
    );
    assert!(
        dump.contains("2147483648") || dump.contains("-2147483648") || dump.contains("80000000"),
        "INT_MIN in guarded body: {dump}"
    );
}

/// A same-block-forward CBranch is the p-code shape of a conditional move.
/// When it rewrites an entry register, the guarded write and later reads must
/// share the entry register's stable carrier. Otherwise the post-cmov read
/// refers to a binding that is only initialized on the guarded path.
#[test]
fn same_block_cmov_entry_register_keeps_selected_value_for_later_read() {
    use crate::midend::PreviewBuilder;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_midend_prehir::{PreHirLValue, PreHirStmt};

    let r8 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x80,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let rcx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x08,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let prior = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let cond = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x108,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let selected = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x110,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let cmov_target = Varnode {
        space_id: 3,
        offset: 0x1004,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(prior.clone()),
                    inputs: vec![r8.clone()],
                    asm_mnemonic: Some("cmp".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntLess,
                    address: 0x1001,
                    output: Some(cond.clone()),
                    inputs: vec![prior, rcx.clone()],
                    asm_mnemonic: Some("cmp".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1002,
                    output: None,
                    inputs: vec![cmov_target, cond],
                    asm_mnemonic: Some("cmov".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1003,
                    output: Some(r8.clone()),
                    inputs: vec![rcx],
                    asm_mnemonic: Some("cmov".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x1004,
                    output: Some(selected.clone()),
                    inputs: vec![r8, Varnode::constant(1, 8)],
                    asm_mnemonic: Some("use-selected".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Return,
                    address: 0x1005,
                    output: None,
                    inputs: vec![Varnode::constant(0, 8), selected],
                    asm_mnemonic: Some("ret".to_string()),
                },
            ],
        }],
    };
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let stmts = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower conditional register carrier");
    let dump = format!("{stmts:?}");

    let guarded_lhs = stmts.iter().find_map(|stmt| match stmt {
        PreHirStmt::If { then_body, .. } => then_body.iter().find_map(|inner| match inner {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => Some(name.clone()),
            _ => None,
        }),
        _ => None,
    });
    assert_eq!(
        guarded_lhs.as_deref(),
        Some("param_3"),
        "guarded entry-register write must update its stable carrier: {dump}"
    );
    assert!(
        dump.contains("Var(\"param_3\")"),
        "post-cmov read must consume the selected carrier: {dump}"
    );
}

#[test]
fn merge_sibling_cmov_shares_entry_register_carrier() {
    use crate::midend::PreviewBuilder;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_midend_prehir::{PreHirLValue, PreHirStmt};

    let reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let r8 = reg(0x80, 8);
    let cond_a = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let cond_b = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x108,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1, 2],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1000,
                    output: None,
                    inputs: vec![Varnode::constant(0x1020, 8), cond_a],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![3],
                ops: vec![
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1010,
                        output: None,
                        inputs: vec![Varnode::constant(0x1018, 8), cond_b],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1014,
                        output: Some(r8.clone()),
                        inputs: vec![r8.clone(), Varnode::constant(5, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1018,
                        output: None,
                        inputs: vec![Varnode::constant(0x1030, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![3],
                ops: vec![PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1020,
                    output: Some(r8.clone()),
                    inputs: vec![Varnode::constant(33, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x1030,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Return,
                    address: 0x1030,
                    output: None,
                    inputs: vec![r8],
                    asm_mnemonic: None,
                }],
            },
        ],
    };
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let stmts = builder
        .lower_block_stmts(&pcode.blocks[2])
        .expect("lower sibling unconditional write");
    let lhs = stmts.iter().find_map(|stmt| match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        } => Some(name.as_str()),
        _ => None,
    });
    assert_eq!(
        lhs,
        Some("param_3"),
        "sibling arm of guarded cmov must share the entry parameter carrier: {stmts:?}"
    );
}

/// A successor can be lowered before the block containing a same-block cmov.
/// The successor's register read must still refer to the cmov's entry-owned
/// carrier; re-expanding the cmov RHS would select the source register's ABI
/// parameter instead.
#[test]
fn successor_read_reuses_same_block_cmov_entry_register_carrier() {
    use crate::midend::PreviewBuilder;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::midend::support::{PreHirBinaryOp, RUST_SLEIGH_REGISTER_SPACE_ID};
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_midend_prehir::PreHirExpr;

    let r8 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x80,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let rdx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x10,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let rcx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x08,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let selected = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let cond = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x108,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let cmov_target = Varnode {
        space_id: 3,
        offset: 0x1004,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let sum = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x110,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };

    let entry = PcodeBasicBlock {
        index: 0,
        start_address: 0x1000,
        successors: vec![1],
        ops: vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Copy,
                address: 0x1000,
                output: Some(selected.clone()),
                inputs: vec![rdx.clone()],
                asm_mnemonic: Some("cmp".to_string()),
            },
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::IntLess,
                address: 0x1001,
                output: Some(cond.clone()),
                inputs: vec![selected.clone(), r8.clone()],
                asm_mnemonic: Some("cmp".to_string()),
            },
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::CBranch,
                address: 0x1002,
                output: None,
                inputs: vec![cmov_target, cond],
                asm_mnemonic: Some("cmov".to_string()),
            },
            PcodeOp {
                seq_num: 3,
                opcode: PcodeOpcode::Copy,
                address: 0x1003,
                output: Some(r8.clone()),
                inputs: vec![selected],
                asm_mnemonic: Some("cmov".to_string()),
            },
            PcodeOp {
                seq_num: 4,
                opcode: PcodeOpcode::Branch,
                address: 0x1004,
                output: None,
                inputs: vec![Varnode::constant(0x2000, 8)],
                asm_mnemonic: Some("jmp".to_string()),
            },
        ],
    };
    let successor = PcodeBasicBlock {
        index: 1,
        start_address: 0x2000,
        successors: Vec::new(),
        ops: vec![PcodeOp {
            seq_num: 5,
            opcode: PcodeOpcode::IntAdd,
            address: 0x2000,
            output: Some(sum),
            inputs: vec![r8, rcx],
            asm_mnemonic: Some("add".to_string()),
        }],
    };
    let pcode = PcodeFunction {
        blocks: vec![entry, successor.clone()],
    };
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    // Match the real materializer ordering: lower the successor use before
    // visiting the predecessor's cmov definition.
    let rhs = builder
        .with_lowering_site(
            crate::midend::builder::LoweringSite {
                block_idx: 1,
                op_idx: 0,
            },
            |builder| {
                builder
                    .try_lower_materialized_output_rhs(successor.start_address, &successor.ops[0])
            },
        )
        .expect("lower successor arithmetic use")
        .expect("successor arithmetic should have a RHS");

    assert!(
        matches!(
            rhs,
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                ref lhs,
                ref rhs,
                ..
            } if **lhs == PreHirExpr::Var("param_3".to_string())
                && **rhs == PreHirExpr::Var("param_1".to_string())
        ),
        "successor read must reuse the cmov entry carrier, not re-expand its RDX source: {rhs:?}"
    );
}

/// saturating_add shape: primary return reg gets a+b; must keep the binding even
/// when the only same-block p-code consumer can inline the add into a compare.
#[test]
fn primary_return_add_is_materialized_despite_single_block_inline_consumer() {
    use crate::midend::PreviewBuilder;
    use crate::midend::ir::{MlilPreviewOptions, StructuringEngineKind};
    use crate::midend::orchestrate::builder_names::render_mlil_preview;
    use crate::midend::support::{CallingConvention, RUST_SLEIGH_REGISTER_SPACE_ID};
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

    let eax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ecx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let edx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 8,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let sum_tmp = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x6c00,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let sf = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x207,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1000,
                        output: Some(ecx.clone()),
                        inputs: vec![Varnode::constant(3, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1001,
                        output: Some(edx.clone()),
                        inputs: vec![Varnode::constant(5, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1002,
                        output: Some(sum_tmp.clone()),
                        inputs: vec![ecx.clone(), edx.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1002,
                        output: Some(eax.clone()),
                        inputs: vec![sum_tmp],
                        asm_mnemonic: None,
                    },
                    // Only same-block "consumer" of eax for replacement analysis is this cmp.
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::IntSLess,
                        address: 0x1003,
                        output: Some(sf),
                        inputs: vec![eax.clone(), ecx],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1004,
                        output: None,
                        inputs: vec![Varnode {
                            space_id: 3,
                            offset: 0x1010,
                            size: 4,
                            is_constant: false,
                            constant_val: 0,
                        }],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::Return,
                    address: 0x1010,
                    output: None,
                    inputs: vec![Varnode {
                        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                        offset: 0x284,
                        size: 4,
                        is_constant: false,
                        constant_val: 0,
                    }],
                    asm_mnemonic: None,
                }],
            },
        ],
    };
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        pointer_size: 4,
        format: "PE32".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::X86_32,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let code = render_mlil_preview(&pcode, "sum_ret", 0x1000, &options).expect("render");
    assert!(
        code.contains("eax =") || code.contains("return 8") || code.contains("return 3 + 5"),
        "expected sum materialization or constant fold of sum, got:\n{code}"
    );
    assert!(
        !code.contains("return eax;")
            || code.contains("eax =")
            || code.contains("return 8")
            || code.contains("return "),
        "bare return eax without dominating sum def:\n{code}"
    );
}

/// Multi-block cmov tail: guarded INT_MIN must materialize onto the primary
/// return register name (`eax`), not a dead temp, so epilogue `return eax` sees it.
#[test]
fn sat_o2_cmov_tail_renders_int_min_through_epilogue() {
    use crate::midend::PreviewBuilder;
    use crate::midend::ir::{MlilPreviewOptions, StructuringEngineKind};
    use crate::midend::support::{CallingConvention, RUST_SLEIGH_REGISTER_SPACE_ID};
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};

    let eax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ecx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 4,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let edx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 8,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let of = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20b,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let sf = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x207,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let uniq_a = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x66a00,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let uniq_b = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x64d00,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let uniq_sub = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x66c00,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ne = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x18700,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let neg = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x64e00,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };

    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1000,
                        output: Some(eax.clone()),
                        inputs: vec![ecx.clone(), edx.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1001,
                        output: None,
                        inputs: vec![Varnode::constant(0x1010, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![2],
                ops: vec![
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1010,
                        output: Some(uniq_a.clone()),
                        inputs: vec![ecx.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::IntSBorrow,
                        address: 0x1010,
                        output: Some(of.clone()),
                        inputs: vec![uniq_a.clone(), eax.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::IntSub,
                        address: 0x1010,
                        output: Some(uniq_sub.clone()),
                        inputs: vec![uniq_a.clone(), eax.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::IntSLess,
                        address: 0x1010,
                        output: Some(sf.clone()),
                        inputs: vec![uniq_sub, Varnode::constant(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1011,
                        output: Some(edx.clone()),
                        inputs: vec![Varnode::constant(i64::from(i32::MIN), 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 7,
                        opcode: PcodeOpcode::IntNotEqual,
                        address: 0x1012,
                        output: Some(ne.clone()),
                        inputs: vec![of, sf],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 8,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1012,
                        output: Some(uniq_b.clone()),
                        inputs: vec![edx.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 9,
                        opcode: PcodeOpcode::BoolNegate,
                        address: 0x1012,
                        output: Some(neg.clone()),
                        inputs: vec![ne],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 10,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1012,
                        output: None,
                        inputs: vec![
                            Varnode {
                                space_id: 3,
                                offset: 0x1020,
                                size: 4,
                                is_constant: false,
                                constant_val: 0,
                            },
                            neg,
                        ],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 11,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1012,
                        output: Some(eax.clone()),
                        inputs: vec![uniq_b],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 12,
                    opcode: PcodeOpcode::Return,
                    address: 0x1020,
                    output: None,
                    inputs: vec![Varnode {
                        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                        offset: 0x284,
                        size: 4,
                        is_constant: false,
                        constant_val: 0,
                    }],
                    asm_mnemonic: None,
                }],
            },
        ],
    };
    let mut options = MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        pointer_size: 4,
        format: "PE32".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::X86_32,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);

    // Seed live-in primary return binding as the sum (from predecessor block).
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let _ = builder.lower_block_stmts(&pcode.blocks[0]).expect("entry");
    let stmts = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("cmov block");
    let dump = format!("{stmts:?}");
    assert!(
        stmts.iter().any(|s| matches!(s, PreHirStmt::If { .. })),
        "cmov block needs if, got {dump}"
    );
    let assigns_int_min_to_eax = stmts.iter().any(|s| match s {
        PreHirStmt::If { then_body, .. } => then_body.iter().any(|inner| matches!(
            inner,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs: PreHirExpr::Const(v, _), .. } if name == "eax" && (*v == i64::from(i32::MIN) as i64 || *v == 2147483648i64 || *v == -2147483648i64)
        )),
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs: PreHirExpr::Const(v, _), .. } if name == "eax" && (*v == i64::from(i32::MIN) as i64 || *v == 2147483648i64 || *v == -2147483648i64) => true,
        _ => false,
    });
    assert!(
        assigns_int_min_to_eax,
        "INT_MIN must assign to eax (not a dead temp): {dump}"
    );
}

/// A tail CMOV's guarded return-register write reaches the next block only on
/// one path. It must not be promoted to the direct-successor merge binding,
/// because that binding would be read by the shared return join even when the
/// CMOV skipped the write.
#[test]
fn guarded_cmov_return_write_does_not_claim_successor_merge() {
    use crate::midend::support::CallingConvention;

    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let cond = register(crate::midend::UNIQUE_SPACE_ID, 0x100, 1);
    let target = Varnode {
        space_id: 3,
        offset: 0x1020,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let cmov = block_at(
        0x1010,
        1,
        vec![
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Copy,
                address: 0x1010,
                output: Some(rax.clone()),
                inputs: vec![constant(1)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::CBranch,
                address: 0x1012,
                output: None,
                inputs: vec![target.clone(), cond.clone()],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 3,
                opcode: PcodeOpcode::Copy,
                address: 0x1012,
                output: Some(rax.clone()),
                inputs: vec![constant(2)],
                asm_mnemonic: None,
            },
        ],
    );
    let join = block_at(
        0x1020,
        2,
        vec![PcodeOp {
            seq_num: 4,
            opcode: PcodeOpcode::Return,
            address: 0x1020,
            output: None,
            inputs: vec![Varnode::constant(0xdead, 8)],
            asm_mnemonic: None,
        }],
    );
    let alternate = block_at(
        0x1030,
        3,
        vec![
            PcodeOp {
                seq_num: 5,
                opcode: PcodeOpcode::Copy,
                address: 0x1030,
                output: Some(rax.clone()),
                inputs: vec![constant(3)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 6,
                opcode: PcodeOpcode::Branch,
                address: 0x1031,
                output: None,
                inputs: vec![target.clone()],
                asm_mnemonic: None,
            },
        ],
    );
    let entry = block_at(
        0x1000,
        0,
        vec![PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Branch,
            address: 0x1000,
            output: None,
            inputs: vec![Varnode {
                space_id: 3,
                offset: 0x1010,
                size: 8,
                is_constant: false,
                constant_val: 0,
            }],
            asm_mnemonic: None,
        }],
    );
    let pcode = pcode_function(vec![entry, cmov, join, alternate]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(
        builder.op_is_inside_same_block_forward_cmov_body(&pcode.blocks[1], 2),
        "the guarded definition must be recognized as a tail CMOV body"
    );
    assert_eq!(
        builder.successors[1],
        vec![2],
        "the instruction-local branch must leave the block with its layout successor"
    );
    assert_eq!(
        builder.predecessors[2],
        vec![1, 3],
        "the return block must be a real multi-predecessor join"
    );

    let name = builder.merge_binding_name_for_direct_successor_accumulator(
        &pcode.blocks[1],
        2,
        &rax,
        &PreHirExpr::Const(2, int(64)),
    );
    assert_eq!(
        name, None,
        "a conditional definition must not claim an unconditional join carrier"
    );

    // The same proof must reject an unconditional-looking definition from a
    // different predecessor when another incoming edge ends in a guarded
    // CMOV write. Otherwise that other predecessor creates the shared binding
    // and the return join consumes the CMOV RHS as if it were unconditional.
    let name = builder.merge_binding_name_for_direct_successor_accumulator(
        &pcode.blocks[3],
        0,
        &rax,
        &PreHirExpr::Const(3, int(64)),
    );
    assert_eq!(
        name, None,
        "a guarded definition on any incoming edge must reject the shared join carrier"
    );
}

/// Merge bindings are keyed by `(block, varnode)`, but the value they stand
/// for is the varnode: two blocks merging the same storage must agree on the
/// name. The hardware-name promotion only fires on a loop head, so a join
/// block merging the same register used to mint a second name -- registered
/// without an assignment, and picked up by return recovery. `list_sum` at
/// gcc -O1 returned `xVar16`, a declared local with no definition anywhere,
/// instead of the accumulator it had already named `rax`.
#[test]
fn a_varnode_merged_in_two_blocks_keeps_one_name() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let block = block(vec![op(
        0,
        PcodeOpcode::Copy,
        Some(rax.clone()),
        vec![constant(0)],
    )]);
    let pcode = pcode_function(vec![block]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let first = builder.ensure_explicit_merge_binding_for_block(0, &rax);
    let second = builder.ensure_explicit_merge_binding_for_block(1, &rax);

    assert_eq!(
        first.name, second.name,
        "the same varnode merged at two blocks must keep one name, got {:?} then {:?}",
        first.name, second.name
    );
}

fn redefined_abi_merge_fixture(
    incoming_size: Option<u32>,
    guarded: bool,
    call_after_write: bool,
) -> (crate::PcodeFunction, MlilPreviewOptions, Varnode) {
    let carrier = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let entry_view = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 4);
    let condition = register(UNIQUE_SPACE_ID, 0x108, 1);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntEqual,
                Some(condition.clone()),
                vec![entry_view, Varnode::constant(0, 4)],
            ),
            op(
                1,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1020), condition.clone()],
            ),
        ],
    );
    entry.successors = vec![1, 2];
    let mut first = block_at(
        0x1010,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Copy,
                Some(carrier.clone()),
                vec![constant(0x123456789abcdef0)],
            ),
            op(7, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
        ],
    );
    first.successors = vec![3];
    let mut second_ops = Vec::new();
    if guarded {
        second_ops.push(op(
            3,
            PcodeOpcode::CBranch,
            None,
            vec![
                Varnode {
                    space_id: 3,
                    offset: 0x1022,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                },
                condition,
            ],
        ));
    }
    if let Some(size) = incoming_size {
        second_ops.push(op(
            4,
            PcodeOpcode::Copy,
            Some(register(carrier.space_id, carrier.offset, size)),
            vec![Varnode::constant(0x76543210, size)],
        ));
    }
    if call_after_write {
        second_ops.push(op(5, PcodeOpcode::Call, None, vec![constant(0x2000)]));
    }
    second_ops.push(op(8, PcodeOpcode::Branch, None, vec![constant(0x1030)]));
    let mut second = block_at(0x1020, 2, second_ops);
    second.successors = vec![3];
    let join = block_at(
        0x1030,
        3,
        vec![op(
            6,
            PcodeOpcode::Return,
            None,
            vec![constant(0), carrier.clone()],
        )],
    );
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut blocks = vec![entry, first, second, join];
    for block in &mut blocks {
        for (index, op) in block.ops.iter_mut().enumerate() {
            op.address = block.start_address + index as u64;
        }
    }
    (pcode_function(blocks), options, carrier)
}

#[test]
fn redefined_abi_merge_separates_fully_initialized_value_from_formal() {
    let (pcode, options, carrier) = redefined_abi_merge_fixture(Some(8), false, false);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let formal = builder
        .register_param(&register(carrier.space_id, carrier.offset, 4))
        .unwrap();
    assert!(builder.merge_has_independent_incoming_definitions(3, &carrier));
    let merge = builder.ensure_explicit_merge_binding_for_block(3, &carrier);
    assert_ne!(merge.name, formal);
    assert_eq!(
        merge.ty,
        type_from_size(8, false),
        "later pointer bits need full storage width"
    );
    assert_eq!(
        builder.params[&0].ty,
        type_from_size(4, false),
        "entry scalar remains narrow"
    );
    assert_eq!(
        builder
            .ensure_explicit_merge_binding_for_block(3, &carrier)
            .name,
        merge.name
    );
}

#[test]
fn redefined_abi_merge_retains_entry_state_without_complete_edge_proof() {
    for (size, guarded, call) in [
        (None, false, false),
        (Some(4), false, false),
        (Some(8), true, false),
        (Some(8), false, true),
    ] {
        let (pcode, options, carrier) = redefined_abi_merge_fixture(size, guarded, call);
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        assert!(
            !builder.merge_has_independent_incoming_definitions(3, &carrier),
            "size={size:?} guarded={guarded} call={call}"
        );
        let formal = builder.register_param(&carrier).unwrap();
        assert_eq!(
            builder
                .ensure_explicit_merge_binding_for_block(3, &carrier)
                .name,
            formal
        );
    }
}

#[test]
fn redefined_abi_merge_does_not_borrow_formal_merge_from_another_block() {
    let (pcode, options, carrier) = redefined_abi_merge_fixture(Some(8), false, false);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let entry_carrier = builder.ensure_explicit_merge_binding_for_block(0, &carrier);
    let later = builder.ensure_explicit_merge_binding_for_block(3, &carrier);
    assert_ne!(entry_carrier.name, later.name);
    assert_eq!(
        builder.existing_merge_binding_name_for_varnode(&carrier, true),
        Some(later.name),
        "an earlier formal must not hide the available independent carrier"
    );
}

#[test]
fn redefined_abi_merge_existing_carrier_selection_is_deterministic() {
    let (pcode, options, carrier) = redefined_abi_merge_fixture(Some(8), false, false);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let first = builder.ensure_explicit_merge_binding_for_block(3, &carrier);
    let mut second = first.clone();
    second.name = "independent_other".to_string();
    builder.temps.insert(second.name.clone(), second.clone());
    builder
        .explicit_merge_bindings
        .insert((4, VarnodeKey::from(&carrier)), second.name);
    for _ in 0..16 {
        assert_eq!(
            builder.existing_merge_binding_name_for_varnode(&carrier, true),
            Some(first.name.clone())
        );
    }
}

#[test]
fn redefined_abi_merge_checks_entry_path_even_if_structuring_pruned_it() {
    let (pcode, options, carrier) = redefined_abi_merge_fixture(Some(8), false, false);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    // Model an original incoming edge removed only by structuring.
    builder.heritage_predecessors[3].push(0);
    builder.predecessors[3].push(0);
    builder.predecessors[3].retain(|&pred| pred != 0);
    assert!(!builder.merge_has_independent_incoming_definitions(3, &carrier));
    let formal = builder.register_param(&carrier).unwrap();
    assert_eq!(
        builder
            .ensure_explicit_merge_binding_for_block(3, &carrier)
            .name,
        formal
    );
}

#[test]
fn redefined_abi_merge_follows_forwarded_values_on_every_original_path() {
    let (pcode, options, carrier) = redefined_abi_merge_fixture(Some(8), false, false);
    let mut blocks = pcode.blocks;
    blocks[2].ops.last_mut().unwrap().inputs[0] = constant(0x1040);
    blocks[2].successors = vec![4];
    let mut forwarded = block_at(
        0x1040,
        4,
        vec![op(9, PcodeOpcode::Branch, None, vec![constant(0x1030)])],
    );
    forwarded.ops[0].address = 0x1040;
    forwarded.successors = vec![3];
    blocks.push(forwarded);
    let pcode = pcode_function(blocks);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(builder.merge_has_independent_incoming_definitions(3, &carrier));
    let formal = builder.register_param(&carrier).unwrap();
    assert_ne!(
        builder
            .ensure_explicit_merge_binding_for_block(3, &carrier)
            .name,
        formal
    );

    // The forwarding block additionally receives an unchanged entry value.
    // One seeded predecessor is not enough to initialize every path.
    builder.heritage_predecessors[4].push(0);
    assert!(!builder.merge_has_independent_incoming_definitions(3, &carrier));
}

#[test]
fn ssa_phi_emission_initializes_entry_and_backedge_with_proven_coalescing() {
    let carrier = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let condition = crate::midend::builder::materialize::test_support::varnode(0x900);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(carrier.clone()),
                vec![constant(0)],
            ),
            op(5, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
        ],
    );
    entry.successors = vec![1];
    let mut head = block_at(
        0x2000,
        1,
        vec![
            op(
                1,
                PcodeOpcode::IntLess,
                Some(condition.clone()),
                vec![carrier.clone(), constant(4)],
            ),
            op(
                2,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x4000), condition],
            ),
        ],
    );
    head.successors = vec![2, 3];
    let mut latch = block_at(
        0x3000,
        2,
        vec![
            op(
                3,
                PcodeOpcode::IntAdd,
                Some(carrier.clone()),
                vec![carrier.clone(), constant(1)],
            ),
            op(6, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
        ],
    );
    latch.successors = vec![1];
    let exit = block_at(
        0x4000,
        3,
        vec![op(4, PcodeOpcode::Return, None, vec![carrier.clone()])],
    );
    let pcode = pcode_function(vec![entry, head, latch, exit]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    let phi = builder.scalar_ssa.phis[&1]
        .iter()
        .find(|p| p.storage.offset == carrier.offset)
        .unwrap()
        .clone();
    let name = builder.ssa_emission.bindings[&phi.output].clone();
    let entry_name = builder.ssa_emission.bindings[&phi
        .operands
        .iter()
        .find(|p| p.predecessor == 0)
        .unwrap()
        .value]
        .clone();
    let latch_name = builder.ssa_emission.bindings[&phi
        .operands
        .iter()
        .find(|p| p.predecessor == 2)
        .unwrap()
        .value]
        .clone();
    assert!(!name.starts_with("param_"));
    let entry_body = builder.lower_block_stmts(&pcode.blocks[0]).unwrap();
    assert!(entry_body.iter().any(|stmt| matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(lhs), .. } if *lhs == name)));
    if name != entry_name {
        assert!(
            matches!(entry_body.last(), Some(PreHirStmt::Assign { lhs: PreHirLValue::Var(lhs), rhs: PreHirExpr::Var(rhs), .. }) if *lhs == name && *rhs == entry_name)
        );
    }
    let latch_body = builder.lower_block_stmts(&pcode.blocks[2]).unwrap();
    assert!(latch_body.iter().any(|stmt| matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(lhs), .. } if *lhs == name)));
    if name != latch_name {
        assert!(
            matches!(latch_body.last(), Some(PreHirStmt::Assign { lhs: PreHirLValue::Var(lhs), rhs: PreHirExpr::Var(rhs), .. }) if *lhs == name && *rhs == latch_name)
        );
    }
    let read = builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 1,
                op_idx: 0,
            },
            |b| b.lower_varnode(&carrier, &mut HashSet::default()),
        )
        .unwrap();
    assert_eq!(read, PreHirExpr::Var(name));
}

fn ssa_fixture_eval(expr: &PreHirExpr, values: &std::collections::BTreeMap<String, u64>) -> u64 {
    match expr {
        PreHirExpr::Var(name) => values[name],
        PreHirExpr::Const(value, _) => *value as u64,
        PreHirExpr::Cast {
            ty: NirType::Int { bits, .. },
            expr,
        } => {
            let value = ssa_fixture_eval(expr, values);
            if *bits == 64 {
                value
            } else {
                value & ((1u64 << bits) - 1)
            }
        }
        PreHirExpr::Binary { op, lhs, rhs, .. } => {
            let (left, right) = (ssa_fixture_eval(lhs, values), ssa_fixture_eval(rhs, values));
            match op {
                PreHirBinaryOp::And => left & right,
                PreHirBinaryOp::Or => left | right,
                PreHirBinaryOp::Shl => left << right,
                PreHirBinaryOp::Shr => left >> right,
                PreHirBinaryOp::Add => left.wrapping_add(right),
                PreHirBinaryOp::Eq => u64::from(left == right),
                PreHirBinaryOp::Lt => u64::from(left < right),
                _ => panic!("unexpected fixture operation {op:?}"),
            }
        }
        _ => panic!("unexpected fixture expression {expr:?}"),
    }
}

fn ssa_fixture_execute(body: &[PreHirStmt], values: &mut std::collections::BTreeMap<String, u64>) {
    for stmt in body {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(lhs),
                rhs,
                ..
            } => {
                let value = ssa_fixture_eval(rhs, values);
                values.insert(lhs.clone(), value);
            }
            PreHirStmt::Block(body) => ssa_fixture_execute(body, values),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let taken = ssa_fixture_eval(cond, values) != 0;
                ssa_fixture_execute(if taken { then_body } else { else_body }, values);
            }
            _ => panic!("unexpected fixture statement {stmt:?}"),
        }
    }
}

#[test]
fn ssa_conditional_edge_initializes_skipped_redefinition_from_immutable_formal() {
    let carrier = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let returned = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let condition = crate::midend::builder::materialize::test_support::varnode(0x900);
    let result = crate::midend::builder::materialize::test_support::varnode(0x908);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntEqual,
                Some(condition.clone()),
                vec![carrier.clone(), constant(0)],
            ),
            op(
                1,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x3000), condition],
            ),
        ],
    );
    entry.successors = vec![1, 2];
    let mut redefine = block_at(
        0x2000,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Copy,
                Some(carrier.clone()),
                vec![constant(0x1234_5678_1111_2222)],
            ),
            op(3, PcodeOpcode::Branch, None, vec![constant(0x3000)]),
        ],
    );
    redefine.successors = vec![2];
    let join = block_at(
        0x3000,
        2,
        vec![
            op(
                4,
                PcodeOpcode::IntAdd,
                Some(result.clone()),
                vec![carrier.clone(), constant(1)],
            ),
            // Real RETURN recovery reads the ABI return slot implicitly.
            // Writing only a unique result leaves that slot indeterminate.
            op(5, PcodeOpcode::Copy, Some(returned.clone()), vec![result]),
            op(6, PcodeOpcode::Return, None, vec![returned]),
        ],
    );
    let pcode = pcode_function(vec![entry, redefine, join]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    let phi = builder.scalar_ssa.phis[&2]
        .iter()
        .find(|phi| phi.storage.offset == carrier.offset)
        .unwrap();
    let carrier_name = builder.ssa_emission.bindings[&phi.output].clone();
    let input = builder.scalar_ssa.inputs[&phi.storage];
    let formal = builder.ssa_emission.bindings[&input].clone();
    assert_ne!(carrier_name, formal);
    let entry_body = builder.lower_block_stmts(&pcode.blocks[0]).unwrap();
    let redefine_body = builder.lower_block_stmts(&pcode.blocks[1]).unwrap();
    let LoweredTerminator::Cond { cond, .. } = builder.lower_block_terminator(0).unwrap() else {
        panic!("condition");
    };
    let PreHirExpr::Var(snapshot) = cond else {
        panic!("captured decision");
    };
    for seed in [0, 1, 0xfeed_abcd_0000_0001] {
        let mut values = std::collections::BTreeMap::from([(formal.clone(), seed)]);
        ssa_fixture_execute(&entry_body, &mut values);
        if values[&snapshot] == 0 {
            ssa_fixture_execute(&redefine_body, &mut values);
        }
        assert_eq!(values[&formal], seed, "entry identity is immutable");
        assert_eq!(
            values[&carrier_name],
            if seed == 0 {
                seed
            } else {
                0x1234_5678_1111_2222
            }
        );
    }
    // A named aggregate's field provenance currently belongs to the ABI
    // binding. Do not apply a partial identity plan that loses that layout.
    let mut context = PreviewTypeContext::default();
    let mut hints = crate::midend::ir::NirFunctionHints::default();
    hints.param_type_names.insert(0, "Node*".into());
    context.function_hints = Some(hints);
    context.struct_types.insert(
        "Node".into(),
        crate::midend::ir::NirStructTypeHint {
            name: "Node".into(),
            size: 16,
            fields: Vec::new(),
            knowledge_id: None,
        },
    );
    let mut declined = PreviewBuilder::new(&pcode, &options, Some(&context));
    declined.prepare_ssa_emission();
    assert!(declined.ssa_emission.bindings.is_empty());
}

#[test]
fn ssa_linear_input_redefinition_keeps_scalar_formal_and_wide_value_distinct() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let narrow = Varnode {
        size: 4,
        ..wide.clone()
    };
    let saved = crate::midend::builder::materialize::test_support::varnode(0x900);
    let combined = crate::midend::builder::materialize::test_support::varnode(0x908);
    let seed = 0xfeed_abcd_1111_2222u64;
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::IntZExt, Some(saved.clone()), vec![narrow]),
            op(
                1,
                PcodeOpcode::Copy,
                Some(wide.clone()),
                vec![constant(seed as i64)],
            ),
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(combined.clone()),
                vec![wide.clone(), saved],
            ),
            op(3, PcodeOpcode::Return, None, vec![combined]),
        ],
    )]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(builder.scalar_ssa.phis.is_empty());
    assert_eq!(builder.ssa_emission.storages.len(), 2);
    let formal = builder.params[&0].name.clone();
    assert!(matches!(
        builder.params[&0].ty,
        NirType::Int { bits: 32, .. }
    ));
    let body = builder.lower_block_stmts(&pcode.blocks[0]).unwrap();
    let mut values = std::collections::BTreeMap::from([(formal.clone(), 7)]);
    ssa_fixture_execute(&body, &mut values);
    assert_eq!(values[&formal], 7);
    let read = builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 0,
                op_idx: 2,
            },
            |builder| builder.lower_varnode(&wide, &mut HashSet::default()),
        )
        .unwrap();
    assert_eq!(
        ssa_fixture_eval(&read, &values),
        seed,
        "wide successor keeps its high bits"
    );
}

#[test]
fn ssa_lowering_probe_does_not_publish_unselected_parameter_bindings() {
    let selected = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let other = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let saved = crate::midend::builder::materialize::test_support::varnode(0x900);
    let result = crate::midend::builder::materialize::test_support::varnode(0x908);
    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(saved),
                vec![selected.clone(), constant(1)],
            ),
            op(
                1,
                PcodeOpcode::Copy,
                Some(selected.clone()),
                vec![constant(8)],
            ),
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(result.clone()),
                vec![other, selected],
            ),
            op(3, PcodeOpcode::Return, None, vec![result]),
        ],
    )]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(!builder.ssa_emission.bindings.is_empty());
    assert!(builder.params.contains_key(&0));
    assert!(
        !builder.params.contains_key(&1),
        "observational preflight may not publish an unrelated binding"
    );
    builder.lower_block_stmts(&pcode.blocks[0]).unwrap();
    assert!(
        builder.params.contains_key(&1),
        "actual lowering still owns the real read"
    );
}

#[test]
fn ssa_edge_decision_reuses_original_site_load_materialization() {
    let carrier = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let loaded = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let condition = crate::midend::builder::materialize::test_support::varnode(0x900);
    let result = crate::midend::builder::materialize::test_support::varnode(0x908);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Load,
                Some(loaded.clone()),
                vec![constant(0), carrier.clone()],
            ),
            op(
                1,
                PcodeOpcode::IntEqual,
                Some(condition.clone()),
                vec![loaded, constant(0)],
            ),
            op(
                2,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x3000), condition],
            ),
        ],
    );
    entry.successors = vec![1, 2];
    let mut redefine = block_at(
        0x2000,
        1,
        vec![
            op(
                3,
                PcodeOpcode::Copy,
                Some(carrier.clone()),
                vec![constant(8)],
            ),
            op(4, PcodeOpcode::Branch, None, vec![constant(0x3000)]),
        ],
    );
    redefine.successors = vec![2];
    let join = block_at(
        0x3000,
        2,
        vec![
            op(
                5,
                PcodeOpcode::IntAdd,
                Some(result.clone()),
                vec![carrier, constant(1)],
            ),
            op(6, PcodeOpcode::Return, None, vec![result]),
        ],
    );
    let pcode = pcode_function(vec![entry, redefine, join]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(!builder.ssa_emission.bindings.is_empty());
    let body = builder.lower_block_stmts(&pcode.blocks[0]).unwrap();
    let terminator = builder.lower_block_terminator(0).unwrap();
    let tree = format!("{body:?} {terminator:?}");
    assert_eq!(
        tree.matches("Load {").count(),
        1,
        "one original memory read: {tree}"
    );
    assert!(matches!(
        terminator,
        LoweredTerminator::Cond {
            cond: PreHirExpr::Var(_),
            ..
        }
    ));
}

/// A name stands for every value of its high variable, so it is preserved
/// when any of them is loaded, not only the first one the storage lists.
#[test]
fn ssa_binding_is_preserved_when_a_later_value_of_its_high_variable_is_loaded() {
    let carrier = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let pointer = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let condition = crate::midend::builder::materialize::test_support::varnode(0x900);
    let result = crate::midend::builder::materialize::test_support::varnode(0x908);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(carrier.clone()),
                vec![constant(8)],
            ),
            op(
                1,
                PcodeOpcode::IntEqual,
                Some(condition.clone()),
                vec![pointer.clone(), constant(0)],
            ),
            op(
                2,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x3000), condition],
            ),
        ],
    );
    entry.successors = vec![1, 2];
    let mut reload = block_at(
        0x2000,
        1,
        vec![
            op(
                3,
                PcodeOpcode::Load,
                Some(carrier.clone()),
                vec![constant(0), pointer],
            ),
            op(4, PcodeOpcode::Branch, None, vec![constant(0x3000)]),
        ],
    );
    reload.successors = vec![2];
    let join = block_at(
        0x3000,
        2,
        vec![
            op(
                5,
                PcodeOpcode::IntAdd,
                Some(result.clone()),
                vec![carrier, constant(1)],
            ),
            op(6, PcodeOpcode::Return, None, vec![result]),
        ],
    );
    let pcode = pcode_function(vec![entry, reload, join]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();

    let defined_at = |block, op| {
        builder.scalar_ssa.operation_outputs[&fission_midend_core::ir::SsaOpSite { block, op }][0]
            .value
    };
    let (copied, loaded) = (defined_at(0, 0), defined_at(1, 0));
    let name = builder
        .ssa_emission
        .bindings
        .get(&loaded)
        .expect("the loaded value is named");
    assert_eq!(
        builder.ssa_emission.bindings.get(&copied),
        Some(name),
        "one high variable, one name"
    );
    assert!(
        copied < loaded,
        "the loaded value is not the first its storage lists"
    );
    assert_eq!(
        builder.temps[name].origin,
        Some(NirBindingOrigin::TempPreserved)
    );
}

#[test]
fn ssa_partitioned_carrier_preserves_high_bits_across_zero_and_repeated_updates() {
    let wide = Varnode {
        space_id: REGISTER_SPACE_ID,
        offset: 0x38,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let narrow = Varnode {
        size: 4,
        ..wide.clone()
    };
    let seed = 0x1234_5678_1122_3344u64;
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(wide.clone()),
                vec![constant(seed as i64)],
            ),
            op(1, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
        ],
    );
    entry.successors = vec![1];
    let mut head = block_at(
        0x2000,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Copy,
                Some(test_support::varnode(0x9000)),
                vec![wide.clone()],
            ),
            op(
                3,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x4000), constant(1)],
            ),
        ],
    );
    head.successors = vec![2, 3];
    let mut latch = block_at(
        0x3000,
        2,
        vec![
            op(
                4,
                PcodeOpcode::IntAdd,
                Some(narrow.clone()),
                vec![narrow, Varnode::constant(1, 4)],
            ),
            op(5, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
        ],
    );
    latch.successors = vec![1];
    let exit = block_at(
        0x4000,
        3,
        vec![op(6, PcodeOpcode::Return, None, vec![wide.clone()])],
    );
    let pcode = pcode_function(vec![entry, head, latch, exit]);
    let options = test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert_eq!(builder.ssa_emission.storages.len(), 2);
    let entry_body = builder.lower_block_stmts(&pcode.blocks[0]).unwrap();
    let latch_body = builder.lower_block_stmts(&pcode.blocks[2]).unwrap();
    // Both contained views still denote the initial complete producer. A
    // later narrow definition must instead keep the ordinary piece join.
    let whole = builder
        .ssa_emitted_definition(0, 0)
        .expect("whole producer binding");
    for (offset, expected) in [(0, seed & 0xffff_ffff), (4, seed >> 32)] {
        let view = Varnode {
            offset: wide.offset + offset,
            size: 4,
            ..wide.clone()
        };
        let read = builder
            .with_lowering_site(
                LoweringSite {
                    block_idx: 0,
                    op_idx: 1,
                },
                |b| b.ssa_emitted_read(&view),
            )
            .expect("contained snapshot view");
        // Only the original snapshot is available: reading a detached piece
        // binding would fail instead of silently reassembling another value.
        let values = std::collections::BTreeMap::from([(whole.clone(), seed)]);
        assert_eq!(ssa_fixture_eval(&read, &values), expected);
    }
    let read = builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 1,
                op_idx: 0,
            },
            |builder| builder.ssa_emitted_read(&wide),
        )
        .expect("typed wide read");
    for iterations in [0, 1, 9] {
        let mut values = std::collections::BTreeMap::new();
        ssa_fixture_execute(&entry_body, &mut values);
        for _ in 0..iterations {
            ssa_fixture_execute(&latch_body, &mut values);
        }
        assert_eq!(ssa_fixture_eval(&read, &values), seed + iterations);
    }
}

#[test]
fn ssa_unused_phi_cycle_does_not_create_an_input_or_edge_move() {
    for offset in [0x38, 0x00] {
        let wide = register(REGISTER_SPACE_ID, offset, 8);
        let narrow = Varnode {
            size: 4,
            ..wide.clone()
        };
        let next = test_support::varnode(0x900);
        let mut entry = block_at(
            0x1000,
            0,
            vec![
                op(0, PcodeOpcode::Copy, Some(wide.clone()), vec![constant(7)]),
                op(1, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
            ],
        );
        entry.successors = vec![1];
        let mut header = block_at(
            0x2000,
            1,
            vec![
                op(
                    2,
                    PcodeOpcode::Copy,
                    Some(next.clone()),
                    vec![narrow.clone()],
                ),
                op(
                    3,
                    PcodeOpcode::CBranch,
                    None,
                    vec![constant(0x4000), constant(1)],
                ),
            ],
        );
        header.successors = vec![2, 3];
        let mut latch = block_at(
            0x3000,
            2,
            vec![
                op(
                    4,
                    PcodeOpcode::IntAdd,
                    Some(narrow.clone()),
                    vec![narrow, Varnode::constant(1, 4)],
                ),
                op(
                    5,
                    PcodeOpcode::IntZExt,
                    Some(wide.clone()),
                    vec![Varnode {
                        size: 4,
                        ..wide.clone()
                    }],
                ),
                op(6, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
            ],
        );
        latch.successors = vec![1];
        let exit = block_at(
            0x4000,
            3,
            vec![op(7, PcodeOpcode::Return, None, vec![next])],
        );
        let pcode = pcode_function(vec![entry, header, latch, exit]);
        let options = test_support::test_options();
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder.prepare_ssa_emission();
        assert!(!builder.ssa_emission.bindings.is_empty());
        let unused = builder.scalar_ssa.phis[&1]
            .iter()
            .find(|phi| phi.storage.offset == offset + 4)
            .expect("upper-piece phi");
        // A complete return register may be consumed implicitly. Its upper
        // piece is preserved despite the absence of an explicit operand.
        let implicit_return = builder.register_namer().is_primary_return_register(&wide);
        assert_eq!(
            builder.ssa_emission.bindings.contains_key(&unused.output),
            implicit_return
        );
        assert!(
            builder.params.is_empty(),
            "unused loop transport is not an ABI input"
        );
        assert_eq!(
            builder
                .ssa_emission
                .copies
                .values()
                .flatten()
                .any(|copy| copy.destination == unused.output),
            implicit_return
        );
        builder.lower_block_stmts(&pcode.blocks[0]).unwrap();
        builder.lower_block_stmts(&pcode.blocks[2]).unwrap();
    }
}

#[test]
fn rejected_ssa_emission_keeps_existing_bindings_unchanged() {
    let carrier = register(REGISTER_SPACE_ID, 0x38, 8);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(carrier.clone()),
                vec![constant(7)],
            ),
            op(1, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
        ],
    );
    entry.successors = vec![1];
    let mut loop_block = block_at(
        0x2000,
        1,
        vec![
            op(
                2,
                PcodeOpcode::IntAdd,
                Some(carrier.clone()),
                vec![carrier.clone(), constant(1)],
            ),
            op(
                3,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x2000), carrier.clone()],
            ),
        ],
    );
    loop_block.successors = vec![1, 2];
    let exit = block_at(
        0x3000,
        2,
        vec![op(4, PcodeOpcode::Return, None, vec![carrier])],
    );
    let pcode = pcode_function(vec![entry, loop_block, exit]);
    let options = test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let invalid = SsaValueId(builder.scalar_ssa.values.len() as u32 + 1);
    std::rc::Rc::make_mut(&mut builder.scalar_ssa).out_of_ssa_copies[0].source = invalid;
    let before_temps = builder.temps.clone();
    let before_params = builder.params.clone();
    builder.prepare_ssa_emission();
    assert!(builder.ssa_emission.bindings.is_empty());
    assert_eq!(builder.temps, before_temps);
    assert_eq!(builder.params, before_params);
}

#[test]
fn ssa_multiple_backedges_keep_the_final_value_and_decline_unproven_clones() {
    let value = register(REGISTER_SPACE_ID, 0x38, 8);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(value.clone()),
                vec![constant(0x123456789abcdef0)],
            ),
            op(1, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
        ],
    );
    entry.successors = vec![1];
    let mut header = block_at(
        0x2000,
        1,
        vec![
            op(
                2,
                PcodeOpcode::Copy,
                Some(test_support::varnode(0x9000)),
                vec![value.clone()],
            ),
            op(
                3,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x6000), constant(1)],
            ),
        ],
    );
    header.successors = vec![2, 5];
    let mut choose = block_at(
        0x3000,
        2,
        vec![op(
            4,
            PcodeOpcode::CBranch,
            None,
            vec![constant(0x4000), constant(1)],
        )],
    );
    choose.successors = vec![3, 4];
    let mut first = block_at(
        0x4000,
        3,
        vec![
            op(
                5,
                PcodeOpcode::IntAdd,
                Some(value.clone()),
                vec![value.clone(), constant(1)],
            ),
            op(6, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
        ],
    );
    first.successors = vec![1];
    let mut second = block_at(
        0x5000,
        4,
        vec![
            op(
                7,
                PcodeOpcode::IntAdd,
                Some(value.clone()),
                vec![value.clone(), constant(2)],
            ),
            op(8, PcodeOpcode::Branch, None, vec![constant(0x2000)]),
        ],
    );
    second.successors = vec![1];
    let exit = block_at(
        0x6000,
        5,
        vec![op(9, PcodeOpcode::Return, None, vec![value.clone()])],
    );
    let pcode = pcode_function(vec![entry, header, choose, first, second, exit]);
    let options = test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let mut cloned = builder.clone();
    cloned.virtual_block_map.push(1);
    let previous_temps = cloned.temps.clone();
    let previous_params = cloned.params.clone();
    cloned.prepare_ssa_emission();
    assert!(cloned.ssa_emission.bindings.is_empty());
    assert_eq!(cloned.temps, previous_temps);
    assert_eq!(cloned.params, previous_params);
    builder.prepare_ssa_emission();
    assert!(builder.ssa_emission.storages.contains(&SsaStorageKey {
        space_id: value.space_id,
        offset: value.offset,
        size: value.size
    }));
    let entry = builder.lower_block_stmts(&pcode.blocks[0]).unwrap();
    let first = builder.lower_block_stmts(&pcode.blocks[3]).unwrap();
    let second = builder.lower_block_stmts(&pcode.blocks[4]).unwrap();
    let read = builder
        .with_lowering_site(
            LoweringSite {
                block_idx: 5,
                op_idx: 0,
            },
            |b| b.ssa_emitted_read(&value),
        )
        .expect("post-loop identity");
    for steps in [vec![], vec![1], vec![2], vec![1, 2, 2, 1]] {
        let mut values = std::collections::BTreeMap::new();
        ssa_fixture_execute(&entry, &mut values);
        for step in &steps {
            ssa_fixture_execute(if *step == 1 { &first } else { &second }, &mut values);
        }
        assert_eq!(
            ssa_fixture_eval(&read, &values),
            0x123456789abcdef0 + steps.iter().sum::<u64>()
        );
    }
}

/// `r12d = 5; r12 = zext(r12d); if (..) { r12d = 7; r12 = zext(r12d); }` and
/// then a read of `r12d` -- the shape a 32-bit move into a 64-bit register
/// takes around a branch. `merge_extra` is one more operand for that read.
fn ssa_widened_register_triangle(merge_extra: Option<Varnode>) -> crate::pcode::PcodeFunction {
    let low = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 4);
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 8);
    let condition = crate::midend::builder::materialize::test_support::varnode(0x900);
    let tested = crate::midend::builder::materialize::test_support::varnode(0x908);
    let summed = crate::midend::builder::materialize::test_support::varnode(0x910);
    let write = |seq: u32, value: i64| {
        [
            op(
                seq,
                PcodeOpcode::Copy,
                Some(low.clone()),
                vec![constant(value)],
            ),
            op(
                seq + 1,
                PcodeOpcode::IntZExt,
                Some(wide.clone()),
                vec![low.clone()],
            ),
        ]
    };
    let mut head_ops = write(0, 5).to_vec();
    head_ops.push(op(
        2,
        PcodeOpcode::IntEqual,
        Some(condition.clone()),
        vec![low.clone(), constant(0)],
    ));
    head_ops.push(op(
        3,
        PcodeOpcode::CBranch,
        None,
        vec![constant(0x3000), condition],
    ));
    let mut head = block_at(0x1000, 0, head_ops);
    head.successors = vec![1, 2];
    let mut arm_ops = write(4, 7).to_vec();
    arm_ops.push(op(6, PcodeOpcode::Branch, None, vec![constant(0x3000)]));
    let mut arm = block_at(0x2000, 1, arm_ops);
    arm.successors = vec![2];
    let mut merge_ops = vec![op(
        7,
        PcodeOpcode::IntAnd,
        Some(tested.clone()),
        vec![low.clone(), low.clone()],
    )];
    let returned = match merge_extra {
        Some(extra) => {
            merge_ops.push(op(
                8,
                PcodeOpcode::IntAdd,
                Some(summed.clone()),
                vec![tested, extra],
            ));
            summed
        }
        None => tested,
    };
    merge_ops.push(op(9, PcodeOpcode::Return, None, vec![returned]));
    let merge = block_at(0x3000, 2, merge_ops);
    pcode_function(vec![head, arm, merge])
}

#[test]
fn a_merge_the_plan_names_gets_no_second_select_for_its_wider_view() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 8);
    let pcode = ssa_widened_register_triangle(None);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    // The plan names the two halves, not the 8-byte output that wrote them.
    assert!(builder.ssa_emission_owns(&wide));
    assert!(!builder.ssa_emission.storages.contains(&SsaStorageKey {
        space_id: wide.space_id,
        offset: wide.offset,
        size: wide.size
    }));
    let merge = builder.lower_block_stmts(&pcode.blocks[2]).unwrap();
    assert!(
        !merge.iter().any(|stmt| matches!(
            stmt,
            PreHirStmt::Assign {
                rhs: PreHirExpr::Select { .. },
                ..
            }
        )),
        "{merge:?}"
    );
    assert!(
        !builder
            .explicit_merge_bindings
            .keys()
            .any(|(block, _)| *block == 2)
    );
}

#[test]
fn a_live_in_register_the_plan_does_not_name_does_not_decline_it() {
    // `r10d` is read and never written: its name is the register, and what
    // it holds is the caller's.
    let live_in = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x90, 4);
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 8);
    let pcode = ssa_widened_register_triangle(Some(live_in.clone()));
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(builder.ssa_emission_owns(&wide));
    assert!(!builder.ssa_emission_owns(&live_in));
    for block in &pcode.blocks {
        builder.lower_block_stmts(block).unwrap();
        builder
            .lower_block_terminator(block.index as usize)
            .unwrap();
    }
    let name = builder.sla_hw_name(live_in.offset, live_in.size).unwrap();
    // Only registers are let off -- this one and the one the function
    // returns in, which nothing here writes either. A numbered temporary is
    // no register, and one read before its assignment is a fault whoever
    // emitted it.
    let returned = builder.sla_hw_name(0x0, 8).unwrap();
    let tracked = builder.ssa_initialization_tracked_names();
    let mut unchecked: Vec<_> = builder
        .temps
        .keys()
        .filter(|temp| !tracked.contains(*temp))
        .collect();
    unchecked.sort();
    assert_eq!(unchecked, [&name, &returned], "{:?}", builder.temps.keys());
    let emitted: Vec<_> = builder.ssa_emission.bindings.values().collect();
    assert!(
        tracked.iter().any(|temp| !emitted.contains(&temp)),
        "{tracked:?} {emitted:?}"
    );
}

#[test]
fn a_register_name_that_touches_emitted_storage_stays_checked() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 8);
    let pcode = ssa_widened_register_triangle(None);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    // The register's own name is taken before the plan picks its names, so
    // the plan carries the value under another one.
    let name = builder.sla_hw_name(wide.offset, wide.size).unwrap();
    builder.ensure_live_register_binding(&name, wide.size);
    builder.prepare_ssa_emission();
    assert!(builder.ssa_emission_owns(&wide));
    assert!(
        !builder
            .ssa_emission
            .bindings
            .values()
            .any(|bound| *bound == name),
        "{:?}",
        builder.ssa_emission.bindings
    );
    // A read that still prints the register would be reading a variable the
    // plan never assigns.
    assert!(builder.ssa_initialization_tracked_names().contains(&name));
}

#[test]
fn a_definition_named_in_pieces_joins_its_block_as_statements() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 8);
    // The merge reads the whole register, so both halves are read there; a
    // half nothing reads is not emitted at all.
    let mut pcode = ssa_widened_register_triangle(Some(wide.clone()));
    // The arm writes only the low half (`r12d = 7`), so the halves can hold
    // values of different writes and keep names of their own.
    pcode.blocks[1]
        .ops
        .retain(|op| op.opcode != PcodeOpcode::IntZExt);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(builder.ssa_emission_owns(&wide));
    assert!(builder.ssa_emission.lane_webs.is_empty());
    // `r12 = zext(r12d)` is one op and two emitted halves.
    let halves = builder.ssa_definition_piece_stmts(0, 1, "whole");
    assert_eq!(halves.len(), 2, "{halves:?}");
    let entry = builder.lower_block_stmts(&pcode.blocks[0]).unwrap();
    assert!(
        entry
            .iter()
            .all(|stmt| matches!(stmt, PreHirStmt::Assign { .. })),
        "{entry:?}"
    );
    for half in &halves {
        let PreHirStmt::Assign { lhs, .. } = half else {
            panic!("{half:?}");
        };
        assert!(
            entry
                .iter()
                .any(|stmt| matches!(stmt, PreHirStmt::Assign { lhs: found, .. } if found == lhs)),
            "{lhs:?} {entry:?}"
        );
    }
}

#[test]
fn halves_every_write_covers_whole_share_one_name_and_no_piece_statements() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 8);
    // Both arms write `r12 = zext(r12d)`: every write covers both halves.
    let pcode = ssa_widened_register_triangle(Some(wide.clone()));
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(builder.ssa_emission_owns(&wide));
    let [web] = builder.ssa_emission.lane_webs.as_slice() else {
        panic!("one lane web: {:?}", builder.ssa_emission.lane_webs);
    };
    let web = web.clone();
    assert!(builder.ssa_definition_piece_stmts(0, 1, "whole").is_empty());
    let entry = builder.lower_block_stmts(&pcode.blocks[0]).unwrap();
    assert!(
        entry.iter().any(
            |stmt| matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(name), .. } if *name == web)
        ),
        "{web} {entry:?}"
    );
}

#[test]
fn a_block_of_copies_the_plan_names_is_not_stepped_over() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0xa0, 8);
    let pcode = ssa_widened_register_triangle(None);
    let options = crate::midend::builder::materialize::test_support::test_options();
    // `r12d = 7; r12 = zext(r12d); goto merge` is a copy, an extension and a
    // branch: nothing the legacy path prints.
    let legacy = PreviewBuilder::new(&pcode, &options, None);
    assert!(legacy.is_trivial_forwarding_block(1, 2));
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(builder.ssa_emission_owns(&wide));
    // Under the plan the same block assigns the merge's value on this path.
    assert!(
        !builder
            .lower_block_stmts(&pcode.blocks[1])
            .unwrap()
            .is_empty()
    );
    assert!(!builder.is_trivial_forwarding_block(1, 2));
}

/// A post-indexed load (`ldrb w9, [x8], #1`; on x86 the same shape as
/// `lodsb`) is `tmp = ptr; ptr = ptr + 1; v = *tmp`. The load reads the
/// pointer from before the increment, so `tmp` cannot be inlined at the load
/// once `ptr` has been reassigned: that printed `ptr = ptr + 1; v = *ptr`, a
/// read one element past the machine's.
#[test]
fn a_definition_whose_input_is_rewritten_before_its_use_is_not_inlined() {
    use crate::midend::orchestrate::builder_names::render_mlil_preview;

    // n = 0; do { v = *p++; n += v; } while (v); return n;
    // with `p` carried around the loop in rdi.
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let old = crate::midend::builder::materialize::test_support::varnode(0x100);
    let more = Varnode {
        size: 1,
        ..crate::midend::builder::materialize::test_support::varnode(0x200)
    };
    let mut entry = block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![constant(0)],
        )],
    );
    entry.successors = vec![1];
    let mut body = block_at(
        0x1010,
        1,
        vec![
            op(
                0x10,
                PcodeOpcode::Copy,
                Some(old.clone()),
                vec![rdi.clone()],
            ),
            op(
                0x11,
                PcodeOpcode::IntAdd,
                Some(rdi.clone()),
                vec![rdi.clone(), constant(1)],
            ),
            op(
                0x12,
                PcodeOpcode::Load,
                Some(rdx.clone()),
                vec![constant(0), old],
            ),
            op(
                0x13,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax.clone(), rdx.clone()],
            ),
            op(
                0x14,
                PcodeOpcode::IntNotEqual,
                Some(more.clone()),
                vec![rdx, constant(0)],
            ),
            op(
                0x15,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1010), more],
            ),
        ],
    );
    body.successors = vec![1, 2];
    let exit = block_at(
        0x1030,
        2,
        vec![op(0x30, PcodeOpcode::Return, None, vec![constant(0), rax])],
    );
    let pcode = pcode_function(vec![entry, body, exit]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);

    let code = render_mlil_preview(&pcode, "post_index", 0x1000, &options).expect("render");
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    let increment = lines
        .iter()
        .position(|line| line.contains("= ") && line.contains(" + 1;"))
        .unwrap_or_else(|| panic!("the pointer update is printed:\n{code}"));
    let incremented = lines[increment]
        .split(" = ")
        .next()
        .expect("an assignment")
        .trim();
    // Whatever the load dereferences, it is not the variable that already
    // holds the advanced pointer. Names are compared whole: `*ptr` is not a
    // dereference of `p`.
    let forms = [
        format!("*{incremented}"),
        format!("*({incremented})"),
        format!("*(unsigned long long *)({incremented})"),
        format!("*(unsigned long long *){incremented}"),
    ];
    assert!(
        !lines[increment + 1..].iter().any(|line| {
            forms.iter().any(|form| {
                line.match_indices(form.as_str()).any(|(at, found)| {
                    !line[at + found.len()..]
                        .starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                })
            })
        }),
        "the load reads the pointer after its increment:\n{code}"
    );
}

#[test]
fn canonical_x86_gpr64_name_ignores_constant_varnodes() {
    let options = crate::midend::builder::materialize::test_support::test_options();
    let pcode = pcode_function(vec![block(vec![op(
        0,
        PcodeOpcode::Return,
        None,
        vec![constant(0)],
    )])]);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let zero_const = Varnode::constant(0, 4);
    let zero_space = register(zero_const.space_id, 0, 4);
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);

    assert_eq!(
        builder.canonical_x86_gpr64_name_for_value(&zero_const),
        None
    );
    assert_eq!(
        builder.canonical_x86_gpr64_name_for_value(&zero_space),
        None
    );
    assert_eq!(
        builder.canonical_x86_gpr64_name_for_value(&eax),
        Some(("rax", 0))
    );
}

#[test]
fn discarded_register_read_does_not_leave_its_width_on_the_parameter() {
    // `param_1` is a pointer-size placeholder from a stack-argument slot. A
    // dead pure flag op reads `ecx`: lowering it speculatively records a
    // 32-bit width, but the op has no consumer and is suppressed, so the read
    // must not retype the parameter or count as evidence.
    let ecx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 4);
    // A status flag nobody reads: pure, state-visible only to later readers.
    let carry = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x200, 1);
    let dead = op(
        0,
        PcodeOpcode::IntLess,
        Some(carry),
        vec![ecx, Varnode::constant(1, 4)],
    );
    let pcode = pcode_function(vec![block(vec![dead.clone()])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 5;
    builder.ensure_incoming_stack_param_binding(
        4,
        NirType::Int {
            bits: 32,
            signed: false,
        },
    );
    let placeholder = NirType::Int {
        bits: 64,
        signed: false,
    };
    assert_eq!(builder.params[&0].ty, placeholder);

    let stmt = builder
        .maybe_materialize_output_stmt(0x1000, &pcode.blocks[0], 0, None, &dead)
        .expect("dead temporary lowers");

    assert!(
        stmt.is_none(),
        "the consumer-free flag is suppressed: {stmt:?}"
    );
    assert!(
        !builder.register_param_width_evidence.contains_key(&0),
        "a discarded read is not width evidence"
    );
    assert_eq!(
        builder.params[&0].ty, placeholder,
        "a discarded read must not retype the parameter"
    );
}

#[test]
fn unlowerable_register_read_op_does_not_leave_its_width_on_the_parameter() {
    // `SUBPIECE` with a non-constant byte offset reads `ecx` and then fails to
    // lower; the discarded attempt must leave the placeholder and the evidence
    // exactly as they were.
    let ecx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 4);
    let out = register(UNIQUE_SPACE_ID, 0x9000, 4);
    let failing = op(0, PcodeOpcode::SubPiece, Some(out), vec![ecx.clone(), ecx]);
    let pcode = pcode_function(vec![block(vec![failing.clone()])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.entry_arity = 5;
    builder.ensure_incoming_stack_param_binding(
        4,
        NirType::Int {
            bits: 32,
            signed: false,
        },
    );
    let placeholder = NirType::Int {
        bits: 64,
        signed: false,
    };

    let outcome =
        builder.maybe_materialize_output_stmt(0x1000, &pcode.blocks[0], 0, None, &failing);

    assert!(
        !matches!(outcome, Ok(Some(_))),
        "the op must fail to lower: {outcome:?}"
    );
    assert!(!builder.register_param_width_evidence.contains_key(&0));
    assert_eq!(builder.params[&0].ty, placeholder);
}

fn guarded_low_lane_loop_pcode(
    cc_64_reg_offset: u64,
    seed: i64,
    use_xor_in_loop: bool,
) -> (PcodeFunction, Varnode, Varnode) {
    let wide_reg = register(RUST_SLEIGH_REGISTER_SPACE_ID, cc_64_reg_offset, 8);
    let low_reg = register(RUST_SLEIGH_REGISTER_SPACE_ID, cc_64_reg_offset, 4);
    let query_wide = register(REGISTER_SPACE_ID, cc_64_reg_offset, 8);
    let cond = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 1);

    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(wide_reg.clone()),
                vec![constant(seed)],
            ),
            op(
                1,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1020), cond.clone()],
            ),
        ],
    );
    entry.successors = vec![1, 2];

    let mut loop_body_ops = Vec::new();
    if use_xor_in_loop {
        loop_body_ops.push(op(
            2,
            PcodeOpcode::IntXor,
            Some(low_reg.clone()),
            vec![low_reg.clone(), Varnode::constant(1, 4)],
        ));
    } else {
        loop_body_ops.push(op(
            2,
            PcodeOpcode::IntAdd,
            Some(low_reg.clone()),
            vec![low_reg.clone(), Varnode::constant(1, 4)],
        ));
    }
    loop_body_ops.push(op(
        3,
        PcodeOpcode::IntZExt,
        Some(wide_reg.clone()),
        vec![low_reg.clone()],
    ));
    loop_body_ops.push(op(
        4,
        PcodeOpcode::CBranch,
        None,
        vec![constant(0x1010), cond],
    ));
    let mut body = block_at(0x1010, 1, loop_body_ops);
    body.successors = vec![1, 2];

    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let exit = block_at(0x1020, 2, vec![op(5, PcodeOpcode::Return, None, vec![rsp])]);
    (pcode_function(vec![entry, body, exit]), query_wide, low_reg)
}

#[test]
fn guarded_loop_exit_recovers_common_low_lane_carrier_across_register_spaces() {
    let (pcode, query_rax, eax) = guarded_low_lane_loop_pcode(0x0, 0x811c_9dc5, true);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();

    // Verify cross-space phi lookup detects the merge between entry seed and loop update.
    assert!(
        !builder.definition_is_sole_reaching(
            &query_rax,
            LoweringSite {
                block_idx: 0,
                op_idx: 0,
            },
            LoweringSite {
                block_idx: 2,
                op_idx: 0,
            },
        ),
        "cross-space query on REGISTER_SPACE_ID must observe RUST_SLEIGH IDF phis"
    );

    let expected_name = builder
        .sla_hw_name(eax.offset, eax.size)
        .expect("eax hardware name");
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });
    let recovered = builder.loop_exit_materialized_register_binding(&query_rax);
    assert!(
        matches!(
            recovered,
            Some(PreHirExpr::Cast { ref expr, .. })
                if matches!(expr.as_ref(), PreHirExpr::Var(name) if name == &expected_name)
        ),
        "expected widened low-lane carrier `{expected_name}`, got {recovered:?}"
    );
}

#[test]
fn guarded_loop_exit_rejects_low_lane_carrier_when_seed_upper_bits_are_nonzero() {
    let (pcode, query_rax, _) = guarded_low_lane_loop_pcode(0x0, 0x1_0000_0001u64 as i64, true);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });

    let recovered = builder.loop_exit_materialized_register_binding(&query_rax);
    assert!(
        recovered.is_none(),
        "nonzero upper 32 bits in 64-bit seed must reject 32-bit low-lane carrier substitution, got {recovered:?}"
    );
}

/// A guarded loop whose bypass edge seeds the register and whose loop edge
/// updates it, both in the runtime lifter's space, read at the exit in the
/// ABI's. Each write is bound under the given name. Returns what the exit's
/// read recovers.
fn guarded_loop_exit_read_with_carriers(seed_name: &str, loop_name: &str) -> Option<PreHirExpr> {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 8);
    let query_rax = register(REGISTER_SPACE_ID, 0x0, 8);
    let cond = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 1);

    let seed_op = op(0, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(7)]);
    let loop_op = op(
        2,
        PcodeOpcode::IntAdd,
        Some(rax.clone()),
        vec![rax.clone(), constant(1)],
    );
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            seed_op.clone(),
            op(
                1,
                PcodeOpcode::CBranch,
                None,
                vec![constant(0x1020), cond.clone()],
            ),
        ],
    );
    entry.successors = vec![1, 2];
    let mut body = block_at(
        0x1010,
        1,
        vec![
            loop_op.clone(),
            op(3, PcodeOpcode::CBranch, None, vec![constant(0x1010), cond]),
        ],
    );
    body.successors = vec![1, 2];
    let exit = block_at(0x1020, 2, vec![op(4, PcodeOpcode::Return, None, vec![rax])]);

    let pcode = pcode_function(vec![entry, body, exit]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(seed_op.output.as_ref().unwrap(), &seed_op),
        seed_name.to_string(),
    );
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(loop_op.output.as_ref().unwrap(), &loop_op),
        loop_name.to_string(),
    );
    builder.ensure_live_register_binding(seed_name, 8);
    builder.ensure_live_register_binding(loop_name, 8);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });
    builder.loop_exit_materialized_register_binding(&query_rax)
}

#[test]
fn guarded_loop_exit_recovers_the_carrier_both_paths_share() {
    // The same shape as the disjoint case below with one name on both
    // writes: this is what shows that case reaches the per-path comparison.
    let recovered = guarded_loop_exit_read_with_carriers("shared", "shared");
    assert!(
        matches!(recovered, Some(PreHirExpr::Var(ref name)) if name == "shared"),
        "a carrier both paths bind is the exit's value, got {recovered:?}"
    );
}

#[test]
fn guarded_loop_exit_returns_none_when_bypass_uses_disjoint_carrier() {
    assert!(
        guarded_loop_exit_read_with_carriers("entry_only", "loop_only").is_none(),
        "disjoint per-path carriers must not invent a shared return variable"
    );
}

#[test]
fn single_predecessor_loop_exit_recovers_the_update_carrier() {
    // entry -> body (self loop) -> exit: the exit has one predecessor, so no
    // per-edge comparison applies and the update's own binding is the value.
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 8);
    let query_rax = register(REGISTER_SPACE_ID, 0x0, 8);
    let cond = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 1);

    let mut entry = block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![constant(7)],
        )],
    );
    entry.successors = vec![1];
    let mut body = block_at(
        0x1010,
        1,
        vec![
            op(
                1,
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax.clone(), constant(1)],
            ),
            op(2, PcodeOpcode::CBranch, None, vec![constant(0x1010), cond]),
        ],
    );
    body.successors = vec![1, 2];
    let exit = block_at(0x1020, 2, vec![op(3, PcodeOpcode::Return, None, vec![rax])]);

    let pcode = pcode_function(vec![entry, body, exit]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });

    let recovered = builder.loop_exit_materialized_register_binding(&query_rax);
    let update_site = SsaOpSite { block: 1, op: 0 };
    let update_name = builder
        .scalar_ssa
        .operation_outputs
        .get(&update_site)
        .and_then(|pieces| pieces.first())
        .and_then(|piece| builder.ssa_emission.bindings.get(&piece.value))
        .cloned()
        .expect("the loop update is bound");
    assert!(
        matches!(recovered, Some(PreHirExpr::Var(ref name)) if name == &update_name),
        "expected the update's binding `{update_name}`, got {recovered:?}"
    );
}

#[test]
fn a_call_is_the_last_redefinition_of_the_registers_it_clobbers() {
    // `rax = rdi; call f; use(rax)` -- the use reads f's result slot, not the
    // copy before the call. The read is in the ABI's register space and the
    // write in the runtime lifter's, as in a lifted function.
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 8);
    let rbx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 8);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let block = block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(rax), vec![rdi.clone()]),
            op(1, PcodeOpcode::Copy, Some(rbx), vec![rdi]),
            op(2, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(3, PcodeOpcode::Return, None, vec![constant(0)]),
        ],
    );
    let pcode = pcode_function(vec![block]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let block = &pcode.blocks[0];

    let (idx, def) = builder
        .last_register_redefinition_before(block, 3, &register(REGISTER_SPACE_ID, 0x0, 8))
        .expect("a clobbered register has a last redefinition");
    assert_eq!(
        (idx, def.opcode),
        (2, PcodeOpcode::Call),
        "the call overwrites rax"
    );

    // Callee-saved by the convention: the call leaves it as it was.
    let (idx, def) = builder
        .last_register_redefinition_before(block, 3, &register(REGISTER_SPACE_ID, 0x18, 8))
        .expect("rbx is written before the call");
    assert_eq!(
        (idx, def.opcode),
        (1, PcodeOpcode::Copy),
        "the call preserves rbx"
    );
}

#[test]
fn a_write_before_a_call_is_not_the_exit_value_of_a_join() {
    // Two paths into a join; one leaves zero in rax, the other copies rdi into
    // it and then calls. The call replaced that copy, so the join's rax is not
    // a merge of zero and the copy.
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 8);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let query_rax = register(REGISTER_SPACE_ID, 0x0, 8);
    let cond = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 1);

    let mut head = block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::CBranch,
            None,
            vec![constant(0x1020), cond],
        )],
    );
    head.successors = vec![2, 1];
    let mut zero_path = block_at(
        0x1010,
        1,
        vec![
            op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(0)]),
            op(5, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
        ],
    );
    zero_path.successors = vec![3];
    let copy_op = op(2, PcodeOpcode::Copy, Some(rax.clone()), vec![rdi]);
    let mut call_path = block_at(
        0x1020,
        2,
        vec![
            copy_op.clone(),
            op(3, PcodeOpcode::Call, None, vec![constant(0x2000)]),
        ],
    );
    call_path.successors = vec![3];
    let join = block_at(0x1030, 3, vec![op(4, PcodeOpcode::Return, None, vec![rax])]);

    let pcode = pcode_function(vec![head, zero_path, call_path, join]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(copy_op.output.as_ref().unwrap(), &copy_op),
        "copied".to_string(),
    );
    builder.ensure_live_register_binding("copied", 8);
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 3,
        op_idx: 0,
    });

    let recovered = builder.loop_exit_materialized_register_binding(&query_rax);
    assert!(
        recovered.is_none(),
        "the copy before the call must not stand for the join's value, got {recovered:?}"
    );
}

#[test]
fn aarch64_guarded_loop_exit_recovers_common_low_lane_carrier() {
    let (pcode, query_x0, _w0) = guarded_low_lane_loop_pcode(0x0, 0x1234, false);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::AArch64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();

    // The entry seeds x0 whole and the loop writes it whole (`x0 =
    // zext(w0 + 1)`), so the plan names x0 once, as a lane web: the carrier
    // is that binding, as wide as the query.
    let [expected_name] = builder.ssa_emission.lane_webs.as_slice() else {
        panic!("one lane web: {:?}", builder.ssa_emission.lane_webs);
    };
    let expected_name = expected_name.clone();
    builder.current_lowering_site = Some(LoweringSite {
        block_idx: 2,
        op_idx: 0,
    });
    let recovered = builder.loop_exit_materialized_register_binding(&query_x0);
    assert!(
        matches!(recovered, Some(PreHirExpr::Var(ref name)) if name == &expected_name),
        "expected AArch64 carrier `{expected_name}`, got {recovered:?}"
    );
}

/// `call f; test eax, eax` when the call's result is also read as `rax`: the
/// result binding is 64 bits wide (the widest read), so the 32-bit read is
/// its low half, not the whole register. Without the narrowing, `eax == 0`
/// lowers to `rax == 0`, which also tests the upper half the machine ignores.
#[test]
fn a_narrow_read_of_a_wider_call_result_is_its_low_part() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4);
    let saved = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 8);
    let lower_after_call = |reads: Vec<Varnode>, read: &Varnode| {
        let mut ops = vec![op(0, PcodeOpcode::Call, None, vec![constant(0x2000)])];
        for (i, r) in reads.iter().enumerate() {
            // A narrow read projects into a unique temp, the one shape the
            // width proof admits; a full read goes to another register.
            let out = if r.size == 8 {
                saved.clone()
            } else {
                Varnode {
                    size: r.size,
                    ..crate::midend::builder::materialize::test_support::varnode(
                        0x100 + i as u64 * 0x10,
                    )
                }
            };
            ops.push(op(
                i as u32 + 1,
                PcodeOpcode::Copy,
                Some(out),
                vec![r.clone()],
            ));
        }
        // A full overwrite ends the result's life, so only these reads size it.
        ops.push(op(
            9,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![constant(0)],
        ));
        let pcode = pcode_function(vec![block(ops)]);
        let options = crate::midend::builder::materialize::test_support::test_options();
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        let site = LoweringSite {
            block_idx: 0,
            op_idx: 0,
        };
        let name = builder.ensure_call_result_binding(site, &pcode.blocks[0].ops[0]);
        builder.current_lowering_site = Some(LoweringSite {
            block_idx: 0,
            op_idx: 1,
        });
        let lowered = builder
            .lower_varnode(read, &mut HashSet::default())
            .expect("lowers");
        (name, lowered)
    };

    // Read as both `eax` and `rax`: the binding is 64-bit, `eax` its low half.
    let (name, lowered) = lower_after_call(vec![eax.clone(), rax.clone()], &eax);
    assert_eq!(
        lowered,
        PreHirExpr::Cast {
            ty: type_from_size(4, false),
            expr: Box::new(PreHirExpr::Var(name.clone())),
        }
    );
    // The full-width read is the binding itself.
    let (name, lowered) = lower_after_call(vec![eax.clone(), rax.clone()], &rax);
    assert_eq!(lowered, PreHirExpr::Var(name));
    // Read only as `eax`: the binding is already 32-bit, nothing to narrow.
    let (name, lowered) = lower_after_call(vec![eax.clone()], &eax);
    assert_eq!(lowered, PreHirExpr::Var(name));
    // A read that is not the carrier's low bytes -- the float return register
    // beside an integer result -- is not a truncation of that result.
    let options = crate::midend::builder::materialize::test_support::test_options();
    let probe = pcode_function(vec![block(Vec::new())]);
    let float_ret = PreviewBuilder::new(&probe, &options, None)
        .register_namer()
        .float_return_registers()
        .into_iter()
        .next()
        .expect("x64 cspec has a float return register");
    let xmm0_low = Varnode {
        size: 4,
        ..float_ret
    };
    let (_, lowered) = lower_after_call(vec![eax.clone(), rax.clone()], &xmm0_low);
    assert!(!matches!(lowered, PreHirExpr::Cast { .. }), "{lowered:?}");
    // A read in another address space than the carrier: the unique-space
    // `eax` spelling beside a register-space `rax` carrier. Offsets in
    // different spaces are not comparable, so the read is not claimed as the
    // carrier's low part and keeps the binding as before.
    let unique_eax = register(UNIQUE_SPACE_ID, crate::arch::x86::X86_REG_BASE, 4);
    let (name, lowered) = lower_after_call(vec![eax.clone(), rax.clone()], &unique_eax);
    assert_eq!(lowered, PreHirExpr::Var(name));
}

/// Diamond whose join returns the ABI return register without naming it in
/// the Return inputs. The join phi is read only implicitly by the Return.
fn implicit_return_diamond(join_prefix: Vec<PcodeOp>) -> PcodeFunction {
    implicit_return_diamond_at(0, 8, join_prefix)
}

/// The diamond joining the `size`-byte register at `offset` in a phi that
/// only the operand-less Return reads.
fn implicit_return_diamond_at(offset: u64, size: u32, join_prefix: Vec<PcodeOp>) -> PcodeFunction {
    implicit_return_diamond_in(REGISTER_SPACE_ID, offset, size, join_prefix)
}

/// The same diamond with the joined register in `space_id`. A lift numbers its
/// registers in `RUST_SLEIGH_REGISTER_SPACE_ID`; the legacy numbering is only
/// what the register model lists first for x86.
fn implicit_return_diamond_in(
    space_id: u64,
    offset: u64,
    size: u32,
    join_prefix: Vec<PcodeOp>,
) -> PcodeFunction {
    let rax = register(space_id, offset, size);
    let cond = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x200, 1);
    let mut entry = block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::CBranch,
            None,
            vec![constant(0x3000), cond],
        )],
    );
    entry.successors = vec![1, 2];
    let mut arm_a = block_at(
        0x2000,
        1,
        vec![
            op(
                1,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![Varnode::constant(1, size)],
            ),
            op(9, PcodeOpcode::Branch, None, vec![constant(0x4000)]),
        ],
    );
    arm_a.successors = vec![3];
    let mut arm_b = block_at(
        0x3000,
        2,
        vec![op(
            2,
            PcodeOpcode::Copy,
            Some(rax),
            vec![Varnode::constant(2, size)],
        )],
    );
    arm_b.successors = vec![3];
    // The join is one instruction: any prefix op shares the Return's address.
    let mut join_ops = join_prefix;
    join_ops.push(op(3, PcodeOpcode::Return, None, vec![]));
    for join_op in &mut join_ops {
        join_op.address = 0x4000;
    }
    let join = block_at(0x4000, 3, join_ops);
    pcode_function(vec![entry, arm_a, arm_b, join])
}

fn return_register_storage() -> SsaStorageKey {
    SsaStorageKey {
        space_id: REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
    }
}

#[test]
fn ssa_admits_return_register_phi_read_only_by_the_return() {
    let pcode = implicit_return_diamond(Vec::new());
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let storage = return_register_storage();
    assert!(
        builder
            .scalar_ssa
            .phis
            .values()
            .flatten()
            .any(|phi| phi.storage == storage),
        "the diamond must join the return register in a phi"
    );
    builder.prepare_ssa_emission();
    assert!(
        builder.ssa_emission.storages.contains(&storage),
        "a phi planned for transport must also be admitted as storage: {:?}",
        builder.ssa_emission.storages
    );
}

#[test]
fn ssa_admission_ignores_return_target_callother_bookkeeping() {
    // `CALLOTHER` with no output in the Return's own instruction is
    // return-target bookkeeping: it clobbers no ABI slot.
    let pcode =
        implicit_return_diamond(vec![op(4, PcodeOpcode::CallOther, None, vec![constant(7)])]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let join = &pcode.blocks[3];
    assert!(
        builder.call_is_return_target_artifact(join, 0),
        "fixture must be classified as return-target bookkeeping"
    );
    builder.prepare_ssa_emission();
    assert!(
        builder
            .ssa_emission
            .storages
            .contains(&return_register_storage()),
        "bookkeeping must not count as a value-clobbering call: {:?}",
        builder.ssa_emission.storages
    );
}

/// The plan names the joined value, but a call replaced the register before the
/// Return of `implicit_return_diamond` reads it: the plan must not answer that
/// read with the value from before the call. The storage has to be in the
/// lifted register space, the only one a Return's implicit read looks in.
fn assert_the_return_reads_past_the_plan(builder: &mut PreviewBuilder, storage: SsaStorageKey) {
    assert!(
        builder.ssa_emission.storages.contains(&storage),
        "no value crosses the call, so the storage is admitted: {:?}",
        builder.ssa_emission.storages
    );
    assert_eq!(storage.space_id, RUST_SLEIGH_REGISTER_SPACE_ID);
    let vn = register(storage.space_id, storage.offset, storage.size);
    let mut read_before = |op_idx| {
        builder.with_lowering_site(
            LoweringSite {
                block_idx: 3,
                op_idx,
            },
            |builder| builder.ssa_emitted_read(&vn),
        )
    };
    assert!(read_before(0).is_some(), "in front of the call");
    assert_eq!(read_before(1), None, "at the Return");
}

/// One arm leaves a call's result in the return register, the other a value
/// the plan has. The Return merges the two and the plan can name only one.
#[test]
fn ssa_admission_rejects_a_return_register_merging_a_call_result_with_a_value() {
    let mut pcode = implicit_return_diamond_in(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8, Vec::new());
    pcode.blocks[2]
        .ops
        .push(op(4, PcodeOpcode::Call, None, vec![constant(0x9000)]));
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(
        !builder.ssa_emission.storages.contains(&SsaStorageKey {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            ..return_register_storage()
        }),
        "{:?}",
        builder.ssa_emission.storages
    );
}

#[test]
fn a_return_register_a_real_call_replaced_is_not_read_from_the_plan() {
    let pcode = implicit_return_diamond_in(
        RUST_SLEIGH_REGISTER_SPACE_ID,
        0,
        8,
        vec![op(4, PcodeOpcode::Call, None, vec![constant(0x9000)])],
    );
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert_the_return_reads_past_the_plan(
        &mut builder,
        SsaStorageKey {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            ..return_register_storage()
        },
    );
}

/// A `CallOther` that is not return-target bookkeeping may clobber ABI
/// slots, so the Return behind it does not read the value in front of it.
#[test]
fn a_return_register_a_non_artifact_callother_replaced_is_not_read_from_the_plan() {
    let mut pcode = implicit_return_diamond_in(
        RUST_SLEIGH_REGISTER_SPACE_ID,
        0,
        8,
        vec![op(4, PcodeOpcode::CallOther, None, vec![constant(7)])],
    );
    // A different instruction than the Return's.
    pcode.blocks[3].ops[0].address = 0x3ff8;
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(
        !builder.call_is_return_target_artifact(&pcode.blocks[3], 0),
        "a CallOther at another address is not return-target bookkeeping"
    );
    builder.prepare_ssa_emission();
    assert_the_return_reads_past_the_plan(
        &mut builder,
        SsaStorageKey {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            ..return_register_storage()
        },
    );
}

#[test]
fn ssa_admission_rejects_return_register_across_a_callother_in_an_arm() {
    let mut pcode = implicit_return_diamond(Vec::new());
    // The arm is not a Return block, so the op cannot be return bookkeeping.
    pcode.blocks[1]
        .ops
        .insert(1, op(5, PcodeOpcode::CallOther, None, vec![constant(7)]));
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(!builder.call_is_return_target_artifact(&pcode.blocks[1], 1));
    builder.prepare_ssa_emission();
    assert!(
        !builder
            .ssa_emission
            .storages
            .contains(&return_register_storage()),
        "a CallOther in an arm keeps the admission restriction: {:?}",
        builder.ssa_emission.storages
    );
}

/// An ordered user operation keeps every register, but emission admission
/// takes it for a barrier as it does any `CALLOTHER`, so that the loops around
/// one keep the form they had. Here the return register is refused.
#[test]
fn ssa_admission_takes_an_ordered_userop_in_an_arm_for_a_barrier() {
    let mut pcode = implicit_return_diamond(Vec::new());
    pcode.blocks[1]
        .ops
        .insert(1, op(5, PcodeOpcode::CallOther, None, vec![constant(7)]));
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.userop_classes =
        std::collections::HashMap::from([(7, fission_pcode_ir::UseropClass::Ordered)]).into();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(
        !builder
            .ssa_emission
            .storages
            .contains(&return_register_storage()),
        "{:?}",
        builder.ssa_emission.storages
    );
}

/// The same for a value live across one: in a function that also makes a
/// call, a register live across an ordered user operation, and across no
/// call, is refused.
#[test]
fn ssa_admission_refuses_a_register_live_across_an_ordered_userop() {
    let rcx = register(REGISTER_SPACE_ID, 8, 8);
    let mut pcode = implicit_return_diamond_at(
        8,
        8,
        vec![
            op(4, PcodeOpcode::CallOther, None, vec![constant(7)]),
            op(
                5,
                PcodeOpcode::Store,
                None,
                vec![constant(3), constant(0x9100), rcx],
            ),
        ],
    );
    pcode.blocks[0]
        .ops
        .insert(0, op(6, PcodeOpcode::Call, None, vec![constant(0x9000)]));
    pcode.blocks[0].ops[0].address = 0xff8;
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.userop_classes =
        std::collections::HashMap::from([(7, fission_pcode_ir::UseropClass::Ordered)]).into();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    let storage = SsaStorageKey {
        space_id: REGISTER_SPACE_ID,
        offset: 8,
        size: 8,
    };
    assert!(
        !builder.ssa_emission.storages.contains(&storage),
        "{:?}",
        builder.ssa_emission.storages
    );
}

fn ah_storage() -> SsaStorageKey {
    SsaStorageKey {
        space_id: REGISTER_SPACE_ID,
        offset: 1,
        size: 1,
    }
}

/// `ah` is a return piece at a non-zero offset, so the offset-equality test
/// `is_primary_return_register` does not cover it. A real call in the join,
/// between the phi and the Return's implicit read, must still hide it.
#[test]
fn implicitly_returned_piece_a_call_in_the_join_replaced_is_not_read_from_the_plan() {
    let mut pcode = implicit_return_diamond_in(
        RUST_SLEIGH_REGISTER_SPACE_ID,
        1,
        1,
        vec![op(4, PcodeOpcode::Call, None, vec![constant(0x9000)])],
    );
    // A call in its own instruction, before the Return's.
    pcode.blocks[3].ops[0].address = 0x3ff8;
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let ah = SsaStorageKey {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        ..ah_storage()
    };
    assert!(
        builder.ssa_storage_is_return_piece(ah)
            && !builder
                .register_namer()
                .is_primary_return_register(&register(ah.space_id, ah.offset, ah.size)),
        "the fixture needs a return piece the offset-only guard misses"
    );
    assert!(
        builder
            .scalar_ssa
            .phis
            .values()
            .flatten()
            .any(|phi| phi.storage == ah),
        "the diamond must join the piece in a phi"
    );
    builder.prepare_ssa_emission();
    assert_the_return_reads_past_the_plan(&mut builder, ah);
}

/// #2072: the lifted-space twin of the call-in-the-join rejection. The Return
/// of an x86 lift reads the call's result in `eax`, which the scalar SSA
/// cannot see, so it must not be answered with the joined piece.
#[test]
fn lifted_space_return_piece_a_call_replaced_is_not_read_from_the_plan() {
    let mut pcode = implicit_return_diamond_in(
        RUST_SLEIGH_REGISTER_SPACE_ID,
        4,
        4,
        vec![op(4, PcodeOpcode::Call, None, vec![constant(0x9000)])],
    );
    pcode.blocks[3].ops[0].address = 0x3ff8;
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert_the_return_reads_past_the_plan(
        &mut builder,
        SsaStorageKey {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 4,
            size: 4,
        },
    );
}

/// #2072: a call before the join does not reach the Return when the join
/// writes the register first, so the piece stays in the plan.
#[test]
fn lifted_space_return_piece_rewritten_after_a_call_is_admitted() {
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 4, 4);
    let mut pcode = implicit_return_diamond_in(RUST_SLEIGH_REGISTER_SPACE_ID, 4, 4, Vec::new());
    // The call sits in the first arm, ahead of that arm's write of `eax`.
    pcode.blocks[1]
        .ops
        .insert(0, op(7, PcodeOpcode::Call, None, vec![constant(0x9000)]));
    pcode.blocks[1].ops[0].address = 0x1ff8;
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(
        builder.ssa_emission.storages.contains(&SsaStorageKey {
            space_id: eax.space_id,
            offset: 4,
            size: 4,
        }),
        "the call is overwritten before the Return: {:?}",
        builder.ssa_emission.storages
    );
}

/// #2072: a register that is the target of an indirect branch stays out of
/// the plan, so switch recovery still sees the expression that computes it.
#[test]
fn indirect_branch_target_register_is_not_admitted() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 8);
    let cond = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x200, 1);
    let mut entry = block_at(
        0x1000,
        0,
        vec![op(
            0,
            PcodeOpcode::CBranch,
            None,
            vec![constant(0x3000), cond],
        )],
    );
    entry.successors = vec![1, 2];
    let mut arm_a = block_at(
        0x2000,
        1,
        vec![
            op(
                1,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![constant(0x5000)],
            ),
            op(9, PcodeOpcode::Branch, None, vec![constant(0x4000)]),
        ],
    );
    arm_a.successors = vec![3];
    let mut arm_b = block_at(
        0x3000,
        2,
        vec![op(
            2,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![constant(0x6000)],
        )],
    );
    arm_b.successors = vec![3];
    let join = block_at(
        0x4000,
        3,
        vec![op(3, PcodeOpcode::BranchInd, None, vec![rax])],
    );
    let pcode = pcode_function(vec![entry, arm_a, arm_b, join]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(
        builder
            .ssa_emission
            .storages
            .iter()
            .all(
                |storage| !(storage.space_id == RUST_SLEIGH_REGISTER_SPACE_ID
                    && storage.offset < 8)
            ),
        "the dispatch target register must stay on the expression path: {:?}",
        builder.ssa_emission.storages
    );
}

/// #2072: the lift's own register space. The Return reads `eax` through a
/// varnode the register model spells in another space id; the plan must still
/// find the joined storage, or the Return reads a binding that no path wrote.
#[test]
fn implicit_return_read_finds_the_lifted_register_space_storage() {
    let pcode = implicit_return_diamond_in(RUST_SLEIGH_REGISTER_SPACE_ID, 0, 4, Vec::new());
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let storage = SsaStorageKey {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
    };
    assert!(
        builder.ssa_storage_is_return_piece(storage),
        "a lifted-space piece of the return register is a return piece"
    );
    builder.prepare_ssa_emission();
    assert!(
        builder.ssa_emission.storages.contains(&storage),
        "the joined return register must be admitted: {:?}",
        builder.ssa_emission.storages
    );
    let code = render_mlil_preview(&pcode, "diamond", 0x1000, &options).expect("render");
    let returns: Vec<&str> = code
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("return"))
        .collect();
    assert_eq!(returns, ["return 1;", "return 2;"], "{code}");
}

/// #2072: a counter written as `EAX = EAX + 1; RAX = zext(EAX)` and read only
/// by the operand-less Return. The update must stay in the loop, and the bytes
/// above `EAX` (zero by the zero-extension) must not reach the returned value.
#[test]
fn counter_read_only_by_the_return_keeps_its_update_and_stays_32_bits() {
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 4);
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let cond = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x200, 1);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(1, PcodeOpcode::Copy, Some(eax.clone()), vec![constant(0)]),
            op(
                2,
                PcodeOpcode::IntZExt,
                Some(rax.clone()),
                vec![eax.clone()],
            ),
        ],
    );
    entry.successors = vec![1];
    let mut header = block_at(
        0x1010,
        1,
        vec![op(
            3,
            PcodeOpcode::CBranch,
            None,
            vec![constant(0x1030), cond],
        )],
    );
    header.successors = vec![2, 3];
    let mut body = block_at(
        0x1020,
        2,
        vec![
            op(
                4,
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![eax.clone(), constant(1)],
            ),
            op(
                5,
                PcodeOpcode::IntZExt,
                Some(rax.clone()),
                vec![eax.clone()],
            ),
            op(6, PcodeOpcode::Branch, None, vec![constant(0x1010)]),
        ],
    );
    body.successors = vec![1];
    let exit = block_at(0x1030, 3, vec![op(7, PcodeOpcode::Return, None, vec![])]);
    let pcode = pcode_function(vec![entry, header, body, exit]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let code = render_mlil_preview(&pcode, "counter", 0x1000, &options).expect("render");
    assert!(
        code.contains("+ 1") || code.contains("++"),
        "the loop must keep its update: {code}"
    );
    assert!(
        !code.contains("<< 32"),
        "bytes the zero-extension fixes at zero are not part of the value: {code}"
    );
}

/// The admitted diamond renders the value of each path.
#[test]
fn implicit_return_diamond_renders_each_path_value() {
    let pcode = implicit_return_diamond(Vec::new());
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prepare_ssa_emission();
    assert!(
        builder
            .ssa_emission
            .storages
            .contains(&return_register_storage()),
        "the render below must run on the admitted path"
    );
    let code = render_mlil_preview(&pcode, "diamond", 0x1000, &options).expect("render");
    // `cond` selects arm_b (the CBranch target): it returns 2; the
    // fall-through arm_a returns 1. Each return keeps its own constant.
    let returns: Vec<&str> = code
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("return"))
        .collect();
    assert_eq!(returns, ["return 1;", "return 2;"], "{code}");
    let first = code.find("return 1;").unwrap();
    let branch = code.find("else").expect("two-way branch");
    assert!(first < branch, "fall-through arm first: {code}");
}

/// `movt rd, #imm` lifts as `rd = (zext(imm) << 16) | (rd & 0xffff)` through
/// unique temporaries, so the final op never lists `rd` as an input. It is
/// still a bit-field update of `rd`. When another block reads `rd` by name,
/// both definitions must be one variable: a fresh temporary for the second
/// leaves that read bound to the `movw` half alone (#2060). A value read only
/// inside its block keeps its own name so the halves still fold together.
#[test]
fn partial_update_through_temps_shares_the_register_name_when_read_in_another_block() {
    use crate::midend::PreviewBuilder;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_midend_prehir::{PreHirLValue, PreHirStmt};

    let reg32 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x18,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let tmp = |offset: u64| Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq: u32, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address: 0x1000 + u64::from(seq),
        output,
        inputs,
        asm_mnemonic: None,
    };
    let (hi, shifted, lo, addr) = (tmp(0x100), tmp(0x108), tmp(0x110), tmp(0x118));
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![
                    // movw: reg = zext(0x835c)
                    op(
                        0,
                        PcodeOpcode::IntZExt,
                        Some(reg32.clone()),
                        vec![Varnode::constant(0x835c, 2)],
                    ),
                    // movt: reg = (zext(6) << 16) | (reg & 0xffff)
                    op(
                        1,
                        PcodeOpcode::IntZExt,
                        Some(hi.clone()),
                        vec![Varnode::constant(6, 2)],
                    ),
                    op(
                        2,
                        PcodeOpcode::IntLeft,
                        Some(shifted.clone()),
                        vec![hi, Varnode::constant(16, 4)],
                    ),
                    op(
                        3,
                        PcodeOpcode::IntAnd,
                        Some(lo.clone()),
                        vec![reg32.clone(), Varnode::constant(0xffff, 4)],
                    ),
                    op(
                        4,
                        PcodeOpcode::IntOr,
                        Some(reg32.clone()),
                        vec![shifted, lo],
                    ),
                    op(
                        5,
                        PcodeOpcode::Branch,
                        None,
                        vec![Varnode::constant(0x2000, 8)],
                    ),
                ],
            },
            // A later block reads the register, as `ldr rX, [reg, #0x10]`.
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2000,
                successors: Vec::new(),
                ops: vec![
                    op(
                        6,
                        PcodeOpcode::IntAdd,
                        Some(addr.clone()),
                        vec![reg32, Varnode::constant(0x10, 4)],
                    ),
                    op(
                        7,
                        PcodeOpcode::Return,
                        None,
                        vec![Varnode::constant(0, 8), addr],
                    ),
                ],
            },
        ],
    };
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let stmts = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower movw/movt pair");
    let dump = format!("{stmts:?}");

    let mut assigned = Vec::new();
    fn collect(stmt: &PreHirStmt, out: &mut Vec<String>) {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => out.push(name.clone()),
            PreHirStmt::Block(inner) => inner.iter().for_each(|s| collect(s, out)),
            _ => {}
        }
    }
    stmts.iter().for_each(|stmt| collect(stmt, &mut assigned));
    // The temporaries (`hi`, `shifted`, `lo`) are not the register; the two
    // register definitions are the first and the last assignments carrying
    // the register's name. Both must be the same variable.
    let movw_name = assigned.first().cloned();
    let movt_name = assigned
        .iter()
        .rev()
        .find(|name| Some(*name) == movw_name.as_ref())
        .cloned();
    assert!(
        movw_name.is_some()
            && movw_name == movt_name
            && assigned
                .iter()
                .filter(|n| Some(*n) == movw_name.as_ref())
                .count()
                >= 2,
        "the movt redefinition must reuse the movw definition's name, got {assigned:?}: {dump}"
    );
}

/// An AArch64 `and w8, w8, #m` lifts as `x8 = zext(subpiece(x8) & m)`: it
/// reads the old value but replaces the whole register (the upper half is
/// zeroed), so it is a new value, not a bit-field update. It must not share
/// the previous definition's name even when another block reads the register.
#[test]
fn zero_extending_narrow_write_is_not_a_bit_field_update() {
    use crate::midend::PreviewBuilder;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_midend_prehir::{PreHirLValue, PreHirStmt};

    let reg64 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x40,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let tmp = |offset: u64, size: u32| Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq: u32, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address: 0x1000 + u64::from(seq),
        output,
        inputs,
        asm_mnemonic: None,
    };
    let (narrow, masked, sum) = (tmp(0x100, 4), tmp(0x108, 4), tmp(0x110, 8));
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntZExt,
                        Some(reg64.clone()),
                        vec![Varnode::constant(0x1234, 2)],
                    ),
                    op(
                        1,
                        PcodeOpcode::SubPiece,
                        Some(narrow.clone()),
                        vec![reg64.clone(), Varnode::constant(0, 4)],
                    ),
                    op(
                        2,
                        PcodeOpcode::IntAnd,
                        Some(masked.clone()),
                        vec![narrow, Varnode::constant(0x7fff_ffff, 4)],
                    ),
                    op(3, PcodeOpcode::IntZExt, Some(reg64.clone()), vec![masked]),
                    op(
                        4,
                        PcodeOpcode::Branch,
                        None,
                        vec![Varnode::constant(0x2000, 8)],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2000,
                successors: Vec::new(),
                ops: vec![
                    op(
                        5,
                        PcodeOpcode::IntAdd,
                        Some(sum.clone()),
                        vec![reg64, Varnode::constant(0x10, 8)],
                    ),
                    op(
                        6,
                        PcodeOpcode::Return,
                        None,
                        vec![Varnode::constant(0, 8), sum],
                    ),
                ],
            },
        ],
    };
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let stmts = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower narrow write");
    let mut assigned = Vec::new();
    fn collect(stmt: &PreHirStmt, out: &mut Vec<String>) {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } => out.push(name.clone()),
            PreHirStmt::Block(inner) => inner.iter().for_each(|s| collect(s, out)),
            _ => {}
        }
    }
    stmts.iter().for_each(|stmt| collect(stmt, &mut assigned));
    let first = assigned.first().cloned().expect("an assignment");
    let reg_defs = assigned.iter().filter(|n| **n == first).count();
    assert_eq!(
        reg_defs, 1,
        "a zero-extending narrow write is a new value and keeps its own name: {assigned:?}"
    );
}

#[test]
fn guarded_narrow_cmov_preserves_upper_bits_of_wider_prior_binding() {
    use crate::midend::PreviewBuilder;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_midend_prehir::{PreHirLValue, PreHirStmt};

    let reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let rdx = reg(0x10, 8);
    let dx = reg(0x10, 2);
    let ax = reg(0x00, 2);
    let cond = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x108,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let selected = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x110,
        size: 2,
        is_constant: false,
        constant_val: 0,
    };
    let cmov_target = Varnode {
        space_id: 3,
        offset: 0x1008,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(rdx.clone()),
                    inputs: vec![Varnode::constant(0x12345, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1004,
                    output: Some(selected.clone()),
                    inputs: vec![ax],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1004,
                    output: None,
                    inputs: vec![cmov_target, cond],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1004,
                    output: Some(dx),
                    inputs: vec![selected],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1008,
                    output: Some(reg(0x00, 4)),
                    inputs: vec![reg(0x10, 4)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let stmts = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower guarded narrow cmov");
    let guarded_rhs = stmts
        .iter()
        .find_map(|stmt| match stmt {
            PreHirStmt::If { then_body, .. } => then_body.iter().find_map(|inner| match inner {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(_),
                    rhs,
                    ..
                } => Some(format!("{rhs:?}")),
                _ => None,
            }),
            _ => None,
        })
        .expect("expected guarded assignment in cmov body");
    assert!(
        guarded_rhs.contains("Or") && guarded_rhs.contains("And") && guarded_rhs.contains("-65536"),
        "guarded 16-bit cmov must preserve upper bits of covering rdx binding: {guarded_rhs}"
    );
}

/// The values assigned inside the guarded bodies of `ops`, lowered as one
/// block.
fn guarded_values(options: &MlilPreviewOptions, ops: Vec<PcodeOp>) -> Vec<PreHirExpr> {
    let pcode = pcode_function(vec![block(ops)]);
    let mut builder = PreviewBuilder::new(&pcode, options, None);
    builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower guarded writes")
        .into_iter()
        .filter_map(|stmt| match stmt {
            PreHirStmt::If { then_body, .. } => Some(then_body.to_vec()),
            _ => None,
        })
        .flatten()
        .filter_map(|stmt| match stmt {
            PreHirStmt::Assign { rhs, .. } => Some(rhs),
            _ => None,
        })
        .collect()
}

/// `[wide = default; if (c) lane = selected; ...; out = wide]`: one skipped
/// copy into `lane` per entry of `selected`.
fn guarded_lane_writes(wide: &Varnode, lane: &Varnode, selected: &[Varnode]) -> Vec<PcodeOp> {
    let cond = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x100, 1);
    let mut ops = vec![op(
        0,
        PcodeOpcode::Load,
        Some(wide.clone()),
        vec![constant(3), constant(0x3000)],
    )];
    for value in selected {
        let seq = ops.len() as u32;
        let next = 0x1000 + u64::from(seq) + 2;
        ops.push(op(
            seq,
            PcodeOpcode::CBranch,
            None,
            vec![register(3, next, 8), cond.clone()],
        ));
        ops.push(op(
            seq + 1,
            PcodeOpcode::Copy,
            Some(lane.clone()),
            vec![value.clone()],
        ));
    }
    let seq = ops.len() as u32;
    ops.push(op(
        seq,
        PcodeOpcode::Store,
        None,
        vec![constant(3), constant(0x3000), wide.clone()],
    ));
    ops
}

/// `mov ecx, [m]; cmovg cx, dx; cmovg cx, si`: the second move keeps the upper
/// bits as the first does, although the write before it is as narrow.
#[test]
fn chained_guarded_narrow_writes_each_preserve_upper_bits() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let lane = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 2);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let values = guarded_values(
        &options,
        guarded_lane_writes(
            &wide,
            &lane,
            &[Varnode::constant(7, 2), Varnode::constant(9, 2)],
        ),
    );
    assert_eq!(values.len(), 2, "{values:?}");
    for value in &values {
        assert!(
            matches!(
                value,
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    lhs,
                    ..
                } if matches!(
                    lhs.as_ref(),
                    PreHirExpr::Binary { op: PreHirBinaryOp::And, rhs, .. }
                        if matches!(rhs.as_ref(), PreHirExpr::Const(-65536, _))
                )
            ),
            "a guarded 16-bit write must keep the other 48 bits: {value:?}"
        );
    }
}

/// On a big-endian target the lane at the higher offset is the low half.
#[test]
fn guarded_write_of_a_big_endian_low_half_keeps_the_high_half() {
    let wide = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let lane = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0c, 4);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.is_big_endian = true;
    options.calling_convention = CallingConvention::Generic;
    let values = guarded_values(
        &options,
        guarded_lane_writes(&wide, &lane, &[Varnode::constant(7, 4)]),
    );
    assert!(
        matches!(
            values.as_slice(),
            [PreHirExpr::Binary { op: PreHirBinaryOp::Or, lhs, rhs, .. }]
                if matches!(
                    lhs.as_ref(),
                    PreHirExpr::Binary { op: PreHirBinaryOp::And, rhs, .. }
                        if matches!(rhs.as_ref(), PreHirExpr::Const(-4294967296, _))
                ) && !matches!(rhs.as_ref(), PreHirExpr::Binary { .. })
        ),
        "the low half is spliced in unshifted: {values:?}"
    );
}

/// `vld1.32 {d1}, [r]; vcmp.f32 s2, s0; vmovgt.f32 s2, s0`: the register holds
/// a floating-point number although a load gave its variable an integer type.
/// An integer mask on it does not type once the variable is a `double`, and a
/// cast converts the number instead of moving its bits.
#[test]
fn guarded_write_into_a_floating_point_register_is_not_spliced_as_an_integer() {
    let d1 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x308, 8);
    let s2 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x308, 4);
    let s0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x300, 4);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.is_64bit = false;
    options.pointer_size = 4;
    options.calling_convention = CallingConvention::Arm32;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let ops = |compared: bool| {
        let mut ops = guarded_lane_writes(&d1, &s2, std::slice::from_ref(&s0));
        if compared {
            let seq = ops.len() as u32;
            ops.push(op(
                seq,
                PcodeOpcode::FloatLess,
                Some(register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x200, 1)),
                vec![s2.clone(), s0.clone()],
            ));
        }
        ops
    };
    for compared in [false, true] {
        let values = guarded_values(&options, ops(compared));
        assert!(
            matches!(
                values.as_slice(),
                [value] if !matches!(value, PreHirExpr::Binary { .. })
            ),
            "integer splice of a floating-point lane (compared: {compared}): {values:?}"
        );
    }
}

/// A reader in another block can ask for a definition before the definition's
/// own block is lowered (cross-block lowering). The reader is then bound to
/// that definition's name. When the block is lowered afterwards, the movt
/// half of a movw/movt pair must keep the name its reader already holds, not
/// be renamed to the movw half's name: that left the reader naming a register
/// no statement assigns (mg `0x19a88`: `r9 = *(r10)` with no `r10 = ...`).
/// The harness cannot drive the function-level lowering order, so this checks
/// the naming rule directly: a definition that already carries a name is not
/// renamed by the bit-field-update join.
#[test]
fn movt_definition_that_already_has_a_name_is_not_renamed_by_the_join() {
    use crate::midend::PreviewBuilder;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

    let reg32 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x48,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let tmp = |offset: u64| Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq: u32, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address: 0x1000 + u64::from(seq),
        output,
        inputs,
        asm_mnemonic: None,
    };
    let (hi, shifted, lo, addr) = (tmp(0x100), tmp(0x108), tmp(0x110), tmp(0x118));
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntZExt,
                        Some(reg32.clone()),
                        vec![Varnode::constant(0x3e8, 2)],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntZExt,
                        Some(hi.clone()),
                        vec![Varnode::constant(6, 2)],
                    ),
                    op(
                        2,
                        PcodeOpcode::IntLeft,
                        Some(shifted.clone()),
                        vec![hi, Varnode::constant(16, 4)],
                    ),
                    op(
                        3,
                        PcodeOpcode::IntAnd,
                        Some(lo.clone()),
                        vec![reg32.clone(), Varnode::constant(0xffff, 4)],
                    ),
                    op(
                        4,
                        PcodeOpcode::IntOr,
                        Some(reg32.clone()),
                        vec![shifted, lo],
                    ),
                    op(
                        5,
                        PcodeOpcode::Branch,
                        None,
                        vec![Varnode::constant(0x2000, 8)],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2000,
                successors: Vec::new(),
                ops: vec![
                    op(
                        6,
                        PcodeOpcode::IntAdd,
                        Some(addr.clone()),
                        vec![reg32.clone(), Varnode::constant(0x10, 4)],
                    ),
                    op(
                        7,
                        PcodeOpcode::Return,
                        None,
                        vec![Varnode::constant(0, 8), addr],
                    ),
                ],
            },
        ],
    };
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower movw/movt pair");
    let movt_idx = 4;
    // Control: lowered in order, the movt definition shares the movw name.
    let key =
        crate::midend::builder::MaterializedVarnodeKey::new(&reg32, &pcode.blocks[0].ops[movt_idx]);
    let named = builder.materialized_vns.remove(&key);
    assert!(
        named.is_some(),
        "the movt definition is bound after lowering"
    );
    assert!(
        builder
            .same_block_prior_register_binding_name(&pcode.blocks[0], movt_idx, &reg32)
            .is_some(),
        "an unnamed movt definition read from another block shares the movw name"
    );
    // A definition a cross-block reader has already been given a name for
    // keeps it.
    builder.materialized_vns.insert(key, named.unwrap());
    assert_eq!(
        builder.same_block_prior_register_binding_name(&pcode.blocks[0], movt_idx, &reg32),
        None,
        "a definition that already carries a name must not be renamed"
    );
}

/// Behaviour-level companion of the test above (#2060, mg `sub_1982c`): a
/// cross-block reader has already been given the name `r10` for the movt
/// definition. Lowering the movw/movt block afterwards must still assign
/// `r10` the full value; before the guard the movt was re-bound to the movw's
/// temp and no statement assigned `r10`.
#[test]
fn movt_definition_a_reader_already_named_is_assigned_under_that_name() {
    use crate::midend::PreviewBuilder;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_midend_prehir::{PreHirLValue, PreHirStmt};

    let reg32 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x48,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let tmp = |offset: u64| Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq: u32, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address: 0x1000 + u64::from(seq),
        output,
        inputs,
        asm_mnemonic: None,
    };
    let (hi, shifted, lo, addr) = (tmp(0x100), tmp(0x108), tmp(0x110), tmp(0x118));
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::IntZExt,
                        Some(reg32.clone()),
                        vec![Varnode::constant(0x3e8, 2)],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntZExt,
                        Some(hi.clone()),
                        vec![Varnode::constant(6, 2)],
                    ),
                    op(
                        2,
                        PcodeOpcode::IntLeft,
                        Some(shifted.clone()),
                        vec![hi, Varnode::constant(16, 4)],
                    ),
                    op(
                        3,
                        PcodeOpcode::IntAnd,
                        Some(lo.clone()),
                        vec![reg32.clone(), Varnode::constant(0xffff, 4)],
                    ),
                    op(
                        4,
                        PcodeOpcode::IntOr,
                        Some(reg32.clone()),
                        vec![shifted, lo],
                    ),
                    op(
                        5,
                        PcodeOpcode::Branch,
                        None,
                        vec![Varnode::constant(0x2000, 8)],
                    ),
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2000,
                successors: Vec::new(),
                ops: vec![
                    op(
                        6,
                        PcodeOpcode::IntAdd,
                        Some(addr.clone()),
                        vec![reg32.clone(), Varnode::constant(0x10, 4)],
                    ),
                    op(
                        7,
                        PcodeOpcode::Return,
                        None,
                        vec![Varnode::constant(0, 8), addr],
                    ),
                ],
            },
        ],
    };
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    // The reader (block 1) asked for the movt definition first and was named
    // `r10`: seed that binding for the movt definition (op 4).
    let name = builder.ensure_live_register_binding("r10", 4);
    let key = crate::midend::builder::MaterializedVarnodeKey::new(&reg32, &pcode.blocks[0].ops[4]);
    builder.materialized_vns.insert(key, name);
    let stmts = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower movw/movt pair");
    fn r10_assignments(stmt: &PreHirStmt, out: &mut Vec<String>) {
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } if name == "r10" => out.push(format!("{rhs:?}")),
            PreHirStmt::Block(inner) => inner.iter().for_each(|s| r10_assignments(s, out)),
            _ => {}
        }
    }
    let mut rhs_of_r10 = Vec::new();
    stmts
        .iter()
        .for_each(|stmt| r10_assignments(stmt, &mut rhs_of_r10));
    assert!(
        !rhs_of_r10.is_empty(),
        "no statement assigns `r10`, the name its reader holds: {stmts:?}"
    );
    // The movt's combined value (`hi | lo`), not the movw half alone.
    assert!(
        rhs_of_r10.iter().any(|rhs| rhs.contains("op: Or")),
        "`r10` is assigned, but not the movt value: {rhs_of_r10:?}"
    );
}

/// Issue #2092: a `CBranch`-guarded same-block `cmov` overriding `RAX` before
/// `Return` must not be treated as an unconditional kill of the preceding
/// `CALL`'s return register; on the `cmov`-not-taken path the call result still
/// reaches `Return`.
#[test]
fn call_result_preserved_across_same_block_cmov_override() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};

    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 8);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let rsi_lo = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 4);
    let zf = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x206, 1);

    let block = block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(
                1,
                PcodeOpcode::IntEqual,
                Some(zf.clone()),
                vec![rsi_lo, Varnode::constant(0, 4)],
            ),
            // Relative skip over op 3 (seq 2 -> seq 4).
            op(
                2,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(2, 4), zf],
            ),
            op(3, PcodeOpcode::Copy, Some(rax.clone()), vec![rdx]),
            op(4, PcodeOpcode::Return, None, vec![constant(0), rax]),
        ],
    );
    let pcode = pcode_function(vec![block.clone()]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    apply_preview_cspec(&mut options);

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(
        builder.call_result_is_observed(&block, 0),
        "guarded cmov override must not kill observation of the preceding call result"
    );

    let func = builder
        .build_hir("call_cmov", 0x1000)
        .expect("build PreHirFunction for call+cmov");

    let mut call_lhs: Option<String> = None;
    let mut cmov_lhs: Option<String> = None;
    let mut bare_call = false;
    fn inspect_stmts(
        stmts: &[PreHirStmt],
        call_lhs: &mut Option<String>,
        cmov_lhs: &mut Option<String>,
        bare_call: &mut bool,
    ) {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    rhs: PreHirExpr::Call { .. },
                    ..
                } => *call_lhs = Some(name.clone()),
                PreHirStmt::Expr(PreHirExpr::Call { .. }, _) => *bare_call = true,
                PreHirStmt::If { then_body, .. } => {
                    for inner in then_body.iter() {
                        if let PreHirStmt::Assign {
                            lhs: PreHirLValue::Var(name),
                            ..
                        } = inner
                        {
                            *cmov_lhs = Some(name.clone());
                        }
                    }
                }
                PreHirStmt::Block(inner) => inspect_stmts(inner, call_lhs, cmov_lhs, bare_call),
                _ => {}
            }
        }
    }
    inspect_stmts(&func.body, &mut call_lhs, &mut cmov_lhs, &mut bare_call);
    assert!(
        !bare_call && call_lhs.is_some(),
        "call result must be assigned to a carrier instead of discarded: {func:?}"
    );
    assert_eq!(
        call_lhs, cmov_lhs,
        "cmov override must write the same carrier variable as the call result: {func:?}"
    );
}

#[test]
fn guarded_call_reuses_prior_primary_return_binding() {
    use crate::midend::PreviewBuilder;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::midend::support::RUST_SLEIGH_REGISTER_SPACE_ID;
    use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
    use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};

    let reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let rax = reg(0x0, 8);
    let cond = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(rax.clone()),
                    inputs: vec![Varnode::constant(50, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1004,
                    output: None,
                    inputs: vec![Varnode::constant(0x100c, 8), cond],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Call,
                    address: 0x1008,
                    output: None,
                    inputs: vec![Varnode::constant(0x2000, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x100c,
                    output: None,
                    inputs: vec![Varnode::constant(0, 8), Varnode::constant(0, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.prime_call_result_bindings();
    assert!(
        builder.call_result_is_observed(&pcode.blocks[0], 2),
        "guarded call with prior primary-return write must be observed"
    );
    let stmts = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower guarded call block");
    let default_lhs = stmts.iter().find_map(|stmt| match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs: PreHirExpr::Const(50, _),
            ..
        } => Some(name.clone()),
        _ => None,
    });
    let call_lhs = stmts.iter().find_map(|stmt| match stmt {
        PreHirStmt::If { then_body, .. } => then_body.iter().find_map(|inner| match inner {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs: PreHirExpr::Call { .. },
                ..
            } => Some(name.clone()),
            _ => None,
        }),
        _ => None,
    });
    assert!(
        default_lhs.is_some(),
        "expected default 50 assignment: {stmts:?}"
    );
    assert_eq!(
        call_lhs, default_lhs,
        "guarded call must reuse the prior primary-return binding: {stmts:?}"
    );
    assert_eq!(
        builder.call_result_bindings.get(&LoweringSite {
            block_idx: 0,
            op_idx: 2
        }),
        default_lhs.as_ref(),
        "call_result_bindings must point to the kept-path binding"
    );
}

/// Negative control for #2092: an *unconditional* overwrite of `RAX` before
/// `Return` still kills observation of the preceding call's return register.
#[test]
fn call_result_unconditional_overwrite_still_kills_return_reg() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 8);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let block = block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op(1, PcodeOpcode::Copy, Some(rax.clone()), vec![rdx]),
            op(2, PcodeOpcode::Return, None, vec![constant(0), rax]),
        ],
    );
    let pcode = pcode_function(vec![block.clone()]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    apply_preview_cspec(&mut options);

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(
        !builder.call_result_is_observed(&block, 0),
        "unconditional overwrite of RAX must still suppress call-result observation"
    );
    let func = builder
        .build_hir("call_killed", 0x1000)
        .expect("build PreHirFunction for killed call");
    assert!(
        func.body.iter().any(|s| matches!(
            s,
            fission_midend_prehir::PreHirStmt::Expr(
                fission_midend_prehir::PreHirExpr::Call { .. },
                _
            )
        )),
        "unconditional overwrite of RAX should still emit the call as a bare expression: {func:?}"
    );
}

/// Issue #2092: when a widening op (`RDX = IntZExt(EDX)`) shares a narrower
/// 32-bit materialized binding (`u32`) under same-block register joining,
/// reading the wider `RDX` varnode via `name_emitted_for_definition` must
/// re-state the widening `Cast` rather than returning a bare 32-bit `Var`.
/// Reading an already-64-bit carrier (`rax: u64`) stays a bare `Var`.
#[test]
fn widening_zext_read_of_narrow_materialized_binding_preserves_cast() {
    use fission_midend_core::ir::{NirBindingOrigin, NirType};
    use fission_midend_prehir::{PreHirBinding, PreHirExpr};

    let edx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 4);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 4);
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 8);

    let block = block(vec![
        op(0, PcodeOpcode::Copy, Some(edx.clone()), vec![constant(1)]),
        op(
            1,
            PcodeOpcode::IntZExt,
            Some(rdx.clone()),
            vec![edx.clone()],
        ),
        op(2, PcodeOpcode::Copy, Some(eax.clone()), vec![constant(2)]),
        op(
            3,
            PcodeOpcode::IntZExt,
            Some(rax.clone()),
            vec![eax.clone()],
        ),
    ]);
    let pcode = pcode_function(vec![block.clone()]);
    let options = crate::midend::builder::materialize::test_support::test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rdx, &block.ops[1]),
        "uVar6".to_string(),
    );
    builder.temps.insert(
        "uVar6".to_string(),
        PreHirBinding {
            name: "uVar6".to_string(),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        },
    );
    builder.materialized_vns.insert(
        MaterializedVarnodeKey::new(&rax, &block.ops[3]),
        "rax".to_string(),
    );
    builder.temps.insert(
        "rax".to_string(),
        PreHirBinding {
            name: "rax".to_string(),
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
            surface_type_name: None,
            origin: Some(NirBindingOrigin::TempPreserved),
            initializer: None,
        },
    );

    assert_eq!(
        builder.name_emitted_for_definition(
            &rdx,
            LoweringSite {
                block_idx: 0,
                op_idx: 1,
            },
            &block.ops[1],
        ),
        Some(PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
            expr: Box::new(PreHirExpr::Var("uVar6".to_string())),
        }),
        "8-byte RDX = IntZExt(EDX) bound to 32-bit uVar6 must emit an explicit 64-bit unsigned cast"
    );
    assert_eq!(
        builder.name_emitted_for_definition(
            &rax,
            LoweringSite {
                block_idx: 0,
                op_idx: 3,
            },
            &block.ops[3],
        ),
        Some(PreHirExpr::Var("rax".to_string())),
        "8-byte RAX = IntZExt(EAX) bound to 64-bit carrier rax should stay a bare Var"
    );
}

/// Issue #2092 end-to-end: when a function calls a helper (`CALL`), computes
/// a 32-bit hash in `EDX` retyped to `int` via signed flag inspection
/// (`IntSLess(EDX, 0)`) alongside x86-64's implicit `RDX = IntZExt(EDX)`, and
/// conditionally overrides `RAX` in a same-block `cmov` (`CBranch` + `RAX = Copy(RDX)`),
/// rendered C must both keep the call result assignment (`= sub_2000(...)`)
/// and cast the 32-bit `int` carrier as `(uint)` before zero-extending to
/// 64-bit `unsigned long long` (`(unsigned long long)(uint)`).
#[test]
fn call_cmov_zext_preserves_call_result_and_unsigned_widening() {
    use crate::midend::cspec::test_maps::apply_preview_cspec;

    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 8);
    let ecx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x8, 4);
    let edx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 4);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let esi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 4);
    let sf = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x207, 1);

    let op_addr = |seq: u32, addr: u64, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address: addr,
        output,
        inputs,
        asm_mnemonic: None,
    };

    let pcode = pcode_function(vec![block_at(
        0x1000,
        0,
        vec![
            op_addr(0, 0x1000, PcodeOpcode::Call, None, vec![constant(0x2000)]),
            op_addr(
                1,
                0x1005,
                PcodeOpcode::IntMult,
                Some(ecx.clone()),
                vec![esi.clone(), Varnode::constant(0x9e37_79b1, 4)],
            ),
            op_addr(
                2,
                0x1008,
                PcodeOpcode::IntRight,
                Some(edx.clone()),
                vec![esi, Varnode::constant(7, 4)],
            ),
            op_addr(
                3,
                0x100b,
                PcodeOpcode::IntXor,
                Some(edx.clone()),
                vec![edx.clone(), ecx],
            ),
            op_addr(
                4,
                0x100b,
                PcodeOpcode::IntZExt,
                Some(rdx.clone()),
                vec![edx.clone()],
            ),
            op_addr(
                5,
                0x100b,
                PcodeOpcode::IntSLess,
                Some(sf.clone()),
                vec![edx, Varnode::constant(0, 4)],
            ),
            // Relative skip over op 6 (seq 6 -> seq 8).
            op_addr(
                6,
                0x100e,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(2, 4), sf],
            ),
            op_addr(7, 0x100e, PcodeOpcode::Copy, Some(rax.clone()), vec![rdx]),
            op_addr(8, 0x1012, PcodeOpcode::Return, None, vec![constant(0), rax]),
        ],
    )]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    apply_preview_cspec(&mut options);

    let code = render_mlil_preview(&pcode, "call_cmov_zext", 0x1000, &options).expect("preview");
    assert!(
        code.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.contains("= sub_2000(") || trimmed.contains("=sub_2000(")
        }),
        "call result must be assigned to a carrier instead of discarded:\n{code}"
    );
    assert!(
        code.contains("(unsigned long long)(uint)"),
        "64-bit cmov override of a signed-retyped 32-bit IntZExt source must zero-extend via (unsigned long long)(uint):\n{code}"
    );
}

#[test]
fn prove_definition_reaches_return_follows_cbranch_past_return_artifact() {
    let v0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 4);
    let a0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 4);
    let a1 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x14, 4);
    let ra = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x7c, 4);
    let cond = crate::midend::builder::materialize::test_support::varnode(0x100);
    let make_op = |seq_num: u32,
                   address: u64,
                   opcode: PcodeOpcode,
                   output: Option<Varnode>,
                   inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let pcode = pcode_function(vec![block(vec![
        make_op(
            0,
            0x1000,
            PcodeOpcode::IntSLess,
            Some(cond.clone()),
            vec![a0.clone(), a1.clone()],
        ),
        make_op(
            1,
            0x1000,
            PcodeOpcode::IntAdd,
            Some(v0.clone()),
            vec![a0, Varnode::constant(3, 4)],
        ),
        make_op(
            2,
            0x1004,
            PcodeOpcode::CallOther,
            None,
            vec![Varnode::constant(5, 4), ra.clone()],
        ),
        make_op(
            3,
            0x1008,
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(2, 4), cond],
        ),
        make_op(4, 0x1008, PcodeOpcode::Copy, Some(v0.clone()), vec![a1]),
        make_op(5, 0x1004, PcodeOpcode::Return, None, vec![ra]),
    ])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::Mips32;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.pe_x64_only = false;
    options.format = "ELF32".to_string();
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let proof = builder.prove_definition_reaches_return(0, 1, &v0);
    assert!(
        proof.is_some(),
        "definition before a return artifact CallOther and intra-block CBranch should still reach Return"
    );

    let rendered = render_mlil_preview(&pcode, "pick_like", 0x1000, &options)
        .expect("render mips32 pick_like");
    assert!(
        rendered.contains("+ 3"),
        "pre-cmov default addition must survive normalization:\n{rendered}"
    );
    assert!(
        !rendered.contains("uVar"),
        "both cmov arms must share the return binding without leaving an unassigned temp:\n{rendered}"
    );
}

#[test]
fn loongarch32_fib_entry_param_bypass_preserves_loop_accumulator_over_ret() {
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::LoongArch32;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.pe_x64_only = false;
    options.format = "ELF32".to_string();
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let reg_map = options.sla_register_map.as_ref().expect("sla_register_map");
    let reg = |name: &str| {
        let (&(off, size), _) = reg_map
            .iter()
            .find(|(_, reg_name)| reg_name.eq_ignore_ascii_case(name))
            .expect(name);
        register(
            fission_pcode_ir::space::RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
            off,
            size,
        )
    };
    let ra = reg("ra");
    let a0 = reg("a0");
    let a1 = reg("a1");
    let a2 = reg("a2");
    let a3 = reg("a3");
    let cond0 = Varnode {
        space_id: 2,
        offset: 0x18600,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let cond1 = Varnode {
        space_id: 2,
        offset: 0x18a00,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let make_op = |seq_num: u32, address: u64, opcode, output, inputs| PcodeOp {
        seq_num,
        address,
        output,
        inputs,
        asm_mnemonic: None,
        opcode,
    };

    let mut b0 = block_at(
        0x201c0,
        0,
        vec![
            make_op(
                0,
                0x201c0,
                PcodeOpcode::IntOr,
                Some(a1.clone()),
                vec![Varnode::constant(0, 4), Varnode::constant(2, 4)],
            ),
            make_op(
                1,
                0x201c4,
                PcodeOpcode::IntSLess,
                Some(cond0.clone()),
                vec![a0.clone(), a1.clone()],
            ),
            make_op(
                2,
                0x201c4,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x201f4, 4), cond0],
            ),
        ],
    );
    b0.successors = vec![3, 1];

    let mut b1 = block_at(
        0x201c8,
        1,
        vec![
            make_op(
                3,
                0x201c8,
                PcodeOpcode::Copy,
                Some(a2.clone()),
                vec![Varnode::constant(0, 4)],
            ),
            make_op(
                4,
                0x201cc,
                PcodeOpcode::IntAdd,
                Some(a1.clone()),
                vec![a0.clone(), Varnode::constant(0xffff_ffff, 4)],
            ),
            make_op(
                5,
                0x201d0,
                PcodeOpcode::IntOr,
                Some(a0.clone()),
                vec![Varnode::constant(0, 4), Varnode::constant(1, 4)],
            ),
        ],
    );
    b1.successors = vec![2];

    let mut b2 = block_at(
        0x201e0,
        2,
        vec![
            make_op(
                6,
                0x201e0,
                PcodeOpcode::Copy,
                Some(a3.clone()),
                vec![a2.clone()],
            ),
            make_op(
                7,
                0x201e4,
                PcodeOpcode::Copy,
                Some(a2.clone()),
                vec![a0.clone()],
            ),
            make_op(
                8,
                0x201e8,
                PcodeOpcode::IntAdd,
                Some(a1.clone()),
                vec![a1.clone(), Varnode::constant(0xffff_ffff, 4)],
            ),
            make_op(
                9,
                0x201ec,
                PcodeOpcode::IntAdd,
                Some(a0.clone()),
                vec![a0.clone(), a3],
            ),
            make_op(
                10,
                0x201f0,
                PcodeOpcode::IntNotEqual,
                Some(cond1.clone()),
                vec![a1, Varnode::constant(0, 4)],
            ),
            make_op(
                11,
                0x201f0,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x201e0, 4), cond1],
            ),
        ],
    );
    b2.successors = vec![2, 3];

    let b3 = block_at(
        0x201f4,
        3,
        vec![make_op(12, 0x201f4, PcodeOpcode::Return, None, vec![ra])],
    );

    let pcode = pcode_function(vec![b0, b1, b2, b3]);
    let rendered =
        render_mlil_preview(&pcode, "fib", 0x201c0, &options).expect("render loongarch32 fib");
    assert!(
        rendered.contains("+=") || rendered.contains(" + "),
        "loop-carried Fibonacci addition must survive at return join:\n{rendered}"
    );
}

#[test]
fn powerpc64_be_fib_subregister_entry_param_bypass_preserves_loop_accumulator() {
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::PowerPc64;
    options.is_64bit = true;
    options.pointer_size = 8;
    options.is_big_endian = true;
    options.pe_x64_only = false;
    options.format = "ELF64".to_string();
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);

    let reg =
        |offset: u64, size: u32| register(fission_pcode_ir::space::REGISTER_SPACE_ID, offset, size);
    let r3 = reg(0x18, 8);
    let r3_low = reg(0x1c, 4);
    let r4_low = reg(0x24, 4);
    let r5_low = reg(0x2c, 4);
    let r6_low = reg(0x34, 4);
    let lr = reg(0x1040, 8);
    let cond0 = Varnode {
        space_id: 2,
        offset: 0x18600,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let cond1 = Varnode {
        space_id: 2,
        offset: 0x18a00,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let make_op = |seq_num: u32, address: u64, opcode, output, inputs| PcodeOp {
        seq_num,
        address,
        output,
        inputs,
        asm_mnemonic: None,
        opcode,
    };

    let mut b0 = block_at(
        0x10010,
        0,
        vec![
            make_op(
                0,
                0x10010,
                PcodeOpcode::IntSLess,
                Some(cond0.clone()),
                vec![r3_low.clone(), Varnode::constant(2, 4)],
            ),
            make_op(
                1,
                0x10014,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x10050, 4), cond0],
            ),
        ],
    );
    b0.successors = vec![3, 1];

    let mut b1 = block_at(
        0x10020,
        1,
        vec![
            make_op(
                2,
                0x10020,
                PcodeOpcode::Copy,
                Some(r5_low.clone()),
                vec![Varnode::constant(0, 4)],
            ),
            make_op(
                3,
                0x10024,
                PcodeOpcode::IntAdd,
                Some(r4_low.clone()),
                vec![r3_low.clone(), Varnode::constant(0xffff_ffff, 4)],
            ),
            make_op(
                4,
                0x10028,
                PcodeOpcode::Copy,
                Some(r3_low.clone()),
                vec![Varnode::constant(1, 4)],
            ),
            make_op(
                5,
                0x1002c,
                PcodeOpcode::IntSExt,
                Some(r3.clone()),
                vec![r3_low.clone()],
            ),
        ],
    );
    b1.successors = vec![2];

    let mut b2 = block_at(
        0x10030,
        2,
        vec![
            make_op(
                6,
                0x10030,
                PcodeOpcode::Copy,
                Some(r6_low.clone()),
                vec![r5_low.clone()],
            ),
            make_op(
                7,
                0x10034,
                PcodeOpcode::Copy,
                Some(r5_low.clone()),
                vec![r3_low.clone()],
            ),
            make_op(
                8,
                0x10038,
                PcodeOpcode::IntAdd,
                Some(r4_low.clone()),
                vec![r4_low.clone(), Varnode::constant(0xffff_ffff, 4)],
            ),
            make_op(
                9,
                0x1003c,
                PcodeOpcode::IntAdd,
                Some(r3_low.clone()),
                vec![r3_low.clone(), r6_low],
            ),
            make_op(10, 0x10040, PcodeOpcode::IntSExt, Some(r3), vec![r3_low]),
            make_op(
                11,
                0x10044,
                PcodeOpcode::IntNotEqual,
                Some(cond1.clone()),
                vec![r4_low, Varnode::constant(0, 4)],
            ),
            make_op(
                12,
                0x10048,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x10030, 4), cond1],
            ),
        ],
    );
    b2.successors = vec![2, 3];

    let b3 = block_at(
        0x10050,
        3,
        vec![make_op(13, 0x10050, PcodeOpcode::Return, None, vec![lr])],
    );

    let pcode = pcode_function(vec![b0, b1, b2, b3]);
    let rendered =
        render_mlil_preview(&pcode, "fib", 0x10010, &options).expect("render powerpc64 BE fib");
    assert!(
        rendered.contains("+=") || rendered.contains(" + "),
        "loop-carried Fibonacci addition on BE subregister must survive at return join:\n{rendered}"
    );
}

/// A name the symbol table gives to several addresses reads all of them, a
/// name it does not know reads none, and a name spelled as a mapped address
/// reads that address.
#[test]
fn global_read_addresses_cover_every_address_of_a_symbol() {
    use crate::midend::builder::materialize::test_support;

    let pcode = pcode_function(vec![block(vec![op(0, PcodeOpcode::Return, None, vec![])])]);
    let mut options = test_support::test_options();
    for (address, name) in [
        (0x1400_1800, "counter"),
        (0x1400_1900, "counter"),
        (0x1400_1a00, "other"),
    ] {
        options.global_names.insert(address, name.to_string());
    }
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let var = |name: &str| PreHirExpr::Var(name.to_string());
    let read = |expr: &PreHirExpr| {
        let mut addresses = Vec::new();
        builder.collect_global_read_addresses(expr, &mut addresses);
        addresses.sort_unstable();
        addresses
    };

    assert_eq!(read(&var("counter")), [0x1400_1800, 0x1400_1900]);
    assert_eq!(read(&var("other")), [0x1400_1a00]);
    assert_eq!(read(&var("count")), [0u64; 0]);
    assert_eq!(read(&var("tmp_14001b00")), [0x1400_1b00]);
    let sum = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(var("other")),
        rhs: Box::new(PreHirExpr::Cast {
            ty: NirType::Unknown,
            expr: Box::new(var("counter")),
        }),
        ty: NirType::Unknown,
    };
    assert_eq!(read(&sum), [0x1400_1800, 0x1400_1900, 0x1400_1a00]);
}

/// The storages a function touches are those of its non-constant inputs and
/// outputs, and the lane questions asked of them answer as a walk over every
/// op did: a lane counts only at another offset inside the wide register and
/// at the lane's own size.
#[test]
fn lane_access_facts_come_from_the_storages_the_function_touches() {
    use crate::midend::builder::materialize::test_support;

    let space = RUST_SLEIGH_REGISTER_SPACE_ID;
    let (wide, low, high) = (
        register(space, 0x100, 8),
        register(space, 0x100, 4),
        register(space, 0x104, 4),
    );
    let other_wide = register(space, 0x200, 8);
    let pcode = pcode_function(vec![block(vec![
        op(0, PcodeOpcode::Copy, Some(wide.clone()), vec![constant(7)]),
        op(
            1,
            PcodeOpcode::Copy,
            Some(test_support::varnode(0x10)),
            vec![high.clone()],
        ),
        op(
            2,
            PcodeOpcode::Copy,
            Some(other_wide.clone()),
            vec![register(space, 0x200, 4)],
        ),
    ])]);
    let options = test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);

    let storages = builder.accessed_storages();
    let expected: std::collections::BTreeSet<(u64, u64, u32)> = [
        (space, 0x100, 8),
        (space, 0x104, 4),
        (UNIQUE_SPACE_ID, 0x10, 8),
        (space, 0x200, 8),
        (space, 0x200, 4),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        storages
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        expected,
        "constants are not storages"
    );
    assert!(std::rc::Rc::ptr_eq(
        &storages,
        &builder.clone().accessed_storages()
    ));

    // The high half is read on its own, so the low lane is not alone.
    assert!(builder.wider_output_has_independent_lane_access(&wide, &low));
    // Only the low half of the other register is named: seen from that lane
    // there is no second one.
    let other_low = register(space, 0x200, 4);
    assert!(!builder.wider_output_has_independent_lane_access(&other_wide, &other_low));
    // Seen from a (never named) high lane the low half is the second one.
    let other_high = register(space, 0x204, 4);
    assert!(builder.wider_output_has_independent_lane_access(&other_wide, &other_high));
    // A lane outside the wide register, or as wide as it, is no lane of it.
    assert!(!builder.wider_output_has_independent_lane_access(&wide, &other_low));
    assert!(!builder.wider_output_has_independent_lane_access(&wide, &wide));
    // Each pair that reached the p-code was answered from it once; the
    // answers stay the same when read back, also through a fork.
    assert_eq!(builder.independent_lane_access.borrow().len(), 3);
    let fork = builder.clone();
    assert!(fork.wider_output_has_independent_lane_access(&wide, &low));
    assert!(!fork.wider_output_has_independent_lane_access(&other_wide, &other_low));
    assert_eq!(builder.independent_lane_access.borrow().len(), 3);
    // A known pair is read back, not walked again: an answer planted for it
    // is the one returned.
    let known = (VarnodeKey::from(&wide), VarnodeKey::from(&low));
    assert_eq!(
        builder
            .independent_lane_access
            .borrow_mut()
            .insert(known, false),
        Some(true)
    );
    assert!(!fork.wider_output_has_independent_lane_access(&wide, &low));
}

#[test]
fn parameter_register_names_are_judged_as_the_abi_state_judges_them() {
    use crate::midend::builder::materialize::test_support;

    let pcode = pcode_function(vec![block(vec![op(
        0,
        PcodeOpcode::Copy,
        Some(test_support::varnode(0x10)),
        vec![constant(7)],
    )])]);
    let options = test_support::test_options();
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let names = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15",
    ];
    let mut parameters = 0;
    for name in names {
        let expected = builder.abi_state().param_slot_for_name(name).is_some();
        parameters += usize::from(expected);
        assert_eq!(
            builder.names_integer_param_register(name),
            expected,
            "{name}"
        );
        assert_eq!(
            builder.names_integer_param_register(name),
            expected,
            "{name}, asked again"
        );
    }
    assert!(
        parameters > 0 && parameters < names.len(),
        "the ABI under test names some of the registers, not all: {parameters}"
    );
    assert_eq!(builder.param_register_names.borrow().len(), names.len());
    // A known name is read back, also through a fork: an answer planted for
    // it is the one returned.
    let fork = builder.clone();
    assert_eq!(
        builder
            .param_register_names
            .borrow_mut()
            .insert("rax", true),
        Some(false)
    );
    assert!(fork.names_integer_param_register("rax"));
}

#[test]
fn big_endian_aarch64_wide_assignment_does_not_emit_parent_as_high_lane() {
    use crate::midend::builder::materialize::test_support;

    let x8 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4040, 8);
    let w8 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x4044, 4);
    let pcode = pcode_function(vec![block(vec![
        op(0, PcodeOpcode::Copy, Some(x8.clone()), vec![constant(7)]),
        op(
            1,
            PcodeOpcode::Copy,
            Some(test_support::varnode(0x100)),
            vec![w8],
        ),
    ])]);
    let mut options = test_support::test_options();
    options.calling_convention = CallingConvention::AArch64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    options.is_64bit = true;
    options.pointer_size = 8;
    options.is_big_endian = true;
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let lane_assigns = builder.wide_register_lane_assignments(&x8, "x8");
    assert!(
        lane_assigns.is_empty(),
        "no exact high-half register exists, got {lane_assigns:?}"
    );
}

/// A value computed from itself twice over, `depth` times: `u1 = a + b`,
/// `u2 = u1 + u1`, ... Nothing in it is a frame address, so every walk has to
/// go all the way down before it can say so, and each step down doubles the
/// number of ways to get there.
fn doubled_value_chain(first_seq: u32, depth: u32) -> (Vec<PcodeOp>, Varnode) {
    use crate::midend::builder::materialize::test_support::varnode;
    let mut ops = vec![op(
        first_seq,
        PcodeOpcode::IntAdd,
        Some(varnode(0x1000)),
        vec![
            register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8),
            register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 8),
        ],
    )];
    for level in 1..depth {
        let below = varnode(0x1000 + u64::from(level - 1) * 8);
        ops.push(op(
            first_seq + level,
            PcodeOpcode::IntAdd,
            Some(varnode(0x1000 + u64::from(level) * 8)),
            vec![below.clone(), below],
        ));
    }
    (ops, varnode(0x1000 + u64::from(depth - 1) * 8))
}

/// The escape scan asks where each argument, stored value and call operand
/// comes from. A value built by reusing its operands is reached along a
/// number of paths that doubles per level, and the scan walked every one of
/// them, for every value on the way: a 476-byte function took nine seconds.
/// Keeping the answer of a walk that met no cycle visits each value once, and
/// must find exactly the origins the full walks find.
#[test]
fn the_escape_scan_visits_a_reused_value_once_and_finds_the_same_origins() {
    use crate::midend::builder::materialize::test_support::varnode;
    use crate::midend::builder::memory::FixedFrameWalkMemo;
    const DEPTH: u32 = 14;

    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let first_argument = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let second_argument = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let frame_address = varnode(0x100);
    let frame_field = varnode(0x108);
    let mixed = varnode(0x110);
    let two_frame_addresses = varnode(0x118);

    let mut ops = vec![
        op(
            0,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), constant(0x100)],
        ),
        op(
            1,
            PcodeOpcode::IntAdd,
            Some(frame_address.clone()),
            vec![rsp.clone(), constant(0x20)],
        ),
        op(
            2,
            PcodeOpcode::IntAdd,
            Some(frame_field.clone()),
            vec![frame_address.clone(), constant(0x18)],
        ),
    ];
    let (chain, reused) = doubled_value_chain(3, DEPTH);
    ops.extend(chain);
    let mut seq = 3 + DEPTH;
    let mut push = |opcode, output: Option<Varnode>, inputs: Vec<Varnode>| {
        ops.push(op(seq, opcode, output, inputs));
        seq += 1;
    };
    // A frame address plus a value that is not one still addresses the frame
    // object; two frame addresses added together address neither.
    push(
        PcodeOpcode::IntAdd,
        Some(mixed.clone()),
        vec![reused.clone(), frame_field.clone()],
    );
    push(
        PcodeOpcode::IntAdd,
        Some(two_frame_addresses.clone()),
        vec![frame_address.clone(), frame_field.clone()],
    );
    push(
        PcodeOpcode::Copy,
        Some(first_argument.clone()),
        vec![reused.clone()],
    );
    push(
        PcodeOpcode::Copy,
        Some(second_argument.clone()),
        vec![mixed.clone()],
    );
    push(
        PcodeOpcode::Store,
        None,
        vec![constant(0), frame_address.clone(), reused.clone()],
    );
    push(
        PcodeOpcode::Store,
        None,
        vec![constant(0), frame_address.clone(), two_frame_addresses],
    );
    push(
        PcodeOpcode::Store,
        None,
        vec![constant(0), frame_field.clone(), frame_address.clone()],
    );
    let pcode = pcode_function(vec![block(ops)]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(
        builder.frame.rsp_frame_coordinate_table.is_some()
            && builder.frame.stack_frame_size == 0x100,
        "the prologue should prove a fixed frame"
    );

    let mut kept = FixedFrameWalkMemo::for_one_scan();
    let with_kept_answers = builder.escaped_fixed_frame_address_origins_with(&mut kept);
    let mut full = FixedFrameWalkMemo::off();
    let with_full_walks = builder.escaped_fixed_frame_address_origins_with(&mut full);

    assert_eq!(with_kept_answers, with_full_walks);
    assert_eq!(
        with_kept_answers,
        vec![0x20, 0x38],
        "the stored frame address and the argument built on the frame field"
    );
    // Each of the chain's values is resolved once as a frame address and once
    // as an origin, plus the handful of values around it.
    let bound = u64::from(DEPTH) * 4 + 32;
    assert!(
        kept.steps() <= bound,
        "{} steps for a chain of {DEPTH}, expected at most {bound}",
        kept.steps()
    );
    assert!(
        full.steps() > 1 << DEPTH,
        "the full walks should have doubled per level, took {}",
        full.steps()
    );
}

/// The values of [`with_frame_walks`], each with the op that reads it.
struct FrameWalkValues {
    /// `frame_address + 0x18`, read by ops 4 and 5.
    frame_field: Varnode,
    /// A copy of `frame_field`, read by op 7: a frame address.
    field_copy: Varnode,
    /// `argument + frame_field`, read by op 6: it has an origin in the frame
    /// and no address of its own.
    mixed: Varnode,
    /// A copy of `mixed`, read by op 8.
    mixed_copy: Varnode,
}

fn frame_walk_site(op_idx: usize) -> LoweringSite {
    LoweringSite {
        block_idx: 0,
        op_idx,
    }
}

/// A fixed frame with one field address in it. The field's displacement is a
/// constant behind a copy, and the field is read at two sites, so its
/// defining op is resolved once for each.
fn with_frame_walks(check: impl FnOnce(&PreviewBuilder<'_>, &FrameWalkValues)) {
    use crate::midend::builder::materialize::test_support::varnode;

    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let argument = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 8);
    let frame_address = varnode(0x100);
    let displacement = varnode(0x128);
    let values = FrameWalkValues {
        frame_field: varnode(0x108),
        field_copy: varnode(0x110),
        mixed: varnode(0x118),
        mixed_copy: varnode(0x120),
    };
    let ops = vec![
        op(
            0,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), constant(0x100)],
        ),
        op(
            1,
            PcodeOpcode::IntAdd,
            Some(frame_address.clone()),
            vec![rsp, constant(0x20)],
        ),
        op(
            2,
            PcodeOpcode::Copy,
            Some(displacement.clone()),
            vec![constant(0x18)],
        ),
        op(
            3,
            PcodeOpcode::IntAdd,
            Some(values.frame_field.clone()),
            vec![frame_address.clone(), displacement],
        ),
        op(
            4,
            PcodeOpcode::Copy,
            Some(values.field_copy.clone()),
            vec![values.frame_field.clone()],
        ),
        op(
            5,
            PcodeOpcode::IntAdd,
            Some(values.mixed.clone()),
            vec![argument, values.frame_field.clone()],
        ),
        op(
            6,
            PcodeOpcode::Copy,
            Some(values.mixed_copy.clone()),
            vec![values.mixed.clone()],
        ),
        op(
            7,
            PcodeOpcode::Store,
            None,
            vec![
                constant(0),
                frame_address.clone(),
                values.field_copy.clone(),
            ],
        ),
        op(
            8,
            PcodeOpcode::Store,
            None,
            vec![constant(0), frame_address, values.mixed_copy.clone()],
        ),
    ];
    let pcode = pcode_function(vec![block(ops)]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::WindowsX64;
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(
        builder.frame.rsp_frame_coordinate_table.is_some()
            && builder.frame.stack_frame_size == 0x100,
        "the prologue should prove a fixed frame"
    );
    check(&builder, &values);
}

/// What a walk keeps is what the next walk reads instead of walking: an
/// address, an origin and a displacement each have to come back as the full
/// walk finds them, however often they are asked for.
#[test]
fn a_kept_frame_walk_answer_is_the_answer_a_full_walk_finds() {
    use crate::midend::builder::memory::FixedFrameWalkMemo;

    with_frame_walks(|builder, values| {
        let roots = [(&values.field_copy, 7), (&values.mixed_copy, 8)];
        let full: Vec<_> = roots
            .iter()
            .map(|(value, read_by)| {
                builder.fixed_frame_walks_with_path(
                    value,
                    frame_walk_site(*read_by),
                    &[],
                    &mut FixedFrameWalkMemo::off(),
                )
            })
            .collect();
        assert!(
            full[0].0.is_some() && full[0].0 == full[0].1,
            "a copy of a frame address is one, and is its own origin: {full:?}"
        );
        assert!(
            full[1].0.is_none() && full[1].1 == full[0].0,
            "a frame address plus an argument has the address as its origin: {full:?}"
        );

        let mut memo = FixedFrameWalkMemo::for_one_scan();
        let mut steps_of_the_first_round = None;
        for round in 0..3 {
            for ((value, read_by), expected) in roots.iter().zip(&full) {
                let found = builder.fixed_frame_walks_with_path(
                    value,
                    frame_walk_site(*read_by),
                    &[],
                    &mut memo,
                );
                assert_eq!(&found, expected, "round {round}");
            }
            let steps = *steps_of_the_first_round.get_or_insert(memo.steps());
            assert_eq!(memo.steps(), steps, "round {round} walked again");
        }
    });
}

/// A walk that comes back to a value it is still resolving gives up on that
/// path, and what it then answers holds for that path alone. Such an answer
/// is not kept: asked again from a path the value is not on, the walk finds
/// what a walk that keeps nothing finds.
#[test]
fn a_frame_walk_answer_reached_by_cutting_a_path_is_not_kept() {
    use crate::midend::builder::memory::FixedFrameWalkMemo;

    with_frame_walks(|builder, values| {
        let full = |value: &Varnode, read_by: usize| {
            builder.fixed_frame_walks_with_path(
                value,
                frame_walk_site(read_by),
                &[],
                &mut FixedFrameWalkMemo::off(),
            )
        };
        let address_of_the_copy = full(&values.field_copy, 7);
        let origin_of_the_sum = full(&values.mixed_copy, 8);
        assert!(address_of_the_copy.0.is_some(), "{address_of_the_copy:?}");
        assert!(origin_of_the_sum.1.is_some(), "{origin_of_the_sum:?}");

        let mut memo = FixedFrameWalkMemo::for_one_scan();
        // The field as op 4 reads it is on the path: the address walk of the
        // copy stops there.
        let cut = builder.fixed_frame_walks_with_path(
            &values.field_copy,
            frame_walk_site(7),
            &[(values.frame_field.clone(), frame_walk_site(4))],
            &mut memo,
        );
        assert_eq!(cut.0, None, "the address walk did not meet its path");
        // The sum as op 6 reads it is on the path: the origin walk of its
        // copy stops there.
        let cut = builder.fixed_frame_walks_with_path(
            &values.mixed_copy,
            frame_walk_site(8),
            &[(values.mixed.clone(), frame_walk_site(6))],
            &mut memo,
        );
        assert_eq!(cut.1, None, "the origin walk did not meet its path");

        // The same memo, from paths those values are not on.
        assert_eq!(
            builder.fixed_frame_walks_with_path(
                &values.field_copy,
                frame_walk_site(7),
                &[],
                &mut memo
            ),
            address_of_the_copy
        );
        assert_eq!(
            builder.fixed_frame_walks_with_path(
                &values.mixed_copy,
                frame_walk_site(8),
                &[],
                &mut memo
            ),
            origin_of_the_sum
        );
    });
}

/// The values that are an operand of a phi some real op reads, directly or
/// through other phis, found from the reads outward: a value is wanted when
/// an op reads it, and the operands of the phi that defines a wanted value
/// are wanted too.
fn operands_of_phis_reached_from_reads(
    ssa: &NirScalarSsa,
) -> std::collections::BTreeSet<SsaValueId> {
    let phi_of: std::collections::BTreeMap<SsaValueId, &fission_midend_core::ir::NirPhiNode> = ssa
        .phis
        .values()
        .flatten()
        .map(|phi| (phi.output, phi))
        .collect();
    let mut wanted: Vec<SsaValueId> = ssa
        .operation_inputs
        .values()
        .flatten()
        .map(|piece| piece.value)
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut operands = std::collections::BTreeSet::new();
    while let Some(value) = wanted.pop() {
        if !seen.insert(value) {
            continue;
        }
        if let Some(phi) = phi_of.get(&value) {
            for operand in &phi.operands {
                operands.insert(operand.value);
                wanted.push(operand.value);
            }
        }
    }
    operands
}

/// Whether a definition is read by a phi is answered from one set per
/// function: the operands of the phis whose output is consumed, and not
/// those of a phi nothing reads.
#[test]
fn a_definition_is_read_by_a_phi_when_a_consumed_phi_has_it_as_an_operand() {
    let options = MlilPreviewOptions::default();
    let (mut read, mut not_read, mut only_by_a_dead_phi, mut no_output) = (0, 0, 0, 0);
    for seed in 0..300u64 {
        let pcode = crate::midend::builder::ssa_test_support::random_function(seed);
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let ssa = std::rc::Rc::clone(&builder.scalar_ssa);
        let expected = operands_of_phis_reached_from_reads(&ssa);
        let every_operand: std::collections::BTreeSet<SsaValueId> = ssa
            .phis
            .values()
            .flatten()
            .flat_map(|phi| phi.operands.iter().map(|operand| operand.value))
            .collect();
        assert_eq!(
            PreviewBuilder::operands_of_needed_phis(&ssa)
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>(),
            expected,
            "seed {seed}"
        );
        // A fork reads the set its origin found.
        let fork = builder.clone();
        assert!(std::rc::Rc::ptr_eq(
            &builder.phi_operand_values,
            &fork.phi_operand_values
        ));
        for (block_idx, block) in pcode.blocks.iter().enumerate() {
            for op_idx in 0..block.ops.len() {
                let site = fission_midend_core::ir::SsaOpSite {
                    block: block_idx as u32,
                    op: op_idx as u32,
                };
                let pieces = ssa.operation_outputs.get(&site);
                let wanted = pieces.is_some_and(|pieces| {
                    pieces.iter().any(|piece| expected.contains(&piece.value))
                });
                assert_eq!(
                    builder.output_is_read_by_phi(Some(block_idx), op_idx),
                    wanted,
                    "seed {seed}, block {block_idx} op {op_idx}"
                );
                assert_eq!(fork.output_is_read_by_phi(Some(block_idx), op_idx), wanted);
                match pieces {
                    None => no_output += 1,
                    Some(_) if wanted => read += 1,
                    Some(pieces) => {
                        not_read += 1;
                        only_by_a_dead_phi += usize::from(
                            pieces
                                .iter()
                                .any(|piece| every_operand.contains(&piece.value)),
                        );
                    }
                }
            }
        }
        assert!(!builder.output_is_read_by_phi(None, 0));
        assert!(fork.phi_operand_values.get().is_some());
    }
    assert!(
        read > 500 && not_read > 1600 && only_by_a_dead_phi > 370 && no_output > 1600,
        "the generated functions must hold every case: {read} read by a phi, {not_read} not, \
         {only_by_a_dead_phi} an operand of phis nothing reads, {no_output} ops without an \
         output"
    );
}

#[test]
fn non_dominating_phi_sibling_reuses_dominating_materialized_name() {
    // Models two consecutive conditional skips (PPC64 BE `clamp_add` shape):
    //   block_0: r4 = r4 + r3; r3 = r4 | r4; if (r4 <u 100) goto block_2
    //   block_1: r3 = 100
    //   block_2: r4 = 0; if (cond2) goto block_4
    //   block_3: r4 = r3 | r3
    //   block_4: return r4
    // `block_3` reads `r3` at a merged read whose dominating write is
    // `block_0`'s `r3 = r4 | r4`. `block_1`'s `r3 = 100` must reuse that same
    // name so the clamped constant `100` is not deleted as dead.
    let r3 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x18, 8);
    let r4 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x0, 8);
    let c1 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x100, 1);
    let c2 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x101, 1);

    let mut b0 = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(r4.clone()),
                vec![r4.clone(), r3.clone()],
            ),
            op(
                1,
                PcodeOpcode::IntLess,
                Some(c1.clone()),
                vec![r4.clone(), constant(100)],
            ),
            op(
                2,
                PcodeOpcode::IntOr,
                Some(r3.clone()),
                vec![r4.clone(), r4.clone()],
            ),
            op(3, PcodeOpcode::CBranch, None, vec![constant(0x1020), c1]),
        ],
    );
    b0.successors = vec![1, 2];

    let mut b1 = block_at(
        0x1010,
        1,
        vec![op(
            4,
            PcodeOpcode::Copy,
            Some(r3.clone()),
            vec![constant(100)],
        )],
    );
    b1.successors = vec![2];

    let mut b2 = block_at(
        0x1020,
        2,
        vec![
            op(
                5,
                PcodeOpcode::IntSLess,
                Some(c2.clone()),
                vec![r4.clone(), constant(0)],
            ),
            op(6, PcodeOpcode::Copy, Some(r4.clone()), vec![constant(0)]),
            op(7, PcodeOpcode::CBranch, None, vec![constant(0x1040), c2]),
        ],
    );
    b2.successors = vec![3, 4];

    let mut b3 = block_at(
        0x1030,
        3,
        vec![op(
            8,
            PcodeOpcode::IntOr,
            Some(r4.clone()),
            vec![r3.clone(), r3.clone()],
        )],
    );
    b3.successors = vec![4];

    let b4 = block_at(0x1040, 4, vec![op(9, PcodeOpcode::Return, None, vec![r4])]);

    let pcode = pcode_function(vec![b0, b1, b2, b3, b4]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.is_64bit = true;
    options.pointer_size = 8;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let _ = builder.lower_block_stmts(&pcode.blocks[0]).expect("b0");
    let dom_name = builder
        .materialized_vns
        .get(&MaterializedVarnodeKey::new(&r3, &pcode.blocks[0].ops[2]))
        .cloned();
    assert_eq!(
        builder.merge_binding_name_from_dominating_phi_operand(1, 0, &r3),
        dom_name,
        "non-dominating sibling write must reuse dominating phi operand's materialized name"
    );
    assert!(
        dom_name.is_some(),
        "dominating write `block_0:2` should be materialized"
    );
    let rendered = render_mlil_preview(&pcode, "clamp_like", 0x1000, &options).expect("render");
    assert!(
        rendered.contains("100"),
        "non-dominating sibling write `r3 = 100` must survive in rendered output:\n{rendered}"
    );
}

/// The use index answers whether an operation reads a value, and gives the
/// answer a walk over every operation input does. Only a phi with such a reader
/// takes the name of its dominating operand, so a wrong answer either way
/// changes the names in the output.
#[test]
fn the_index_finds_an_operation_reader_exactly_when_a_walk_over_the_inputs_does() {
    let options = MlilPreviewOptions::default();
    let (mut read_phis, mut unread_phis, mut unread_values) = (0, 0, 0);
    for seed in 0..300u64 {
        let pcode = crate::midend::builder::ssa_test_support::random_function(seed);
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let ssa = std::rc::Rc::clone(&builder.scalar_ssa);
        let phi_outputs: std::collections::BTreeSet<SsaValueId> =
            ssa.phis.values().flatten().map(|phi| phi.output).collect();
        for value in &ssa.values {
            let by_walk = ssa
                .operation_inputs
                .values()
                .any(|pieces| pieces.iter().any(|piece| piece.value == value.id));
            assert_eq!(
                builder.ssa_value_has_operation_reader(value.id),
                by_walk,
                "seed {seed}, value {}",
                value.id.0
            );
            unread_values += usize::from(!by_walk);
            if phi_outputs.contains(&value.id) {
                read_phis += usize::from(by_walk);
                unread_phis += usize::from(!by_walk);
            }
        }
    }
    assert!(
        read_phis > 100 && unread_phis > 100 && unread_values > 100,
        "the generated functions must hold every case: {read_phis} phi outputs read by an \
         operation, {unread_phis} not, {unread_values} values nothing reads"
    );
}

/// A fork made before anything asked for the use index shares the one built
/// later, so lowering on forks does not build it again.
#[test]
fn forks_of_a_builder_share_one_use_index() {
    let options = MlilPreviewOptions::default();
    let pcode = crate::midend::builder::ssa_test_support::random_function(1);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    assert!(builder.register_param_use_index.get().is_none());
    let fork = builder.clone();
    let built = std::rc::Rc::clone(fork.ssa_use_index());
    assert!(std::rc::Rc::ptr_eq(&built, builder.ssa_use_index()));
}

/// `rax = <number>; syscall; use eax`: the read after the kernel entry sees the
/// kernel's result, not the syscall number. Both live in one register and no
/// p-code of the `CALLOTHER` writes it.
#[test]
fn supervisor_call_result_replaces_the_syscall_number_it_overwrites() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 4);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let pcode = pcode_function(vec![block(vec![
        op(0, PcodeOpcode::Copy, Some(rax), vec![constant(218)]),
        op(
            1,
            PcodeOpcode::CallOther,
            None,
            vec![Varnode::constant(5, 4)],
        ),
        op(
            2,
            PcodeOpcode::Store,
            None,
            vec![Varnode::constant(3, 4), rdi, eax],
        ),
        op(3, PcodeOpcode::Return, None, vec![constant(0)]),
    ])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = crate::midend::support::CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options.userops.insert(5, "syscall".to_string());

    let rendered = render_mlil_preview(&pcode, "syscall_result", 0x1000, &options)
        .expect("render syscall result");

    assert!(
        rendered.contains("= syscall("),
        "the observed return register must take the syscall's result:\n{rendered}"
    );
    assert!(
        !rendered.contains("= 218;"),
        "the syscall number must not be read after the syscall:\n{rendered}"
    );
}

#[test]
fn supervisor_call_recovers_sysv_x64_syscall_args() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let rsi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 8);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let pcode = pcode_function(vec![block(vec![
        op(0, PcodeOpcode::Copy, Some(rax), vec![constant(1)]),
        op(1, PcodeOpcode::Copy, Some(rdi), vec![constant(1)]),
        op(2, PcodeOpcode::Copy, Some(rsi), vec![constant(0x4000de)]),
        op(3, PcodeOpcode::Copy, Some(rdx), vec![constant(14)]),
        op(
            4,
            PcodeOpcode::CallOther,
            None,
            vec![Varnode::constant(5, 4)],
        ),
        op(5, PcodeOpcode::Return, None, vec![constant(0)]),
    ])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = crate::midend::support::CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options.userops.insert(5, "syscall".to_string());

    let rendered = render_mlil_preview(&pcode, "syscall_write", 0x1000, &options)
        .expect("render syscall write");

    assert!(
        rendered.contains("syscall(1, 1, 4194526, 14)"),
        "expected write syscall with recovered sysno/fd/buf/len args:\n{rendered}"
    );
}

/// The kernel preserves the float return register, so a value kept in `xmm0`
/// across a syscall is not that syscall's result.
#[test]
fn supervisor_call_leaves_the_float_return_register_alone() {
    let xmm0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x1200, 8);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let pcode = pcode_function(vec![block(vec![
        op(
            0,
            PcodeOpcode::CallOther,
            None,
            vec![Varnode::constant(5, 4)],
        ),
        op(
            1,
            PcodeOpcode::Store,
            None,
            vec![Varnode::constant(3, 4), rdi, xmm0],
        ),
        op(2, PcodeOpcode::Return, None, vec![constant(0)]),
    ])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = crate::midend::support::CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options.userops.insert(5, "syscall".to_string());

    let rendered = render_mlil_preview(&pcode, "syscall_keeps_xmm0", 0x1000, &options)
        .expect("render syscall beside a float register");

    assert!(
        rendered.contains("syscall(") && !rendered.contains("= syscall("),
        "a syscall result must not be bound to the float return register:\n{rendered}"
    );
}

/// A syscall on one arm of a branch and a constant on the other reach one
/// return, so both writes have to carry the name the return reads.
#[test]
fn supervisor_call_result_merging_with_another_write_keeps_one_name() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let cond = register(UNIQUE_SPACE_ID, 0x9000, 1);
    let mut entry = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntEqual,
                Some(cond.clone()),
                vec![rdi, constant(0)],
            ),
            op(1, PcodeOpcode::CBranch, None, vec![constant(0x1020), cond]),
        ],
    );
    entry.successors = vec![1, 2];
    let mut plain = block_at(
        0x1010,
        1,
        vec![
            op(2, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(5)]),
            op(3, PcodeOpcode::Branch, None, vec![constant(0x1030)]),
        ],
    );
    plain.successors = vec![3];
    let mut kernel = block_at(
        0x1020,
        2,
        vec![
            op(4, PcodeOpcode::Copy, Some(rax), vec![constant(39)]),
            op(
                5,
                PcodeOpcode::CallOther,
                None,
                vec![Varnode::constant(5, 4)],
            ),
        ],
    );
    kernel.successors = vec![3];
    let exit = block_at(
        0x1030,
        3,
        vec![op(6, PcodeOpcode::Return, None, vec![constant(0)])],
    );
    let pcode = pcode_function(vec![entry, plain, kernel, exit]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = crate::midend::support::CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options.userops.insert(5, "syscall".to_string());

    let rendered = render_mlil_preview(&pcode, "syscall_or_constant", 0x1000, &options)
        .expect("render a merge of a syscall result");

    let returned_directly = rendered.contains("return syscall(") && rendered.contains("return 5;");
    let one_name = rendered
        .lines()
        .find_map(|line| line.trim().split_once(" = syscall("))
        .is_some_and(|(name, _)| {
            rendered.contains(&format!("{name} = 5;"))
                && rendered.contains(&format!("return {name};"))
        });
    assert!(
        returned_directly || one_name,
        "both paths must return what they wrote:\n{rendered}"
    );
}

fn render_sysv(name: &str, blocks: Vec<PcodeBasicBlock>) -> String {
    let pcode = pcode_function(blocks);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = crate::midend::support::CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    render_mlil_preview(&pcode, name, 0x1000, &options).expect("render")
}

/// `xor eax, eax` after a call is the value that path returns, not an update
/// of what `eax` held before the call.
#[test]
fn self_zeroing_xor_after_call_writes_live_out_return_not_pre_call_temp() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 4);
    let edi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 4);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let cond = register(RUST_SLEIGH_UNIQUE_SPACE_ID, 0x9000, 1);

    // Block 0: if (edi == 8) -> b1 else fallthrough to b0_else (`rax = 2; -> b2`)
    let b0 = block_at(
        0x1000,
        0,
        vec![
            op(
                0,
                PcodeOpcode::IntEqual,
                Some(cond.clone()),
                vec![edi, Varnode::constant(8, 4)],
            ),
            op(1, PcodeOpcode::CBranch, None, vec![constant(0x1020), cond]),
        ],
    );
    let b1 = block_at(
        0x1010,
        1,
        vec![
            op(2, PcodeOpcode::Copy, Some(rax.clone()), vec![constant(2)]),
            op(3, PcodeOpcode::Branch, None, vec![constant(0x1050)]),
        ],
    );
    // Block 2 (0x1020): EAX scratch write before call, ABI call, then `xor eax, eax; zext rax <- eax`.
    let b2 = block_at(
        0x1020,
        2,
        vec![
            op(
                4,
                PcodeOpcode::Copy,
                Some(eax.clone()),
                vec![Varnode::constant(42, 4)],
            ),
            op(
                5,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(3, 4), rdi, eax.clone()],
            ),
            op(6, PcodeOpcode::Call, None, vec![constant(0x3000)]),
            op(
                7,
                PcodeOpcode::IntXor,
                Some(eax.clone()),
                vec![eax.clone(), eax.clone()],
            ),
            op(8, PcodeOpcode::IntZExt, Some(rax), vec![eax]),
            op(9, PcodeOpcode::Branch, None, vec![constant(0x1050)]),
        ],
    );
    // Epilogue join (0x1050): stack adjust + Return (implicit ABI primary return).
    let b3 = block_at(
        0x1050,
        3,
        vec![
            op(
                10,
                PcodeOpcode::IntAdd,
                Some(rsp.clone()),
                vec![rsp, constant(8)],
            ),
            op(11, PcodeOpcode::Return, None, vec![constant(0)]),
        ],
    );

    let rendered = render_sysv("post_call_xor_return", vec![b0, b1, b2, b3]);
    assert!(
        rendered.contains("return 0;") || rendered.contains("rax = 0;"),
        "post-call `xor eax, eax` live-out return must update `rax` / return `0`:\n{rendered}"
    );
}

/// `masked_store` writes memory and leaves every register alone, so a value set
/// before it is still the function's result and still readable after it.
#[test]
fn a_memory_writing_userop_keeps_register_values() {
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 4);
    let ecx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x08, 4);
    let rsi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 8);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let xmm0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x1200, 16);
    let pcode = pcode_function(vec![block(vec![
        op(0, PcodeOpcode::Copy, Some(eax), vec![constant(7)]),
        op(1, PcodeOpcode::Copy, Some(ecx.clone()), vec![constant(5)]),
        op(
            2,
            PcodeOpcode::CallOther,
            None,
            vec![
                Varnode::constant(5, 4),
                rdi,
                xmm0,
                rsi.clone(),
                Varnode::constant(4, 1),
            ],
        ),
        op(
            3,
            PcodeOpcode::Store,
            None,
            vec![Varnode::constant(3, 4), rsi, ecx],
        ),
        op(4, PcodeOpcode::Return, None, vec![constant(0)]),
    ])]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = crate::midend::support::CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options.userops.insert(5, "masked_store".to_string());

    let rendered = render_mlil_preview(&pcode, "masked_store_result", 0x1000, &options)
        .expect("render masked store");

    assert!(rendered.contains("masked_store("), "{rendered}");
    assert!(
        rendered.contains("return 7;"),
        "the value set before the store is returned:\n{rendered}"
    );
    assert!(
        rendered.contains("= 5;"),
        "a register set before the store keeps its value after it:\n{rendered}"
    );
}

/// x86-64 `int r = p[0]; _mm_mask_store_ss((float *)p, k, v); return r;`:
/// the load into `eax` and the guarded `vmovss` store move bits. C converts
/// between a float and an integer object, so neither side may.
/// A masked store in the shared return block writes memory only: the value each
/// predecessor left in `rax` is still what the function returns.
#[test]
fn a_memory_writing_userop_in_a_return_join_keeps_the_arms_values() {
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let rdx = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let rsi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 8);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let xmm0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x1200, 16);
    let rsp = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x20, 8);
    let zero = register(UNIQUE_SPACE_ID, 0x100, 1);
    let return_address = register(UNIQUE_SPACE_ID, 0x200, 8);
    let arm = |index, start_address, seq, value, ops_target: u64| PcodeBasicBlock {
        index,
        start_address,
        successors: vec![3],
        ops: vec![
            op(
                seq,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![constant(value)],
            ),
            op(
                seq + 1,
                PcodeOpcode::Branch,
                None,
                vec![constant(ops_target as i64)],
            ),
        ],
    };
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2, 1],
            ops: vec![
                op(
                    0,
                    PcodeOpcode::IntEqual,
                    Some(zero.clone()),
                    vec![rdx, Varnode::constant(0, 8)],
                ),
                op(1, PcodeOpcode::CBranch, None, vec![constant(0x1020), zero]),
            ],
        },
        arm(1, 0x1010, 2, 7, 0x1030),
        arm(2, 0x1020, 4, 9, 0x1030),
        PcodeBasicBlock {
            index: 3,
            start_address: 0x1030,
            successors: Vec::new(),
            ops: vec![
                op(
                    6,
                    PcodeOpcode::CallOther,
                    None,
                    vec![
                        Varnode::constant(5, 4),
                        rdi,
                        xmm0,
                        rsi,
                        Varnode::constant(4, 1),
                    ],
                ),
                // `ret`: pop the return address off the stack and jump to it.
                op(
                    7,
                    PcodeOpcode::Load,
                    Some(return_address.clone()),
                    vec![Varnode::constant(3, 4), rsp.clone()],
                ),
                op(
                    8,
                    PcodeOpcode::IntAdd,
                    Some(rsp.clone()),
                    vec![rsp, Varnode::constant(8, 8)],
                ),
                op(9, PcodeOpcode::Return, None, vec![return_address]),
            ],
        },
    ]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = crate::midend::support::CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options.userops.insert(5, "masked_store".to_string());

    let rendered = render_mlil_preview(&pcode, "masked_store_join", 0x1000, &options)
        .expect("render masked store in a return join");

    assert!(rendered.contains("masked_store("), "{rendered}");
    assert!(
        !rendered.contains("void masked_store_join") && !rendered.contains("return;"),
        "the function returns the value the arms set:\n{rendered}"
    );
    for value in ["7", "9"] {
        assert!(rendered.contains(value), "no {value} in\n{rendered}");
    }
}

#[test]
fn a_float_stored_over_memory_reloaded_as_an_integer_copies_bits() {
    let eax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 4);
    let rax = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x00, 8);
    let sil = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x30, 1);
    let rdi = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x38, 8);
    let xmm0 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x1200, 4);
    let loaded = register(UNIQUE_SPACE_ID, 0x100, 4);
    let low_mask_bit = register(UNIQUE_SPACE_ID, 0x200, 1);
    let skip = register(UNIQUE_SPACE_ID, 0x300, 1);
    let pcode = pcode_function(vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2, 1],
            ops: vec![
                op(
                    0,
                    PcodeOpcode::Load,
                    Some(loaded.clone()),
                    vec![Varnode::constant(3, 4), rdi.clone()],
                ),
                op(1, PcodeOpcode::Copy, Some(eax.clone()), vec![loaded]),
                op(2, PcodeOpcode::IntZExt, Some(rax.clone()), vec![eax]),
                op(
                    3,
                    PcodeOpcode::IntAnd,
                    Some(low_mask_bit.clone()),
                    vec![sil, Varnode::constant(1, 1)],
                ),
                op(
                    4,
                    PcodeOpcode::BoolNegate,
                    Some(skip.clone()),
                    vec![low_mask_bit],
                ),
                op(5, PcodeOpcode::CBranch, None, vec![constant(0x1007), skip]),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1006,
            successors: vec![2],
            ops: vec![op(
                6,
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(3, 4), rdi, xmm0],
            )],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1007,
            successors: Vec::new(),
            ops: vec![op(7, PcodeOpcode::Return, None, vec![constant(0), rax])],
        },
    ]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = crate::midend::support::CallingConvention::SystemVAmd64;
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);

    let rendered = render_mlil_preview(&pcode, "masked_store_reload", 0x1000, &options)
        .expect("render guarded float store");

    for expected in [
        "(uint * ptr, uchar param_2, float param_3)",
        "uVar0 = *ptr;",
        "*(float *)(ptr) = param_3;",
    ] {
        assert!(
            rendered.contains(expected),
            "no `{expected}` in\n{rendered}"
        );
    }
}

#[test]
fn a_temporary_over_a_register_written_between_its_two_readers_keeps_the_old_value() {
    use crate::midend::orchestrate::builder_names::render_mlil_preview;

    // x86-64 `long f(long a, long b) { return a % b; }`: `cqo; idiv rsi`.
    // SLEIGH forms the 128-bit dividend in a temporary, writes the quotient to
    // rax, and only then takes the remainder of that same temporary.
    let reg = |offset| register(RUST_SLEIGH_REGISTER_SPACE_ID, offset, 8);
    let (rax, rdx, rsi, rdi) = (reg(0x00), reg(0x10), reg(0x30), reg(0x38));
    let temp = |offset, size| Varnode {
        size,
        ..crate::midend::builder::materialize::test_support::varnode(offset)
    };
    let extended = temp(0x100, 16);
    let divisor = temp(0x200, 16);
    let high = temp(0x300, 16);
    let shifted = temp(0x400, 16);
    let low = temp(0x500, 16);
    let dividend = temp(0x600, 16);
    let quotient = temp(0x700, 16);
    let remainder = temp(0x800, 16);
    let body = block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(rax.clone()), vec![rdi]),
            op(
                1,
                PcodeOpcode::IntSExt,
                Some(extended.clone()),
                vec![rax.clone()],
            ),
            op(
                2,
                PcodeOpcode::SubPiece,
                Some(rdx.clone()),
                vec![extended, constant(8)],
            ),
            op(3, PcodeOpcode::IntSExt, Some(divisor.clone()), vec![rsi]),
            op(
                4,
                PcodeOpcode::IntZExt,
                Some(high.clone()),
                vec![rdx.clone()],
            ),
            op(
                5,
                PcodeOpcode::IntLeft,
                Some(shifted.clone()),
                vec![high, constant(64)],
            ),
            op(
                6,
                PcodeOpcode::IntZExt,
                Some(low.clone()),
                vec![rax.clone()],
            ),
            op(
                7,
                PcodeOpcode::IntOr,
                Some(dividend.clone()),
                vec![shifted, low],
            ),
            op(
                8,
                PcodeOpcode::IntSDiv,
                Some(quotient.clone()),
                vec![dividend.clone(), divisor.clone()],
            ),
            op(
                9,
                PcodeOpcode::SubPiece,
                Some(rax.clone()),
                vec![quotient, constant(0)],
            ),
            op(
                10,
                PcodeOpcode::IntSRem,
                Some(remainder.clone()),
                vec![dividend, divisor],
            ),
            op(
                11,
                PcodeOpcode::SubPiece,
                Some(rdx.clone()),
                vec![remainder, constant(0)],
            ),
            op(12, PcodeOpcode::Copy, Some(rax.clone()), vec![rdx]),
            op(13, PcodeOpcode::Return, None, vec![constant(0), rax]),
        ],
    );
    let pcode = pcode_function(vec![body]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);

    let code = render_mlil_preview(&pcode, "signed_mod", 0x1000, &options).expect("render");

    assert_eq!(
        code.matches('/').count(),
        0,
        "the remainder is taken of the dividend, not of the quotient:\n{code}"
    );
    assert!(code.contains('%'), "{code}");
}

#[test]
fn a_dividend_register_is_not_traced_back_to_a_temporary_the_divisor_reuses() {
    use crate::midend::orchestrate::builder_names::render_mlil_preview;

    // gcc -O0 `return a / b;`: `mov rax,[a]; cqo; idiv qword [b]`. Both memory
    // operands are loaded through a temporary at the same offset.
    let reg = |offset| register(RUST_SLEIGH_REGISTER_SPACE_ID, offset, 8);
    let (rax, rdx, rsi, rdi) = (reg(0x00), reg(0x10), reg(0x30), reg(0x38));
    let temp = |offset, size| Varnode {
        size,
        ..crate::midend::builder::materialize::test_support::varnode(offset)
    };
    let operand = temp(0x100, 8);
    let extended = temp(0x200, 16);
    let divisor = temp(0x300, 16);
    let high = temp(0x400, 16);
    let shifted = temp(0x500, 16);
    let low = temp(0x600, 16);
    let dividend = temp(0x700, 16);
    let quotient = temp(0x800, 16);
    let body = block_at(
        0x1000,
        0,
        vec![
            op(0, PcodeOpcode::Copy, Some(operand.clone()), vec![rdi]),
            op(
                1,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![operand.clone()],
            ),
            op(
                2,
                PcodeOpcode::IntSExt,
                Some(extended.clone()),
                vec![rax.clone()],
            ),
            op(
                3,
                PcodeOpcode::SubPiece,
                Some(rdx.clone()),
                vec![extended, constant(8)],
            ),
            op(4, PcodeOpcode::Copy, Some(operand.clone()), vec![rsi]),
            op(
                5,
                PcodeOpcode::IntSExt,
                Some(divisor.clone()),
                vec![operand],
            ),
            op(6, PcodeOpcode::IntZExt, Some(high.clone()), vec![rdx]),
            op(
                7,
                PcodeOpcode::IntLeft,
                Some(shifted.clone()),
                vec![high, constant(64)],
            ),
            op(
                8,
                PcodeOpcode::IntZExt,
                Some(low.clone()),
                vec![rax.clone()],
            ),
            op(
                9,
                PcodeOpcode::IntOr,
                Some(dividend.clone()),
                vec![shifted, low],
            ),
            op(
                10,
                PcodeOpcode::IntSDiv,
                Some(quotient.clone()),
                vec![dividend, divisor],
            ),
            op(
                11,
                PcodeOpcode::SubPiece,
                Some(rax.clone()),
                vec![quotient, constant(0)],
            ),
            op(12, PcodeOpcode::Return, None, vec![constant(0), rax]),
        ],
    );
    let pcode = pcode_function(vec![body]);
    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::SystemVAmd64;
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);

    let code = render_mlil_preview(&pcode, "signed_div", 0x1000, &options).expect("render");

    let quotient_line = code
        .lines()
        .find(|line| line.contains('/'))
        .unwrap_or_else(|| panic!("a division is printed:\n{code}"));
    let (dividend_text, divisor_text) = quotient_line.split_once('/').expect("a division");
    assert!(
        dividend_text.contains("param_1") && !dividend_text.contains("param_2"),
        "the dividend is the first argument:\n{code}"
    );
    assert!(divisor_text.contains("param_2"), "{code}");
}

#[test]
fn caller_allocated_save_area_stores_with_epilogue_restore_are_skipped() {
    let r2 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x10, 8);
    let r11 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x58, 8);
    let r14 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x70, 8);
    let r15 = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x78, 8);
    let tmp_base = register(UNIQUE_SPACE_ID, 0x4a00, 8);
    let tmp_reg = register(RUST_SLEIGH_REGISTER_SPACE_ID, 0x208, 8);
    let tmp_mul = register(UNIQUE_SPACE_ID, 0x428200, 8);
    let tmp_addr_11 = register(UNIQUE_SPACE_ID, 0x428300, 8);
    let tmp_addr_14 = register(UNIQUE_SPACE_ID, 0x429500, 8);
    let tmp_addr_2 = register(UNIQUE_SPACE_ID, 0x429600, 8);

    let op = |seq_num: u32, address: u64, opcode: PcodeOpcode, output, inputs| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };

    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                // tmp_reg = r15 + 0x58
                op(
                    0,
                    0x1000,
                    PcodeOpcode::IntAdd,
                    Some(tmp_base.clone()),
                    vec![r15.clone(), Varnode::constant(0x58, 8)],
                ),
                op(
                    1,
                    0x1000,
                    PcodeOpcode::Copy,
                    Some(tmp_reg.clone()),
                    vec![tmp_base],
                ),
                // Store r11 (unaffected) to tmp_reg + 0
                op(
                    2,
                    0x1000,
                    PcodeOpcode::IntMult,
                    Some(tmp_mul.clone()),
                    vec![Varnode::constant(0, 8), Varnode::constant(8, 8)],
                ),
                op(
                    3,
                    0x1000,
                    PcodeOpcode::IntAdd,
                    Some(tmp_addr_11.clone()),
                    vec![tmp_reg.clone(), tmp_mul],
                ),
                op(
                    4,
                    0x1000,
                    PcodeOpcode::Store,
                    None,
                    vec![Varnode::constant(3, 8), tmp_addr_11.clone(), r11.clone()],
                ),
                // Store r14 (returned link reg) to tmp_reg + 24
                op(
                    5,
                    0x1000,
                    PcodeOpcode::IntAdd,
                    Some(tmp_addr_14.clone()),
                    vec![tmp_reg.clone(), Varnode::constant(24, 8)],
                ),
                op(
                    6,
                    0x1000,
                    PcodeOpcode::Store,
                    None,
                    vec![Varnode::constant(3, 8), tmp_addr_14.clone(), r14.clone()],
                ),
                // Negative control: store r2 (arg/return reg, not preserved) to tmp_reg + 32
                op(
                    7,
                    0x1000,
                    PcodeOpcode::IntAdd,
                    Some(tmp_addr_2.clone()),
                    vec![tmp_reg, Varnode::constant(32, 8)],
                ),
                op(
                    8,
                    0x1000,
                    PcodeOpcode::Store,
                    None,
                    vec![Varnode::constant(3, 8), tmp_addr_2.clone(), r2],
                ),
                // Epilogue restores r11 and r14 before returning via r14.
                op(
                    9,
                    0x1010,
                    PcodeOpcode::Load,
                    Some(r11),
                    vec![Varnode::constant(3, 8), tmp_addr_11],
                ),
                op(
                    10,
                    0x1010,
                    PcodeOpcode::Load,
                    Some(r14.clone()),
                    vec![Varnode::constant(3, 8), tmp_addr_14],
                ),
                op(11, 0x1016, PcodeOpcode::Return, None, vec![r14]),
            ],
        }],
    };

    let mut options = crate::midend::builder::materialize::test_support::test_options();
    options.calling_convention = CallingConvention::Generic;
    options.format = "ELF64".to_string();
    options.language_id = Some("s390x:BE:64:default".to_string());
    options.compiler_spec_id = Some("default".to_string());
    options.is_64bit = true;
    options.pointer_size = 8;
    options.cspec_stack_pointer_offset = Some(0x78);
    options.cspec_return_offset = Some(0x10);
    options.cspec_unaffected_offsets = vec![0x58, 0x78];
    fission_cspec::test_maps::apply_preview_cspec(&mut options);

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    for op_idx in [4usize, 6usize] {
        let store_op = &pcode.blocks[0].ops[op_idx];
        assert!(
            builder.with_lowering_site(
                LoweringSite {
                    block_idx: 0,
                    op_idx
                },
                |b| b.is_callee_saved_push_store(store_op)
            ),
            "op {op_idx} must be recognized as a caller-allocated prologue save"
        );
    }
    let non_preserved_store = &pcode.blocks[0].ops[8];
    assert!(
        !builder.with_lowering_site(
            LoweringSite {
                block_idx: 0,
                op_idx: 8
            },
            |b| b.is_callee_saved_push_store(non_preserved_store)
        ),
        "non-preserved argument store must not be dropped as a prologue save"
    );
}
