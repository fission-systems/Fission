use super::*;

#[test]
fn add_op_stack_address_sign_extends_width_four_displacement() {
    let pcode = PcodeFunction { blocks: vec![] };
    let mut options = MlilPreviewOptions {
        is_64bit: false,
        pointer_size: 4,
        calling_convention: CallingConvention::X86_32,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let esp = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x10,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let (base, offset) = builder.resolve_stack_address(&esp).expect("stack register");
    let mut add = PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::IntAdd,
        address: 0x1000,
        output: None,
        inputs: vec![esp, Varnode::constant(0xffff_fbd4, 4)],
        asm_mnemonic: None,
    };
    assert_eq!(
        resolve_add_op_stack_address(&builder, &add),
        Some((base, offset - 0x42c))
    );
    add.inputs.swap(0, 1);
    assert_eq!(
        resolve_add_op_stack_address(&builder, &add),
        Some((base, offset - 0x42c))
    );
}

#[test]
fn x64_rsp_adjustment_sign_extends_width_four_displacement() {
    let pcode = PcodeFunction { blocks: vec![] };
    let mut options = MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        format: "ELF64".to_string(),
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    };
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let rsp = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let displacement = Varnode::constant(0xffff_fbd4, 4);
    let add = PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::IntAdd,
        address: 0x1000,
        output: Some(rsp.clone()),
        inputs: vec![rsp.clone(), displacement.clone()],
        asm_mnemonic: None,
    };
    let sub = PcodeOp {
        opcode: PcodeOpcode::IntSub,
        ..add.clone()
    };

    assert_eq!(builder.x86_64_rsp_constant_adjustment(&add), Some(-0x42c));
    assert_eq!(builder.x86_64_rsp_constant_adjustment(&sub), Some(0x42c));
}

fn u64_ty() -> NirType {
    NirType::Int {
        bits: 64,
        signed: false,
    }
}

#[test]
fn alike_writes_that_read_a_register_are_still_a_merge() {
    let update = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Var("p".into())),
        rhs: Box::new(PreHirExpr::Const(16, u64_ty())),
        ty: u64_ty(),
    };
    assert!(
        writes_merge_at_call(2, std::slice::from_ref(&update)),
        "two `p + 16` writes read different `p`s"
    );
    assert!(!writes_merge_at_call(1, std::slice::from_ref(&update)));
    let constant = PreHirExpr::AddressOfGlobal("\"msg\"".into());
    assert!(!writes_merge_at_call(2, std::slice::from_ref(&constant)));
    assert!(writes_merge_at_call(
        2,
        &[constant, PreHirExpr::Const(7, u64_ty())]
    ));
}
