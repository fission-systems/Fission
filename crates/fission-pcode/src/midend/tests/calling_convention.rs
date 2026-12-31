/// Tests for ABI-aware register parameter naming.
///
/// `RegisterNamer::register_name_with_param_owned` maps Ghidra REGISTER-space offsets to either
/// `("param_N", Some(N-1))` for parameter registers or `(hw_name, None)` for others.
/// The distinction depends on the active `CallingConvention`.
use super::*;
use crate::midend::AbiState;
use crate::midend::cspec::register_namer_for_abi;

fn reg_param_be(offset: u64, size: u32) -> Option<(String, Option<usize>)> {
    let mut options = preview_options_for(CallingConvention::AArch64);
    options.is_big_endian = true;
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
    crate::midend::cspec::RegisterNamer::from_options(&options)
        .register_name_with_param_owned(offset, size)
}

fn reg_param(offset: u64, size: u32, abi: CallingConvention) -> Option<(String, Option<usize>)> {
    let mut namer = register_namer_for_abi(abi);
    namer.int_param_offsets = int_params_for(abi);
    namer.register_name_with_param_owned(offset, size)
}

fn is_primary_return_for_abi(vn: &Varnode, abi: CallingConvention) -> bool {
    register_namer_for_abi(abi).is_primary_return_register(vn)
}

fn is_primary_return_x64(vn: &Varnode) -> bool {
    register_namer_for_abi(CallingConvention::WindowsX64).is_primary_return_register(vn)
}

// ── Windows x64 ────────────────────────────────────────────────────────────────

#[test]
fn win64_rcx_is_param_1() {
    let (name, idx) = reg_param(0x08, 8, CallingConvention::WindowsX64).unwrap();
    assert_eq!(name, "param_1");
    assert_eq!(idx, Some(0));
}

#[test]
fn win64_rdx_is_param_2() {
    let (name, idx) = reg_param(0x10, 8, CallingConvention::WindowsX64).unwrap();
    assert_eq!(name, "param_2");
    assert_eq!(idx, Some(1));
}

#[test]
fn win64_r8_is_param_3() {
    let (name, idx) = reg_param(0x80, 8, CallingConvention::WindowsX64).unwrap();
    assert_eq!(name, "param_3");
    assert_eq!(idx, Some(2));
}

#[test]
fn win64_r9_is_param_4() {
    let (name, idx) = reg_param(0x88, 8, CallingConvention::WindowsX64).unwrap();
    assert_eq!(name, "param_4");
    assert_eq!(idx, Some(3));
}

#[test]
fn cspec_stack_probe_target_does_not_turn_preserved_registers_into_c_formals() {
    let base = 0x401000;
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: base,
                    output: Some(reg(0, 8)),
                    inputs: vec![reg(0x08, 8), cst(1, 8)],
                    asm_mnemonic: Some("add rax, rcx".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: base + 1,
                    output: None,
                    inputs: vec![reg(0, 8)],
                    asm_mnemonic: Some("ret".to_string()),
                },
            ],
        }],
    };

    let mut probe_options = preview_options_for(CallingConvention::WindowsX64);
    probe_options.cspec_alloca_probe_targets = vec!["probe_helper".to_string()];
    let probe = render_mlil_preview(&func, "probe_helper", base, &probe_options)
        .expect("render cspec stack-probe target");
    assert!(probe.contains("probe_helper(void)"), "{probe}");
    assert!(!probe.contains("param_1"), "{probe}");

    let ordinary_options = preview_options_for(CallingConvention::WindowsX64);
    let ordinary = render_mlil_preview(&func, "ordinary_helper", base, &ordinary_options)
        .expect("render ordinary Win64 function");
    assert!(ordinary.contains("ordinary_helper("), "{ordinary}");
    assert!(ordinary.contains("param_1"), "{ordinary}");
}

#[test]
fn x64_live_argument_slots_cross_only_proven_nonwriting_calls() {
    fn render_with_leaf_effect(leaf_writes: Option<Vec<usize>>) -> String {
        let base = 0x401000;
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: base,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: base,
                        output: Some(reg(0x08, 8)),
                        inputs: vec![cst(0x5000, 8)],
                        asm_mnemonic: Some("lea rcx, values".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Copy,
                        address: base + 1,
                        output: Some(reg(0x80, 4)),
                        inputs: vec![cst(7, 4)],
                        asm_mnemonic: Some("mov r8d, 7".to_string()),
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Call,
                        address: base + 2,
                        output: None,
                        inputs: vec![cst(0x401100, 8)],
                        asm_mnemonic: Some("call leaf".to_string()),
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Copy,
                        address: base + 3,
                        output: Some(reg(0x10, 4)),
                        inputs: vec![cst(5, 4)],
                        asm_mnemonic: Some("mov edx, 5".to_string()),
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Call,
                        address: base + 4,
                        output: None,
                        inputs: vec![cst(0x401200, 8)],
                        asm_mnemonic: Some("call target_fn".to_string()),
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::Return,
                        address: base + 5,
                        output: None,
                        inputs: vec![cst(0, 8)],
                        asm_mnemonic: Some("ret".to_string()),
                    },
                ],
            }],
        };
        let mut context = PreviewTypeContext::default();
        for (address, symbol) in [(0x401100, "leaf"), (0x401200, "target_fn")] {
            context.call_target_refs.insert(
                address,
                CallTargetRef {
                    address: Some(address),
                    symbol: symbol.to_string(),
                    provenance: CallTargetProvenance::Direct,
                    edge_kind: CallEdgeKind::Direct,
                    confidence: 100,
                },
            );
        }
        context.call_prototype_summaries.insert(
            "target_fn".to_string(),
            NirCallPrototypeSummary {
                min_arity: 3,
                max_arity: 3,
                locked_exact_arity: Some(3),
                ..Default::default()
            },
        );
        if let Some(modified_argument_register_slots) = leaf_writes {
            context.call_effect_summaries.insert(
                "leaf".to_string(),
                NirCallEffectSummary {
                    modified_argument_register_slots: Some(modified_argument_register_slots),
                    source: Some(CallEffectSummarySource::PreviewCalleeAnalysis),
                    ..Default::default()
                },
            );
        }

        crate::midend::render_mechanical_preview_with_context(
            &func,
            "caller",
            base,
            &preview_options_for(CallingConvention::WindowsX64),
            Some(&context),
        )
        .expect("preview render")
    }

    let untouched_slots = render_with_leaf_effect(Some(vec![1]));
    assert!(
        untouched_slots.contains("target_fn(xVar0, 5, 7)"),
        "complete leaf proof should preserve untouched slots 0 and 2: {untouched_slots}"
    );

    let overwritten_slot = render_with_leaf_effect(Some(vec![0]));
    assert!(
        !overwritten_slot.contains("target_fn(xVar0"),
        "a callee write to slot 0 must not pass the caller's stale value: {overwritten_slot}"
    );
    assert!(
        overwritten_slot.contains("target_fn(__fission_unrecovered_arg(), 5, 7)"),
        "the overwritten slot is visibly unrecovered; the proven-untouched slots stay: {overwritten_slot}"
    );

    let unknown_effect = render_with_leaf_effect(None);
    assert!(
        !unknown_effect.contains("target_fn(xVar0") && !unknown_effect.contains("5, 7)"),
        "an unknown effect must not preserve caller-saved slots staged before the call: {unknown_effect}"
    );
    assert!(
        unknown_effect.contains("target_fn(__fission_unrecovered_arg(), 5)"),
        "only the slot staged after the call survives an unknown effect: {unknown_effect}"
    );
}

/// A locked declaration's arity counts every parameter, but under System V
/// x86-64 a `double` travels in `xmm0` and consumes no integer register.
/// `Circle::perimeter(double k) const` is `this` in `rdi` and `k` in `xmm0`;
/// filling integer slot 1 from the declaration printed the caller's own
/// untouched `rsi` as a second argument. Here `rdx` is staged with the
/// double's bits on the way to `xmm0` (`-O0` does that), which must not
/// become an argument either.
#[test]
fn sysv_exact_arity_does_not_spend_an_integer_slot_on_a_double() {
    fn render(param_types: [&str; 2]) -> String {
        let base = 0x401000;
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: base,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: base,
                        output: Some(reg(0x10, 8)),
                        inputs: vec![cst(0x4004_0000_0000_0000, 8)],
                        asm_mnemonic: Some("mov rdx, 2.5".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Call,
                        address: base + 1,
                        output: None,
                        inputs: vec![cst(0x401200, 8)],
                        asm_mnemonic: Some("call target_fn".to_string()),
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Return,
                        address: base + 2,
                        output: None,
                        inputs: vec![cst(0, 8)],
                        asm_mnemonic: Some("ret".to_string()),
                    },
                ],
            }],
        };
        let mut context = PreviewTypeContext::default();
        context.call_target_refs.insert(
            0x401200,
            CallTargetRef {
                address: Some(0x401200),
                symbol: "target_fn".to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        );
        context.call_prototype_summaries.insert(
            "target_fn".to_string(),
            NirCallPrototypeSummary {
                min_arity: 2,
                max_arity: 2,
                locked_exact_arity: Some(2),
                param_surface_type_names: param_types
                    .iter()
                    .map(|name| Some(name.to_string()))
                    .collect(),
                ..Default::default()
            },
        );
        crate::midend::render_mechanical_preview_with_context(
            &func,
            "caller",
            base,
            &preview_options_for(CallingConvention::SystemVAmd64),
            Some(&context),
        )
        .expect("preview render")
    }

    let with_double = render(["const Circle *", "double"]);
    let call = with_double
        .lines()
        .find(|line| line.contains("target_fn(") && !line.trim_start().starts_with("extern"))
        .unwrap_or_else(|| panic!("no call to target_fn:\n{with_double}"));
    assert_eq!(
        call.matches(',').count(),
        0,
        "only `this` is an integer argument: {call}\n{with_double}"
    );

    // The same declaration with two integer parameters still proves both
    // integer slots, so the double-aware count is not just a smaller count.
    let with_long = render(["const Circle *", "long"]);
    let call = with_long
        .lines()
        .find(|line| line.contains("target_fn(") && !line.trim_start().starts_with("extern"))
        .unwrap_or_else(|| panic!("no call to target_fn:\n{with_long}"));
    assert_eq!(call.matches(',').count(), 1, "{call}\n{with_long}");
}

/// Naming a callee must not change how its call sites are typed.
///
/// A direct `CALL`'s input is the callee's address in RAM. The render
/// options name every function entry the loader knows, and an unnamed one
/// (a stripped binary) as `sub_<address>`; a name learned later -- FID, PDB,
/// a recovered `main` -- lives only in the address-resolved
/// `call_target_refs`, and the callee's prototype summary is filed under
/// that name. The call used to be named from the options, so once the
/// callee had a learned name its call printed `sub_401200(5, 7, 9)` and
/// missed the prototype that proves one argument: the same callee took one
/// argument while unnamed and three once named.
#[test]
fn direct_call_takes_the_callee_identity_its_prototype_is_filed_under() {
    const CALLEE: u64 = 0x401200;
    fn render(learned_name: Option<&str>) -> String {
        let base = 0x401000;
        let callee_address = Varnode {
            // The RAM space of Rust-Sleigh p-code, as `call 0x401200` lifts.
            space_id: 3,
            offset: CALLEE,
            size: 8,
            is_constant: false,
            constant_val: 0,
        };
        let op = |seq: u32, opcode, output, inputs| PcodeOp {
            seq_num: seq,
            opcode,
            address: base + u64::from(seq),
            output,
            inputs,
            asm_mnemonic: None,
        };
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: base,
                successors: vec![],
                ops: vec![
                    op(0, PcodeOpcode::Copy, Some(reg(0x38, 8)), vec![cst(5, 8)]),
                    op(1, PcodeOpcode::Copy, Some(reg(0x30, 8)), vec![cst(7, 8)]),
                    op(2, PcodeOpcode::Copy, Some(reg(0x10, 8)), vec![cst(9, 8)]),
                    op(3, PcodeOpcode::Call, None, vec![callee_address]),
                    op(4, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                ],
            }],
        };
        let mut options = preview_options_for(CallingConvention::SystemVAmd64);
        // What the options builder gives an entry the loader has no name for.
        options
            .global_names
            .insert(CALLEE, format!("sub_{CALLEE:x}"));
        let mut context = PreviewTypeContext::default();
        // The callee's body proves one parameter; the summary is keyed by the
        // symbol the facts layer resolves for the address.
        let summary_key = learned_name.map_or_else(|| format!("sub_{CALLEE:x}"), str::to_string);
        if let Some(name) = learned_name {
            context.call_target_refs.insert(
                CALLEE,
                CallTargetRef {
                    address: Some(CALLEE),
                    symbol: name.to_string(),
                    provenance: CallTargetProvenance::Fact,
                    edge_kind: CallEdgeKind::Reference,
                    confidence: 255,
                },
            );
        }
        context.call_prototype_summaries.insert(
            summary_key,
            NirCallPrototypeSummary {
                min_arity: 1,
                max_arity: 1,
                locked_exact_arity: Some(1),
                ..Default::default()
            },
        );
        crate::midend::render_mechanical_preview_with_context(
            &func,
            "caller",
            base,
            &options,
            Some(&context),
        )
        .expect("preview render")
    }
    fn call_line<'a>(code: &'a str, callee: &str) -> &'a str {
        code.lines()
            .find(|line| {
                line.contains(&format!("{callee}(")) && !line.trim_start().starts_with("extern")
            })
            .unwrap_or_else(|| panic!("no call to {callee}:\n{code}"))
    }

    let unnamed = render(None);
    let unnamed_call = call_line(&unnamed, "sub_401200");
    assert_eq!(unnamed_call.matches(',').count(), 0, "{unnamed}");

    let named = render(Some("learned_name"));
    assert!(
        !named.contains("sub_401200"),
        "the call names the callee as its definition and summary do:\n{named}"
    );
    let named_call = call_line(&named, "learned_name");
    assert_eq!(
        named_call.matches(',').count(),
        unnamed_call.matches(',').count(),
        "a learned name keeps the arity the body proved:\n{named}"
    );
}

#[test]
fn proven_minimum_arity_reads_its_slots_and_keeps_observed_further_arguments() {
    // `mov edi, 7` in a predecessor, `mov esi, 9; call target_fn` in the call
    // block. The callee is proven to read `rdi` (its body does) but hands
    // `rsi` on to a receiver nobody could count, so its arity is only known
    // to be at least 1. The call must read `rdi` from the predecessor, as a
    // lock of 1 would, and must keep the observed `rsi`, which a lock of 1
    // would delete.
    fn render(summary: NirCallPrototypeSummary) -> String {
        let base = 0x401000;
        let op = |seq: u32, opcode, output, inputs, text: &str| PcodeOp {
            seq_num: seq,
            opcode,
            address: base + u64::from(seq),
            output,
            inputs,
            asm_mnemonic: Some(text.to_string()),
        };
        let func = PcodeFunction {
            blocks: vec![
                PcodeBasicBlock {
                    index: 0,
                    start_address: base,
                    successors: vec![1],
                    ops: vec![op(
                        0,
                        PcodeOpcode::Copy,
                        Some(reg(0x38, 8)),
                        vec![cst(7, 8)],
                        "mov rdi, 7",
                    )],
                },
                PcodeBasicBlock {
                    index: 1,
                    start_address: base + 1,
                    successors: vec![],
                    ops: vec![
                        op(
                            1,
                            PcodeOpcode::Copy,
                            Some(reg(0x30, 8)),
                            vec![cst(9, 8)],
                            "mov rsi, 9",
                        ),
                        op(
                            2,
                            PcodeOpcode::Call,
                            None,
                            vec![cst(0x401200, 8)],
                            "call target_fn",
                        ),
                        op(3, PcodeOpcode::Return, None, vec![cst(0, 8)], "ret"),
                    ],
                },
            ],
        };
        let mut context = PreviewTypeContext::default();
        context.call_target_refs.insert(
            0x401200,
            CallTargetRef {
                address: Some(0x401200),
                symbol: "target_fn".to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        );
        context
            .call_prototype_summaries
            .insert("target_fn".to_string(), summary);
        crate::midend::render_mechanical_preview_with_context(
            &func,
            "caller",
            base,
            &preview_options_for(CallingConvention::SystemVAmd64),
            Some(&context),
        )
        .expect("preview render")
    }
    let call_args = |output: &str| {
        let line = output
            .lines()
            .find(|line| line.contains("target_fn(") && !line.trim_start().starts_with("extern"))
            .unwrap_or_else(|| panic!("no call to target_fn:\n{output}"))
            .to_string();
        let open = line.find("target_fn(").expect("call") + "target_fn(".len();
        let close = line[open..].find(')').expect("closing paren") + open;
        line[open..close].replace(' ', "")
    };

    let lower_bound = render(NirCallPrototypeSummary {
        min_arity: 1,
        max_arity: 1,
        proven_min_arity: Some(1),
        ..Default::default()
    });
    assert_eq!(call_args(&lower_bound), "7,9", "{lower_bound}");

    // Positive controls: a lock of 1 keeps `rdi` and deletes `rsi`; with no
    // proof at all the predecessor's `rdi` is not an argument.
    let locked = render(NirCallPrototypeSummary {
        min_arity: 1,
        max_arity: 1,
        locked_exact_arity: Some(1),
        ..Default::default()
    });
    assert_eq!(call_args(&locked), "7", "{locked}");
    let unproven = render(NirCallPrototypeSummary::default());
    assert_ne!(call_args(&unproven), "7,9", "{unproven}");
}

#[test]
fn register_namer_maps_only_register_varnodes_to_integer_parameter_slots() {
    let mut namer = register_namer_for_abi(CallingConvention::WindowsX64);
    namer.int_param_offsets = int_params_for(CallingConvention::WindowsX64);

    assert_eq!(namer.integer_param_slot_for_varnode(&reg(0x08, 8)), Some(0));
    assert_eq!(namer.integer_param_slot_for_varnode(&reg(0x10, 4)), Some(1));
    assert_eq!(namer.integer_param_slot_for_varnode(&reg(0x80, 4)), Some(2));
    assert_eq!(namer.integer_param_slot_for_varnode(&reg(0x00, 8)), None);
    assert_eq!(
        namer.integer_param_slot_for_varnode(&Varnode::constant(0x08, 8)),
        None
    );
}

#[test]
fn win64_self_clearing_register_input_does_not_infer_tail_params() {
    let r9d = reg(0x88, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntEqual,
                    address: 0x1000,
                    output: Some(uniq(0x100, 1)),
                    inputs: vec![reg(0x08, 8), cst(0, 8)],
                    asm_mnemonic: Some("test rcx, rcx".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntEqual,
                    address: 0x1001,
                    output: Some(uniq(0x101, 1)),
                    inputs: vec![reg(0x10, 8), cst(0, 8)],
                    asm_mnemonic: Some("test rdx, rdx".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntXor,
                    address: 0x1002,
                    output: Some(r9d.clone()),
                    inputs: vec![r9d.clone(), r9d],
                    asm_mnemonic: Some("xor r9d, r9d".to_string()),
                },
            ],
        }],
    };
    let mut namer = register_namer_for_abi(CallingConvention::WindowsX64);
    namer.int_param_offsets = int_params_for(CallingConvention::WindowsX64);

    assert_eq!(infer_entry_register_param_arity(&func, &namer), Some(2));
}

#[test]
fn win64_read_modify_write_register_input_still_infers_tail_param() {
    let r9d = reg(0x88, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::IntAdd,
                address: 0x1000,
                output: Some(r9d.clone()),
                inputs: vec![r9d, cst(1, 4)],
                asm_mnemonic: Some("add r9d, 1".to_string()),
            }],
        }],
    };
    let mut namer = register_namer_for_abi(CallingConvention::WindowsX64);
    namer.int_param_offsets = int_params_for(CallingConvention::WindowsX64);

    assert_eq!(infer_entry_register_param_arity(&func, &namer), Some(4));
}

#[test]
fn win64_subregister_aliases_map_to_param_slots() {
    let abi = abi_state_for(CallingConvention::WindowsX64, 0);
    assert_eq!(abi.param_slot_for_name("ecx"), Some(0));
    assert_eq!(abi.param_slot_for_name("cx"), Some(0));
    assert_eq!(abi.param_slot_for_name("cl"), Some(0));
    assert_eq!(abi.param_slot_for_name("r8d"), Some(2));
    assert_eq!(abi.param_slot_for_name("r9b"), Some(3));
}

#[test]
fn win64_rdi_is_not_a_param() {
    let (name, idx) = reg_param(0x38, 8, CallingConvention::WindowsX64).unwrap();
    assert_eq!(name, "rdi");
    assert_eq!(idx, None);
}

#[test]
fn win64_rsi_is_not_a_param() {
    let (name, idx) = reg_param(0x30, 8, CallingConvention::WindowsX64).unwrap();
    assert_eq!(name, "rsi");
    assert_eq!(idx, None);
}

#[test]
fn win64_pointer_swap_does_not_synthesize_stale_eax_return() {
    let options = preview_options_for(CallingConvention::WindowsX64);

    let rcx = reg(0x08, 8);
    let rdx = reg(0x10, 8);
    let eax = reg(0x00, 4);
    let rax = reg(0x00, 8);
    let r8d = reg(0x80, 4);
    let rsp = reg(0x20, 8);
    let ret_target = reg(0x288, 8);
    let tmp = uniq(0x23d00, 4);
    let store_tmp = uniq(0xd400, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1400018e0,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Load,
                    address: 0x1400018e0,
                    output: Some(tmp.clone()),
                    inputs: vec![cst(3, 4), rcx.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1400018e0,
                    output: Some(eax.clone()),
                    inputs: vec![tmp.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x1400018e0,
                    output: Some(rax),
                    inputs: vec![eax.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Load,
                    address: 0x1400018e2,
                    output: Some(tmp),
                    inputs: vec![cst(3, 4), rdx.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1400018e2,
                    output: Some(r8d.clone()),
                    inputs: vec![uniq(0x23d00, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1400018e5,
                    output: Some(store_tmp.clone()),
                    inputs: vec![r8d],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::Store,
                    address: 0x1400018e5,
                    output: None,
                    inputs: vec![cst(3, 4), rcx, store_tmp.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 7,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1400018e8,
                    output: Some(store_tmp.clone()),
                    inputs: vec![eax],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 8,
                    opcode: PcodeOpcode::Store,
                    address: 0x1400018e8,
                    output: None,
                    inputs: vec![cst(3, 4), rdx, store_tmp],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 9,
                    opcode: PcodeOpcode::Load,
                    address: 0x1400018ea,
                    output: Some(ret_target.clone()),
                    inputs: vec![cst(3, 8), rsp],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 10,
                    opcode: PcodeOpcode::Return,
                    address: 0x1400018ea,
                    output: None,
                    inputs: vec![ret_target],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "swap", 0x1400018e0, &options).expect("preview render");
    assert!(code.contains("void swap"), "{code}");
    assert!(!code.contains("return uVar"), "{code}");
}

#[test]
fn x86_32_stack_pushes_become_call_arguments() {
    let mut options = preview_options_x86();
    options.calling_convention = CallingConvention::X86_32;

    let stack_a = uniq(0x1000, 4);
    let stack_b = uniq(0x1004, 4);
    let stack_ret = uniq(0x1008, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Store,
                    address: 0x401000,
                    output: None,
                    inputs: vec![cst(3, 8), stack_a, cst(34, 4)],
                    asm_mnemonic: Some("mov dword ptr [ESP - 0x4], 0x22".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Store,
                    address: 0x401002,
                    output: None,
                    inputs: vec![cst(3, 8), stack_b, cst(17, 4)],
                    asm_mnemonic: Some("mov dword ptr [ESP - 0x8], 0x11".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Store,
                    address: 0x401004,
                    output: None,
                    inputs: vec![cst(3, 8), stack_ret, cst(0x401009, 4)],
                    asm_mnemonic: Some("mov dword ptr [ESP - 0xc], 0x401009".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Call,
                    address: 0x401004,
                    output: None,
                    inputs: vec![cst(0x401100, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Return,
                    address: 0x401009,
                    output: None,
                    inputs: vec![cst(0, 4), reg(0x00, 4)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "caller", 0x401000, &options).expect("preview render");
    assert!(code.contains("sub_401100(17, 34);"), "{code}");
    assert!(!code.contains("local_"), "{code}");
}

#[test]
fn x86_64_argument_registers_do_not_survive_an_intervening_call() {
    // Two calls in a row, in the ordinary shape: a block that ends in the
    // first call, and the next block starting at the second. Every argument
    // register is caller-saved, so the registers the first call's arguments
    // were staged in hold nothing by the time the second runs -- recovering
    // them anyway hands one call's arguments to the other, which is how
    // `setutent()` (no parameters) came out as `setutent(14, act, 0, x)`.
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF64".to_string();
    options.pointer_size = 8;
    options.is_64bit = true;

    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x2e90,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x2e90,
                        output: Some(reg(0x38, 8)),
                        inputs: vec![cst(14, 8)],
                        asm_mnemonic: Some("mov edi,0xe".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Copy,
                        address: 0x2e95,
                        output: Some(reg(0x30, 8)),
                        inputs: vec![cst(0x40, 8)],
                        asm_mnemonic: Some("mov esi,0x40".to_string()),
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Call,
                        address: 0x2e9f,
                        output: None,
                        inputs: vec![cst(0x2330, 8)],
                        asm_mnemonic: Some("call 0x2330".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2ea4,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Call,
                        address: 0x2ea4,
                        output: None,
                        inputs: vec![cst(0x25d0, 8)],
                        asm_mnemonic: Some("call 0x25d0".to_string()),
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Return,
                        address: 0x2ea9,
                        output: None,
                        inputs: vec![cst(0, 8)],
                        asm_mnemonic: Some("ret".to_string()),
                    },
                ],
            },
        ],
    };

    let code = render_mlil_preview(&func, "caller", 0x2e90, &options).expect("preview render");
    assert!(
        code.contains("sub_2330(14"),
        "first call keeps its own args: {code}"
    );
    assert!(
        code.contains("sub_25d0()"),
        "second call must not inherit them: {code}"
    );
}

#[test]
fn x86_64_call_keeps_an_unchanged_register_argument_after_an_intervening_call() {
    // The third argument is staged before an unrelated call and is unchanged
    // at the current call boundary. The first two arguments are staged after
    // that call, so the earlier definition is a hole in the current ABI
    // snapshot, not a replay of the earlier call's arguments.
    let mut options = preview_options_for(CallingConvention::WindowsX64);
    options.format = "PE".to_string();
    options.pointer_size = 8;
    options.is_64bit = true;

    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x401000,
                    output: Some(reg(0x80, 8)),
                    inputs: vec![cst(5, 8)],
                    asm_mnemonic: Some("mov r8d, 5".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Call,
                    address: 0x401005,
                    output: None,
                    inputs: vec![cst(0x401100, 8)],
                    asm_mnemonic: Some("call 0x401100".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x40100a,
                    output: Some(reg(0x08, 8)),
                    inputs: vec![cst(8, 8)],
                    asm_mnemonic: Some("mov ecx, 8".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntXor,
                    address: 0x40100f,
                    output: Some(reg(0x10, 8)),
                    inputs: vec![reg(0x10, 8), reg(0x10, 8)],
                    asm_mnemonic: Some("xor edx, edx".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Call,
                    address: 0x401011,
                    output: None,
                    inputs: vec![cst(0x401200, 8)],
                    asm_mnemonic: Some("call 0x401200".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Return,
                    address: 0x401016,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("ret".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "caller", 0x401000, &options).expect("preview render");
    assert!(
        code.contains("sub_401200(8, 0, "),
        "unchanged R8 must remain the third call argument: {code}"
    );
}

#[test]
fn x86_64_call_without_new_carriers_does_not_replay_same_block_arguments() {
    let mut options = preview_options_for(CallingConvention::WindowsX64);
    options.format = "PE".to_string();
    options.pointer_size = 8;
    options.is_64bit = true;

    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x402000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x402000,
                    output: Some(reg(0x08, 8)),
                    inputs: vec![cst(14, 8)],
                    asm_mnemonic: Some("mov ecx, 14".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x402005,
                    output: Some(reg(0x10, 8)),
                    inputs: vec![cst(22, 8)],
                    asm_mnemonic: Some("mov edx, 22".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Call,
                    address: 0x40200a,
                    output: None,
                    inputs: vec![cst(0x402100, 8)],
                    asm_mnemonic: Some("call 0x402100".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Copy,
                    address: 0x40200f,
                    output: Some(reg(0x08, 8)),
                    inputs: vec![cst(8, 8)],
                    asm_mnemonic: Some("mov ecx, 8".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Call,
                    address: 0x402014,
                    output: None,
                    inputs: vec![cst(0x402200, 8)],
                    asm_mnemonic: Some("call 0x402200".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Return,
                    address: 0x402019,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("ret".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "caller", 0x402000, &options).expect("preview render");
    assert!(code.contains("sub_402100(14, 22)"), "{code}");
    assert!(
        code.contains("sub_402200(8)"),
        "second call inherited a stale slot: {code}"
    );
    assert!(!code.contains("sub_402200(8, 22)"), "{code}");
}

/// Regression for a loop-latch arm carrying a mapped-global write.
///
/// Three blocks -- a header that branches out or falls through, an arm whose
/// only statement is a write to a mapped global and whose terminator is an
/// unconditional branch back to the header, and an exit. The fixture uses
/// the runtime Sleigh numbering (RAM space 3, register space 4), so the
/// global-write materialization path is exercised rather than the legacy
/// unique-space path.
///
/// On the sample set this owns the last of the dropped global writes: every
/// one of them sits in a block that ends in an unconditional branch to its
/// loop header (`bin_033 main` blocks 68/70/73/81/83 all target 0xf456,
/// `bin_009 sub_3920` blocks 38/46 both target 0x3b75). The pattern is the
/// `case ...: global++; continue;` arm of an option-parsing loop.
#[test]
fn backedge_arm_keeps_its_global_write() {
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF64".to_string();
    options.pointer_size = 8;
    options.is_64bit = true;
    options.sections = vec![(0x1000, 0x3000)];

    let ram = |off: u64, size: u32| Varnode {
        space_id: 3,
        offset: off,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![2, 1],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1000,
                    output: None,
                    // Runtime Sleigh uses register space 4; keeping the
                    // condition in that space makes the fixture use the same
                    // space numbering as its RAM-space global write (space 3).
                    inputs: vec![
                        ram(0x1020, 8),
                        Varnode {
                            space_id: 4,
                            offset: 0x0,
                            size: 1,
                            is_constant: false,
                            constant_val: 0,
                        },
                    ],
                    asm_mnemonic: Some("jne 0x1020".to_string()),
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![0],
                ops: vec![
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1010,
                        output: Some(ram(0x2000, 4)),
                        inputs: vec![cst(1, 4)],
                        asm_mnemonic: Some("movl $1, 0x2000".to_string()),
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1016,
                        output: None,
                        inputs: vec![ram(0x1000, 8)],
                        asm_mnemonic: Some("jmp 0x1000".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x1020,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("ret".to_string()),
                }],
            },
        ],
    };
    let code = render_mlil_preview(&func, "loopfn", 0x1000, &options).expect("render");
    assert!(
        code.contains("tmp_2000"),
        "the loop-latch arm lost its global write:\n{code}"
    );
}

#[test]
fn x86_64_call_retaddr_push_is_not_a_stack_argument() {
    // Verbatim shape of a real x86-64 `call` (raw p-code dump of coreutils
    // `touch`): `RSP = RSP - 8; STORE ram[RSP], <next instruction>; CALL
    // target`, all three carrying the call instruction's own address. That
    // store sits at stack offset zero -- exactly where the first stack
    // argument would be -- so reading it as one appends the return address to
    // every call site's argument list, and the arguments' own stores (always
    // at earlier instructions) can never displace it.
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF64".to_string();
    options.pointer_size = 8;
    options.is_64bit = true;

    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x396d,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x396d,
                    output: Some(reg(0x20, 8)),
                    inputs: vec![reg(0x20, 8), cst(8, 8)],
                    asm_mnemonic: Some("call 0x99b0".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Store,
                    address: 0x396d,
                    output: None,
                    inputs: vec![cst(3, 8), reg(0x20, 8), cst(0x3972, 8)],
                    asm_mnemonic: Some("call 0x99b0".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Call,
                    address: 0x396d,
                    output: None,
                    inputs: vec![cst(0x99b0, 8)],
                    asm_mnemonic: Some("call 0x99b0".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x3972,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("ret".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "caller", 0x396d, &options).expect("preview render");
    assert!(
        !code.contains("14706") && !code.contains("0x3972"),
        "return address leaked into the argument list: {code}"
    );
}

/// `push 8; push 7; call f` after the six register arguments, in a block past
/// the entry block whose stack pointer the block walk tracks: the shape a
/// clang `-O2` caller of an eight-parameter function lowers to (`push rbx;
/// sub rsp, 0x10` shrink-wrapped below an early-exit test). The two pushes
/// are `f`'s seventh and eighth arguments, at the stack pointer the call
/// starts with and one slot above it.
///
/// Read by their offsets from the post-prologue depth instead, the two
/// stores sat below it, matched no argument slot, and the call printed with
/// six arguments; 25 call sites in 14 functions of one x86-64 library lost
/// their stack arguments that way.
#[test]
fn x86_64_pushed_stack_arguments_count_from_the_calls_stack_pointer() {
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF64".to_string();
    options.pointer_size = 8;
    options.is_64bit = true;

    let rsp = reg(0x20, 8);
    let rbx = reg(0x18, 8);
    let ram = |off: u64| Varnode {
        space_id: 3,
        offset: off,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let op = |address: u64, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>| {
        PcodeOp {
            seq_num: 0,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    };
    let push = |address: u64, value: Varnode| {
        vec![
            op(
                address,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), cst(8, 8)],
            ),
            op(
                address,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), rsp.clone(), value],
            ),
        ]
    };
    let rsp_by = |address: u64, opcode: PcodeOpcode, bytes: i64| {
        op(
            address,
            opcode,
            Some(rsp.clone()),
            vec![rsp.clone(), cst(bytes, 8)],
        )
    };

    let mut body = push(0x1010, rbx.clone());
    body.push(rsp_by(0x1011, PcodeOpcode::IntSub, 0x10));
    // rdi, rsi, rdx, rcx, r8, r9 = 1..6
    for (index, register) in [0x38u64, 0x30, 0x10, 0x08, 0x80, 0x88]
        .into_iter()
        .enumerate()
    {
        body.push(op(
            0x1015 + index as u64 * 5,
            PcodeOpcode::Copy,
            Some(reg(register, 8)),
            vec![cst(index as i64 + 1, 8)],
        ));
    }
    body.extend(push(0x1033, cst(8, 8)));
    body.extend(push(0x1035, cst(7, 8)));
    body.extend(push(0x1037, cst(0x103c, 8)));
    body.push(op(0x1037, PcodeOpcode::Call, None, vec![ram(0x2000)]));
    body.push(rsp_by(0x103c, PcodeOpcode::IntAdd, 0x10));
    body.push(rsp_by(0x1040, PcodeOpcode::IntAdd, 0x10));
    body.push(op(
        0x1044,
        PcodeOpcode::Load,
        Some(rbx.clone()),
        vec![cst(3, 8), rsp.clone()],
    ));
    body.push(rsp_by(0x1044, PcodeOpcode::IntAdd, 8));
    body.push(op(0x1045, PcodeOpcode::Return, None, vec![cst(0, 8)]));

    let mut blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2, 1],
            ops: vec![op(
                0x1000,
                PcodeOpcode::CBranch,
                None,
                vec![ram(0x1100), reg(0x0, 1)],
            )],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![],
            ops: body,
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1100,
            successors: vec![],
            ops: vec![op(0x1100, PcodeOpcode::Return, None, vec![cst(0, 8)])],
        },
    ];
    let mut seq = 0;
    for block in &mut blocks {
        for op in &mut block.ops {
            op.seq_num = seq;
            seq += 1;
        }
    }
    let func = PcodeFunction { blocks };

    let code = render_mlil_preview(&func, "caller", 0x1000, &options).expect("preview render");
    let call = code
        .lines()
        .find(|line| line.contains("sub_2000(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call to sub_2000 in:\n{code}"));
    assert!(
        call.contains("sub_2000(1, 2, 3, 4, 5, 6, 7, 8)"),
        "the pushed seventh and eighth arguments are lost or misplaced: {call}\n{code}"
    );
}

/// `push qword [rbp-8]; push 7; call f` past the entry block of a function
/// with an `rbp` frame (gcc `-O0`): the pushes are `f`'s seventh and eighth
/// arguments, below the frame, and `[rbp-8]` is a local.
///
/// The pushed slots sit 8 and 16 bytes under the post-prologue depth, and
/// `[rbp-8]` 8 bytes under the frame pointer. Bound as locals, the first
/// push and the local took one key, so the local printed under the pushed
/// slot's name; on a real `-O0` caller a loop counter and a pushed
/// `snprintf` argument became one variable. The pushes only stage the call's
/// arguments, which the call prints.
#[test]
fn x86_64_pushed_argument_below_an_rbp_frame_is_no_local() {
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF64".to_string();
    options.pointer_size = 8;
    options.is_64bit = true;

    let rsp = reg(0x20, 8);
    let rbp = reg(0x28, 8);
    let rax = reg(0x0, 8);
    let ram = |off: u64| Varnode {
        space_id: 3,
        offset: off,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let op = |address: u64, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>| {
        PcodeOp {
            seq_num: 0,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    };
    let push = |address: u64, value: Varnode| {
        vec![
            op(
                address,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), cst(8, 8)],
            ),
            op(
                address,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), rsp.clone(), value],
            ),
        ]
    };
    let rbp_slot = |address: u64, tmp: u64| {
        op(
            address,
            PcodeOpcode::IntAdd,
            Some(uniq(tmp, 8)),
            vec![rbp.clone(), cst(-8, 8)],
        )
    };

    // push rbp; mov rbp, rsp; sub rsp, 0x10; mov rax, [rdi]; mov [rbp-8], rax
    let mut entry = push(0x1000, rbp.clone());
    entry.push(op(
        0x1001,
        PcodeOpcode::Copy,
        Some(rbp.clone()),
        vec![rsp.clone()],
    ));
    entry.push(op(
        0x1004,
        PcodeOpcode::IntSub,
        Some(rsp.clone()),
        vec![rsp.clone(), cst(0x10, 8)],
    ));
    entry.push(op(
        0x1008,
        PcodeOpcode::Load,
        Some(rax.clone()),
        vec![cst(3, 8), reg(0x38, 8)],
    ));
    entry.push(rbp_slot(0x100b, 0x7000));
    entry.push(op(
        0x100b,
        PcodeOpcode::Store,
        None,
        vec![cst(3, 8), uniq(0x7000, 8), rax.clone()],
    ));
    entry.push(op(
        0x100f,
        PcodeOpcode::CBranch,
        None,
        vec![ram(0x1100), reg(0x206, 1)],
    ));

    let mut body = Vec::new();
    // rdi, rsi, rdx, rcx, r8, r9 = 1..6
    for (index, register) in [0x38u64, 0x30, 0x10, 0x08, 0x80, 0x88]
        .into_iter()
        .enumerate()
    {
        body.push(op(
            0x1015 + index as u64 * 5,
            PcodeOpcode::Copy,
            Some(reg(register, 8)),
            vec![cst(index as i64 + 1, 8)],
        ));
    }
    // push qword [rbp-8]
    body.push(rbp_slot(0x1033, 0x7100));
    body.push(op(
        0x1033,
        PcodeOpcode::Load,
        Some(uniq(0x7200, 8)),
        vec![cst(3, 8), uniq(0x7100, 8)],
    ));
    body.extend(push(0x1033, uniq(0x7200, 8)));
    body.extend(push(0x1036, cst(7, 8)));
    body.extend(push(0x1038, cst(0x103d, 8)));
    body.push(op(0x1038, PcodeOpcode::Call, None, vec![ram(0x2000)]));
    body.push(op(
        0x103d,
        PcodeOpcode::IntAdd,
        Some(rsp.clone()),
        vec![rsp.clone(), cst(0x10, 8)],
    ));
    // leave; ret
    body.push(op(
        0x1041,
        PcodeOpcode::Copy,
        Some(rsp.clone()),
        vec![rbp.clone()],
    ));
    body.push(op(
        0x1041,
        PcodeOpcode::Load,
        Some(rbp.clone()),
        vec![cst(3, 8), rsp.clone()],
    ));
    body.push(op(
        0x1041,
        PcodeOpcode::IntAdd,
        Some(rsp.clone()),
        vec![rsp.clone(), cst(8, 8)],
    ));
    body.push(op(0x1042, PcodeOpcode::Return, None, vec![cst(0, 8)]));

    let mut blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2, 1],
            ops: entry,
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1015,
            successors: vec![],
            ops: body,
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1100,
            successors: vec![],
            ops: vec![op(0x1100, PcodeOpcode::Return, None, vec![cst(0, 8)])],
        },
    ];
    let mut seq = 0;
    for block in &mut blocks {
        for op in &mut block.ops {
            op.seq_num = seq;
            seq += 1;
        }
    }
    let func = PcodeFunction { blocks };

    let code = render_mlil_preview(&func, "caller", 0x1000, &options).expect("preview render");
    let call = code
        .lines()
        .find(|line| line.contains("sub_2000(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call to sub_2000 in:\n{code}"));
    assert!(
        call.contains("sub_2000(1, 2, 3, 4, 5, 6, 7, "),
        "the pushed seventh argument is lost or misplaced: {call}\n{code}"
    );
    let locals = code
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|word| word.starts_with("local_"))
        .collect::<std::collections::BTreeSet<_>>();
    assert!(
        locals.iter().all(|name| *name == "local_8"),
        "a pushed argument slot named or renamed the frame local: {locals:?}\n{code}"
    );
}

/// Pushes before a call that the call does not take as arguments keep their
/// stores: `push 0x1234; sub rsp, 8; call f` leaves the first stack slot
/// empty, so the argument recovery (which reads slots in order from the
/// first) takes nothing, and `push rbx; call g; pop rbx` saves the caller's
/// `rbx` and reads it back. Dropped as staged arguments, the first store
/// vanished from the output and the second left the `pop` reading a slot
/// nothing wrote. The save is looked for in the body the builder makes, which
/// is where it was dropped.
#[test]
fn x86_64_pushes_a_call_does_not_take_keep_their_stores() {
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF64".to_string();
    options.pointer_size = 8;
    options.is_64bit = true;

    let rsp = reg(0x20, 8);
    let rbx = reg(0x18, 8);
    let rdi = reg(0x38, 8);
    let ram = |off: u64| Varnode {
        space_id: 3,
        offset: off,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let op = |address: u64, opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>| {
        PcodeOp {
            seq_num: 0,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    };
    let push = |address: u64, value: Varnode| {
        vec![
            op(
                address,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), cst(8, 8)],
            ),
            op(
                address,
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), rsp.clone(), value],
            ),
        ]
    };
    let rsp_by = |address: u64, opcode: PcodeOpcode, bytes: i64| {
        op(
            address,
            opcode,
            Some(rsp.clone()),
            vec![rsp.clone(), cst(bytes, 8)],
        )
    };
    let call = |address: u64, next: u64, target: u64| {
        let mut ops = push(address, cst(next as i64, 8));
        ops.push(op(address, PcodeOpcode::Call, None, vec![ram(target)]));
        ops
    };

    let mut body = push(0x1010, cst(0x1234, 8));
    body.push(rsp_by(0x1015, PcodeOpcode::IntSub, 8));
    body.push(op(
        0x1019,
        PcodeOpcode::Copy,
        Some(rdi.clone()),
        vec![cst(1, 8)],
    ));
    body.extend(call(0x101e, 0x1023, 0x2000));
    body.push(rsp_by(0x1023, PcodeOpcode::IntAdd, 0x10));
    body.extend(push(0x1027, rbx.clone()));
    body.push(op(
        0x1028,
        PcodeOpcode::Copy,
        Some(rdi.clone()),
        vec![cst(2, 8)],
    ));
    body.extend(call(0x102d, 0x1032, 0x3000));
    body.push(op(
        0x1032,
        PcodeOpcode::Load,
        Some(rbx.clone()),
        vec![cst(3, 8), rsp.clone()],
    ));
    body.push(rsp_by(0x1032, PcodeOpcode::IntAdd, 8));
    body.push(op(0x1033, PcodeOpcode::Return, None, vec![cst(0, 8)]));

    let mut blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![2, 1],
            ops: vec![op(
                0x1000,
                PcodeOpcode::CBranch,
                None,
                vec![ram(0x1100), reg(0x206, 1)],
            )],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![],
            ops: body,
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x1100,
            successors: vec![],
            ops: vec![op(0x1100, PcodeOpcode::Return, None, vec![cst(0, 8)])],
        },
    ];
    let mut seq = 0;
    for block in &mut blocks {
        for op in &mut block.ops {
            op.seq_num = seq;
            seq += 1;
        }
    }
    let func = PcodeFunction { blocks };

    let built = crate::midend::build_raw_hir(&func, "caller", 0x1000, &options, None, None)
        .expect("a body");
    let built = format!("{:?}", built.body);
    let is_save = |stmt: &str| stmt.contains("rhs: Var(\"rbx\")") && stmt.contains("local_");
    assert!(built.split("Assign {").any(is_save), "{built}");

    // Nothing reads the saved value in the end, so the output has no save.
    let code = render_mlil_preview(&func, "caller", 0x1000, &options).expect("preview render");
    assert!(code.contains("4660"), "{code}");
    assert!(!code.contains("rbx"), "{code}");
}

/// Ghidra `X86FunctionPurgeAnalyzer` scorecard item, isolated to just the
/// arity-floor mechanism (no ebp-relative reads modeled -- that's a
/// separate, already-covered code path with its own prologue-detection
/// preconditions; this test is only about what the purge signal itself
/// forces). A `ret $0xc` (callee pops the return address, then purges
/// 0xc more bytes -- three 4-byte stack params) lifts as two same-address
/// `IntAdd(ESP, ...)` ops immediately before `Return`, mirroring a real
/// `i686-w64-mingw32-gcc` `__stdcall` fixture confirmed via raw p-code
/// dump. The body never reads any of its own stack parameters, matching a
/// (deliberately extreme) function that ignores every argument -- usage-
/// based stack-slot recovery alone would recover zero parameters here;
/// the purge-derived arity floor should still force all three into the
/// signature. (A real end-to-end fixture with a genuinely mixed used/
/// unused parameter set, `example(a, b, /*unused*/ c)`, was validated
/// manually via the CLI against the actual mingw-compiled binary --
/// `int example(int param_1, int param_2, uint param_3)` -- confirming
/// this also works correctly when combined with real ebp-relative param
/// reads, not just in this isolated synthetic shape.)
#[test]
fn x86_32_stdcall_purge_forces_full_unused_arity() {
    let mut options = preview_options_x86();
    options.calling_convention = CallingConvention::X86_32;

    let esp = reg(0x10, 4);

    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![
                // `ret $0xc`: pop return address (+4), then purge (+0xc),
                // both attributed to the same instruction address.
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x401000,
                    output: Some(esp.clone()),
                    inputs: vec![esp.clone(), cst(4, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x401000,
                    output: Some(esp.clone()),
                    inputs: vec![esp, cst(0xc, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x401000,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "example", 0x401000, &options).expect("preview render");
    eprintln!("example:\n{code}");
    assert!(
        code.contains("param_1") && code.contains("param_2") && code.contains("param_3"),
        "ret $0xc purges three stack slots; the recovered signature should \
         show all three even though none are read in the body:\n{code}"
    );
}

// ── System V AMD64 ─────────────────────────────────────────────────────────────

#[test]
fn sysv_rdi_is_param_1() {
    let (name, idx) = reg_param(0x38, 8, CallingConvention::SystemVAmd64).unwrap();
    assert_eq!(name, "param_1");
    assert_eq!(idx, Some(0));
}

#[test]
fn sysv_rsi_is_param_2() {
    let (name, idx) = reg_param(0x30, 8, CallingConvention::SystemVAmd64).unwrap();
    assert_eq!(name, "param_2");
    assert_eq!(idx, Some(1));
}

#[test]
fn sysv_rdx_is_param_3() {
    let (name, idx) = reg_param(0x10, 8, CallingConvention::SystemVAmd64).unwrap();
    assert_eq!(name, "param_3");
    assert_eq!(idx, Some(2));
}

#[test]
fn sysv_rcx_is_param_4() {
    let (name, idx) = reg_param(0x08, 8, CallingConvention::SystemVAmd64).unwrap();
    assert_eq!(name, "param_4");
    assert_eq!(idx, Some(3));
}

#[test]
fn sysv_r8_is_param_5() {
    let (name, idx) = reg_param(0x80, 8, CallingConvention::SystemVAmd64).unwrap();
    assert_eq!(name, "param_5");
    assert_eq!(idx, Some(4));
}

#[test]
fn sysv_r9_is_param_6() {
    let (name, idx) = reg_param(0x88, 8, CallingConvention::SystemVAmd64).unwrap();
    assert_eq!(name, "param_6");
    assert_eq!(idx, Some(5));
}

#[test]
fn sysv_subregister_aliases_map_to_param_slots() {
    let abi = abi_state_for(CallingConvention::SystemVAmd64, 0);
    assert_eq!(abi.param_slot_for_name("edi"), Some(0));
    assert_eq!(abi.param_slot_for_name("si"), Some(1));
    assert_eq!(abi.param_slot_for_name("edx"), Some(2));
    assert_eq!(abi.param_slot_for_name("ecx"), Some(3));
    assert_eq!(abi.param_slot_for_name("r8w"), Some(4));
    assert_eq!(abi.param_slot_for_name("r9d"), Some(5));
}

// ── AArch64 PCS ───────────────────────────────────────────────────────────────

#[test]
fn aarch64_x0_to_x7_are_params() {
    for slot in 0..8usize {
        let offset = 0x4000 + (slot as u64 * 8);
        let (name, idx) = reg_param(offset, 8, CallingConvention::AArch64).unwrap();
        assert_eq!(name, format!("param_{}", slot + 1));
        assert_eq!(idx, Some(slot));
    }
}

#[test]
fn aarch64_compact_x0_offset_is_param() {
    let (name, idx) = reg_param(0x4000, 8, CallingConvention::AArch64).unwrap();
    assert_eq!(name, "param_1");
    assert_eq!(idx, Some(0));

    let (name, idx) = reg_param(0x4000, 4, CallingConvention::AArch64).unwrap();
    assert_eq!(name, "param_1");
    assert_eq!(idx, Some(0));
}

#[test]
fn aarch64_big_endian_w_register_halves_are_params() {
    let (name, idx) = reg_param_be(0x4004, 4).unwrap();
    assert_eq!(name, "param_1");
    assert_eq!(idx, Some(0));

    let (name, idx) = reg_param_be(0x400c, 4).unwrap();
    assert_eq!(name, "param_2");
    assert_eq!(idx, Some(1));

    let mut options = preview_options_for(CallingConvention::AArch64);
    options.is_big_endian = true;
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
    let ret = Varnode {
        space_id: REGISTER_SPACE_ID,
        offset: 0x4004,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    assert!(
        crate::midend::cspec::RegisterNamer::from_options(&options)
            .is_primary_return_register(&ret)
    );
}

#[test]
fn aarch64_subregister_aliases_map_to_param_slots() {
    let abi = abi_state_for(CallingConvention::AArch64, 0);
    assert_eq!(abi.param_slot_for_name("x0"), Some(0));
    assert_eq!(abi.param_slot_for_name("w0"), Some(0));
    assert_eq!(abi.param_slot_for_name("x7"), Some(7));
    assert_eq!(abi.param_slot_for_name("w7"), Some(7));
    assert_eq!(abi.param_slot_for_name("x8"), None);
}

#[test]
fn aarch64_return_register_is_named_and_recognized() {
    let namer = register_namer_for_abi(CallingConvention::AArch64);
    assert_eq!(namer.hw_name_at(0x4000, 8).as_deref(), Some("x0"));
    assert_eq!(namer.hw_name_at(0x4000, 4).as_deref(), Some("w0"));
    let x0 = Varnode {
        space_id: REGISTER_SPACE_ID,
        offset: 0x4000,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    assert!(is_primary_return_for_abi(&x0, CallingConvention::AArch64));
    assert!(!is_primary_return_x64(&x0));
}

#[test]
fn aarch64_be_unique_subrange_projection_uses_low_value_view() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    options.is_big_endian = true;
    crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);

    let param = reg(0x4004, 4);
    let mixed = uniq(0x100, 8);
    let shifted = uniq(0x110, 8);
    let shifted_low_be = Varnode {
        offset: 0x114,
        size: 4,
        ..shifted.clone()
    };
    let x9 = reg(0x4048, 8);
    let w0_be = reg(0x4004, 4);
    let ret_target = reg(0, 8);
    let x30 = reg(0x40f0, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Piece,
                    address: 0x1000,
                    output: Some(mixed.clone()),
                    inputs: vec![param.clone(), param],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntRight,
                    address: 0x1004,
                    output: Some(shifted.clone()),
                    inputs: vec![mixed, cst(27, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x1008,
                    output: Some(x9.clone()),
                    inputs: vec![shifted_low_be],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100c,
                    output: Some(w0_be),
                    inputs: vec![x9],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1010,
                    output: Some(ret_target),
                    inputs: vec![x30.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Return,
                    address: 0x1010,
                    output: None,
                    inputs: vec![x30],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code =
        render_mlil_preview(&func, "be_unique_low_view", 0x1000, &options).expect("preview render");
    assert!(code.contains("/ 134217728"), "{code}");
    assert!(!code.contains(">> 32"), "{code}");
}

// ── ARM32 PCS ─────────────────────────────────────────────────────────────────

#[test]
fn arm32_r0_to_r3_are_params() {
    for slot in 0..4usize {
        let offset = 0x20 + (slot as u64 * 4);
        let (name, idx) = reg_param(offset, 4, CallingConvention::Arm32).unwrap();
        assert_eq!(name, format!("param_{}", slot + 1));
        assert_eq!(idx, Some(slot));
    }
}

#[test]
fn arm32_non_param_registers_are_named() {
    let namer = register_namer_for_abi(CallingConvention::Arm32);
    let (name, idx) = reg_param(0x30, 4, CallingConvention::Arm32).unwrap();
    assert_eq!(name, "r4");
    assert_eq!(idx, None);
    assert_eq!(namer.hw_name_at(0x54, 4).as_deref(), Some("sp"));
    assert_eq!(namer.hw_name_at(0x58, 4).as_deref(), Some("lr"));
    assert_eq!(namer.hw_name_at(0x5c, 4).as_deref(), Some("pc"));
}

#[test]
fn arm32_param_slots_work_for_32bit_abi_state() {
    let abi = abi_state_for(CallingConvention::Arm32, 0);
    assert_eq!(abi.param_slot_for_name("r0"), Some(0));
    assert_eq!(abi.param_slot_for_name("r3"), Some(3));
    assert_eq!(abi.param_slot_for_name("r4"), None);
}

#[test]
fn arm32_return_register_is_named_and_recognized() {
    let (name, idx) = reg_param(0x20, 4, CallingConvention::Arm32).unwrap();
    assert_eq!(name, "param_1");
    assert_eq!(idx, Some(0));
    let r0 = Varnode {
        space_id: REGISTER_SPACE_ID,
        offset: 0x20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    assert!(is_primary_return_for_abi(&r0, CallingConvention::Arm32));
    assert!(!is_primary_return_x64(&r0));
}

#[test]
fn arm32_bx_lr_returns_primary_r0_not_link_target() {
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.format = "ELF32".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.is_64bit = false;

    let r0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r1 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x24,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let lr = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x58,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = uniq(0x2000, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100038,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x100038,
                    output: Some(r0.clone()),
                    inputs: vec![r1, r0],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x10003c,
                    output: Some(ret_target.clone()),
                    inputs: vec![lr, cst(0xffff_fffe, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Call,
                    address: 0x10003c,
                    output: None,
                    inputs: vec![ret_target.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x10003c,
                    output: None,
                    inputs: vec![ret_target],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "op_add", 0x100038, &options).expect("preview render");
    assert!(
        code.contains("int op_add(int param_1, int param_2)"),
        "{code}"
    );
    assert!(code.contains("return param_2 + param_1;"), "{code}");
    assert!(!code.contains("sub_"), "{code}");
    assert!(!code.contains("return lr"), "{code}");
}

// ── PowerPC ELF ABI ───────────────────────────────────────────────────────────

#[test]
fn powerpc32_r3_to_r10_are_params() {
    for slot in 0..8usize {
        let offset = 0x0c + (slot as u64 * 4);
        let (name, idx) = reg_param(offset, 4, CallingConvention::PowerPc32).unwrap();
        assert_eq!(name, format!("param_{}", slot + 1));
        assert_eq!(idx, Some(slot));
    }
}

#[test]
fn powerpc64_r3_to_r10_are_params() {
    for slot in 0..8usize {
        let offset = 0x18 + (slot as u64 * 8);
        let (name, idx) = reg_param(offset, 8, CallingConvention::PowerPc64).unwrap();
        assert_eq!(name, format!("param_{}", slot + 1));
        assert_eq!(idx, Some(slot));
    }
}

#[test]
fn powerpc64_32bit_gpr_views_map_to_containing_param_register() {
    for (offset, expected_name, expected_slot) in [
        (0x18, "param_1", 0usize),
        (0x1c, "param_1", 0usize),
        (0x20, "param_2", 1usize),
        (0x24, "param_2", 1usize),
    ] {
        let (name, idx) = reg_param(offset, 4, CallingConvention::PowerPc64).unwrap();
        assert_eq!(name, expected_name, "offset=0x{offset:x}");
        assert_eq!(idx, Some(expected_slot), "offset=0x{offset:x}");
    }
}

#[test]
fn powerpc_non_param_registers_are_named() {
    let (name, idx) = reg_param(0x04, 4, CallingConvention::PowerPc32).unwrap();
    assert_eq!(name, "r1");
    assert_eq!(idx, None);
    let (name, idx) = reg_param(0x1020, 4, CallingConvention::PowerPc32).unwrap();
    assert_eq!(name, "lr");
    assert_eq!(idx, None);
    assert_eq!(
        register_namer_for_abi(CallingConvention::PowerPc32).hw_name_at(0x400, 1),
        Some("xer_so".to_string())
    );
}

#[test]
fn powerpc_param_slots_work_for_abi_state() {
    let ppc32 = abi_state_for(CallingConvention::PowerPc32, 0);
    assert_eq!(ppc32.param_slot_for_name("r3"), Some(0));
    assert_eq!(ppc32.param_slot_for_name("r10"), Some(7));
    assert_eq!(ppc32.param_slot_for_name("r11"), None);

    let ppc64 = abi_state_for(CallingConvention::PowerPc64, 0);
    assert_eq!(ppc64.param_slot_for_name("r3"), Some(0));
    assert_eq!(ppc64.param_slot_for_name("r10"), Some(7));
    assert_eq!(ppc64.param_slot_for_name("r11"), None);
}

#[test]
fn powerpc64_descriptor_callind_recovers_logical_function_pointer_param() {
    let mut options = preview_options_for(CallingConvention::PowerPc64);
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 8;
    options.is_64bit = true;
    options.is_big_endian = true;

    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000e0,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x1000e8,
                    output: Some(uniq(0x1bd00, 8)),
                    inputs: vec![reg(0x18, 8), cst(0, 8)],
                    asm_mnemonic: Some("ld r6,0(r3)".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Load,
                    address: 0x1000e8,
                    output: Some(reg(0x30, 8)),
                    inputs: vec![cst(3, 8), uniq(0x1bd00, 8)],
                    asm_mnemonic: Some("ld r6,0(r3)".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000f0,
                    output: Some(reg(0x1048, 8)),
                    inputs: vec![reg(0x30, 8)],
                    asm_mnemonic: Some("mtspr CTR,r6".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x1000f8,
                    output: None,
                    inputs: vec![reg(0x1048, 8), reg(0x20, 8), reg(0x28, 8)],
                    asm_mnemonic: Some("bctrl".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Return,
                    address: 0x100100,
                    output: None,
                    inputs: vec![reg(0x1040, 8)],
                    asm_mnemonic: Some("blr".to_string()),
                },
            ],
        }],
    };

    let rendered = render_mlil_preview(&func, "apply_op", 0x1000e0, &options)
        .expect("preview render should succeed");

    // Function-pointer call: either C callable form or explicit dereference.
    assert!(
        rendered.contains("param_1(param_2, param_3)")
            || rendered.contains("(*(param_1))(param_2, param_3)")
            || rendered.contains("(*param_1)(param_2, param_3)"),
        "{rendered}"
    );
    // The target is read straight from the parameter, not through a copy of
    // CTR; the only temporary is the call's result.
    assert!(
        rendered
            .lines()
            .filter(|line| line.contains("xVar"))
            .all(|line| {
                let line = line.trim();
                line.starts_with("unsigned long long xVar")
                    || line.ends_with(" = param_1(param_2, param_3);")
            }),
        "{rendered}"
    );
}

#[test]
fn powerpc64_direct_callind_recovers_function_pointer_param() {
    let mut options = preview_options_for(CallingConvention::PowerPc64);
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 8;
    options.is_64bit = true;

    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100100,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100110,
                    output: Some(reg(0x1048, 8)),
                    inputs: vec![reg(0x18, 8)],
                    asm_mnemonic: Some("mtspr CTR,r3".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntOr,
                    address: 0x100120,
                    output: Some(reg(0x18, 8)),
                    inputs: vec![reg(0x20, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("or r3,r4,r4".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x100128,
                    output: None,
                    inputs: vec![reg(0x1048, 8), reg(0x20, 8), reg(0x28, 8)],
                    asm_mnemonic: Some("bctrl".to_string()),
                },
            ],
        }],
    };

    let rendered = render_mlil_preview(&func, "apply_op", 0x100100, &options)
        .expect("preview render should succeed");

    assert!(
        rendered.contains("param_1(param_2, param_3)")
            || rendered.contains("(*(param_1))(param_2, param_3)")
            || rendered.contains("(*param_1)(param_2, param_3)"),
        "{rendered}"
    );
    // The target is read straight from the parameter, not through a copy of
    // CTR; the only temporary is the call's result.
    assert!(
        rendered
            .lines()
            .filter(|line| line.contains("xVar"))
            .all(|line| {
                let line = line.trim();
                line.starts_with("unsigned long long xVar")
                    || line.ends_with(" = param_1(param_2, param_3);")
            }),
        "{rendered}"
    );
}

#[test]
fn powerpc32_blr_returns_primary_r3_not_link_target() {
    let mut options = preview_options_for(CallingConvention::PowerPc32);
    options.format = "ELF32".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.is_64bit = false;

    let r3 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x0c,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r4 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x10,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let lr = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x1020,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x1000,
                    output: Some(r3.clone()),
                    inputs: vec![r4, r3],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x1004,
                    output: None,
                    inputs: vec![lr],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "op_sub", 0x1000, &options).expect("preview render");
    assert!(
        code.contains("int op_sub(int param_1, int param_2)"),
        "{code}"
    );
    assert!(code.contains("return param_2 - param_1;"), "{code}");
    assert!(!code.contains("return LR"), "{code}");
}

#[test]
fn arm32_direct_call_recovers_r0_argument() {
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.format = "ELF32".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.is_64bit = false;

    let r0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x100014,
                    output: Some(r0.clone()),
                    inputs: vec![r0.clone(), cst(1, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Call,
                    address: 0x100018,
                    output: None,
                    inputs: vec![cst(0x100000, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x10001c,
                    output: None,
                    inputs: vec![cst(0, 4), r0],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code =
        render_mlil_preview(&func, "recursive_fib", 0x100000, &options).expect("preview render");
    assert!(code.contains("sub_100000(param_1 - 1)"), "{code}");
}

#[test]
fn arm32_direct_call_materializes_r0_result() {
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.format = "ELF32".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.is_64bit = false;

    let r0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r1 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x24,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Call,
                    address: 0x100018,
                    output: None,
                    inputs: vec![cst(0x100100, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x10001c,
                    output: Some(r0.clone()),
                    inputs: vec![r0.clone(), r1],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x100020,
                    output: None,
                    inputs: vec![cst(0, 4), r0],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "caller", 0x100000, &options).expect("preview render");
    // Call result may stay on the ABI return surface (`r0 = f(); return r0 + …`)
    // or fold into a single expression.
    assert!(
        code.contains("return sub_100100() + param_2;")
            || (code.contains("sub_100100()")
                && code.contains("return")
                && (code.contains("+ param_2") || code.contains("+param_2"))),
        "{code}"
    );
}

#[test]
fn arm32_r1_r0_pair_materializes_u64_return() {
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.format = "ELF32".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.is_64bit = false;

    let r0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r1 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x24,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let lr = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x58,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = uniq(0x2000, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100040,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x100040,
                    output: Some(r0.clone()),
                    inputs: vec![r0.clone(), cst(1, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x100044,
                    output: Some(r1.clone()),
                    inputs: vec![r1, cst(2, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x100048,
                    output: Some(ret_target.clone()),
                    inputs: vec![lr, cst(0xffff_fffe, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Call,
                    address: 0x100048,
                    output: None,
                    inputs: vec![ret_target.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Return,
                    address: 0x100048,
                    output: None,
                    inputs: vec![ret_target],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "u64_pair", 0x100040, &options).expect("preview render");
    assert!(
        code.contains("unsigned long long u64_pair(int param_1, int param_2)"),
        "{code}"
    );
    // The pair is two zero extensions (PIECE). `param_1 + 1` is an `int`, so
    // a bare `(unsigned long long)` would sign-extend it and a negative low
    // word would set every bit of the high one; the `(uint)` view keeps the
    // halves apart.
    assert!(
        code.contains(
            "return (unsigned long long)(uint)(param_2 + 2) << 32 | \
             (unsigned long long)(uint)(param_1 + 1);"
        ),
        "{code}"
    );
}

#[test]
fn arm32_address_in_r1_does_not_force_u64_return() {
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.format = "ELF32".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.is_64bit = false;
    options
        .relocation_names
        .insert(0x100044, "math_sink".to_string());

    let r0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r1 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x24,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let lr = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x58,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = uniq(0x2000, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100040,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x100040,
                    output: Some(r0.clone()),
                    inputs: vec![r0.clone(), cst(1, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Load,
                    address: 0x100044,
                    output: Some(r1),
                    inputs: vec![cst(0, 4), cst(0x2000, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x100048,
                    output: Some(ret_target.clone()),
                    inputs: vec![lr, cst(0xffff_fffe, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Call,
                    address: 0x100048,
                    output: None,
                    inputs: vec![ret_target.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Return,
                    address: 0x100048,
                    output: None,
                    inputs: vec![ret_target],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "math_like", 0x100040, &options).expect("preview render");
    assert!(code.contains("int math_like(int param_1)"), "{code}");
    assert!(code.contains("return param_1 + 1;"), "{code}");
    assert!(!code.contains("unsigned long long math_like"), "{code}");
    assert!(
        !code.contains("return (unsigned long long)&math_sink << 32"),
        "{code}"
    );
}

/// `add r1, r1, r0; add r0, r1, #1; bx lr` is what clang -O2 emits for
/// `uint64_t f(uint32_t a, uint32_t b) { uint32_t t = a + b; return
/// ((uint64_t)t << 32) | (t + 1); }`, so a read of r1 after its definition is
/// no proof that r1 is scratch. The same bytes may be a 32-bit function whose
/// r1 is dead; only a caller can tell. Printing the pair keeps both halves.
#[test]
fn arm32_r1_read_after_def_keeps_u64_return_pair() {
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.format = "ELF32".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.is_64bit = false;

    let r0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r1 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x24,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let lr = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x58,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = uniq(0x2000, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100040,
            successors: vec![],
            ops: vec![
                // r1 = param_2 + param_1: the high half, also read below.
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x100040,
                    output: Some(r1.clone()),
                    inputs: vec![r1.clone(), r0.clone()],
                    asm_mnemonic: None,
                },
                // r0 = r1 + 1.
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x100044,
                    output: Some(r0),
                    inputs: vec![r1, cst(1, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x100048,
                    output: Some(ret_target.clone()),
                    inputs: vec![lr, cst(0xffff_fffe, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Call,
                    address: 0x100048,
                    output: None,
                    inputs: vec![ret_target.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Return,
                    address: 0x100048,
                    output: None,
                    inputs: vec![ret_target],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code =
        render_mlil_preview(&func, "hi_then_lo", 0x100040, &options).expect("preview render");
    assert!(code.contains("unsigned long long hi_then_lo"), "{code}");
    assert!(code.contains("<< 32"), "{code}");
}

#[test]
fn sysv_x64_return_pair_composes_rax_rdx_and_rejects_dual_write_or_consumed_reg() {
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 8;
    options.is_64bit = true;

    let reg64 = |offset: u64| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let (rax, rdx, rsi, rdi) = (reg64(0x0), reg64(0x10), reg64(0x30), reg64(0x38));

    // Positive: distinct writes to rax and rdx with no later reads.
    let pair_func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(rax.clone()),
                    inputs: vec![rdi.clone()],
                    asm_mnemonic: Some("mov rax, rdi".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1003,
                    output: Some(rdx.clone()),
                    inputs: vec![rsi.clone()],
                    asm_mnemonic: Some("mov rdx, rsi".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x1006,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("ret".to_string()),
                },
            ],
        }],
    };
    let code = render_mlil_preview(&pair_func, "pair_ret", 0x1000, &options).expect("pair render");
    assert!(code.contains("unsigned __int128 pair_ret"), "{code}");
    assert!(code.contains("<< 64"), "{code}");

    // Negative: single-instruction dual write (e.g. mul/div) at the same address.
    let dual_write = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(rax.clone()),
                    inputs: vec![rdi.clone()],
                    asm_mnemonic: Some("idiv rsi".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(rdx.clone()),
                    inputs: vec![rsi.clone()],
                    asm_mnemonic: Some("idiv rsi".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x1003,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("ret".to_string()),
                },
            ],
        }],
    };
    let dual_code =
        render_mlil_preview(&dual_write, "dual_ret", 0x1000, &options).expect("dual render");
    assert!(!dual_code.contains("unsigned __int128"), "{dual_code}");

    // Negative: rdx consumed by a later instruction before ret.
    let consumed = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(rax),
                    inputs: vec![rdi],
                    asm_mnemonic: Some("mov rax, rdi".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1003,
                    output: Some(rdx.clone()),
                    inputs: vec![rsi.clone()],
                    asm_mnemonic: Some("mov rdx, rsi".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Store,
                    address: 0x1006,
                    output: None,
                    inputs: vec![cst(3, 8), rsi, rdx],
                    asm_mnemonic: Some("mov [rsi], rdx".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x1009,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("ret".to_string()),
                },
            ],
        }],
    };
    let consumed_code =
        render_mlil_preview(&consumed, "consumed_ret", 0x1000, &options).expect("consumed render");
    assert!(
        !consumed_code.contains("unsigned __int128"),
        "{consumed_code}"
    );
}

#[test]
fn arm32_branchind_tail_call_recovers_function_pointer_call() {
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.format = "ELF32".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.is_64bit = false;

    let r0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r1 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x24,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r2 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x28,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r3 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x2c,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let target = uniq(0x3000, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x10005c,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x10005c,
                    output: Some(r3.clone()),
                    inputs: vec![r0.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100060,
                    output: Some(r0.clone()),
                    inputs: vec![r1.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100064,
                    output: Some(r1),
                    inputs: vec![r2],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Call,
                    address: 0x100068,
                    output: None,
                    inputs: vec![cst(0x3e, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x100068,
                    output: Some(target.clone()),
                    inputs: vec![r3, cst(0xffff_fffe, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0x100068,
                    output: None,
                    inputs: vec![target],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code =
        render_mechanical_preview(&func, "apply_op", 0x10005c, &options).expect("preview render");
    assert!(
        code.contains("return ((uint (*)(uint, uint))param_1)(param_2, param_3);")
            || (code.contains("return")
                && code.contains("param_1")
                && code.contains("param_2")
                && code.contains("param_3")
                && (code.contains("(*)()") || code.contains("(*)("))),
        "{code}"
    );
    assert!(!code.contains("sub_3e"), "{code}");
    assert!(!code.contains("__fission_branchind"), "{code}");
}

#[test]
fn arm32_link_register_target_without_r0_def_is_void_return() {
    let mut options = preview_options_for(CallingConvention::Arm32);
    options.format = "ELF32".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.is_64bit = false;

    let lr = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x58,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = uniq(0x2000, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x10003c,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x10003c,
                    output: Some(ret_target.clone()),
                    inputs: vec![lr, cst(0xffff_fffe, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Call,
                    address: 0x10003c,
                    output: None,
                    inputs: vec![ret_target.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x10003c,
                    output: None,
                    inputs: vec![ret_target],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "leaf_void", 0x10003c, &options).expect("preview render");
    assert!(code.contains("void leaf_void(void)"), "{code}");
    assert!(code.contains("return;"), "{code}");
    assert!(!code.contains("sub_"), "{code}");
    assert!(!code.contains("return lr"), "{code}");
}

#[test]
fn aarch64_return_link_register_input_is_control_target_not_value() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let x30 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x40f0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x100000,
                output: None,
                inputs: vec![cst(0, 8), x30],
                asm_mnemonic: None,
            }],
        }],
    };

    let code = render_mlil_preview(&func, "leaf_void", 0x100000, &options).expect("preview render");
    assert!(code.contains("void leaf_void(void)"), "{code}");
    assert!(code.contains("return;"), "{code}");
    assert!(!code.contains("return x30;"), "{code}");
}

#[test]
fn aarch64_return_target_copy_input_is_control_target_not_value() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let x30 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x40f0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100000,
                    output: Some(ret_target.clone()),
                    inputs: vec![x30],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x100000,
                    output: None,
                    inputs: vec![ret_target],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "leaf_void", 0x100000, &options).expect("preview render");
    assert!(code.contains("void leaf_void(void)"), "{code}");
    assert!(code.contains("return;"), "{code}");
    assert!(!code.contains("return x30;"), "{code}");
}

#[test]
fn aarch64_ret_link_register_copy_is_not_return_value() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let x0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x4000,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let w0 = Varnode {
        size: 4,
        ..x0.clone()
    };
    let w1 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x4008,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let x30 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x40f0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let tmp = uniq(0x1000, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x10004c,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x10004c,
                    output: Some(tmp.clone()),
                    inputs: vec![w1, w0],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x10004c,
                    output: Some(x0),
                    inputs: vec![tmp],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100050,
                    output: Some(ret_target),
                    inputs: vec![x30.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x100050,
                    output: None,
                    inputs: vec![cst(0, 8), x30],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "op_add", 0x10004c, &options).expect("preview render");
    assert!(code.contains("return param_2 + param_1;"), "{code}");
    assert!(!code.contains("return x30;"), "{code}");
}

#[test]
fn aarch64_return_only_join_inlines_predecessor_return_values() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let x0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x4000,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let w0 = Varnode {
        size: 4,
        ..x0.clone()
    };
    let x30 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x40f0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let cond = uniq(0x2000, 1);
    let add_tmp = uniq(0x2100, 4);
    let xor_tmp = uniq(0x2200, 4);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![2, 1],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1000,
                    output: None,
                    inputs: vec![cst(0x1020, 8), cond],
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
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1010,
                        output: Some(add_tmp.clone()),
                        inputs: vec![w0.clone(), cst(10, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x1010,
                        output: Some(x0.clone()),
                        inputs: vec![add_tmp],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1014,
                        output: None,
                        inputs: vec![cst(0x1030, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![3],
                ops: vec![
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::IntXor,
                        address: 0x1020,
                        output: Some(xor_tmp.clone()),
                        inputs: vec![w0, cst(0xaaaa, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x1020,
                        output: Some(x0),
                        inputs: vec![xor_tmp],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x1030,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1030,
                        output: Some(ret_target),
                        inputs: vec![x30.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 7,
                        opcode: PcodeOpcode::Return,
                        address: 0x1030,
                        output: None,
                        inputs: vec![cst(0, 8), x30],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let code = crate::midend::render_mechanical_preview(&func, "return_join", 0x1000, &options)
        .expect("preview render");
    assert!(code.contains("param_1 + 10"), "{code}");
    assert!(code.contains("param_1 ^ 43690"), "{code}");
    assert!(
        code.contains("return tmp_2000 ?")
            || code.contains("return iVar0")
            || code.contains("return uVar2"),
        "{code}"
    );
    assert!(!code.contains("block_1030:"), "{code}");
    assert!(!code.contains("goto block_1030"), "{code}");
}

#[test]
fn aarch64_return_join_with_terminal_store_does_not_synthesize_live_return() {
    let mut options = aarch64_preview_options();
    options.force_linear_structuring = true;
    options
        .global_names
        .insert(0x2000, "control_sink".to_string());

    let x0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x4000,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let w0 = Varnode {
        size: 4,
        ..x0.clone()
    };
    let x30 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x40f0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let add_tmp = uniq(0x2400, 4);
    let store_ptr = uniq(0x2500, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1040,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1040,
                        output: Some(add_tmp.clone()),
                        inputs: vec![w0.clone(), cst(10, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x1040,
                        output: Some(x0),
                        inputs: vec![add_tmp],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1044,
                        output: None,
                        inputs: vec![cst(0x1050, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1050,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1050,
                        output: Some(store_ptr.clone()),
                        inputs: vec![cst(0x2000, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Store,
                        address: 0x1054,
                        output: None,
                        inputs: vec![cst(3, 8), store_ptr, w0],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1058,
                        output: Some(ret_target),
                        inputs: vec![x30.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Return,
                        address: 0x1058,
                        output: None,
                        inputs: vec![x30],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let code = render_mlil_preview(&func, "store_sink", 0x1040, &options).expect("preview render");
    assert!(code.contains("void store_sink"), "{code}");
    assert!(code.contains("return;"), "{code}");
    assert!(!code.contains("return param_1"), "{code}");
}

#[test]
fn aarch64_return_join_with_exact_x0_store_preserves_predecessor_return() {
    let mut options = aarch64_preview_options();
    options.force_linear_structuring = true;
    options
        .global_names
        .insert(0x2000, "result_sink".to_string());

    let x0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x4000,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let x30 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x40f0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let store_ptr = uniq(0x2600, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1060,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1060,
                        output: Some(x0.clone()),
                        inputs: vec![x0.clone(), cst(10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1064,
                        output: None,
                        inputs: vec![cst(0x1070, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1070,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1070,
                        output: Some(store_ptr.clone()),
                        inputs: vec![cst(0x2000, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Store,
                        address: 0x1074,
                        output: None,
                        inputs: vec![cst(3, 8), store_ptr, x0.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1078,
                        output: Some(ret_target),
                        inputs: vec![x30.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::Return,
                        address: 0x1078,
                        output: None,
                        inputs: vec![x30],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let code =
        crate::midend::render_mechanical_preview(&func, "store_and_return", 0x1060, &options)
            .expect("preview render");
    assert!(code.contains("long long store_and_return"), "{code}");
    assert!(code.contains("xVar0 = param_1 + 10;"), "{code}");
    assert!(code.contains("result_sink = xVar0;"), "{code}");
    assert!(code.contains("return xVar0;"), "{code}");
}

#[test]
fn win64_return_target_load_without_return_register_def_is_void() {
    let options = preview_options();
    let rsp = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x288,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x140001000,
                successors: vec![1],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x140001000,
                    output: None,
                    inputs: vec![cst(0x140001010, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x140001010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Load,
                        address: 0x140001010,
                        output: Some(ret_target.clone()),
                        inputs: vec![cst(3, 8), rsp],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Return,
                        address: 0x140001010,
                        output: None,
                        inputs: vec![ret_target],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let code =
        render_mlil_preview(&func, "leaf_void", 0x140001000, &options).expect("preview render");
    assert!(code.contains("void leaf_void"), "{code}");
    assert!(code.contains("return;"), "{code}");
    assert!(!code.contains("return rax"), "{code}");
}

fn aarch64_preview_options() -> MlilPreviewOptions {
    let mut options = preview_options_for(CallingConvention::AArch64);
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;
    apply_cspec_for_convention(&mut options);
    options
}

fn aarch64_reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

#[test]
fn callother_uses_userop_intrinsic_target_not_sub_fallback() {
    let options = aarch64_preview_options();
    let w0 = aarch64_reg(0x4000, 4);
    let w1 = aarch64_reg(0x4008, 4);
    let out = uniq(0x500, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100068,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CallOther,
                    address: 0x100068,
                    output: Some(out.clone()),
                    inputs: vec![cst(126, 4), w0, w1],
                    asm_mnemonic: Some("synthetic userop".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x10006c,
                    output: None,
                    inputs: vec![out],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code =
        render_mlil_preview(&func, "userop_expr", 0x100068, &options).expect("preview render");
    assert!(code.contains("__pcodeop_126(param_1, param_2)"), "{code}");
    assert!(!code.contains("sub_126"), "{code}");
}

#[test]
fn aarch64_branchind_tail_call_recovers_function_pointer_call() {
    let options = aarch64_preview_options();

    let x0 = aarch64_reg(0x4000, 8);
    let w0 = aarch64_reg(0x4000, 4);
    let w1 = aarch64_reg(0x4008, 4);
    let w2 = aarch64_reg(0x4010, 4);
    let x3 = aarch64_reg(0x4018, 8);
    let branch_target = aarch64_reg(0, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100068,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100068,
                    output: Some(x3.clone()),
                    inputs: vec![x0],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x10006c,
                    output: Some(w0.clone()),
                    inputs: vec![w1.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100070,
                    output: Some(w1),
                    inputs: vec![w2],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100074,
                    output: Some(branch_target.clone()),
                    inputs: vec![x3],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0x100074,
                    output: None,
                    inputs: vec![branch_target],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code =
        render_mechanical_preview(&func, "apply_op", 0x100068, &options).expect("preview render");
    assert!(
        code.contains("return ((unsigned long long (*)(uint, uint))param_1)(param_2, param_3);")
            || (code.contains("return")
                && code.contains("param_1")
                && code.contains("param_2")
                && code.contains("param_3")
                && (code.contains("(*)()") || code.contains("(*)("))),
        "{code}"
    );
    assert!(!code.contains("__fission_branchind"), "{code}");
}

#[test]
fn aarch64_same_block_wide_const_copy_overrides_dominating_register_alias() {
    let options = aarch64_preview_options();

    let w0 = aarch64_reg(0x4000, 4);
    let x0 = aarch64_reg(0x4000, 8);
    let x8 = aarch64_reg(0x4040, 8);
    let w8 = aarch64_reg(0x4040, 4);
    let x30 = aarch64_reg(0x40f0, 8);
    let ret_target = aarch64_reg(0, 8);
    let cond = uniq(0x5100, 1);
    let modulo_like = uniq(0x5200, 4);
    let xor_tmp = uniq(0x5300, 4);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntSub,
                        address: 0x1000,
                        output: Some(modulo_like.clone()),
                        inputs: vec![w0.clone(), cst(5, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x1000,
                        output: Some(x8.clone()),
                        inputs: vec![modulo_like],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1004,
                        output: None,
                        inputs: vec![cst(0x1010, 8), cond],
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
                        seq_num: 3,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1010,
                        output: Some(x8),
                        inputs: vec![cst(0xaaaa, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::IntXor,
                        address: 0x1014,
                        output: Some(xor_tmp.clone()),
                        inputs: vec![w0, w8],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x1014,
                        output: Some(x0),
                        inputs: vec![xor_tmp],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1018,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1018,
                        output: Some(ret_target),
                        inputs: vec![x30.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 7,
                        opcode: PcodeOpcode::Return,
                        address: 0x1018,
                        output: None,
                        inputs: vec![cst(0, 8), x30],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let code = render_mlil_preview(&func, "const_alias", 0x1000, &options).expect("preview render");
    assert!(code.contains("param_1 ^ 43690"), "{code}");
    assert!(
        !code.contains("param_1 ^ (uint)(param_1 - 5)") && !code.contains("param_1 ^ xVar"),
        "{code}"
    );
}

#[test]
fn aarch64_join_return_preserves_predecessor_local_const_alias() {
    let options = aarch64_preview_options();

    let w0 = aarch64_reg(0x4000, 4);
    let x0 = aarch64_reg(0x4000, 8);
    let x8 = aarch64_reg(0x4040, 8);
    let w8 = aarch64_reg(0x4040, 4);
    let x30 = aarch64_reg(0x40f0, 8);
    let ret_target = aarch64_reg(0, 8);
    let cond = uniq(0x6100, 1);
    let stale_x8 = uniq(0x6200, 4);
    let add_tmp = uniq(0x6300, 4);
    let xor_tmp = uniq(0x6400, 4);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![2, 1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntSub,
                        address: 0x1000,
                        output: Some(stale_x8.clone()),
                        inputs: vec![w0.clone(), cst(5, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x1000,
                        output: Some(x8.clone()),
                        inputs: vec![stale_x8],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1004,
                        output: None,
                        inputs: vec![cst(0x1020, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![3],
                ops: vec![
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1010,
                        output: Some(add_tmp.clone()),
                        inputs: vec![w0.clone(), cst(10, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x1010,
                        output: Some(x0.clone()),
                        inputs: vec![add_tmp],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1014,
                        output: None,
                        inputs: vec![cst(0x1030, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![3],
                ops: vec![
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1020,
                        output: Some(x8),
                        inputs: vec![cst(0xaaaa, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 7,
                        opcode: PcodeOpcode::IntXor,
                        address: 0x1024,
                        output: Some(xor_tmp.clone()),
                        inputs: vec![w0, w8],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 8,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x1024,
                        output: Some(x0),
                        inputs: vec![xor_tmp],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x1030,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 9,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1030,
                        output: Some(ret_target),
                        inputs: vec![x30.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 10,
                        opcode: PcodeOpcode::Return,
                        address: 0x1030,
                        output: None,
                        inputs: vec![cst(0, 8), x30],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let code =
        render_mlil_preview(&func, "join_const_alias", 0x1000, &options).expect("preview render");
    assert!(code.contains("param_1 + 10"), "{code}");
    assert!(code.contains("param_1 ^ 43690"), "{code}");
    assert!(
        !code.contains("param_1 ^ (uint)(param_1 - 5)") && !code.contains("param_1 ^ xVar"),
        "{code}"
    );
}

#[test]
fn aarch64_instruction_local_conditional_merge_returns_both_values() {
    let mut options = preview_options_for(CallingConvention::AArch64);
    options.format = "ELF64".to_string();
    options.pe_x64_only = false;

    let w0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x4000,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let x0 = Varnode {
        size: 8,
        ..w0.clone()
    };
    let w1 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x4008,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let x8 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x4040,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let w8 = Varnode {
        size: 4,
        ..x8.clone()
    };
    let cond = uniq(0x5200, 1);
    let diff = uniq(0x7b600, 4);
    let selected = uniq(0x39c00, 4);
    let negated = uniq(0x39c00, 4);
    let x30 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x40f0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let ret_target = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x100054,
                successors: vec![2, 1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntSub,
                        address: 0x100054,
                        output: Some(diff.clone()),
                        inputs: vec![w0, w1],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x100054,
                        output: Some(x8.clone()),
                        inputs: vec![diff.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Int2Comp,
                        address: 0x100058,
                        output: Some(negated),
                        inputs: vec![w8.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x100058,
                        output: None,
                        inputs: vec![cst(2, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x100058,
                successors: vec![2],
                ops: vec![PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100058,
                    output: Some(selected.clone()),
                    inputs: vec![w8],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x100058,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x100058,
                        output: Some(x0),
                        inputs: vec![selected],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Copy,
                        address: 0x10005c,
                        output: Some(ret_target),
                        inputs: vec![x30.clone()],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 7,
                        opcode: PcodeOpcode::Return,
                        address: 0x10005c,
                        output: None,
                        inputs: vec![cst(0, 8), x30],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let code = crate::midend::render_mechanical_preview(&func, "op_sub", 0x100054, &options)
        .expect("preview render");
    assert!(!code.contains("__fission_branchind"), "{code}");
    assert!(!code.contains("var_39c00"), "{code}");
    assert!(
        code.contains("return -(uint)(param_1 - param_2);"),
        "{code}"
    );
    assert!(code.contains("return param_1 - param_2;"), "{code}");
}

// ── Non-param registers must always use hardware names ─────────────────────────

#[test]
fn rax_is_never_a_param() {
    for abi in [
        CallingConvention::WindowsX64,
        CallingConvention::SystemVAmd64,
        CallingConvention::AArch64,
    ] {
        if abi == CallingConvention::AArch64 {
            let (name, idx) = reg_param(0x00, 8, abi).unwrap();
            assert_eq!(name, "pc");
            assert_eq!(idx, None);
        } else {
            let (name, idx) = reg_param(0x00, 8, abi).unwrap();
            assert_eq!(name, "rax", "rax should stay 'rax' in {abi:?}");
            assert_eq!(idx, None, "rax must not be a param in {abi:?}");
        }
    }
}

#[test]
fn rsp_is_never_a_param() {
    for abi in [
        CallingConvention::WindowsX64,
        CallingConvention::SystemVAmd64,
        CallingConvention::AArch64,
    ] {
        if abi == CallingConvention::AArch64 {
            assert!(reg_param(0x20, 8, abi).is_none());
        } else {
            let (name, idx) = reg_param(0x20, 8, abi).unwrap();
            assert_eq!(name, "rsp");
            assert_eq!(idx, None);
        }
    }
}

#[test]
fn unknown_offset_returns_none() {
    for abi in [
        CallingConvention::WindowsX64,
        CallingConvention::SystemVAmd64,
        CallingConvention::AArch64,
    ] {
        assert!(reg_param(0xDEAD, 8, abi).is_none());
    }
}

// ── x86-64 SLA register names are ABI-independent ─────────────────────────────

#[test]
fn ghidra_reg_name_is_hardware_canonical() {
    let namer = register_namer_for_abi(CallingConvention::WindowsX64);
    assert_eq!(namer.hw_name_at(0x00, 8), Some("rax".to_string()));
    assert_eq!(namer.hw_name_at(0x08, 8), Some("rcx".to_string()));
    assert_eq!(namer.hw_name_at(0x10, 8), Some("rdx".to_string()));
    assert_eq!(namer.hw_name_at(0x30, 8), Some("rsi".to_string()));
    assert_eq!(namer.hw_name_at(0x38, 8), Some("rdi".to_string()));
    assert_eq!(namer.hw_name_at(0x80, 8), Some("r8".to_string()));
    assert_eq!(namer.hw_name_at(0x88, 8), Some("r9".to_string()));
    assert_eq!(namer.hw_name_at(0xDEAD, 8), None);
}

#[test]
fn abi_state_classifies_win64_home_slot() {
    let abi = abi_state_for(CallingConvention::WindowsX64, 0x40);
    assert_eq!(
        abi.classify_stack_slot_origin(StackBase::Rsp, 0x40),
        NirBindingOrigin::HomeSlot(0x40)
    );
    assert_eq!(
        abi.classify_stack_slot_origin(StackBase::Rsp, 0x20),
        NirBindingOrigin::StackOffset(0x20)
    );
}

#[test]
fn abi_state_recovers_win64_stack_arg_index_from_cspec() {
    let abi = AbiState::new_with_cspec(
        CallingConvention::WindowsX64,
        true,
        8,
        0x40,
        Some(vec![0x08, 0x10, 0x80, 0x88]),
        Some(40),
        Some(8),
    );
    assert_eq!(abi.stack_argument_index(0x20), Some(0));
    assert_eq!(abi.stack_argument_index(0x28), Some(1));
    assert_eq!(abi.stack_argument_index(0x18), None);
}

#[test]
fn x64_incoming_stack_slots_follow_cspec_register_and_frame_layout() {
    let sysv = AbiState::new_with_cspec(
        CallingConvention::SystemVAmd64,
        true,
        8,
        0x1f8,
        Some(vec![0x38, 0x30, 0x10, 0x08, 0x80, 0x88]),
        Some(8),
        Some(8),
    );
    assert_eq!(
        sysv.incoming_stack_parameter_index_from_entry_offset(0x08),
        Some(6)
    );
    assert_eq!(
        sysv.incoming_stack_parameter_index_from_entry_offset(0x10),
        Some(7)
    );
    assert_eq!(
        sysv.incoming_stack_parameter_index_from_entry_offset(0x04),
        None
    );
    assert_eq!(
        sysv.incoming_stack_parameter_index_from_entry_offset(0x0c),
        None
    );
    assert_eq!(
        sysv.classify_stack_slot_origin(StackBase::Rsp, 0x200),
        NirBindingOrigin::StackOffset(0x200)
    );

    let win64 = AbiState::new_with_cspec(
        CallingConvention::WindowsX64,
        true,
        8,
        0x40,
        Some(vec![0x08, 0x10, 0x80, 0x88]),
        Some(40),
        Some(8),
    );
    assert_eq!(
        win64.incoming_stack_parameter_index_from_entry_offset(0x28),
        Some(4)
    );
    assert_eq!(
        win64.classify_stack_slot_origin(StackBase::Rsp, 0x48),
        NirBindingOrigin::HomeSlot(0x48)
    );
}

#[test]
fn x86_32_incoming_stack_slots_follow_frame_base_and_cspec_layout() {
    let framed =
        abi_state_for(CallingConvention::X86_32, 0x14).with_frame_pointer_established(true);
    assert_eq!(
        framed.classify_stack_slot_origin(StackBase::Rbp, 0x08),
        NirBindingOrigin::ParamIndex(0)
    );
    assert_eq!(
        framed.classify_stack_slot_origin(StackBase::Rbp, 0x0c),
        NirBindingOrigin::ParamIndex(1)
    );
    assert_eq!(
        framed.classify_stack_slot_origin(StackBase::Rbp, 0x04),
        NirBindingOrigin::StackOffset(0x04)
    );
    assert_eq!(
        framed.classify_stack_slot_origin(StackBase::Rsp, 0x18),
        NirBindingOrigin::ParamIndex(0)
    );
    assert_eq!(
        framed.classify_stack_slot_origin(StackBase::Rsp, 0x1c),
        NirBindingOrigin::ParamIndex(1)
    );
    assert_eq!(
        framed.classify_stack_slot_origin(StackBase::Rsp, 0x14),
        NirBindingOrigin::StackOffset(0x14)
    );

    let frameless = abi_state_for(CallingConvention::X86_32, 0x14);
    assert_eq!(
        frameless.classify_stack_slot_origin(StackBase::Rbp, 0x08),
        NirBindingOrigin::StackOffset(0x08)
    );

    let win64 = abi_state_for(CallingConvention::WindowsX64, 0x14);
    assert_ne!(
        win64.classify_stack_slot_origin(StackBase::Rbp, 0x08),
        NirBindingOrigin::ParamIndex(0)
    );
}

#[test]
fn x86_32_incoming_stack_load_becomes_formal_parameter() {
    let options = preview_options_for(CallingConvention::X86_32);
    let eax = reg(0x00, 4);
    let stack_ptr = uniq(0x500, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x400fff,
                    output: Some(reg(0x14, 4)),
                    inputs: vec![reg(0x10, 4)],
                    asm_mnemonic: Some("COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Load,
                    address: 0x401000,
                    output: Some(eax.clone()),
                    inputs: vec![cst(3, 4), stack_ptr],
                    asm_mnemonic: Some("MOV EAX,dword ptr [EBP + 0x8]".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x401003,
                    output: None,
                    inputs: vec![cst(0, 4), eax],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "stack_param", 0x401000, &options)
        .expect("x86-32 stack parameter preview");
    assert!(code.contains("stack_param(uint param_1)"), "{code}");
    assert!(
        code.contains("return param_1;")
            || (code.contains("= param_1;") && code.contains("return ")),
        "{code}"
    );
    assert!(!code.contains("param_8;"), "{code}");
}

#[test]
fn sysv_x64_incoming_stack_load_becomes_seventh_formal_parameter() {
    let options = preview_options_for(CallingConvention::SystemVAmd64);
    assert_eq!(options.cspec_param_offsets.as_ref().map(Vec::len), Some(6));
    assert_eq!(options.cspec_stack_arg_base, Some(8));
    let rbp = reg(0x28, 8);
    let rsp = reg(0x20, 8);
    let eax = reg(0x00, 4);
    let stack_ptr = uniq(0x500, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x401000,
                    output: Some(rsp.clone()),
                    inputs: vec![rsp.clone(), cst(8, 8)],
                    asm_mnemonic: Some("INT_SUB".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Store,
                    address: 0x401000,
                    output: None,
                    inputs: vec![cst(3, 4), rsp.clone(), rbp.clone()],
                    asm_mnemonic: Some("STORE".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x401000,
                    output: Some(rbp.clone()),
                    inputs: vec![rsp],
                    asm_mnemonic: Some("COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x401003,
                    output: Some(stack_ptr.clone()),
                    inputs: vec![rbp, cst(0x10, 8)],
                    asm_mnemonic: Some("INT_ADD".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Load,
                    address: 0x401006,
                    output: Some(eax.clone()),
                    inputs: vec![cst(3, 4), stack_ptr],
                    asm_mnemonic: Some("LOAD".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Return,
                    address: 0x401009,
                    output: None,
                    inputs: vec![cst(0, 8), eax],
                    asm_mnemonic: Some("RETURN".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "stack_param", 0x401000, &options)
        .expect("SysV x64 stack parameter preview");
    assert!(code.contains("param_7"), "{code}");
    assert!(
        code.contains("return param_7;")
            || (code.contains("= param_7;") && code.contains("return ")),
        "{code}"
    );
}

#[test]
fn arm32_incoming_stack_load_becomes_fifth_formal_parameter() {
    let options = preview_options_for(CallingConvention::Arm32);
    assert_eq!(options.cspec_param_offsets.as_ref().map(Vec::len), Some(4));
    assert_eq!(options.cspec_stack_arg_base, Some(0));
    assert_eq!(options.pointer_size, 4);

    let sp = reg(0x54, 4);
    let loaded = uniq(0x600, 4);
    let result = reg(0x20, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x0800_1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Load,
                    address: 0x0800_1000,
                    output: Some(loaded.clone()),
                    inputs: vec![cst(3, 4), sp],
                    asm_mnemonic: Some("LDR value,[SP,#0]".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x0800_1004,
                    output: Some(result.clone()),
                    inputs: vec![loaded],
                    asm_mnemonic: Some("COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x0800_1008,
                    output: None,
                    inputs: vec![cst(0, 4), result],
                    asm_mnemonic: Some("RETURN".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "arm32_stack_param", 0x0800_1000, &options)
        .expect("ARM32 stack parameter preview");
    assert!(code.contains("param_5"), "{code}");
    assert!(
        code.contains("return param_5;")
            || (code.contains("= param_5;") && code.contains("return ")),
        "{code}"
    );
}

#[test]
fn arm32_incoming_stack_load_follows_a_materialized_prologue_immediate() {
    let options = preview_options_for(CallingConvention::Arm32);
    let sp = reg(0x54, 4);
    let frame_sp = uniq(0x700, 4);
    let frame_size = uniq(0x704, 4);
    let stack_address = uniq(0x708, 4);
    let loaded = uniq(0x70c, 1);
    let result = reg(0x20, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x0800_1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x0800_1000,
                    output: Some(frame_sp.clone()),
                    inputs: vec![sp.clone()],
                    asm_mnemonic: Some("PUSH SP COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x0800_1000,
                    output: Some(frame_size.clone()),
                    inputs: vec![cst(0x44, 4)],
                    asm_mnemonic: Some("MOV TEMP,#0x44".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x0800_1002,
                    output: Some(sp.clone()),
                    inputs: vec![frame_sp, frame_size],
                    asm_mnemonic: Some("SUB SP,TEMP".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x0800_1004,
                    output: Some(stack_address),
                    inputs: vec![sp, cst(0x44, 4)],
                    asm_mnemonic: Some("ADD ADDRESS,SP,#0x44".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Load,
                    address: 0x0800_1006,
                    output: Some(loaded.clone()),
                    inputs: vec![cst(3, 4), uniq(0x708, 4)],
                    asm_mnemonic: Some("LDRB VALUE,[SP,#0x44]".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x0800_1008,
                    output: Some(result.clone()),
                    inputs: vec![loaded],
                    asm_mnemonic: Some("UXTB R0,VALUE".to_string()),
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::Return,
                    address: 0x0800_100a,
                    output: None,
                    inputs: vec![cst(0, 4), result],
                    asm_mnemonic: Some("RETURN".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(
        &func,
        "arm32_materialized_stack_param",
        0x0800_1000,
        &options,
    )
    .expect("ARM32 materialized stack parameter preview");
    assert!(code.contains("param_5"), "{code}");
}

#[test]
fn arm32_overwritten_entry_stack_slot_does_not_become_formal_parameter() {
    let options = preview_options_for(CallingConvention::Arm32);
    let sp = reg(0x54, 4);
    let loaded = uniq(0x600, 4);
    let result = reg(0x20, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x0800_1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Store,
                    address: 0x0800_1000,
                    output: None,
                    inputs: vec![cst(3, 4), sp.clone(), cst(42, 4)],
                    asm_mnemonic: Some("STR value,[SP,#0]".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Load,
                    address: 0x0800_1004,
                    output: Some(loaded.clone()),
                    inputs: vec![cst(3, 4), sp],
                    asm_mnemonic: Some("LDR value,[SP,#0]".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x0800_1008,
                    output: Some(result.clone()),
                    inputs: vec![loaded],
                    asm_mnemonic: Some("COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x0800_100c,
                    output: None,
                    inputs: vec![cst(0, 4), result],
                    asm_mnemonic: Some("RETURN".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "arm32_local_stack", 0x0800_1000, &options)
        .expect("ARM32 overwritten stack slot preview");
    assert!(!code.contains("param_5"), "{code}");
}

#[test]
fn sysv_x64_overwritten_stack_slot_does_not_become_formal_parameter() {
    let options = preview_options_for(CallingConvention::SystemVAmd64);
    let rbp = reg(0x28, 8);
    let rsp = reg(0x20, 8);
    let eax = reg(0x00, 4);
    let stack_ptr = uniq(0x500, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x401000,
                    output: Some(rsp.clone()),
                    inputs: vec![rsp.clone(), cst(8, 8)],
                    asm_mnemonic: Some("INT_SUB".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Store,
                    address: 0x401000,
                    output: None,
                    inputs: vec![cst(3, 4), rsp.clone(), rbp.clone()],
                    asm_mnemonic: Some("STORE".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x401000,
                    output: Some(rbp.clone()),
                    inputs: vec![rsp],
                    asm_mnemonic: Some("COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x401003,
                    output: Some(stack_ptr.clone()),
                    inputs: vec![rbp, cst(0x10, 8)],
                    asm_mnemonic: Some("INT_ADD".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Store,
                    address: 0x401006,
                    output: None,
                    inputs: vec![cst(3, 4), stack_ptr.clone(), cst(42, 4)],
                    asm_mnemonic: Some("STORE".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Load,
                    address: 0x401009,
                    output: Some(eax.clone()),
                    inputs: vec![cst(3, 4), stack_ptr],
                    asm_mnemonic: Some("LOAD".to_string()),
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::Return,
                    address: 0x40100c,
                    output: None,
                    inputs: vec![cst(0, 8), eax],
                    asm_mnemonic: Some("RETURN".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "overwritten_stack_slot", 0x401000, &options)
        .expect("SysV x64 overwritten stack slot preview");
    assert!(!code.contains("param_7"), "{code}");
}

#[test]
fn loongarch32_a_registers_are_param_slots() {
    let (name, idx) = reg_param(0x110, 4, CallingConvention::LoongArch32).unwrap();
    assert_eq!(name, "param_1");
    assert_eq!(idx, Some(0));

    let (name, idx) = reg_param(0x12c, 4, CallingConvention::LoongArch32).unwrap();
    assert_eq!(name, "param_8");
    assert_eq!(idx, Some(7));

    let abi = abi_state_for(CallingConvention::LoongArch32, 0);
    assert_eq!(abi.param_slot_for_name("a0"), Some(0));
    assert_eq!(abi.param_slot_for_name("a7"), Some(7));
    assert_eq!(abi.param_slot_for_name("sp"), None);
    assert_eq!(abi.param_slot_for_name("fp"), None);
}

#[test]
fn loongarch32_alt_register_space_primary_return_is_a0() {
    let ret = Varnode {
        space_id: RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
        offset: 0x110,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    assert!(is_primary_return_for_abi(
        &ret,
        CallingConvention::LoongArch32
    ));
}

#[test]
fn mips32_a0_to_a3_are_params() {
    for slot in 0..4usize {
        let offset = 0x10 + (slot as u64 * 4);
        let (name, idx) = reg_param(offset, 4, CallingConvention::Mips32).unwrap();
        assert_eq!(name, format!("param_{}", slot + 1));
        assert_eq!(idx, Some(slot));
    }
}

#[test]
fn mips32_non_param_registers_are_named() {
    let (name, idx) = reg_param(0x74, 4, CallingConvention::Mips32).unwrap();
    assert_eq!(name, "sp");
    assert_eq!(idx, None);

    let (name, idx) = reg_param(0x78, 4, CallingConvention::Mips32).unwrap();
    assert_eq!(name, "s8");
    assert_eq!(idx, None);

    let (name, idx) = reg_param(0x7c, 4, CallingConvention::Mips32).unwrap();
    assert_eq!(name, "ra");
    assert_eq!(idx, None);
}

#[test]
fn mips32_param_slots_work_for_abi_state() {
    let abi = abi_state_for(CallingConvention::Mips32, 0);
    assert_eq!(abi.param_slot_for_name("a0"), Some(0));
    assert_eq!(abi.param_slot_for_name("a3"), Some(3));
    assert_eq!(abi.param_slot_for_name("sp"), None);
    assert_eq!(abi.param_slot_for_name("fp"), None);
    assert_eq!(abi.param_slot_for_name("ra"), None);
}

#[test]
fn mips32_primary_return_is_v0() {
    let ret = Varnode {
        space_id: RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
        offset: 0x08,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    assert!(is_primary_return_for_abi(&ret, CallingConvention::Mips32));
}

#[test]
fn riscv64_a0_to_a7_are_params_and_a0_is_return() {
    for slot in 0..8usize {
        let offset = 0x2050 + (slot as u64 * 8);
        let (name, idx) = reg_param(offset, 8, CallingConvention::RiscV64).unwrap();
        assert_eq!(name, format!("param_{}", slot + 1));
        assert_eq!(idx, Some(slot));
    }
    let (name, idx) = reg_param(0x2010, 8, CallingConvention::RiscV64).unwrap();
    assert_eq!(name, "sp");
    assert_eq!(idx, None);

    let (name, idx) = reg_param(0x2008, 8, CallingConvention::RiscV64).unwrap();
    assert_eq!(name, "ra");
    assert_eq!(idx, None);

    let ret = Varnode {
        space_id: RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
        offset: 0x2050,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    assert!(is_primary_return_for_abi(&ret, CallingConvention::RiscV64));
}

#[test]
fn riscv32_a0_to_a7_are_params_and_a0_is_return() {
    for slot in 0..8usize {
        let offset = 0x2028 + (slot as u64 * 4);
        let (name, idx) = reg_param(offset, 4, CallingConvention::RiscV32).unwrap();
        assert_eq!(name, format!("param_{}", slot + 1));
        assert_eq!(idx, Some(slot));
    }
    let (name, idx) = reg_param(0x2008, 4, CallingConvention::RiscV32).unwrap();
    assert_eq!(name, "sp");
    assert_eq!(idx, None);

    let ret = Varnode {
        space_id: RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
        offset: 0x2028,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    assert!(is_primary_return_for_abi(&ret, CallingConvention::RiscV32));
}

#[test]
fn mips32_guarded_trap_callother_does_not_surface_as_pcodeop() {
    let mut options = preview_options_for(CallingConvention::Mips32);
    options.format = "ELF32".to_string();
    options.pe_x64_only = false;
    options.pointer_size = 4;
    options.is_64bit = false;

    let a0 = Varnode {
        space_id: RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
        offset: 0x10,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let cond = uniq(0xc000, 1);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x100054,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntNotEqual,
                        address: 0x100054,
                        output: Some(cond.clone()),
                        inputs: vec![a0.clone(), cst(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x100054,
                        output: None,
                        inputs: vec![cst(2, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x100054,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::CallOther,
                        address: 0x100054,
                        output: None,
                        inputs: vec![cst(1, 4), cst(7, 2)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Return,
                        address: 0x100058,
                        output: None,
                        inputs: vec![a0],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let code = render_mechanical_preview(&func, "guarded_trap", 0x100054, &options)
        .expect("preview render");
    assert!(!code.contains("__fission_branchind"), "{code}");
    assert!(!code.contains("__pcodeop_1"), "{code}");
    assert!(code.contains("return param_1;"), "{code}");
}

#[test]
fn systemv_join_call_keeps_an_argument_each_path_restages_differently() {
    // call leaf; jcc; {mov esi, 0x11 | mov esi, 0x22}; join: mov edi, 7;
    // call target_fn(int, int). Both arms restage rsi after the call that
    // clobbered it, with different values: the second argument is the value
    // merged at the join. Dropping it printed `target_fn(7)`.
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let arm = |address: u64, value: i64| PcodeBasicBlock {
        index: 0,
        start_address: address,
        successors: vec![3],
        ops: vec![
            op(
                address,
                PcodeOpcode::Copy,
                Some(reg(0x30, 8)),
                vec![cst(value, 8)],
            ),
            op(
                address + 4,
                PcodeOpcode::Branch,
                None,
                vec![cst(0x401030, 8)],
            ),
        ],
    };
    let mut blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![1, 2],
            ops: vec![
                op(base, PcodeOpcode::Call, None, vec![cst(0x401100, 8)]),
                op(
                    base + 5,
                    PcodeOpcode::IntEqual,
                    Some(uniq(0x100, 1)),
                    vec![reg(0x10, 8), cst(0, 8)],
                ),
                op(
                    base + 8,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401020, 8), uniq(0x100, 1)],
                ),
            ],
        },
        arm(0x401010, 0x11),
        arm(0x401020, 0x22),
        PcodeBasicBlock {
            index: 3,
            start_address: 0x401030,
            successors: vec![],
            ops: vec![
                op(
                    0x401030,
                    PcodeOpcode::Copy,
                    Some(reg(0x38, 8)),
                    vec![cst(7, 8)],
                ),
                op(0x401035, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                op(0x40103a, PcodeOpcode::Return, None, vec![cst(0, 8)]),
            ],
        },
    ];
    for (index, block) in blocks.iter_mut().enumerate() {
        block.index = index as u32;
    }
    let func = PcodeFunction { blocks };
    let mut context = PreviewTypeContext::default();
    for (address, symbol) in [(0x401100, "leaf"), (0x401200, "target_fn")] {
        context.call_target_refs.insert(
            address,
            CallTargetRef {
                address: Some(address),
                symbol: symbol.to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        );
    }
    context.call_prototype_summaries.insert(
        "target_fn".to_string(),
        NirCallPrototypeSummary {
            min_arity: 2,
            max_arity: 2,
            locked_exact_arity: Some(2),
            ..Default::default()
        },
    );
    let code = crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render");
    let call = code
        .lines()
        .find(|line| line.contains("target_fn(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call to target_fn:\n{code}"));
    assert!(
        call.contains("target_fn(7, "),
        "the call at the join must keep its second argument: {call}\n{code}"
    );
    assert!(
        !call.contains("target_fn(7, 17)")
            && !call.contains("target_fn(7, 34)")
            && !call.contains("target_fn(7, param_"),
        "the second argument is the joined value, not one path's or the entry value: {call}\n{code}"
    );
}

#[test]
fn systemv_conditional_overwrite_argument_is_the_select_not_one_path() {
    // mov esi, 0x11; test rdx, rdx; je join; mov esi, 0x22; join: mov edi, 7;
    // call target_fn(int, int) -- a conditional move into an argument
    // register. The dominating write is the value on one path only; the
    // argument is `cond ? 17 : 34`, never just `17`.
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![1, 2],
            ops: vec![
                op(
                    base,
                    PcodeOpcode::Copy,
                    Some(reg(0x30, 8)),
                    vec![cst(0x11, 8)],
                ),
                op(
                    base + 5,
                    PcodeOpcode::IntEqual,
                    Some(uniq(0x100, 1)),
                    vec![reg(0x10, 8), cst(0, 8)],
                ),
                op(
                    base + 8,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401020, 8), uniq(0x100, 1)],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x401010,
            successors: vec![2],
            ops: vec![op(
                0x401010,
                PcodeOpcode::Copy,
                Some(reg(0x30, 8)),
                vec![cst(0x22, 8)],
            )],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x401020,
            successors: vec![],
            ops: vec![
                op(
                    0x401020,
                    PcodeOpcode::Copy,
                    Some(reg(0x38, 8)),
                    vec![cst(7, 8)],
                ),
                op(0x401025, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                op(0x40102a, PcodeOpcode::Return, None, vec![cst(0, 8)]),
            ],
        },
    ];
    let func = PcodeFunction { blocks };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x401200,
        CallTargetRef {
            address: Some(0x401200),
            symbol: "target_fn".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_prototype_summaries.insert(
        "target_fn".to_string(),
        NirCallPrototypeSummary {
            min_arity: 2,
            max_arity: 2,
            locked_exact_arity: Some(2),
            ..Default::default()
        },
    );
    let code = crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render");
    let call = code
        .lines()
        .find(|line| line.contains("target_fn(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call to target_fn:\n{code}"));
    assert!(
        !call.contains("target_fn(7, 17)"),
        "the dominating write is one path's value only: {call}\n{code}"
    );
    assert!(
        call.contains("17") && call.contains("34") && call.contains('?'),
        "the argument is the conditional overwrite of 17 by 34: {call}\n{code}"
    );
}

#[test]
fn systemv_exact_call_keeps_declared_arguments_after_an_unnamed_merge() {
    // Three paths set rdi differently and meet at the call block, which
    // stages rsi and rdx itself and spills r10 to [rsp] around the call:
    // target3(rdi, 5, 6) with target3 declared with three parameters. The
    // builder has no variable for the three-way merge of rdi; that must not
    // drop the two arguments it does know, nor turn the spill into a fourth.
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let rdi = reg(0x38, 8);
    let set_rdi = |address: u64, value: i64| {
        op(
            address,
            PcodeOpcode::Copy,
            Some(rdi.clone()),
            vec![cst(value, 8)],
        )
    };
    let branch_to_join = |address: u64, flag: u64| {
        vec![
            op(
                address + 1,
                PcodeOpcode::IntEqual,
                Some(uniq(flag, 1)),
                vec![reg(0x10, 8), cst(flag as i64, 8)],
            ),
            op(
                address + 2,
                PcodeOpcode::CBranch,
                None,
                vec![cst(0x401030, 8), uniq(flag, 1)],
            ),
        ]
    };
    let mut block0 = vec![set_rdi(base, 0x11)];
    block0.extend(branch_to_join(base, 0x100));
    let mut block1 = vec![set_rdi(0x401010, 0x22)];
    block1.extend(branch_to_join(0x401010, 0x101));
    let blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![1, 3],
            ops: block0,
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x401010,
            successors: vec![2, 3],
            ops: block1,
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x401020,
            successors: vec![3],
            ops: vec![set_rdi(0x401020, 0x33)],
        },
        PcodeBasicBlock {
            index: 3,
            start_address: 0x401030,
            successors: vec![],
            ops: vec![
                op(
                    0x401030,
                    PcodeOpcode::Copy,
                    Some(reg(0x30, 8)),
                    vec![cst(5, 8)],
                ),
                op(
                    0x401034,
                    PcodeOpcode::Copy,
                    Some(reg(0x10, 8)),
                    vec![cst(6, 8)],
                ),
                op(
                    0x401038,
                    PcodeOpcode::Store,
                    None,
                    vec![cst(0, 8), reg(0x20, 8), reg(0x90, 8)],
                ),
                op(0x40103c, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                op(0x401041, PcodeOpcode::Return, None, vec![cst(0, 8)]),
            ],
        },
    ];
    let func = PcodeFunction { blocks };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x401200,
        CallTargetRef {
            address: Some(0x401200),
            symbol: "target3".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_prototype_summaries.insert(
        "target3".to_string(),
        NirCallPrototypeSummary {
            min_arity: 3,
            max_arity: 3,
            locked_exact_arity: Some(3),
            ..Default::default()
        },
    );
    let code = crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render");
    let call = code
        .lines()
        .find(|line| line.contains("target3(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call to target3:\n{code}"));
    assert!(
        call.contains(", 5, 6)"),
        "the declared arguments staged in the call block are kept, and nothing follows them: {call}\n{code}"
    );
    assert!(
        !call.contains("param_1") && !call.contains("target3(17") && !call.contains("target3(51"),
        "the merge is neither the entry value nor one path's value: {call}\n{code}"
    );
}

#[test]
fn systemv_argument_survives_a_call_to_an_unnamed_callee_that_preserves_it() {
    // mov esi, 1; call sub_401100; mov rdi, 5; call target_fn(rdi, rsi).
    // sub_401100 is a stripped local function whose body writes no argument
    // register (GCC's interprocedural register allocation relies on that and
    // keeps esi staged across it). With no symbol to key its summary by, the
    // proof is recorded by address; without it the call is assumed to
    // clobber rsi and `target_fn(5, 1)` printed `target_fn(5)`.
    fn render(proven: Option<Vec<usize>>) -> String {
        let base = 0x401000;
        let op = |address: u64, opcode, output, inputs| PcodeOp {
            seq_num: 0,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        };
        let func = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: base,
                successors: vec![],
                ops: vec![
                    op(base, PcodeOpcode::Copy, Some(reg(0x30, 8)), vec![cst(1, 8)]),
                    op(base + 5, PcodeOpcode::Call, None, vec![cst(0x401100, 8)]),
                    op(
                        base + 10,
                        PcodeOpcode::Copy,
                        Some(reg(0x38, 8)),
                        vec![cst(5, 8)],
                    ),
                    op(base + 15, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                    op(base + 20, PcodeOpcode::Return, None, vec![cst(0, 8)]),
                ],
            }],
        };
        let mut context = PreviewTypeContext::default();
        context.call_target_refs.insert(
            0x401200,
            CallTargetRef {
                address: Some(0x401200),
                symbol: "target_fn".to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        );
        context.call_prototype_summaries.insert(
            "target_fn".to_string(),
            NirCallPrototypeSummary {
                min_arity: 2,
                max_arity: 2,
                locked_exact_arity: Some(2),
                ..Default::default()
            },
        );
        if let Some(written) = proven {
            context
                .callee_argument_register_writes
                .insert(0x401100, written);
        }
        crate::midend::render_mechanical_preview_with_context(
            &func,
            "caller",
            base,
            &preview_options_for(CallingConvention::SystemVAmd64),
            Some(&context),
        )
        .expect("preview render")
    }
    let call = |code: &str| {
        code.lines()
            .find(|line| line.contains("target_fn(") && !line.contains("extern"))
            .map(str::trim)
            .unwrap_or_default()
            .to_string()
    };

    // The staged value may print as `1` or as the variable it was stored in.
    let preserved = render(Some(vec![]));
    let preserved_call = call(&preserved);
    assert!(
        preserved_call.starts_with("target_fn(5, ") && preserved_call.ends_with(");"),
        "{preserved}"
    );
    let second = preserved_call["target_fn(5, ".len()..preserved_call.len() - 2].to_string();
    assert!(
        second == "1" || preserved.contains(&format!("{second} = 1;")),
        "the second argument is the staged 1: {preserved}"
    );

    let writes_rsi = render(Some(vec![1]));
    assert_eq!(call(&writes_rsi), "target_fn(5);", "{writes_rsi}");

    let unknown = render(None);
    assert_eq!(call(&unknown), "target_fn(5);", "{unknown}");
}

/// `mov rbx, rdi; mov rdi, [rdi]; test rdi, rdi; je out; mov rax, [rbx+0x40];
/// test rax, rax; je join; [arm] join: call release; mov qword [rbx], 0;
/// out: ret` -- the shape of `__gconv_release_step`. `arm` is the block
/// between the second test and the join: `mov rdi, rbx; call rax; mov rdi,
/// [rbx]` when `reload_arm`, else no block (the test jumps straight to the
/// join). `rdi_writes` replaces both writes of rdi by constants when set.
/// `release` is declared with one parameter when `locked`. Registers are in
/// the lifter's register space (`RUST_SLEIGH_REGISTER_SPACE_ID`), as real
/// p-code has them, while the ABI names its slots in the canonical one.
fn render_release_step(reload_arm: bool, locked: bool, rdi_writes: Option<(i64, i64)>) -> String {
    let reg = |offset: u64, size: u32| Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
        ..reg(offset, size)
    };
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let rdi = reg(0x38, 8);
    let rbx = reg(0x18, 8);
    let rax = reg(0x0, 8);
    let write_rdi = |address: u64, from: &Varnode, constant: Option<i64>| match constant {
        Some(value) => vec![op(
            address,
            PcodeOpcode::Copy,
            Some(rdi.clone()),
            vec![cst(value, 8)],
        )],
        None => vec![
            op(
                address,
                PcodeOpcode::Load,
                Some(uniq(0x200, 8)),
                vec![cst(3, 8), from.clone()],
            ),
            op(
                address,
                PcodeOpcode::Copy,
                Some(rdi.clone()),
                vec![uniq(0x200, 8)],
            ),
        ],
    };
    let mut entry = vec![op(
        base,
        PcodeOpcode::Copy,
        Some(rbx.clone()),
        vec![rdi.clone()],
    )];
    entry.extend(write_rdi(
        base + 3,
        &rdi,
        rdi_writes.map(|(first, _)| first),
    ));
    entry.extend([
        op(
            base + 6,
            PcodeOpcode::IntEqual,
            Some(uniq(0x400, 1)),
            vec![rbx.clone(), cst(0, 8)],
        ),
        op(
            base + 9,
            PcodeOpcode::CBranch,
            None,
            vec![cst(0x401040, 8), uniq(0x400, 1)],
        ),
    ]);
    let mut arm = vec![
        op(
            0x401020,
            PcodeOpcode::Copy,
            Some(rdi.clone()),
            vec![rbx.clone()],
        ),
        op(0x401023, PcodeOpcode::CallInd, None, vec![rax.clone()]),
    ];
    arm.extend(write_rdi(
        0x401025,
        &rbx,
        rdi_writes.map(|(_, second)| second),
    ));
    let mut blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![1, 4],
            ops: entry,
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x401010,
            successors: if reload_arm { vec![2, 3] } else { vec![3] },
            ops: vec![
                op(
                    0x401010,
                    PcodeOpcode::IntAdd,
                    Some(uniq(0x500, 8)),
                    vec![rbx.clone(), cst(0x40, 8)],
                ),
                op(
                    0x401010,
                    PcodeOpcode::Load,
                    Some(rax.clone()),
                    vec![cst(3, 8), uniq(0x500, 8)],
                ),
                op(
                    0x401014,
                    PcodeOpcode::IntEqual,
                    Some(uniq(0x600, 1)),
                    vec![rax.clone(), cst(0, 8)],
                ),
                op(
                    0x401017,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401030, 8), uniq(0x600, 1)],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x401020,
            successors: vec![3],
            ops: arm,
        },
        PcodeBasicBlock {
            index: 3,
            start_address: 0x401030,
            successors: vec![4],
            ops: vec![
                op(0x401030, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                op(
                    0x401035,
                    PcodeOpcode::Store,
                    None,
                    vec![cst(3, 8), rbx.clone(), cst(0, 8)],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 4,
            start_address: 0x401040,
            successors: vec![],
            ops: vec![op(0x401040, PcodeOpcode::Return, None, vec![cst(0, 8)])],
        },
    ];
    if !reload_arm {
        // The second test falls into the join whichever way it goes.
        blocks[1].ops.truncate(2);
        blocks.remove(2);
        blocks[2].index = 2;
        blocks[3].index = 3;
        blocks[0].successors = vec![1, 3];
        blocks[1].successors = vec![2];
        blocks[2].successors = vec![3];
    }
    let func = PcodeFunction { blocks };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x401200,
        CallTargetRef {
            address: Some(0x401200),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    if locked {
        context.call_prototype_summaries.insert(
            "release".to_string(),
            NirCallPrototypeSummary {
                min_arity: 1,
                max_arity: 1,
                locked_exact_arity: Some(1),
                ..Default::default()
            },
        );
    }
    crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render")
}

/// The argument list printed for the call to `release`.
fn release_call_args(code: &str) -> String {
    let line = code
        .lines()
        .find(|line| line.contains("release(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call to release:\n{code}"));
    let start = line.find("release(").expect("call") + "release(".len();
    let end = line.rfind(')').expect("closing parenthesis");
    line[start..end].to_string()
}

#[test]
fn exact_call_reads_its_argument_register_where_two_loads_of_it_meet() {
    // rdi is `*param_1` loaded on entry, and loaded again after an indirect
    // call on one path; both reach `release`, whose body reads rdi. The call
    // reads rdi whichever load ran last. Dropping the argument printed
    // `release()`.
    let code = render_release_step(true, true, None);
    let args = release_call_args(&code);
    assert!(
        !args.is_empty() && !args.contains(','),
        "release takes exactly its one declared argument: release({args})\n{code}"
    );
    assert!(
        !args.contains("param_1") && !args.contains("__fission_unrecovered_arg"),
        "the argument is the merged load, not the entry value or a hole: release({args})\n{code}"
    );
    let assignments = code
        .lines()
        .filter(|line| line.trim() == format!("{args} = *param_1;"))
        .count();
    assert_eq!(
        assignments, 2,
        "each load that reaches the call assigns the argument's variable:\n{code}"
    );
}

#[test]
fn exact_call_argument_from_one_load_is_that_load() {
    // Control: without the reloading arm a single load reaches the call, and
    // its value is the argument as before -- no merge variable is needed.
    // The load may be printed in place or through the variable it is stored
    // in (SSA emission names it after the register, `rdi`); either way that
    // variable is assigned the load and nothing else.
    let code = render_release_step(false, true, None);
    let args = release_call_args(&code);
    let is_the_load = |text: &str| {
        let bare = text.trim_start_matches("(unsigned long long)");
        bare == "*param_1" || bare == "*(unsigned long long *)(param_1)"
    };
    let assignments: Vec<&str> = code
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix(&format!("{args} = ")))
        .collect();
    assert!(
        is_the_load(&args)
            || matches!(assignments.as_slice(), [rhs] if is_the_load(rhs.trim_end_matches(';'))),
        "the one load is the argument: release({args}), assigned {assignments:?}\n{code}"
    );
    assert!(
        !args.contains("__fission_unrecovered_arg") && !args.contains(','),
        "one declared argument, recovered: release({args})\n{code}"
    );
}

#[test]
fn exact_call_argument_written_alike_on_both_paths_is_the_constant() {
    // Control: both writes are the same constant, one value on every path,
    // printed as itself rather than through a variable.
    let code = render_release_step(true, true, Some((5, 5)));
    assert_eq!(release_call_args(&code), "5", "{code}");
}

#[test]
fn exact_call_argument_merge_of_constants_is_a_variable() {
    // Two different constants reach the call: the argument is a variable
    // each path assigns, never one path's constant.
    let code = render_release_step(true, true, Some((5, 7)));
    let args = release_call_args(&code);
    assert!(
        args != "5" && args != "7" && !args.contains("__fission_unrecovered_arg"),
        "release({args})\n{code}"
    );
    for value in [5, 7] {
        assert!(
            code.lines()
                .any(|line| line.trim() == format!("{args} = {value};")),
            "the path writing {value} assigns the argument's variable:\n{code}"
        );
    }
}

/// ```text
/// if (edi != 1) {
///     if (edi == 0) rdi = 5; else if (edi == 3) rdi = 9; else rdi = 7;
///     release(rdi);
/// }
/// ```
///
/// in the lifter's register space, with `release` declared with one parameter.
/// Nothing but the call reads what the three writes leave.
///
/// The function tests the low half of its parameter, so the SSA emission plan
/// names rdi by halves. The path around the call joins the halves of the
/// parameter with those of the writes, so no one name covers the whole
/// register, and each write of it gets a name of its own.
fn render_release_after_testing_the_parameter() -> String {
    let reg = |offset: u64, size: u32| Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
        ..reg(offset, size)
    };
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let rdi = reg(0x38, 8);
    let write_rdi = |address: u64, value: i64| {
        op(
            address,
            PcodeOpcode::Copy,
            Some(rdi.clone()),
            vec![cst(value, 8)],
        )
    };
    let block = |index: u32, start_address: u64, successors: Vec<u32>, ops| PcodeBasicBlock {
        index,
        start_address,
        successors,
        ops,
    };
    let goto_call = |address| op(address, PcodeOpcode::Branch, None, vec![cst(0x401030, 8)]);
    let test_edi = |address: u64, value: i64, flag: u64, target: u64| {
        vec![
            op(
                address,
                PcodeOpcode::IntEqual,
                Some(uniq(flag, 1)),
                vec![reg(0x38, 4), cst(value, 4)],
            ),
            op(
                address + 3,
                PcodeOpcode::CBranch,
                None,
                vec![cst(target as i64, 8), uniq(flag, 1)],
            ),
        ]
    };
    let func = PcodeFunction {
        blocks: vec![
            block(
                0,
                0x401000,
                vec![1, 7],
                test_edi(0x401000, 1, 0x400, 0x401038),
            ),
            block(
                1,
                0x401008,
                vec![2, 4],
                test_edi(0x401008, 0, 0x500, 0x401020),
            ),
            block(
                2,
                0x401010,
                vec![3, 5],
                test_edi(0x401010, 3, 0x600, 0x401028),
            ),
            block(
                3,
                0x401018,
                vec![6],
                vec![write_rdi(0x401018, 7), goto_call(0x40101d)],
            ),
            block(
                4,
                0x401020,
                vec![6],
                vec![write_rdi(0x401020, 5), goto_call(0x401025)],
            ),
            block(
                5,
                0x401028,
                vec![6],
                vec![write_rdi(0x401028, 9), goto_call(0x40102d)],
            ),
            block(
                6,
                0x401030,
                vec![7],
                vec![op(
                    0x401030,
                    PcodeOpcode::Call,
                    None,
                    vec![cst(0x401200, 8)],
                )],
            ),
            block(
                7,
                0x401038,
                vec![],
                vec![op(0x401038, PcodeOpcode::Return, None, vec![cst(0, 8)])],
            ),
        ],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x401200,
        CallTargetRef {
            address: Some(0x401200),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_prototype_summaries.insert(
        "release".to_string(),
        NirCallPrototypeSummary {
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            ..Default::default()
        },
    );
    crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        0x401000,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render")
}

#[test]
fn a_merged_argument_in_a_register_the_ssa_plan_names_is_a_variable() {
    // The plan owning rdi kept the merge from being planned, though it had no
    // name for what the call reads. The call printed
    // `release(__fission_unrecovered_arg())` and the writes were dropped as
    // unread.
    let code = render_release_after_testing_the_parameter();
    let args = release_call_args(&code);
    let assigned: Vec<&str> = code
        .lines()
        .filter_map(|line| line.trim().strip_prefix(&format!("{args} = ")))
        .collect();
    for value in ["5", "7", "9"] {
        assert!(
            assigned.iter().any(|rhs| {
                rhs.split(|c: char| !c.is_alphanumeric())
                    .any(|word| word == value)
            }),
            "the path writing {value} assigns the argument's variable: release({args})\n{code}"
        );
    }
}

#[test]
fn call_without_a_proven_arity_gets_no_merged_argument() {
    // Negative control: with no proof that `release` reads rdi, the merge is
    // not an argument, and nothing is invented for it.
    let code = render_release_step(true, false, None);
    assert_eq!(release_call_args(&code), "", "{code}");
}

/// `mov rdi, 5; call other; mov esi, 7; call release; ret`, with `release`
/// declared with `params` parameters and nothing known about `other`, which
/// therefore clobbers rdi.
fn clobbered_first_argument_fixture(params: usize) -> (PcodeFunction, PreviewTypeContext) {
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let mut ops = vec![
        op(base, PcodeOpcode::Copy, Some(reg(0x38, 8)), vec![cst(5, 8)]),
        op(base + 5, PcodeOpcode::Call, None, vec![cst(0x401100, 8)]),
    ];
    if params > 1 {
        ops.push(op(
            base + 7,
            PcodeOpcode::Copy,
            Some(reg(0x30, 8)),
            vec![cst(7, 8)],
        ));
    }
    ops.push(op(
        base + 10,
        PcodeOpcode::Call,
        None,
        vec![cst(0x401200, 8)],
    ));
    ops.push(op(base + 15, PcodeOpcode::Return, None, vec![cst(0, 8)]));
    let blocks = vec![PcodeBasicBlock {
        index: 0,
        start_address: base,
        successors: vec![],
        ops,
    }];
    let mut context = PreviewTypeContext::default();
    for (address, symbol) in [(0x401100, "other"), (0x401200, "release")] {
        context.call_target_refs.insert(
            address,
            CallTargetRef {
                address: Some(address),
                symbol: symbol.to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        );
    }
    context.call_prototype_summaries.insert(
        "release".to_string(),
        NirCallPrototypeSummary {
            min_arity: params,
            max_arity: params,
            locked_exact_arity: Some(params),
            ..Default::default()
        },
    );
    (PcodeFunction { blocks }, context)
}

#[test]
fn a_trailing_declared_slot_no_write_reaches_stays_out() {
    // Control: past the last recovered slot the arity is the only evidence,
    // and a body-derived arity counts every register the callee reads (a
    // variadic prologue saves them all). `other` clobbered rdi and nothing
    // of this function reaches the call in it, so no argument is printed --
    // not an invented unknown one.
    let (func, context) = clobbered_first_argument_fixture(1);
    let code = crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        0x401000,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render");
    assert_eq!(release_call_args(&code), "", "{code}");
}

/// `mov rdi, 1; head: call release; test rbx, rbx; je out; <latch>; jmp
/// head; out: ret` -- a loop whose head calls `release` (declared with one
/// parameter) with rdi written before the loop and again in its latch, by
/// `mov rdi, 2` or, when `carried`, by `add rdi, 1`.
fn render_loop_head_call(carried: bool) -> String {
    let reg = |offset: u64, size: u32| Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
        ..reg(offset, size)
    };
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let latch_write = if carried {
        op(
            0x401020,
            PcodeOpcode::IntAdd,
            Some(reg(0x38, 8)),
            vec![reg(0x38, 8), cst(1, 8)],
        )
    } else {
        op(
            0x401020,
            PcodeOpcode::Copy,
            Some(reg(0x38, 8)),
            vec![cst(2, 8)],
        )
    };
    let blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![1],
            ops: vec![op(
                base,
                PcodeOpcode::Copy,
                Some(reg(0x38, 8)),
                vec![cst(1, 8)],
            )],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x401010,
            successors: vec![2, 3],
            ops: vec![
                op(0x401010, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                op(
                    0x401015,
                    PcodeOpcode::IntEqual,
                    Some(uniq(0x100, 1)),
                    vec![reg(0x18, 8), cst(0, 8)],
                ),
                op(
                    0x401018,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401030, 8), uniq(0x100, 1)],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x401020,
            successors: vec![1],
            ops: vec![
                latch_write,
                op(0x401025, PcodeOpcode::Branch, None, vec![cst(0x401010, 8)]),
            ],
        },
        PcodeBasicBlock {
            index: 3,
            start_address: 0x401030,
            successors: vec![],
            ops: vec![op(0x401030, PcodeOpcode::Return, None, vec![cst(0, 8)])],
        },
    ];
    let func = PcodeFunction { blocks };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x401200,
        CallTargetRef {
            address: Some(0x401200),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_prototype_summaries.insert(
        "release".to_string(),
        NirCallPrototypeSummary {
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            ..Default::default()
        },
    );
    crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render")
}

#[test]
fn a_loop_head_call_reads_the_variable_both_writes_assign() {
    // The head's call is lowered before the latch, so when it reads its
    // argument only the write before the loop has been emitted. Both writes
    // are planned under one variable, which the call reads; dropping the
    // argument printed `release()`.
    let code = render_loop_head_call(false);
    let args = release_call_args(&code);
    assert!(
        !args.is_empty() && !args.contains(',') && args != "1" && args != "2",
        "release reads the merged rdi: release({args})\n{code}"
    );
    for value in [1, 2] {
        assert!(
            code.lines()
                .any(|line| line.trim() == format!("{args} = {value};")),
            "the write of {value} assigns the argument's variable:\n{code}"
        );
    }
}

#[test]
fn a_loop_carried_argument_keeps_its_loop_variable() {
    // `add rdi, 1` in the latch reads the variable it writes: the merge
    // variable is the loop's counter, assigned before the loop and
    // incremented in the latch, and the head's call reads it. A variable the
    // latch did not update would pass the first iteration's value forever.
    let code = render_loop_head_call(true);
    let args = release_call_args(&code);
    assert!(
        !args.is_empty() && !args.contains(',') && args != "1",
        "release reads rdi as the loop carries it: release({args})\n{code}"
    );
    if args != "__fission_unrecovered_arg()" {
        assert!(
            code.lines().any(|line| {
                let line = line.trim();
                line.starts_with(&format!("{args} = {args} + 1"))
                    || line.starts_with(&format!("{args} += 1"))
                    || line.starts_with(&format!("{args}++"))
            }),
            "the variable the call reads is the one the latch increments:\n{code}"
        );
    }
}

#[test]
fn a_call_with_an_unrecovered_argument_still_maps_to_its_instruction() {
    // `release(UNRECOVERED_ARG(), 7)`: the marker is a value, not a
    // call, so the line is still produced by the one CALL instruction and
    // maps to it. Counted as a second call, the marker left the line without
    // a call site.
    let (func, context) = clobbered_first_argument_fixture(2);
    let output = render_nir_with_context_output(
        &func,
        "caller",
        0x401000,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
        None,
    )
    .expect("render");
    let lines: Vec<&str> = output.code.lines().collect();
    let release_line = lines
        .iter()
        .position(|line| {
            line.contains(&format!(
                "release({}(), 7)",
                fission_midend_core::labels::UNRECOVERED_ARGUMENT_SURFACE
            ))
        })
        .unwrap_or_else(|| panic!("no call to release with the marker:\n{}", output.code))
        + 1;
    assert!(
        output.line_mappings.iter().any(|mapping| {
            mapping.line_number == release_line
                && mapping
                    .call_site
                    .is_some_and(|site| site.instruction_address == 0x40100a)
        }),
        "the call line maps to the CALL at 0x40100a:\n{}\n{:?}",
        output.code,
        output.line_mappings
    );
}

#[test]
fn a_variable_one_path_assigns_is_not_the_merged_argument() {
    // Three paths write only the low half of rdi and meet at a call to
    // `release`, declared with one parameter. No variable holds the merge, so
    // the builder must not hand the call the variable the first write was
    // emitted under: looked up in the canonical register space, the lifted
    // writes (in the lifter's space, and narrower than the slot) all looked
    // unnamed, that variable passed for the merge, and the call printed
    // `release(17)` -- the first path's value on every path.
    let reg = |offset: u64, size: u32| Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
        ..reg(offset, size)
    };
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let set_edi = |address: u64, value: i64| {
        op(
            address,
            PcodeOpcode::Copy,
            Some(reg(0x38, 4)),
            vec![cst(value, 4)],
        )
    };
    let branch_to_join = |address: u64, flag: u64| {
        vec![
            op(
                address + 1,
                PcodeOpcode::IntEqual,
                Some(uniq(flag, 1)),
                vec![reg(0x10, 8), cst(flag as i64, 8)],
            ),
            op(
                address + 2,
                PcodeOpcode::CBranch,
                None,
                vec![cst(0x401030, 8), uniq(flag, 1)],
            ),
        ]
    };
    let mut block0 = vec![set_edi(base, 0x11)];
    block0.extend(branch_to_join(base, 0x100));
    let mut block1 = vec![set_edi(0x401010, 0x22)];
    block1.extend(branch_to_join(0x401010, 0x101));
    let blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![1, 3],
            ops: block0,
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x401010,
            successors: vec![2, 3],
            ops: block1,
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x401020,
            successors: vec![3],
            ops: vec![set_edi(0x401020, 0x33)],
        },
        PcodeBasicBlock {
            index: 3,
            start_address: 0x401030,
            successors: vec![],
            ops: vec![
                op(0x401030, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                op(0x401035, PcodeOpcode::Return, None, vec![cst(0, 8)]),
            ],
        },
    ];
    let func = PcodeFunction { blocks };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x401200,
        CallTargetRef {
            address: Some(0x401200),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_prototype_summaries.insert(
        "release".to_string(),
        NirCallPrototypeSummary {
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            ..Default::default()
        },
    );
    let code = crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render");
    let args = release_call_args(&code);
    assert!(
        !args.is_empty() && !args.contains(','),
        "the declared argument is kept: release({args})\n{code}"
    );
    assert!(
        !["17", "34", "51"].contains(&args.as_str()) && !args.contains("param_1"),
        "the argument is neither one path's write nor the entry value: release({args})\n{code}"
    );
}

/// `if (c) { [g = 1;] mov edi, 0x1111 } else { mov edi, 0x2222; cmovnz edi,
/// 0x3333 } join: call release`, `release` declared with one parameter; the
/// store in the first arm when `store_in_first_arm`. Returns the code and the
/// call's argument list.
fn render_cmov_arm_merge(store_in_first_arm: bool) -> (String, String) {
    let reg = |offset: u64, size: u32| Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
        ..reg(offset, size)
    };
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let rdi = reg(0x38, 8);
    let blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![1, 2],
            ops: vec![
                op(
                    base,
                    PcodeOpcode::IntEqual,
                    Some(uniq(0x100, 1)),
                    vec![reg(0x30, 8), cst(0, 8)],
                ),
                op(
                    base + 3,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401020, 8), uniq(0x100, 1)],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x401010,
            successors: vec![3],
            ops: [
                store_in_first_arm.then(|| {
                    op(
                        0x401010,
                        PcodeOpcode::Store,
                        None,
                        vec![cst(3, 8), cst(0x500000, 8), cst(1, 4)],
                    )
                }),
                Some(op(
                    0x401012,
                    PcodeOpcode::Copy,
                    Some(rdi.clone()),
                    vec![cst(0x1111, 8)],
                )),
                Some(op(
                    0x401015,
                    PcodeOpcode::Branch,
                    None,
                    vec![cst(0x401040, 8)],
                )),
            ]
            .into_iter()
            .flatten()
            .collect(),
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x401020,
            successors: vec![3],
            ops: vec![
                op(
                    0x401020,
                    PcodeOpcode::Copy,
                    Some(rdi.clone()),
                    vec![cst(0x2222, 8)],
                ),
                op(
                    0x401025,
                    PcodeOpcode::IntNotEqual,
                    Some(uniq(0x200, 1)),
                    vec![reg(0x18, 8), cst(0, 8)],
                ),
                op(
                    0x401025,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401029, 8), uniq(0x200, 1)],
                ),
                op(
                    0x401025,
                    PcodeOpcode::Copy,
                    Some(rdi.clone()),
                    vec![cst(0x3333, 8)],
                ),
                op(0x401029, PcodeOpcode::Branch, None, vec![cst(0x401040, 8)]),
            ],
        },
        PcodeBasicBlock {
            index: 3,
            start_address: 0x401040,
            successors: vec![],
            ops: vec![
                op(0x401040, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                op(0x401045, PcodeOpcode::Return, None, vec![cst(0, 8)]),
            ],
        },
    ];
    let func = PcodeFunction { blocks };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x401200,
        CallTargetRef {
            address: Some(0x401200),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_prototype_summaries.insert(
        "release".to_string(),
        NirCallPrototypeSummary {
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            ..Default::default()
        },
    );
    let code = crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render");
    let args = release_call_args(&code);
    (code, args)
}

/// Every write reaching the call is part of its printed argument, or the
/// argument is marked unknown -- never a value that leaves one out.
fn assert_argument_covers_every_write(code: &str, args: &str) {
    assert!(
        !args.is_empty() && !args.contains(','),
        "the declared argument is kept: release({args})\n{code}"
    );
    if args != "__fission_unrecovered_arg()" {
        for value in [0x1111, 0x2222, 0x3333] {
            assert!(
                code.contains(&value.to_string()),
                "every write reaching the call is part of its argument ({value} is missing):\n{code}"
            );
        }
    }
}

#[test]
fn a_merged_argument_keeps_the_write_a_cmov_may_skip() {
    // On the path where the cmov does not fire, rdi is 0x2222. Taking the
    // cmov for the last write of its block lost that write: the merge
    // variable was assigned 0x1111 and 0x3333 only, and read unassigned when
    // the cmov did not fire.
    let (code, args) = render_cmov_arm_merge(true);
    assert_argument_covers_every_write(&code, &args);
}

#[test]
fn a_select_over_arms_is_not_the_merge_of_a_cmov() {
    // Without the store the first arm's write is folded away and the planned
    // variable is withdrawn; the merged read rebuilt from the diamond's shape
    // took each arm's last write, the cmov, for the whole second arm and
    // printed `release(!c ? 0x3333 : 0x1111)` -- 0x2222 nowhere.
    let (code, args) = render_cmov_arm_merge(false);
    assert_argument_covers_every_write(&code, &args);
}

#[test]
fn an_argument_merging_the_entry_value_with_writes_is_kept() {
    // if (c) { cmovnz edi, 5 } else { mov edi, 7 } join: call release --
    // `release` declared with one parameter. One path carries the entry
    // value of rdi, the others 5 and 7. A write of this function reaches the
    // call, so the slot is an argument, but no path-complete set of writes
    // names it: it is kept, marked unknown, not dropped -- and not taken for
    // the entry value either, which is one path's.
    let reg = |offset: u64, size: u32| Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
        ..reg(offset, size)
    };
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let rdi = reg(0x38, 8);
    let blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![1, 2],
            ops: vec![
                op(
                    base,
                    PcodeOpcode::IntEqual,
                    Some(uniq(0x100, 1)),
                    vec![reg(0x30, 8), cst(0, 8)],
                ),
                op(
                    base + 3,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401020, 8), uniq(0x100, 1)],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x401010,
            successors: vec![3],
            ops: vec![
                op(
                    0x401010,
                    PcodeOpcode::IntNotEqual,
                    Some(uniq(0x200, 1)),
                    vec![reg(0x18, 8), cst(0, 8)],
                ),
                op(
                    0x401010,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401014, 8), uniq(0x200, 1)],
                ),
                op(
                    0x401010,
                    PcodeOpcode::Copy,
                    Some(rdi.clone()),
                    vec![cst(5, 8)],
                ),
                op(0x401014, PcodeOpcode::Branch, None, vec![cst(0x401040, 8)]),
            ],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x401020,
            successors: vec![3],
            ops: vec![
                op(
                    0x401020,
                    PcodeOpcode::Copy,
                    Some(rdi.clone()),
                    vec![cst(7, 8)],
                ),
                op(0x401025, PcodeOpcode::Branch, None, vec![cst(0x401040, 8)]),
            ],
        },
        PcodeBasicBlock {
            index: 3,
            start_address: 0x401040,
            successors: vec![],
            ops: vec![
                op(0x401040, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                op(0x401045, PcodeOpcode::Return, None, vec![cst(0, 8)]),
            ],
        },
    ];
    let func = PcodeFunction { blocks };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x401200,
        CallTargetRef {
            address: Some(0x401200),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_prototype_summaries.insert(
        "release".to_string(),
        NirCallPrototypeSummary {
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            ..Default::default()
        },
    );
    let code = crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render");
    let args = release_call_args(&code);
    assert!(
        !args.is_empty() && !args.contains(','),
        "the declared argument is kept: release({args})\n{code}"
    );
    if args == "param_1" {
        assert!(
            code.contains("param_1 = 5;") && code.contains("param_1 = 7;"),
            "param_1 is only valid as the merged argument when both writes assign to it:\n{code}"
        );
    } else {
        assert!(
            !["5", "7"].contains(&args.as_str()),
            "the argument is not one path's value: release({args})\n{code}"
        );
    }
}

#[test]
fn an_entry_value_merged_with_cmov_writes_is_the_parameter() {
    // if (c) { cmovnz edi, 5 } join: call release -- `release` declared with
    // one parameter. rdi is its entry value unless the cmov fires, and the
    // cmov is emitted as `param_1 = 5;`, so `param_1` holds the merge at the
    // call. Counting the skipped path as reaching the entry with no write
    // made the recovery give up and drop the argument (Thumb `ittt lt;
    // mov.lt r0, #0` ahead of a tail call printed `f()`).
    let reg = |offset: u64, size: u32| Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
        ..reg(offset, size)
    };
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![1, 2],
            ops: vec![
                op(
                    base,
                    PcodeOpcode::IntEqual,
                    Some(uniq(0x100, 1)),
                    vec![reg(0x30, 8), cst(0, 8)],
                ),
                op(
                    base + 3,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401040, 8), uniq(0x100, 1)],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x401010,
            successors: vec![2],
            ops: vec![
                op(
                    0x401010,
                    PcodeOpcode::IntNotEqual,
                    Some(uniq(0x200, 1)),
                    vec![reg(0x18, 8), cst(0, 8)],
                ),
                op(
                    0x401010,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401014, 8), uniq(0x200, 1)],
                ),
                op(
                    0x401010,
                    PcodeOpcode::Copy,
                    Some(reg(0x38, 8)),
                    vec![cst(5, 8)],
                ),
                op(0x401014, PcodeOpcode::Branch, None, vec![cst(0x401040, 8)]),
            ],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x401040,
            successors: vec![],
            ops: vec![
                op(0x401040, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                op(0x401045, PcodeOpcode::Return, None, vec![cst(0, 8)]),
            ],
        },
    ];
    let func = PcodeFunction { blocks };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x401200,
        CallTargetRef {
            address: Some(0x401200),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_prototype_summaries.insert(
        "release".to_string(),
        NirCallPrototypeSummary {
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            ..Default::default()
        },
    );
    let code = crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render");
    assert_eq!(release_call_args(&code), "param_1", "{code}");
    assert!(
        code.lines().any(|line| line.trim() == "param_1 = 5;"),
        "the cmov assigns the parameter the call reads:\n{code}"
    );
}

#[test]
fn a_loop_counter_argument_is_read_through_its_loop_variable() {
    // mov rdi, 1; head: cmp rdi, 9; jg out; call release; inc rdi; jmp head
    // -- `release` declared with one parameter. Both writes reaching the call
    // are named by the loop-carried rule, not by the planned merge variable;
    // each is copied into it where it is written, so the call's variable is
    // the counter. Without the copy the promise broke and the argument came
    // out unrecovered.
    let reg = |offset: u64, size: u32| Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID,
        ..reg(offset, size)
    };
    let base = 0x401000;
    let op = |address: u64, opcode, output, inputs| PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let rdi = reg(0x38, 8);
    let blocks = vec![
        PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![1],
            ops: vec![op(
                base,
                PcodeOpcode::Copy,
                Some(rdi.clone()),
                vec![cst(1, 8)],
            )],
        },
        PcodeBasicBlock {
            index: 1,
            start_address: 0x401010,
            successors: vec![2, 3],
            ops: vec![
                op(
                    0x401010,
                    PcodeOpcode::IntSLess,
                    Some(uniq(0x100, 1)),
                    vec![cst(9, 8), rdi.clone()],
                ),
                op(
                    0x401014,
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(0x401030, 8), uniq(0x100, 1)],
                ),
            ],
        },
        PcodeBasicBlock {
            index: 2,
            start_address: 0x401018,
            successors: vec![1],
            ops: vec![
                op(0x401018, PcodeOpcode::Call, None, vec![cst(0x401200, 8)]),
                op(
                    0x40101d,
                    PcodeOpcode::IntAdd,
                    Some(rdi.clone()),
                    vec![rdi.clone(), cst(1, 8)],
                ),
                op(0x401021, PcodeOpcode::Branch, None, vec![cst(0x401010, 8)]),
            ],
        },
        PcodeBasicBlock {
            index: 3,
            start_address: 0x401030,
            successors: vec![],
            ops: vec![op(0x401030, PcodeOpcode::Return, None, vec![cst(0, 8)])],
        },
    ];
    let func = PcodeFunction { blocks };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x401200,
        CallTargetRef {
            address: Some(0x401200),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_prototype_summaries.insert(
        "release".to_string(),
        NirCallPrototypeSummary {
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            ..Default::default()
        },
    );
    let code = crate::midend::render_mechanical_preview_with_context(
        &func,
        "caller",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render");
    let args = release_call_args(&code);
    assert!(
        !args.is_empty() && args != "1" && args != "__fission_unrecovered_arg()",
        "release reads the loop counter: release({args})\n{code}"
    );
    assert!(
        code.contains(&format!("{args}++")) || code.contains(&format!("{args} += 1")),
        "the variable the call reads is the counter the loop increments:\n{code}"
    );
}

/// The register-web split renames value-holding registers only. The stack
/// pointer, the return target and the program counter are machine state the
/// output keeps under their own names (`lr = ...`, `x30 = ...`); the
/// callee-saved set comes from the `.cspec` `<unaffected>` list.
#[test]
fn register_web_split_leaves_machine_control_registers_named() {
    for (abi, value, saved, control) in [
        (
            CallingConvention::AArch64,
            ["x0", "w0", "x9"],
            ["x19", "x29"],
            ["x30", "sp", "pc"],
        ),
        (
            CallingConvention::Arm32,
            ["r0", "r1", "r12"],
            ["r4", "r11"],
            ["lr", "sp", "pc"],
        ),
    ] {
        let mut options = preview_options_for(abi);
        options.pspec_programcounter = Some("pc".to_string());
        let namer = crate::midend::cspec::RegisterNamer::from_options(&options);
        let (names, callee_saved) =
            crate::midend::orchestrate::register_web_split_names(&namer, &options);
        for name in value {
            assert!(names.contains(name), "{abi:?}: {name} holds values");
            assert!(
                !callee_saved.contains(name),
                "{abi:?}: {name} is not callee-saved"
            );
        }
        for name in saved {
            assert!(names.contains(name), "{abi:?}: {name} holds values");
            assert!(
                callee_saved.contains(name),
                "{abi:?}: {name} is callee-saved"
            );
        }
        for name in control {
            assert!(!names.contains(name), "{abi:?}: {name} is machine state");
        }
    }
}

/// Two call results pass through `rax` and never meet at a read:
/// `rax = sub_2330(); sub_2400(rax); rax = sub_2500(); sub_2600(rax);`.
/// End to end, each becomes a variable of its own, and neither is spelled
/// `rax` -- the value-web split in the orchestrator, observed on the printed
/// output rather than on a hand-built PreHIR tree.
#[test]
fn x86_64_two_call_results_through_rax_print_as_two_variables() {
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.format = "ELF64".to_string();
    options.pointer_size = 8;
    options.is_64bit = true;

    let rax = || reg(0x0, 8);
    let rdi = || reg(0x38, 8);
    let ops = vec![
        (PcodeOpcode::Call, None, vec![cst(0x2330, 8)], "call 0x2330"),
        (PcodeOpcode::Copy, Some(rdi()), vec![rax()], "mov rdi,rax"),
        (PcodeOpcode::Call, None, vec![cst(0x2400, 8)], "call 0x2400"),
        (PcodeOpcode::Call, None, vec![cst(0x2500, 8)], "call 0x2500"),
        (PcodeOpcode::Copy, Some(rdi()), vec![rax()], "mov rdi,rax"),
        (PcodeOpcode::Call, None, vec![cst(0x2600, 8)], "call 0x2600"),
        (PcodeOpcode::Return, None, vec![cst(0, 8)], "ret"),
    ];
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x3000,
            successors: vec![],
            ops: ops
                .into_iter()
                .enumerate()
                .map(|(seq, (opcode, output, inputs, asm))| PcodeOp {
                    seq_num: seq as u32,
                    opcode,
                    address: 0x3000 + 5 * seq as u64,
                    output,
                    inputs,
                    asm_mnemonic: Some(asm.to_string()),
                })
                .collect(),
        }],
    };

    let code = render_mlil_preview(&func, "caller", 0x3000, &options).expect("preview render");
    let result_of = |callee: &str| -> String {
        code.lines()
            .find_map(|line| {
                let (name, rhs) = line.trim().split_once(" = ")?;
                rhs.starts_with(&format!("{callee}("))
                    .then(|| name.to_string())
            })
            .unwrap_or_else(|| panic!("no result of {callee} in:\n{code}"))
    };
    let first = result_of("sub_2330");
    let second = result_of("sub_2500");
    assert_ne!(first, second, "one variable per value:\n{code}");
    assert!(
        first != "rax" && second != "rax",
        "a call result is not the register's own value:\n{code}"
    );
    assert!(
        code.contains(&format!("sub_2400({first})"))
            && code.contains(&format!("sub_2600({second})")),
        "each read names its own value:\n{code}"
    );
}

#[test]
fn abi_state_maps_big_endian_subregister_to_cspec_param_slot() {
    let model = crate::midend::cspec::register_model_for_language("s390x:BE:64:default")
        .expect("s390x register model should exist");
    let abi = crate::midend::abi::AbiState::new_with_cspec(
        CallingConvention::Generic,
        true,
        8,
        0,
        Some(vec![0x10, 0x18, 0x20, 0x28, 0x30]),
        Some(160),
        Some(0),
    )
    .with_register_model(Some(model));

    let reg = |offset: u64, size: u32| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    assert_eq!(abi.param_slot_for_varnode(&reg(0x10, 8)), Some(0)); // r2
    assert_eq!(abi.param_slot_for_varnode(&reg(0x14, 4)), Some(0)); // r2l
    assert_eq!(abi.param_slot_for_varnode(&reg(0x1c, 4)), Some(1)); // r3l
    assert_eq!(abi.param_slot_for_varnode(&reg(0x00, 8)), None); // r0
}

/// x87 stack rotation in the physical-stack model (`FINCSTP`/`FNINIT`'s
/// `fsettop` loop): `tmp = ST0; ST0 = ST1; ST1 = tmp`, then `RET`. `ST0` is
/// the x86-32 float return register, but `<incidentalcopy>` says a COPY into
/// it is not output evidence, and `body` gives the x87 registers no value of
/// their own unless `loaded` loads one into `ST1` first.
fn x87_rotation_then_ret(loaded: bool) -> (PcodeFunction, MlilPreviewOptions) {
    let mut options = preview_options_for(CallingConvention::X86_32);
    options.cspec_float_return_offset = Some(0x1100);
    options.pspec_incidental_copy_registers = (0..8).map(|i| format!("ST{i}")).collect();
    let st0 = reg(0x1100, 10);
    let st1 = reg(0x1110, 10);
    let tmp = uniq(0x900, 10);
    let mut ops = Vec::new();
    if loaded {
        ops.push((
            PcodeOpcode::Load,
            Some(st1.clone()),
            vec![cst(3, 4), uniq(0x500, 4)],
        ));
    }
    ops.push((PcodeOpcode::Copy, Some(tmp.clone()), vec![st0.clone()]));
    ops.push((PcodeOpcode::Copy, Some(st0.clone()), vec![st1.clone()]));
    ops.push((PcodeOpcode::Copy, Some(st1), vec![tmp]));
    // `RET` as Rust-Sleigh lifts it: the target is the popped return address.
    let esp = reg(0x10, 4);
    let target = uniq(0x7f000, 4);
    ops.push((
        PcodeOpcode::Load,
        Some(target.clone()),
        vec![cst(3, 4), esp.clone()],
    ));
    ops.push((PcodeOpcode::IntAdd, Some(esp.clone()), vec![esp, cst(4, 4)]));
    ops.push((PcodeOpcode::Return, None, vec![target]));
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: ops
                .into_iter()
                .enumerate()
                .map(|(seq, (opcode, output, inputs))| PcodeOp {
                    seq_num: seq as u32,
                    opcode,
                    address: 0x401000 + seq as u64,
                    output,
                    inputs,
                    asm_mnemonic: None,
                })
                .collect(),
        }],
    };
    (func, options)
}

#[test]
fn x87_stack_rotation_alone_is_not_a_float_return_value() {
    let (func, options) = x87_rotation_then_ret(false);
    let code = render_mlil_preview(&func, "fpreset_like", 0x401000, &options)
        .expect("x87 rotation preview");
    assert!(!code.contains("return st"), "{code}");
    assert!(code.contains("void fpreset_like"), "{code}");
}

#[test]
fn x87_rotation_of_a_loaded_value_still_returns_it() {
    let (func, options) = x87_rotation_then_ret(true);
    let code = render_mlil_preview(&func, "loads_then_rotates", 0x401000, &options)
        .expect("x87 loaded rotation preview");
    assert!(!code.contains("void loads_then_rotates"), "{code}");
    assert!(code.contains("return "), "{code}");
}

/// `fld` between the pushes and the call of `printf("%g", x)`: the x87
/// physical-stack model starts every waiting x87 instruction with the
/// `x87CheckPending` CALLOTHER. The x86 `.cspec` gives it an empty
/// `<callotherfixup>` body, so the decompiler drops it; as an opaque op it
/// ended argument recovery and the call lost every pushed argument.
#[test]
fn an_empty_callotherfixup_userop_does_not_end_argument_recovery() {
    let mut options = preview_options_x86();
    options.calling_convention = CallingConvention::X86_32;
    options.userops.insert(7, "x87CheckPending".to_string());
    options
        .cspec_callother_noops
        .insert("x87CheckPending".to_string());

    let op = |seq: u32, opcode, address, inputs, asm: Option<&str>| PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output: None,
        inputs,
        asm_mnemonic: asm.map(str::to_string),
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![
                op(
                    0,
                    PcodeOpcode::Store,
                    0x401000,
                    vec![cst(3, 8), uniq(0x1000, 4), cst(34, 4)],
                    Some("mov dword ptr [ESP - 0x4], 0x22"),
                ),
                op(
                    1,
                    PcodeOpcode::Store,
                    0x401002,
                    vec![cst(3, 8), uniq(0x1004, 4), cst(17, 4)],
                    Some("mov dword ptr [ESP - 0x8], 0x11"),
                ),
                op(2, PcodeOpcode::CallOther, 0x401003, vec![cst(7, 4)], None),
                op(
                    3,
                    PcodeOpcode::Store,
                    0x401004,
                    vec![cst(3, 8), uniq(0x1008, 4), cst(0x401009, 4)],
                    Some("mov dword ptr [ESP - 0xc], 0x401009"),
                ),
                op(4, PcodeOpcode::Call, 0x401004, vec![cst(0x401100, 4)], None),
                op(
                    5,
                    PcodeOpcode::Return,
                    0x401009,
                    vec![cst(0, 4), reg(0x00, 4)],
                    None,
                ),
            ],
        }],
    };

    let code = render_mlil_preview(&func, "caller", 0x401000, &options).expect("preview render");
    assert!(code.contains("sub_401100(17, 34);"), "{code}");
    assert!(!code.contains("x87CheckPending"), "{code}");
}

fn frame_op(
    address: u64,
    opcode: PcodeOpcode,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

/// Renders a one-block function from `ops`, numbering them in order.
fn render_one_block(options: &MlilPreviewOptions, mut ops: Vec<PcodeOp>) -> String {
    for (seq, op) in ops.iter_mut().enumerate() {
        op.seq_num = seq as u32;
    }
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops,
        }],
    };
    render_mlil_preview(&func, "frame_reader", 0x1000, options).expect("preview render")
}

/// `addiu sp, sp, -8` and, with a frame pointer, `move s8, sp` (SLEIGH
/// lowers MIPS `move` as `or s8, sp, zero`); then a load of the word 0x18
/// above the moved pointer, which is 0x10 above the entry stack pointer: the
/// first O32 stack argument, `param_5`.
fn mips32_fifth_argument_reader(through_frame_pointer: bool) -> Vec<PcodeOp> {
    let (sp, s8, v0, ra) = (reg(0x74, 4), reg(0x78, 4), reg(0x08, 4), reg(0x7c, 4));
    let base = if through_frame_pointer {
        s8.clone()
    } else {
        sp.clone()
    };
    let mut ops = vec![frame_op(
        0x1000,
        PcodeOpcode::IntAdd,
        Some(sp.clone()),
        vec![sp.clone(), cst(-8, 4)],
    )];
    if through_frame_pointer {
        ops.push(frame_op(
            0x1004,
            PcodeOpcode::IntOr,
            Some(s8),
            vec![sp, cst(0, 4)],
        ));
    }
    ops.extend([
        frame_op(
            0x1008,
            PcodeOpcode::IntAdd,
            Some(uniq(0x100, 4)),
            vec![base, cst(0x18, 4)],
        ),
        frame_op(
            0x1008,
            PcodeOpcode::Load,
            Some(v0),
            vec![cst(3, 8), uniq(0x100, 4)],
        ),
        frame_op(0x100c, PcodeOpcode::Return, None, vec![ra]),
    ]);
    ops
}

#[test]
fn mips32_fp_based_incoming_stack_load_binds_param_5() {
    let options = preview_options_for(CallingConvention::Mips32);
    let code = render_one_block(&options, mips32_fifth_argument_reader(true));
    assert!(code.contains("param_5"), "{code}");
    assert!(!code.contains("param_18"), "{code}");
}

#[test]
fn mips32_sp_based_incoming_stack_load_binds_param_5() {
    let options = preview_options_for(CallingConvention::Mips32);
    let code = render_one_block(&options, mips32_fifth_argument_reader(false));
    assert!(code.contains("param_5"), "{code}");
    assert!(!code.contains("param_18"), "{code}");
}

/// `stwu r1, -32(r1)` moves the stack pointer by the frame; the word 8
/// above the entry stack pointer (above the back chain and LR save word)
/// is the first SysV stack argument, the ninth.
#[test]
fn ppc32_r1_frame_size_is_tracked() {
    let options = preview_options_for(CallingConvention::PowerPc32);
    let base = options
        .cspec_stack_arg_base
        .expect("PPC32 cspec stack base");
    let (r1, r3, lr) = (reg(0x04, 4), reg(0x0c, 4), reg(0x1020, 4));
    let ops = vec![
        frame_op(
            0x1000,
            PcodeOpcode::IntSub,
            Some(r1.clone()),
            vec![r1.clone(), cst(32, 4)],
        ),
        frame_op(
            0x1004,
            PcodeOpcode::IntAdd,
            Some(uniq(0x100, 4)),
            vec![r1, cst(32 + base as i64, 4)],
        ),
        frame_op(
            0x1004,
            PcodeOpcode::Load,
            Some(r3),
            vec![cst(3, 8), uniq(0x100, 4)],
        ),
        frame_op(0x1008, PcodeOpcode::Return, None, vec![lr]),
    ];
    let code = render_one_block(&options, ops);
    assert!(code.contains("param_9"), "{code}");
}

/// `stwu r1, -16(r1)` as SLEIGH lowers it (the back chain stored through a
/// temporary that then becomes `r1`), `mr r31, r1` (`or r31, r1, r1`), and
/// `lwz r3, 24(r31)`: 8 above the entry stack pointer, the ninth argument.
#[test]
fn ppc32_mr_frame_pointer_load_binds_param_9() {
    let options = preview_options_for(CallingConvention::PowerPc32);
    let (r1, r3, r31, lr) = (reg(0x04, 4), reg(0x0c, 4), reg(0x7c, 4), reg(0x1020, 4));
    let chain = uniq(0x1a300, 4);
    let ops = vec![
        frame_op(
            0x1000,
            PcodeOpcode::IntAdd,
            Some(chain.clone()),
            vec![r1.clone(), cst(-16, 4)],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), chain.clone(), r1.clone()],
        ),
        frame_op(0x1000, PcodeOpcode::Copy, Some(r1.clone()), vec![chain]),
        frame_op(
            0x1004,
            PcodeOpcode::IntOr,
            Some(r31.clone()),
            vec![r1.clone(), r1],
        ),
        frame_op(
            0x1008,
            PcodeOpcode::IntAdd,
            Some(uniq(0x100, 4)),
            vec![r31, cst(24, 4)],
        ),
        frame_op(
            0x1008,
            PcodeOpcode::Load,
            Some(r3),
            vec![cst(3, 8), uniq(0x100, 4)],
        ),
        frame_op(0x100c, PcodeOpcode::Return, None, vec![lr]),
    ];
    let code = render_one_block(&options, ops);
    assert!(code.contains("param_9"), "{code}");
}

/// The big-endian twin of `ppc32_mr_frame_pointer_load_binds_param_9`: the
/// callee reads only the low byte of its ninth argument, `lbz r3, 27(r31)`,
/// the last byte of the word slot 8 above the entry stack pointer.
#[test]
fn ppc32_be_byte_load_binds_param_9() {
    let mut options = preview_options_for(CallingConvention::PowerPc32);
    options.is_big_endian = true;
    let (r1, r3, r31, lr) = (reg(0x04, 4), reg(0x0c, 4), reg(0x7c, 4), reg(0x1020, 4));
    let chain = uniq(0x1a300, 4);
    let byte = uniq(0x200, 1);
    let ops = vec![
        frame_op(
            0x1000,
            PcodeOpcode::IntAdd,
            Some(chain.clone()),
            vec![r1.clone(), cst(-16, 4)],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), chain.clone(), r1.clone()],
        ),
        frame_op(0x1000, PcodeOpcode::Copy, Some(r1.clone()), vec![chain]),
        frame_op(
            0x1004,
            PcodeOpcode::IntOr,
            Some(r31.clone()),
            vec![r1.clone(), r1],
        ),
        frame_op(
            0x1008,
            PcodeOpcode::IntAdd,
            Some(uniq(0x100, 4)),
            vec![r31, cst(27, 4)],
        ),
        frame_op(
            0x1008,
            PcodeOpcode::Load,
            Some(byte.clone()),
            vec![cst(3, 8), uniq(0x100, 4)],
        ),
        frame_op(0x1008, PcodeOpcode::IntZExt, Some(r3), vec![byte]),
        frame_op(0x100c, PcodeOpcode::Return, None, vec![lr]),
    ];
    let code = render_one_block(&options, ops);
    assert!(code.contains("param_9"), "{code}");
}

/// `push ebp; mov ebp, esp; mov eax, [ebp+8]`: the first cdecl argument,
/// the frame the old `"ebp" | "rbp"` name lists recognized.
#[test]
fn x86_ebp_frame_is_still_established() {
    let options = preview_options_for(CallingConvention::X86_32);
    let (eax, esp, ebp) = (reg(0x0, 4), reg(0x10, 4), reg(0x14, 4));
    let ops = vec![
        frame_op(
            0x1000,
            PcodeOpcode::IntSub,
            Some(esp.clone()),
            vec![esp.clone(), cst(4, 4)],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), esp.clone(), ebp.clone()],
        ),
        frame_op(
            0x1001,
            PcodeOpcode::Copy,
            Some(ebp.clone()),
            vec![esp.clone()],
        ),
        frame_op(
            0x1003,
            PcodeOpcode::IntAdd,
            Some(uniq(0x100, 4)),
            vec![ebp, cst(8, 4)],
        ),
        frame_op(
            0x1003,
            PcodeOpcode::Load,
            Some(eax),
            vec![cst(3, 8), uniq(0x100, 4)],
        ),
        frame_op(
            0x1006,
            PcodeOpcode::Load,
            Some(uniq(0x200, 4)),
            vec![cst(3, 8), esp.clone()],
        ),
        frame_op(
            0x1006,
            PcodeOpcode::IntAdd,
            Some(esp.clone()),
            vec![esp, cst(4, 4)],
        ),
        frame_op(0x1006, PcodeOpcode::Return, None, vec![uniq(0x200, 4)]),
    ];
    let code = render_one_block(&options, ops);
    assert!(code.contains("param_1"), "{code}");
}

/// `stp x29, x30, [sp, #-32]!; mov x29, sp; bl f; ldp x29, x30, [sp], #32;
/// ret`, as SLEIGH lowers it (the lifted p-code of a real AArch64 prologue).
/// The prologue saves the caller's `x29` before `mov x29, sp` makes it this
/// frame's pointer: the saved word is the caller's value, not an address in
/// this frame.
#[test]
fn aarch64_saved_frame_pointer_is_not_an_address_in_this_frame() {
    let options = preview_options_for(CallingConvention::AArch64);
    let (sp, x29, x30, x0) = (reg(0x08, 8), reg(0x40e8, 8), reg(0x40f0, 8), reg(0x4000, 8));
    let (saved_fp, saved_lr, lr_slot) = (uniq(0x77a00, 8), uniq(0x77b00, 8), uniq(0x77c00, 8));
    let ops = vec![
        frame_op(
            0x1000,
            PcodeOpcode::Copy,
            Some(saved_fp.clone()),
            vec![x29.clone()],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::Copy,
            Some(saved_lr.clone()),
            vec![x30.clone()],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::IntAdd,
            Some(sp.clone()),
            vec![sp.clone(), cst(-32, 8)],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), sp.clone(), saved_fp],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::IntAdd,
            Some(lr_slot.clone()),
            vec![sp.clone(), cst(8, 8)],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), lr_slot, saved_lr],
        ),
        frame_op(
            0x1004,
            PcodeOpcode::Copy,
            Some(x29.clone()),
            vec![sp.clone()],
        ),
        frame_op(
            0x1008,
            PcodeOpcode::IntAdd,
            Some(x30.clone()),
            vec![cst(0x100c, 8), cst(0, 8)],
        ),
        frame_op(
            0x1008,
            PcodeOpcode::Call,
            None,
            vec![Varnode {
                space_id: 3,
                offset: 0x2000,
                size: 8,
                is_constant: false,
                constant_val: 0,
            }],
        ),
        frame_op(
            0x100c,
            PcodeOpcode::Load,
            Some(x29.clone()),
            vec![cst(3, 8), sp.clone()],
        ),
        frame_op(
            0x100c,
            PcodeOpcode::IntAdd,
            Some(uniq(0x77d00, 8)),
            vec![sp.clone(), cst(8, 8)],
        ),
        frame_op(
            0x100c,
            PcodeOpcode::Load,
            Some(x30.clone()),
            vec![cst(3, 8), uniq(0x77d00, 8)],
        ),
        frame_op(
            0x100c,
            PcodeOpcode::IntAdd,
            Some(sp.clone()),
            vec![sp, cst(32, 8)],
        ),
        frame_op(0x1010, PcodeOpcode::Return, None, vec![x30, x0]),
    ];
    let code = render_one_block(&options, ops);
    assert!(
        !code.contains("stack_frame"),
        "the saved x29 must not make the frame an opaque backing:\n{code}"
    );
}

/// `push {r4, lr}; add sp, #16; pop {r4, pc}` (SLEIGH lowers both through
/// the `mult_addr` register). The `add` undoes a `sub sp` the lifted body
/// never shows -- a decode that stops at an indirect branch leaves exactly
/// this -- so pointer provenance places the `pop` above the entry stack
/// pointer, on words nothing in the function wrote. They are the pushed
/// registers coming back, not stack arguments.
#[test]
fn arm32_pop_through_mult_addr_is_not_an_incoming_argument() {
    let options = preview_options_for(CallingConvention::Arm32);
    let (sp, lr, r4, r0, mult) = (
        reg(0x54, 4),
        reg(0x58, 4),
        reg(0x30, 4),
        reg(0x20, 4),
        reg(0x80, 4),
    );
    let ops = vec![
        frame_op(
            0x1000,
            PcodeOpcode::IntSub,
            Some(mult.clone()),
            vec![sp.clone(), cst(4, 4)],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), mult.clone(), lr.clone()],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::IntSub,
            Some(mult.clone()),
            vec![mult.clone(), cst(4, 4)],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), mult.clone(), r4.clone()],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::IntSub,
            Some(mult.clone()),
            vec![mult.clone(), cst(4, 4)],
        ),
        frame_op(
            0x1000,
            PcodeOpcode::IntAdd,
            Some(sp.clone()),
            vec![mult.clone(), cst(4, 4)],
        ),
        frame_op(
            0x1004,
            PcodeOpcode::IntAdd,
            Some(sp.clone()),
            vec![sp.clone(), cst(16, 4)],
        ),
        frame_op(
            0x1006,
            PcodeOpcode::Copy,
            Some(mult.clone()),
            vec![sp.clone()],
        ),
        frame_op(
            0x1006,
            PcodeOpcode::Load,
            Some(r4.clone()),
            vec![cst(3, 8), mult.clone()],
        ),
        frame_op(
            0x1006,
            PcodeOpcode::IntAdd,
            Some(mult.clone()),
            vec![mult.clone(), cst(4, 4)],
        ),
        frame_op(
            0x1006,
            PcodeOpcode::Load,
            Some(lr.clone()),
            vec![cst(3, 8), mult.clone()],
        ),
        frame_op(
            0x1006,
            PcodeOpcode::IntAdd,
            Some(sp.clone()),
            vec![mult, cst(4, 4)],
        ),
        frame_op(0x100a, PcodeOpcode::Copy, Some(r0.clone()), vec![r4]),
        frame_op(0x100c, PcodeOpcode::Return, None, vec![lr, r0]),
    ];
    let code = render_one_block(&options, ops);
    assert!(
        !code.contains("param_"),
        "a pop through mult_addr must not read stack arguments:\n{code}"
    );
}

/// MIPS O32 `callee6`'s frame: `addiu sp, sp, -8; sw ra, 4(sp); sw s8, 0(sp);
/// or s8, sp, zero`, then `move sp, s8; lw s8, 0(sp); lw ra, 4(sp); jr ra;
/// addiu sp, sp, 8`. `ra` is the cspec's return address and `s8` is in its
/// preserved set: the saves are frame scaffold, not statements of the source.
#[test]
fn mips32_prologue_saves_of_ra_and_s8_are_not_printed() {
    let options = preview_options_for(CallingConvention::Mips32);
    let (sp, s8, ra, v0, a0) = (
        reg(0x74, 4),
        reg(0x78, 4),
        reg(0x7c, 4),
        reg(0x08, 4),
        reg(0x10, 4),
    );
    let ops = vec![
        frame_op(
            0x1000,
            PcodeOpcode::IntAdd,
            Some(sp.clone()),
            vec![sp.clone(), cst(-8, 4)],
        ),
        frame_op(
            0x1004,
            PcodeOpcode::IntAdd,
            Some(uniq(0x100, 4)),
            vec![sp.clone(), cst(4, 4)],
        ),
        frame_op(
            0x1004,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), uniq(0x100, 4), ra.clone()],
        ),
        frame_op(
            0x1008,
            PcodeOpcode::IntAdd,
            Some(uniq(0x200, 4)),
            vec![sp.clone(), cst(0, 4)],
        ),
        frame_op(
            0x1008,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), uniq(0x200, 4), s8.clone()],
        ),
        frame_op(
            0x100c,
            PcodeOpcode::IntOr,
            Some(s8.clone()),
            vec![sp.clone(), cst(0, 4)],
        ),
        frame_op(
            0x1010,
            PcodeOpcode::IntAdd,
            Some(v0.clone()),
            vec![a0, cst(1, 4)],
        ),
        frame_op(
            0x1014,
            PcodeOpcode::Copy,
            Some(sp.clone()),
            vec![s8.clone()],
        ),
        frame_op(
            0x1018,
            PcodeOpcode::IntAdd,
            Some(uniq(0x300, 4)),
            vec![sp.clone(), cst(0, 4)],
        ),
        frame_op(
            0x1018,
            PcodeOpcode::Load,
            Some(s8),
            vec![cst(3, 8), uniq(0x300, 4)],
        ),
        frame_op(
            0x101c,
            PcodeOpcode::IntAdd,
            Some(uniq(0x400, 4)),
            vec![sp.clone(), cst(4, 4)],
        ),
        frame_op(
            0x101c,
            PcodeOpcode::Load,
            Some(ra.clone()),
            vec![cst(3, 8), uniq(0x400, 4)],
        ),
        frame_op(
            0x1020,
            PcodeOpcode::IntAdd,
            Some(sp.clone()),
            vec![sp, cst(8, 4)],
        ),
        frame_op(0x1024, PcodeOpcode::Return, None, vec![ra, v0]),
    ];
    let code = render_one_block(&options, ops);
    assert!(
        !code.contains("= ra;") && !code.contains("= s8;"),
        "the ra and s8 saves are frame scaffold:\n{code}"
    );
    assert!(code.contains("+ 1"), "the body survives:\n{code}");
}

/// MIPS `jr ra` lifts its target as `t = -2; t = t & ra; pc = t; return pc`:
/// the mask that clears the ISA-mode bit sits in a temporary, not in the AND
/// itself. The jump's target is still the return address, never a returned
/// value. With no evidence that the function returns anything, the body is
/// the call followed by a bare `return`, the shape a debug-declared return
/// type turns into `return sub_2000();`, as on x86.
#[test]
fn mips32_jr_ra_with_a_computed_mask_is_not_a_returned_value() {
    let options = preview_options_for(CallingConvention::Mips32);
    let (sp, ra, pc) = (reg(0x74, 4), reg(0x7c, 4), reg(0x80, 4));
    let (slot, mask) = (uniq(0x200, 4), uniq(0x1c00, 4));
    // addiu sp, -8; sw ra, 4(sp); jal callee; lw ra, 4(sp); jr ra;
    // addiu sp, 8 (the delay slot). `v0` is the callee's result.
    let ops = vec![
        frame_op(
            0x1000,
            PcodeOpcode::IntAdd,
            Some(sp.clone()),
            vec![sp.clone(), cst(-8, 4)],
        ),
        frame_op(
            0x1004,
            PcodeOpcode::IntAdd,
            Some(slot.clone()),
            vec![sp.clone(), cst(4, 4)],
        ),
        frame_op(
            0x1004,
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), slot.clone(), ra.clone()],
        ),
        frame_op(
            0x1008,
            PcodeOpcode::Copy,
            Some(ra.clone()),
            vec![cst(0x1010, 4)],
        ),
        frame_op(0x1008, PcodeOpcode::Call, None, vec![cst(0x2000, 8)]),
        frame_op(
            0x1010,
            PcodeOpcode::IntAdd,
            Some(slot.clone()),
            vec![sp.clone(), cst(4, 4)],
        ),
        frame_op(
            0x1010,
            PcodeOpcode::Load,
            Some(ra.clone()),
            vec![cst(3, 8), slot],
        ),
        frame_op(
            0x1014,
            PcodeOpcode::Int2Comp,
            Some(mask.clone()),
            vec![cst(2, 4)],
        ),
        frame_op(
            0x1014,
            PcodeOpcode::IntAnd,
            Some(mask.clone()),
            vec![mask.clone(), ra],
        ),
        frame_op(0x1014, PcodeOpcode::Copy, Some(pc.clone()), vec![mask]),
        frame_op(
            0x1018,
            PcodeOpcode::IntAdd,
            Some(sp.clone()),
            vec![sp, cst(8, 4)],
        ),
        frame_op(0x1014, PcodeOpcode::Return, None, vec![pc]),
    ];
    let code = render_one_block(&options, ops);
    assert!(
        !code.contains("& ra") && !code.contains("4294967294") && !code.contains("& local_"),
        "the return address is not the returned value:\n{code}"
    );
    assert!(
        code.contains("sub_2000();") && code.contains("return;"),
        "{code}"
    );
}

/// The builder's ABI register facts for MIPS O32 come from the cspec and the
/// register model: the preserved set holds the return address and the
/// callee-saved registers, the stack pointer is `sp`, and `v0` returns.
#[test]
fn builder_fills_mips32_abi_register_names_from_cspec() {
    let options = preview_options_for(CallingConvention::Mips32);
    let namer = crate::midend::cspec::RegisterNamer::from_options(&options);
    let names = crate::midend::builder::abi_register_names(&namer, &options);
    for preserved in ["ra", "s8", "s0"] {
        assert!(
            names.preserved.iter().any(|name| name == preserved),
            "{preserved} is preserved: {names:?}"
        );
    }
    assert!(
        !names.preserved.iter().any(|name| name == "a0"),
        "{names:?}"
    );
    assert_eq!(names.stack_pointer, vec!["sp".to_owned()]);
    assert!(
        names.return_values.iter().any(|name| name == "v0"),
        "{names:?}"
    );
}

/// A prologue saves whole registers. The i386 table lists `bh`, `bl` and `bx`
/// as views of `ebx`; a load into `bh` is no restore of a preserved register,
/// so the views stay out of the preserved set while `ebx` itself is in it.
#[test]
fn builder_leaves_subregister_views_out_of_the_preserved_set() {
    let options = preview_options_for(CallingConvention::X86_32);
    let namer = crate::midend::cspec::RegisterNamer::from_options(&options);
    let names = crate::midend::builder::abi_register_names(&namer, &options);
    for whole in ["ebx", "ebp", "esi", "edi"] {
        assert!(
            names.preserved.iter().any(|name| name == whole),
            "{whole}: {names:?}"
        );
    }
    for view in ["bh", "bl", "bx", "si", "di"] {
        assert!(
            !names.preserved.iter().any(|name| name == view),
            "{view}: {names:?}"
        );
    }
}

/// x86-64 returns in `rax`; a body names the register by the width it
/// writes (`eax`, `ax`, `al`). Each low part is a return-value name; `ah`
/// is not the low part.
#[test]
fn builder_lists_the_low_part_views_of_the_return_register() {
    let options = preview_options_for(CallingConvention::SystemVAmd64);
    let namer = crate::midend::cspec::RegisterNamer::from_options(&options);
    let names = crate::midend::builder::abi_register_names(&namer, &options);
    for view in ["rax", "eax", "ax", "al"] {
        assert!(
            names.return_values.iter().any(|name| name == view),
            "{view}: {names:?}"
        );
    }
    assert!(
        !names.return_values.iter().any(|name| name == "ah"),
        "{names:?}"
    );
}

/// A UNIQUE-space varnode at the x86 lifter's `eax` offset is the x86 return
/// register only under an x86 convention; on MIPS it is a temporary.
#[test]
fn unique_space_temp_is_not_a_return_register_on_mips() {
    let eax_slot = uniq(crate::arch::x86::X86_REG_BASE, 4);
    assert!(is_primary_return_for_abi(
        &eax_slot,
        CallingConvention::X86_32
    ));
    assert!(!is_primary_return_for_abi(
        &eax_slot,
        CallingConvention::Mips32
    ));
}
