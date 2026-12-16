//! Operand expression borrow tests.
use super::*;

impl<'a, 'b, 'p> CompiledParserWalker<'a, 'b, 'p> {
    fn eval_operand_value_expression_legacy_owned(&mut self, operand_index: usize) -> Result<i64> {
        let spec = self
            .selection
            .constructor
            .constructor_template
            .handles
            .get(operand_index)
            .ok_or_else(|| anyhow!("missing operand {operand_index} for pattern expression"))?
            .spec
            .clone();
        let operand_absolute_offset = self.operand_absolute_offset(&spec)?;
        match spec.as_ref() {
            CompiledOperandSpec::SlaTokenField {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                ..
            }
            | CompiledOperandSpec::SlaVarnodeList {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                ..
            }
            | CompiledOperandSpec::SlaValueMap {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                ..
            } => Ok(u64_to_i64_bits(read_sla_token_field_at(
                self.ctx,
                operand_absolute_offset,
                *big_endian,
                *sign_bit,
                *bit_start,
                *bit_end,
                *byte_start,
                *byte_end,
                *shift,
            )?)),
            CompiledOperandSpec::SlaVarnodeListExpression { expr, .. }
            | CompiledOperandSpec::SlaValueMapExpression { expr, .. }
            | CompiledOperandSpec::SlaPatternExpression { expr, .. } => {
                if let CompiledPatternExpression::TokenField {
                    big_endian,
                    sign_bit,
                    bit_start,
                    bit_end,
                    byte_start,
                    byte_end,
                    shift,
                } = expr
                {
                    Ok(u64_to_i64_bits(read_sla_token_field_at(
                        self.ctx,
                        operand_absolute_offset,
                        *big_endian,
                        *sign_bit,
                        *bit_start,
                        *bit_end,
                        *byte_start,
                        *byte_end,
                        *shift,
                    )?))
                } else {
                    self.eval_pattern_expression(expr)
                }
            }
            CompiledOperandSpec::ContextFieldExtraction {
                bit_offset,
                bit_width,
                sign_extend,
            } => {
                let raw = u64::from(packed_context_bits(
                    self.context_register,
                    *bit_offset,
                    *bit_width,
                )?);
                pattern_context_bits_i64(raw, *bit_width, *sign_extend)
            }
            CompiledOperandSpec::SlaFixedVarnode { .. }
            | CompiledOperandSpec::SubtableEvaluation { .. } => {
                self.decode_operand(operand_index)?;
                let handle = self
                    .handles
                    .get(operand_index)
                    .and_then(|value| value.as_ref())
                    .ok_or_else(|| {
                        anyhow!("operand {operand_index} was not decoded for pattern expression")
                    })?;
                let fixed = &handle.fixed;
                if fixed.offset_space.is_none()
                    && fixed
                        .space
                        .as_ref()
                        .is_some_and(|space| &*space.name == "const" || space.index == 0)
                {
                    return Ok(u64_to_i64_bits(fixed.offset_offset));
                }
                bail!(
                    "operand {operand_index} has no evaluable defining expression for pattern expression"
                )
            }
        }
    }
}

fn snapshot(walker: &CompiledParserWalker<'_, '_, '_>) -> String {
    format!(
        "{:?} {:?} {} {:x} {:x} {:?}",
        walker.handles,
        walker.operand_extents,
        walker.cursor,
        walker.context_register,
        walker.context_known_mask,
        walker.inst_next_shared,
    )
}

fn compare_with_owned_reference(compiled: &CompiledFrontend, bytes: &[u8]) {
    let mut ctx = CompiledInstructionContext::parse(bytes, 0x1000).unwrap();
    ctx.context_register = compiled.default_context;
    ctx.context_known_mask = compiled.default_context_known_mask;
    let selection = select_constructor(compiled, "instruction", &ctx)
        .unwrap()
        .expect("selected instruction");
    let count = selection.constructor.constructor_template.handles.len();
    let mut borrowed = CompiledParserWalker::standalone(
        compiled,
        RuntimeDecodeStrategy::for_table(),
        &ctx,
        selection.clone(),
    )
    .unwrap();
    let mut owned = CompiledParserWalker::standalone(
        compiled,
        RuntimeDecodeStrategy::for_table(),
        &ctx,
        selection,
    )
    .unwrap();
    for index in 0..=count {
        let actual = borrowed.eval_operand_value_expression(index);
        let expected = owned.eval_operand_value_expression_legacy_owned(index);
        // Backtraces name these two deliberately different evaluator
        // functions. Compare the complete logical error chain instead.
        let logical_result = |result: Result<i64>| {
            result.map_err(|error| error.chain().map(ToString::to_string).collect::<Vec<_>>())
        };
        assert_eq!(
            logical_result(actual),
            logical_result(expected),
            "operand {index}"
        );
        assert_eq!(snapshot(&borrowed), snapshot(&owned), "operand {index}");
    }
}

#[test]
fn operand_expression_metadata_borrow_has_frontend_lifetime() {
    let compiled = crate::compiler::compile_x86_64_frontend().unwrap();
    let mut ctx = CompiledInstructionContext::parse(&[0x57], 0x1000).unwrap();
    ctx.context_register = compiled.default_context;
    ctx.context_known_mask = compiled.default_context_known_mask;
    let selection = select_constructor(&compiled, "instruction", &ctx)
        .unwrap()
        .unwrap();
    let owner = &selection.constructor.constructor_template.handles[0].spec;
    let owners = std::sync::Arc::strong_count(owner);
    let mut walker = CompiledParserWalker::standalone(
        &compiled,
        RuntimeDecodeStrategy::for_table(),
        &ctx,
        selection,
    )
    .unwrap();
    let spec = walker.operand_spec_for_expression(0).unwrap();
    assert!(std::ptr::eq(spec, owner.as_ref()));
    assert_eq!(std::sync::Arc::strong_count(owner), owners);
    // Holding this reference must not borrow the mutable walker: the
    // constructor remains owned by the frontend across recursive binding.
    let _ = walker.eval_operand_value_expression(0);
    assert!(std::ptr::eq(spec, owner.as_ref()));
    let error = walker.operand_spec_for_expression(usize::MAX).unwrap_err();
    assert_eq!(
        error.to_string(),
        format!("missing operand {} for pattern expression", usize::MAX)
    );
}

#[test]
fn compound_sla_pattern_expression_reads_at_operand_offset_sets_size_and_advances_cursor() {
    use crate::compiler::{
        CompiledConstructTplKind, CompiledConstructorTemplate, CompiledDisplayTemplate,
        CompiledHandleTemplate, CompiledOperandDecodeStep, CompiledSlaDecodeStatus,
        CompiledTemplateSource,
    };
    use crate::runtime::spine::RuntimeMatchTrace;

    let compiled = crate::compiler::compile_x86_64_frontend().expect("compile x86-64");
    let compound_expr = CompiledPatternExpression::Add(
        Box::new(CompiledPatternExpression::Constant(0x10)),
        Box::new(CompiledPatternExpression::LeftShift(
            Box::new(CompiledPatternExpression::TokenField {
                big_endian: false,
                sign_bit: false,
                bit_start: 0,
                bit_end: 7,
                byte_start: 0,
                byte_end: 0,
                shift: 0,
            }),
            Box::new(CompiledPatternExpression::Constant(2)),
        )),
    );
    let value_map_expr = CompiledPatternExpression::Add(
        Box::new(CompiledPatternExpression::TokenField {
            big_endian: false,
            sign_bit: false,
            bit_start: 0,
            bit_end: 7,
            byte_start: 0,
            byte_end: 0,
            shift: 0,
        }),
        Box::new(CompiledPatternExpression::Constant(1)),
    );
    let constructor = std::sync::Arc::new(CompiledExecutableConstructor {
        consumes_sequential_operand_bytes: Default::default(),
        handle_references: Default::default(),
        export_handle_spec: Default::default(),
        replace_current_wrapper: Default::default(),
        unbound_min_length: Default::default(),
        constructor_id: 9999,
        sla_identity: None,
        sla_decode_status: CompiledSlaDecodeStatus::Decoded,
        mnemonic: "test_compound".to_string(),
        source: "instruction".to_string(),
        display: String::new(),
        display_template: std::sync::Arc::new(CompiledDisplayTemplate {
            constructor_hash: 0,
            pieces: Vec::new(),
            first_whitespace: None,
            flowthru_operand_index: None,
            display: String::new(),
        }),
        signature_hash: 0,
        minimum_length: 1,
        context_changes: Vec::new(),
        context_commits: Vec::new(),
        matcher: CompiledPatternMatcher::ExactBytes(vec![0xaa]),
        opsize_variants: Vec::new(),
        operand_specs: Vec::new(),
        display_operands: std::sync::Arc::new(Vec::new()),
        construct_tpl_kind: CompiledConstructTplKind::Generic,
        constructor_template: std::sync::Arc::new(CompiledConstructorTemplate {
            handles: vec![
                CompiledHandleTemplate {
                    operand_index: 0,
                    spec: std::sync::Arc::new(CompiledOperandSpec::SlaPatternExpression {
                        expr: compound_expr.clone(),
                        reloffset: 2,
                        offsetbase: -1,
                    }),
                    minimum_length: 0,
                },
                CompiledHandleTemplate {
                    operand_index: 1,
                    spec: std::sync::Arc::new(CompiledOperandSpec::SlaValueMapExpression {
                        expr: value_map_expr,
                        values: vec![100, 200, 300, 400],
                        reloffset: 3,
                        offsetbase: -1,
                    }),
                    minimum_length: 0,
                },
            ],
            decode_steps: vec![
                CompiledOperandDecodeStep::DecodeOperand { operand_index: 0 },
                CompiledOperandDecodeStep::DecodeOperand { operand_index: 1 },
            ],
            num_labels: 0,
            result: None,
            ops: Vec::new(),
            template_source: CompiledTemplateSource::SpecDerived,
        }),
        named_templates: Vec::new(),
        runtime_ready: true,
        unsupported_template_kind: None,
    });
    let leaf_pattern = std::sync::Arc::new(crate::compiler::CompiledDisjointPattern::Instruction(
        crate::compiler::CompiledPatternBlock {
            offset: 0,
            nonzero_size: 1,
            mask_words: vec![0xff],
            value_words: vec![0xaa],
        },
    ));
    let selection = RuntimeSelection {
        constructor: &constructor,
        constructor_index: 0,
        subtable_id: 0,
        constructor_id: 9999,
        constructor_slot: 0,
        is_instruction_root: true,
        matched_leaf_pattern: Some(&leaf_pattern),
        trace: Some(RuntimeMatchTrace {
            root_bucket: "instruction".into(),
            probes: crate::runtime::spine::RuntimeMatchProbes::default(),
            leaf_constructor_indexes: vec![0].into(),
            matched_leaf_pattern: Some(leaf_pattern.clone()),
        }),
    };
    // Byte 0 is opcode 0xaa (at ctx.cursor=0); byte 2 is 0x07; byte 3 is 0x02 (selector = 2 + 1 = 3).
    let bytes = [0xaa, 0x11, 0x07, 0x02];
    let ctx = CompiledInstructionContext::parse(&bytes, 0x1000).unwrap();

    let mut walker = CompiledParserWalker::standalone(
        &compiled,
        RuntimeDecodeStrategy::for_table(),
        &ctx,
        selection.clone(),
    )
    .unwrap();
    // OperandValue evaluation must also read operand 0 at reloffset=2 (0x07), not ctx.cursor=0 (0xaa).
    let via_operand_value = walker
        .eval_pattern_expression(&CompiledPatternExpression::OperandValue { index: 0 })
        .unwrap();
    assert_eq!(via_operand_value, 0x10 + (0x07 << 2));

    let state = bind_instruction(
        &compiled,
        RuntimeDecodeStrategy::for_table(),
        &ctx,
        selection,
    )
    .expect("bind compound expression operands");
    assert_eq!(state.length, 4, "cursor must advance past reloffset 3 + 1");
    assert!(matches!(
        state.operands[0],
        BoundOperand::Immediate {
            value: 0x2c,
            encoded_size: 1,
            signed: false,
        }
    ));
    assert_eq!(state.handles[0].fixed.size, 1);
    assert_eq!(state.handles[0].fixed.offset_size, 1);
    assert!(matches!(
        state.operands[1],
        BoundOperand::Immediate {
            value: 400,
            encoded_size: 1,
            signed: false,
        }
    ));
}

#[test]
fn operand_expression_borrow_matches_owned_x86_and_aarch64_state() {
    let x86 = crate::compiler::compile_x86_64_frontend().unwrap();
    for bytes in [
        &[0x57][..],
        &[0x48, 0x89, 0x5c, 0x24, 8][..],
        &[0x48, 0xb8, 0x34, 0x12, 0, 0, 0, 0, 0, 0][..],
        &[0xe8, 0x10, 0, 0, 0][..],
        &[0x48, 0x8b, 0x05, 0x10, 0, 0, 0][..],
    ] {
        compare_with_owned_reference(&x86, bytes);
    }
    let aarch64 = crate::compiler::compile_frontend_for_entry_spec(
        &crate::compiler::spec_root_for_arch("AARCH64").join("AARCH64.slaspec"),
    )
    .unwrap();
    for bytes in [
        &[0xc0, 0x03, 0x5f, 0xd6][..],
        &[0x00, 0x04, 0x00, 0x91][..],
        &[0xfd, 0x7b, 0xbf, 0xa9][..],
        &[0x04, 0, 0, 0x94][..],
    ] {
        compare_with_owned_reference(&aarch64, bytes);
    }
}

#[test]
fn operand_expression_borrow_matches_owned_thumb_state() {
    let thumb = crate::compiler::compile_frontend_for_entry_spec(
        &crate::compiler::spec_root_for_arch("ARM").join("ARM8m_le.slaspec"),
    )
    .unwrap();
    for bytes in [
        &[0xff, 0xf7, 0xf4, 0xfe][..],
        &[0x70, 0x47][..],
        &[0x88, 0xbf][..],
    ] {
        compare_with_owned_reference(&thumb, bytes);
    }
}
