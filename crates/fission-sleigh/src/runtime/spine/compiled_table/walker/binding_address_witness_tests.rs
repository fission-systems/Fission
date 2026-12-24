//! Binding address witness tests.
use super::*;
#[test]
fn binding_witness_discarded_checked_overflow_prevents_retention() {
    let compiled = crate::compiler::compile_x86_64_frontend().unwrap();
    let mut discarded = CompiledInstructionContext::parse(&[0x57], u64::MAX).unwrap();
    discarded.cursor = 1;
    let (winner, witness) = super::super::binding_address_use::capture(|| {
        assert!(subtable_decode_address(&discarded).is_err());
        super::super::decode_instruction_raw_state(&compiled, &[0x57], u64::MAX)
    });
    assert!(winner.is_ok());
    assert!(!witness.pc_value_read);
    assert_eq!(witness.max_checked_offset, 1);
    assert!(!witness.allows_reuse_at(u64::MAX));
    assert!(witness.allows_reuse_at(0x1000));
}
#[test]
fn binding_witness_inst_start_export_and_expression_are_observed() {
    let compiled = crate::compiler::compile_x86_64_frontend().unwrap();
    let ctx = CompiledInstructionContext::parse(&[0x57], 0x1000).unwrap();
    let selection = candidate_selections(&compiled, &ctx, ctx.address)
        .unwrap()
        .remove(0);
    let mut walker = CompiledParserWalker::standalone(
        &compiled,
        RuntimeDecodeStrategy::for_table(),
        &ctx,
        selection,
    )
    .unwrap();
    let (value, witness) = super::super::binding_address_use::capture(|| {
        walker.eval_pattern_expression(&CompiledPatternExpression::InstStart)
    });
    assert_eq!(value.unwrap(), 0x1000);
    assert!(witness.pc_value_read);
    let (value, witness) = super::super::binding_address_use::capture(|| {
        walker.resolve_export_const_tpl(&CompiledConstTpl::InstStart, &[])
    });
    assert_eq!(value.unwrap(), 0x1000);
    assert!(witness.pc_value_read);
}
