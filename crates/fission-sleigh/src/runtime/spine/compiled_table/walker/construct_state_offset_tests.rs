//! Offset and pattern-arithmetic tests.
use super::{
    checked_pattern_add, checked_pattern_div, checked_pattern_left_shift, checked_pattern_negate,
    checked_pattern_right_shift, checked_pattern_sub, checked_relative_offset,
    checked_selector_display_index, checked_selector_index_i64, checked_selector_index_u64,
    checked_u32_to_usize, context_change_expr_word, context_change_mask_word,
    pattern_context_bits_i64, shifted_context_change_word, wrapping_pattern_mul,
};
use crate::compiler::{compile_x86_64_frontend, discovery};

#[test]
fn opcode_register_subtable_reads_from_sla_operand_offset() {
    let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");
    let decoded =
        crate::runtime::spine::compiled_table::decode_instruction(&compiled, &[0x57], 0x1000)
            .expect("decode push rdi");

    assert_eq!(decoded.length, 1);
    assert_eq!(decoded.mnemonic, "push");
    assert_eq!(decoded.operands_text, "RDI");
}

#[test]
fn shared_token_operands_do_not_require_legacy_cursor_policy() {
    let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");
    for bytes in [&[0x57][..], &[0x48, 0x89, 0x5c, 0x24, 0x08][..]] {
        let (_ops, length, details) =
            crate::runtime::spine::compiled_table::decode_and_lift_with_details(
                &compiled, bytes, 0x1000,
            )
            .expect("decode/lift shared-token sample");

        assert_eq!(length as usize, bytes.len());
        assert_eq!(
            details.template_source,
            Some(crate::compiler::CompiledTemplateSource::SpecDerived)
        );
    }
}

#[test]
fn context_change_expr_word_fails_closed_on_out_of_range_values() {
    assert_eq!(context_change_expr_word(0xffff_ffff).unwrap(), u32::MAX);
    assert_eq!(context_change_expr_word(-1).unwrap(), u32::MAX);
    assert_eq!(context_change_expr_word(-2).unwrap(), 0xffff_fffe);
    assert!(context_change_expr_word(i64::from(i32::MIN) - 1).is_err());
    assert!(context_change_expr_word(i64::from(u32::MAX) + 1).is_err());
}

#[test]
fn context_change_mask_word_fails_closed_above_u32() {
    assert_eq!(context_change_mask_word(0xffff_ffff).unwrap(), u32::MAX);
    assert!(context_change_mask_word(u64::from(u32::MAX) + 1).is_err());
}

#[test]
fn context_change_shift_fails_closed_above_word_width() {
    assert_eq!(shifted_context_change_word(1, 31).unwrap(), 1u32 << 31);
    assert_eq!(shifted_context_change_word(0x8000_0000, -31).unwrap(), 1);
    assert!(shifted_context_change_word(1, 32).is_err());
    assert!(shifted_context_change_word(1, -32).is_err());
}

#[test]
fn pattern_expression_checked_arithmetic_fails_closed_on_overflow() {
    assert_eq!(checked_pattern_add(40, 2).unwrap(), 42);
    assert_eq!(checked_pattern_sub(40, 2).unwrap(), 38);
    assert_eq!(checked_pattern_div(84, 2).unwrap(), 42);
    assert_eq!(checked_pattern_negate(42).unwrap(), -42);

    assert!(checked_pattern_add(i64::MAX, 1).is_err());
    assert!(checked_pattern_sub(i64::MIN, 1).is_err());
    assert!(checked_pattern_div(1, 0).is_err());
    assert!(checked_pattern_div(i64::MIN, -1).is_err());
    assert!(checked_pattern_negate(i64::MIN).is_err());
}

#[test]
fn pattern_expression_multiplication_preserves_64_bit_bit_patterns() {
    let repeated_word = wrapping_pattern_mul(0xCCCC_CCCC, 0x1_0000_0001);
    assert_eq!(repeated_word as u64, 0xCCCC_CCCC_CCCC_CCCC);
    assert_eq!(wrapping_pattern_mul(i64::MAX, 2), -2);
}

#[test]
fn pattern_expression_shifts_fail_closed_on_negative_amounts() {
    assert_eq!(checked_pattern_left_shift(1, 63).unwrap(), i64::MIN);
    assert_eq!(checked_pattern_right_shift(-1, 63).unwrap(), 1);

    assert!(checked_pattern_left_shift(1, -1).is_err());
    assert!(checked_pattern_right_shift(1, -1).is_err());
}

/// Ghidra's own `LeftShiftExpression`/`RightShiftExpression::getValue`
/// evaluate shifts as a raw C++ `<<`/`>>` on a 64-bit `intb` -- on the
/// x86-64/ARM64 hosts Ghidra actually runs on, the CPU's shift
/// instruction only consults the low 6 bits of the count, so amounts
/// >= 64 behave as `amount & 63`, not an error. AArch64's `ubfx`/
/// `bfxil`-family decode legitimately computes a shift amount of
/// exactly 64 for a full-width 64-bit bitfield immediate (confirmed
/// via a real `aarch64-linux-gnu-gcc`-compiled bitfield-struct fixture
/// that failed to *decode* entirely before this was masked instead of
/// rejected).
#[test]
fn pattern_expression_shifts_wrap_amounts_past_64_like_ghidras_host_cpu() {
    assert_eq!(checked_pattern_left_shift(1, 64).unwrap(), 1); // amount & 63 == 0
    assert_eq!(checked_pattern_right_shift(1, 64).unwrap(), 1);
    assert_eq!(checked_pattern_left_shift(1, 65).unwrap(), 2); // amount & 63 == 1
    assert_eq!(checked_pattern_left_shift(1, 127).unwrap(), i64::MIN); // amount & 63 == 63
}

#[test]
fn relative_offsets_fail_closed_outside_usize_window() {
    assert_eq!(checked_relative_offset(10, -3, "test").unwrap(), 7);
    assert_eq!(checked_relative_offset(10, 3, "test").unwrap(), 13);
    assert!(checked_relative_offset(0, -1, "test").is_err());
    assert!(checked_relative_offset(usize::MAX, 1, "test").is_err());
}

#[test]
fn selector_indices_fail_closed_on_lossy_conversion() {
    assert_eq!(checked_selector_index_u64(3, "test").unwrap(), 3);
    assert_eq!(checked_selector_index_i64(3, "test").unwrap(), 3);
    assert_eq!(checked_selector_display_index(3, "test").unwrap(), 3);

    if usize::try_from(u64::MAX).is_err() {
        assert!(checked_selector_index_u64(u64::MAX, "test").is_err());
    }
    assert!(checked_selector_index_i64(-1, "test").is_err());
    if usize::BITS > u32::BITS {
        assert!(checked_selector_display_index(u32::MAX as usize + 1, "test").is_err());
    }
}

#[test]
fn u32_to_usize_conversion_fails_closed_on_narrow_targets() {
    assert_eq!(checked_u32_to_usize(3, "test").unwrap(), 3);
    if usize::BITS < u32::BITS {
        assert!(checked_u32_to_usize(u32::MAX, "test").is_err());
    }
}

#[test]
fn pattern_context_bits_preserve_or_sign_extend_bit_patterns() {
    assert_eq!(pattern_context_bits_i64(0xff, 8, false).unwrap(), 0xff);
    assert_eq!(pattern_context_bits_i64(0xff, 8, true).unwrap(), -1);
    assert_eq!(pattern_context_bits_i64(0x80, 8, true).unwrap(), -128);
    assert_eq!(
        pattern_context_bits_i64(0x8000_0000_0000_0000, 64, false).unwrap(),
        i64::MIN
    );
}
