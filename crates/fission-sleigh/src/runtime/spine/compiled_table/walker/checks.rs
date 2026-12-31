//! Checked arithmetic and index helpers for the parser walker.
use super::*;

pub(super) fn subtable_decode_address(ctx: &CompiledInstructionContext<'_>) -> Result<u64> {
    let cursor = checked_usize_to_u64(ctx.cursor, "subtable cursor")?;
    super::binding_address_use::checked_offset(cursor);
    ctx.address
        .checked_add(cursor)
        .ok_or_else(|| anyhow!("subtable decode address overflowed"))
}

fn checked_usize_to_u64(value: usize, role: &str) -> Result<u64> {
    u64::try_from(value).map_err(|_| anyhow!("{role} {value} exceeds u64"))
}

pub(super) fn checked_u32_to_usize(value: u32, role: &str) -> Result<usize> {
    usize::try_from(value).map_err(|_| anyhow!("{role} {value} exceeds usize"))
}

/// The register a varnode-list selector names. A `_` hole makes the
/// instruction invalid, reported as `DecodeNoMatch` (Ghidra
/// `VarnodeListSymbol.resolve` raises `UnknownInstructionException`); a
/// selector past the table is a template error.
pub(super) fn varnode_list_entry<'a>(
    entries: &'a [Option<crate::compiler::CompiledResolvedVarnode>],
    selector_index: usize,
    selector: impl std::fmt::Display,
    language: &str,
    ctx: &CompiledInstructionContext<'_>,
) -> Result<&'a crate::compiler::CompiledResolvedVarnode> {
    match entries.get(selector_index) {
        Some(Some(entry)) => Ok(entry),
        Some(None) => Err(crate::runtime::RuntimeSleighError::DecodeNoMatch {
            language: language.to_string(),
            address: ctx.address,
        }
        .into()),
        None => bail!(
            "varnode list selector {selector} out of range for {} entries",
            entries.len()
        ),
    }
}

pub(super) fn checked_selector_index_u64(value: u64, role: &str) -> Result<usize> {
    usize::try_from(value).map_err(|_| anyhow!("{role} selector {value} exceeds usize"))
}

pub(super) fn checked_selector_index_i64(value: i64, role: &str) -> Result<usize> {
    if value < 0 {
        bail!("{role} selector {value} is negative");
    }
    usize::try_from(value).map_err(|_| anyhow!("{role} selector {value} exceeds usize"))
}

pub(super) fn checked_selector_display_index(value: usize, role: &str) -> Result<u32> {
    u32::try_from(value).map_err(|_| anyhow!("{role} selector {value} exceeds u32 display index"))
}

pub(super) fn checked_sla_field_encoded_size(
    byte_start: u32,
    byte_end: u32,
    role: &str,
) -> Result<u32> {
    byte_end
        .checked_sub(byte_start)
        .and_then(|width| width.checked_add(1))
        .ok_or_else(|| {
            anyhow!("{role} byte range {byte_start}..={byte_end} is invalid or overflows")
        })
}

pub(super) fn checked_relative_offset(base: usize, rel: i32, role: &str) -> Result<usize> {
    let rel = isize::try_from(rel)
        .map_err(|_| anyhow!("{role} relative offset {rel} does not fit isize"))?;
    base.checked_add_signed(rel)
        .ok_or_else(|| anyhow!("{role} resolved outside addressable decode window"))
}

pub(super) fn context_change_expr_word(value: i64) -> Result<u32> {
    if value < i64::from(i32::MIN) || value > i64::from(u32::MAX) {
        return Err(anyhow!("context expression value {value} exceeds u32 word"));
    }
    if value < 0 {
        let signed = i32::try_from(value)
            .map_err(|_| anyhow!("context expression value {value} exceeds i32 word"))?;
        Ok(u32::from_ne_bytes(signed.to_ne_bytes()))
    } else {
        u32::try_from(value)
            .map_err(|_| anyhow!("context expression value {value} exceeds u32 word"))
    }
}

pub(super) fn context_change_mask_word(mask: u64) -> Result<u32> {
    u32::try_from(mask).map_err(|_| anyhow!("context change mask 0x{mask:x} exceeds u32"))
}

pub(super) fn shifted_context_change_word(value: u32, shift: i32) -> Result<u32> {
    if shift >= 0 {
        let shift =
            u32::try_from(shift).map_err(|_| anyhow!("context expression shift exceeds u32"))?;
        value
            .checked_shl(shift)
            .ok_or_else(|| anyhow!("context expression left shift {shift} exceeds u32 width"))
    } else {
        let amount = shift
            .checked_neg()
            .ok_or_else(|| anyhow!("context expression shift underflow"))?;
        let amount =
            u32::try_from(amount).map_err(|_| anyhow!("context expression shift exceeds u32"))?;
        value
            .checked_shr(amount)
            .ok_or_else(|| anyhow!("context expression right shift {amount} exceeds u32 width"))
    }
}

pub(in crate::runtime::spine::compiled_table) fn checked_pattern_add(
    lhs: i64,
    rhs: i64,
) -> Result<i64> {
    lhs.checked_add(rhs)
        .ok_or_else(|| anyhow!("pattern expression add overflowed: {lhs} + {rhs}"))
}

pub(in crate::runtime::spine::compiled_table) fn checked_pattern_sub(
    lhs: i64,
    rhs: i64,
) -> Result<i64> {
    lhs.checked_sub(rhs)
        .ok_or_else(|| anyhow!("pattern expression subtract overflowed: {lhs} - {rhs}"))
}

pub(in crate::runtime::spine::compiled_table) fn wrapping_pattern_mul(lhs: i64, rhs: i64) -> i64 {
    // SLEIGH uses multiplication to assemble some 64-bit masks by repeating
    // a 32-bit word. Treat pattern values as 64-bit bit patterns here, so the
    // intended high-bit result is preserved instead of rejected as signed
    // integer overflow.
    lhs.wrapping_mul(rhs)
}

pub(in crate::runtime::spine::compiled_table) fn checked_pattern_div(
    lhs: i64,
    rhs: i64,
) -> Result<i64> {
    lhs.checked_div(rhs)
        .ok_or_else(|| anyhow!("pattern expression divide overflowed: {lhs} / {rhs}"))
}

pub(in crate::runtime::spine::compiled_table) fn checked_pattern_negate(value: i64) -> Result<i64> {
    value
        .checked_neg()
        .ok_or_else(|| anyhow!("pattern expression negate overflowed: -{value}"))
}

pub(in crate::runtime::spine::compiled_table) fn checked_pattern_left_shift(
    lhs: i64,
    rhs: i64,
) -> Result<i64> {
    let amount = pattern_shift_amount(rhs)?;
    lhs.checked_shl(amount)
        .ok_or_else(|| anyhow!("pattern expression left shift {amount} exceeds i64 width"))
}

pub(in crate::runtime::spine::compiled_table) fn checked_pattern_right_shift(
    lhs: i64,
    rhs: i64,
) -> Result<i64> {
    let amount = pattern_shift_amount(rhs)?;
    let shifted = i64_to_u64_bits(lhs)
        .checked_shr(amount)
        .ok_or_else(|| anyhow!("pattern expression right shift {amount} exceeds i64 width"))?;
    Ok(u64_to_i64_bits(shifted))
}

pub(in crate::runtime::spine::compiled_table) fn pattern_context_bits_i64(
    raw: u64,
    bit_width: u32,
    sign_extend: bool,
) -> Result<i64> {
    if bit_width > 64 {
        bail!("pattern context bit width {bit_width} exceeds i64 width");
    }
    if sign_extend {
        let shift = 64u32
            .checked_sub(bit_width)
            .ok_or_else(|| anyhow!("pattern context sign-extension shift underflow"))?;
        let shifted = raw
            .checked_shl(shift)
            .ok_or_else(|| anyhow!("pattern context left shift {shift} exceeds i64 width"))?;
        Ok(u64_to_i64_bits(shifted) >> shift)
    } else {
        Ok(u64_to_i64_bits(raw))
    }
}

/// Ghidra's own `LeftShiftExpression`/`RightShiftExpression::getValue` (in
/// `slghpatexpress.cc`) evaluate pattern-expression shifts as a raw C++
/// `leftval << rightval` / `leftval >> rightval` on `intb` (a plain 64-bit
/// `int8`) -- a shift amount >= 64 is undefined behavior per the C++
/// standard, but on the x86-64/ARM64 hosts Ghidra actually runs on, the
/// CPU's SHL/SAR instruction only consults the low 6 bits of the shift
/// count, so in practice this behaves as `amount & 63`, not an error.
/// AArch64's own `ubfx`/`bfxil`-family decode (`ImmR_bitfield64_imm` ->
/// `DecodeWMask64` in `AARCH64instructions.sinc`) legitimately computes a
/// shift amount of exactly 64 for a full-width 64-bit bitfield immediate
/// -- confirmed via a real `aarch64-linux-gnu-gcc`-compiled bitfield-struct
/// fixture, where this previously hard-failed *decoding* the instruction
/// entirely (not just lowering it) with "shift amount 64 exceeds i64
/// width". Masking to match Ghidra's de facto behavior fixes it.
fn pattern_shift_amount(value: i64) -> Result<u32> {
    let amount = u32::try_from(value)
        .map_err(|_| anyhow!("pattern expression shift amount {value} is negative or too large"))?;
    Ok(amount & 63)
}
