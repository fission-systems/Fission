/// Switch-discriminant recovery from jump-table load patterns.
///
/// When a compiler lowers a `switch` statement to a jump table it typically
/// generates a sequence like:
///
/// ```text
/// // bounds check: if (sel > N) goto default;
/// // optional offset: temp = sel - min_val;
/// // jump: goto table[temp * 8];
/// ```
///
/// The P-code `BranchInd` receives the *loaded address* from the table, not
/// the original selector.  By pattern-matching the HIR of the `switch_expr`
/// (= the lowered load) we can recover:
/// - the actual discriminant expression (`sel` or `sel - min_val` adjusted)
/// - the `min_val` base offset for ordinal case values
///
/// This is entirely algorithmic: no binary-specific shortcuts, no hard-coded
/// table sizes.  We accept only structurally clear patterns and fall back to
/// ordinal indices when the match fails.
///
/// Ghidra reference: `ActionNormalizeSetup` + jump-table analysis in
/// `jumptable.cc`.  Our approach is simpler (HIR-level only) but covers the
/// common compiler output.
use super::super::ir::{DispatcherProofKind, NirRenderOptions, NirType};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RecoveredSwitchSelector {
    pub discriminant: PreHirExpr,
    pub min_val: i64,
    pub table_base: u64,
    pub target_base: Option<u64>,
    pub relative_entries: bool,
    pub entry_size: u64,
    /// A relative table whose entries are narrower than a displacement
    /// (`base + (ext(table[idx]) << k)`): each entry's width, extension and
    /// the scale it is multiplied by before the add. `None` for absolute
    /// tables and for 4/8-byte displacements added unscaled.
    pub narrow_entry: Option<NarrowRelativeEntry>,
    pub proof_kind: DispatcherProofKind,
}

impl RecoveredSwitchSelector {
    /// The bytes per entry the jump-table reader decodes, or `None` when it
    /// cannot read this table. It decodes 4- or 8-byte addresses and
    /// displacements, so it would read a table of narrow scaled offsets four
    /// entries at a time.
    pub fn wide_entry_width(&self, pointer_size: u64) -> Option<usize> {
        if self.narrow_entry.is_some() {
            return None;
        }
        Some(self.entry_size.min(pointer_size).max(4) as usize)
    }
}

/// One entry of a relative table that stores a scaled offset rather than a
/// displacement: AArch64's `ldrb w, [table, idx]; add x, base, w, lsl #2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NarrowRelativeEntry {
    /// Bytes per entry: 1 or 2.
    pub width: u64,
    /// Whether the entry is sign- rather than zero-extended.
    pub signed: bool,
    /// The multiplier applied to the extended entry.
    pub scale: u64,
}

/// Try to recover `(discriminant_expr, min_val)` from a jump-table load.
///
/// - `switch_expr` — the HIR expression lowered from the `BranchInd` input.
///   This is typically `Load { ptr: table_base + selector * scale }`.
/// - `options`    — render options, used to validate that `table_base` is a
///   mapped global (read-only section).
///
/// Returns `None` when the pattern does not match; the caller then keeps the
/// original `switch_expr` unchanged with `min_val = 0`.
pub(super) fn recover_switch_discriminant(
    switch_expr: &PreHirExpr,
    options: &NirRenderOptions,
) -> Option<RecoveredSwitchSelector> {
    let switch_expr = peel_callable_target_mask(switch_expr);
    recover_absolute_switch_selector(switch_expr, options)
        .or_else(|| recover_relative_switch_selector(switch_expr, options))
}

fn recover_absolute_switch_selector(
    switch_expr: &PreHirExpr,
    options: &NirRenderOptions,
) -> Option<RecoveredSwitchSelector> {
    let switch_expr = peel_casts(switch_expr);
    // The switch expression must be a LOAD whose address is the jump-table entry.
    let PreHirExpr::Load { ptr: addr_expr, .. } = switch_expr else {
        return None;
    };

    // Extract (table_base_addr, selector_expr, _scale) from the address.
    let (mut table_base, selector_expr, entry_size, scaled_by_mul) =
        extract_table_base_and_selector(addr_expr)?;

    // Validate: table_base must be a mapped section address (jump table lives
    // in .rdata / .text, not on the stack).
    //
    // Relocatable object files (.o) may have an implicit table_base of 0
    // because the x86-64 R_X86_64_32S relocation that encodes the .rodata
    // section address hasn't been applied to the instruction bytes.  In that
    // case the address expression is just `selector * scale` with no constant
    // addend.  When table_base == 0 and not mapped, try the first read-only
    // section as the actual table base.
    if !options.is_mapped_global(table_base) {
        if table_base == 0 && scaled_by_mul {
            if let Some(rodata_base) = options.first_rodata_section_base() {
                table_base = rodata_base;
            } else {
                return None;
            }
        } else {
            return None;
        }
    }

    // Peel an outer zero-extension or narrowing cast from the selector — the
    // compiler often zero-extends the selector to pointer width.
    let selector_inner = peel_cast(selector_expr);

    // Detect `selector = orig - min_val` pattern.
    let (discriminant, min_val) =
        extract_min_val_sub(selector_inner).unwrap_or_else(|| (selector_inner.clone(), 0));

    Some(RecoveredSwitchSelector {
        discriminant,
        min_val,
        table_base,
        target_base: None,
        relative_entries: false,
        entry_size,
        narrow_entry: None,
        proof_kind: if scaled_by_mul {
            DispatcherProofKind::JumpTable
        } else {
            DispatcherProofKind::ConstantStrideIndex
        },
    })
}

fn recover_relative_switch_selector(
    switch_expr: &PreHirExpr,
    options: &NirRenderOptions,
) -> Option<RecoveredSwitchSelector> {
    let switch_expr = peel_casts(switch_expr);
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs,
        rhs,
        ..
    } = switch_expr
    else {
        return None;
    };

    let (target_base, relative_side) = if let Some(base) = extract_const_address(lhs) {
        (base, rhs.as_ref())
    } else if let Some(base) = extract_const_address(rhs) {
        (base, lhs.as_ref())
    } else {
        return None;
    };
    if !options.is_mapped_global(target_base) {
        return None;
    }

    let (entry_expr, entry_scale) = split_entry_scale(relative_side);
    let entry_signed = entry_extension(entry_expr)?;
    let PreHirExpr::Load {
        ptr: addr_expr,
        ty: load_ty,
    } = peel_entry_extension(entry_expr)
    else {
        return None;
    };
    let (table_base, selector_expr, entry_size, scaled_by_mul) =
        extract_table_base_and_selector(addr_expr)?;
    if !options.is_mapped_global(table_base) {
        return None;
    }
    // A displacement table adds its 4- or 8-byte entry as it is. A narrower
    // entry is an offset the code widens and scales; it is only a table when
    // the index steps over whole entries and the widening is known.
    let entry_bits = match load_ty {
        NirType::Int { bits, .. } => u64::from(*bits),
        _ => 0,
    };
    let narrow_entry = match entry_bits {
        8 | 16 => {
            let width = entry_bits / 8;
            let signed = entry_signed?;
            if entry_size != width {
                return None;
            }
            Some(NarrowRelativeEntry {
                width,
                signed,
                scale: entry_scale,
            })
        }
        _ if entry_scale != 1 => return None,
        _ => None,
    };

    let selector_inner = peel_casts(selector_expr);
    let (discriminant, min_val) =
        extract_min_val_sub(selector_inner).unwrap_or_else(|| (selector_inner.clone(), 0));

    Some(RecoveredSwitchSelector {
        discriminant,
        min_val,
        table_base,
        target_base: Some(target_base),
        relative_entries: true,
        entry_size,
        narrow_entry,
        proof_kind: if scaled_by_mul {
            DispatcherProofKind::JumpTable
        } else {
            DispatcherProofKind::ConstantStrideIndex
        },
    })
}

/// `entry << k` or `entry * k` on the relative side of `base + entry`: the
/// entry and its scale; anything else is the entry itself, scaled by one.
/// The entry keeps its casts: they say how it was widened.
fn split_entry_scale(expr: &PreHirExpr) -> (&PreHirExpr, u64) {
    if let PreHirExpr::Binary { op, lhs, rhs, .. } = peel_casts(expr)
        && let PreHirExpr::Const(k, _) = rhs.as_ref()
    {
        let scale = match op {
            PreHirBinaryOp::Shl => u32::try_from(*k).ok().and_then(|k| 1u64.checked_shl(k)),
            PreHirBinaryOp::Mul => u64::try_from(*k).ok().filter(|k| *k > 0),
            _ => None,
        };
        if let Some(scale) = scale.filter(|scale| *scale <= 64) {
            return (lhs, scale);
        }
    }
    (expr, 1)
}

/// The load under an entry's widening: integer casts and a mask that keeps
/// exactly the loaded bits.
fn peel_entry_extension(mut expr: &PreHirExpr) -> &PreHirExpr {
    loop {
        expr = peel_casts(expr);
        match expr {
            PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs,
                rhs,
                ..
            } if is_low_bits_mask(rhs) => expr = lhs.as_ref(),
            _ => return expr,
        }
    }
}

/// How an entry is widened: `Some(Some(signed))` when known, `Some(None)`
/// when nothing shows it, `None` when a mask drops some of the loaded bits
/// (the entry is then not the table's raw value). The extension is the
/// signedness of the outermost type still as narrow as the load (C widens by
/// the source type: `(long)(char)x` sign-extends); a mask that keeps exactly
/// the loaded bits zero-extends.
fn entry_extension(expr: &PreHirExpr) -> Option<Option<bool>> {
    let load_bits = match peel_entry_extension(expr) {
        PreHirExpr::Load {
            ty: NirType::Int { bits, .. },
            ..
        } => *bits,
        _ => return Some(None),
    };
    let mut signed = None;
    let mut current = expr;
    loop {
        match current {
            PreHirExpr::Cast { ty, expr: inner } => {
                if let NirType::Int { bits, signed: s } = ty
                    && *bits == load_bits
                    && signed.is_none()
                {
                    signed = Some(*s);
                }
                current = inner.as_ref();
            }
            PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs,
                rhs,
                ..
            } if is_low_bits_mask(rhs) => {
                let PreHirExpr::Const(mask, _) = peel_casts(rhs) else {
                    return None;
                };
                let kept = (*mask as u64).count_ones();
                if kept < load_bits {
                    return None;
                }
                if kept == load_bits && signed.is_none() {
                    signed = Some(false);
                }
                current = lhs.as_ref();
            }
            PreHirExpr::Load {
                ty: NirType::Int { signed: s, .. },
                ..
            } => return Some(signed.or(Some(*s))),
            _ => return Some(signed),
        }
    }
}

fn is_low_bits_mask(expr: &PreHirExpr) -> bool {
    matches!(peel_casts(expr), PreHirExpr::Const(mask, _)
        if *mask > 0 && ((*mask as u64) & ((*mask as u64) + 1)) == 0)
}

/// Try to decompose `addr` into `(table_base_addr, selector_expr)`.
///
/// Accepted patterns (after normalization the Add operands may be in either
/// order, and the scale multiply may have been folded into a shift or left as
/// an explicit Mul):
///
/// ```text
/// Const(base) + selector * Const(scale)
/// Const(base) + selector << Const(log2_scale)
/// Const(base) + selector                        (scale == 1)
/// selector * Const(scale) + Const(base)         (commuted)
/// selector * Const(scale)                        (relocatable: implicit base 0)
/// ```
/// Put back the address of a string literal that is really the base of a jump
/// table.
///
/// The literal reading is right for a constant the code passes around, and
/// wrong for a table whose first entry's low bytes are printable and end in a
/// zero byte (`44 20 00 01` reads as `"D "`). Only an address with one
/// unambiguous literal is restored, and only inside the arithmetic of a load's
/// address, which is where a table base lives.
pub(super) fn restore_literal_table_bases<S: std::hash::BuildHasher>(
    expr: PreHirExpr,
    known: &std::collections::HashMap<String, Option<u64>, S>,
    in_address: bool,
) -> PreHirExpr {
    restore_table_base_symbols(expr, &|name| known.get(name).copied().flatten(), in_address)
}

fn fold_table_offset(base: PreHirExpr, offset: i64) -> PreHirExpr {
    if let PreHirExpr::Const(addr, ref ty) = base
        && let Some(sum) = (addr as u64).checked_add_signed(offset)
    {
        return PreHirExpr::Const(sum as i64, ty.clone());
    }
    PreHirExpr::PtrOffset {
        base: Box::new(base),
        offset,
    }
}

/// Resolve unambiguous `AddressOfGlobal` symbols back to their numeric
/// addresses inside jump-table load address arithmetic so
/// [`recover_switch_discriminant`] can recognize computed-goto and named
/// jump tables (e.g. `static const void *t[] = {&&a, &&b}; goto *t[*pc++];`).
pub(super) fn restore_table_base_symbols(
    expr: PreHirExpr,
    resolve: &impl Fn(&str) -> Option<u64>,
    in_address: bool,
) -> PreHirExpr {
    match expr {
        PreHirExpr::AddressOfGlobal(name) if in_address => match resolve(&name) {
            Some(address) => PreHirExpr::Const(
                address as i64,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            ),
            None => PreHirExpr::AddressOfGlobal(name),
        },
        PreHirExpr::Load { ptr, ty } => PreHirExpr::Load {
            ptr: Box::new(restore_table_base_symbols(*ptr, resolve, true)),
            ty,
        },
        PreHirExpr::Cast { ty, expr } => PreHirExpr::Cast {
            ty,
            expr: Box::new(restore_table_base_symbols(*expr, resolve, in_address)),
        },
        PreHirExpr::PtrOffset { base, offset } if in_address => {
            let base = restore_table_base_symbols(*base, resolve, true);
            fold_table_offset(base, offset)
        }
        PreHirExpr::Binary { op, lhs, rhs, ty }
            if in_address && matches!(op, PreHirBinaryOp::Add | PreHirBinaryOp::Mul) =>
        {
            PreHirExpr::Binary {
                op,
                lhs: Box::new(restore_table_base_symbols(*lhs, resolve, true)),
                rhs: Box::new(restore_table_base_symbols(*rhs, resolve, true)),
                ty,
            }
        }
        other => other,
    }
}

fn extract_table_base_and_selector(addr: &PreHirExpr) -> Option<(u64, &PreHirExpr, u64, bool)> {
    let mut const_base = 0u64;
    let mut saw_const = false;
    let mut selector_term = None;
    if !collect_additive_switch_terms(addr, &mut const_base, &mut saw_const, &mut selector_term) {
        return None;
    }
    let selector_term = selector_term?;
    let (selector, entry_size, scaled_by_mul) = extract_unscaled_selector(selector_term)?;
    // Accept both explicit const base and implicit base 0 (relocatable objects
    // where the table displacement was not patched into the instruction bytes).
    // For the implicit-zero case, require the selector to be scaled by a
    // multiplication (entry_size >= 4), which is a strong signal of a jump
    // table address pattern.
    if saw_const || (scaled_by_mul && entry_size >= 4) {
        Some((const_base, selector, entry_size, scaled_by_mul))
    } else {
        None
    }
}

fn collect_additive_switch_terms<'a>(
    expr: &'a PreHirExpr,
    const_base: &mut u64,
    saw_const: &mut bool,
    selector_term: &mut Option<&'a PreHirExpr>,
) -> bool {
    match peel_casts(expr) {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => {
            collect_additive_switch_terms(lhs, const_base, saw_const, selector_term)
                && collect_additive_switch_terms(rhs, const_base, saw_const, selector_term)
        }
        other => {
            if let Some(addr) = extract_const_address(other) {
                *saw_const = true;
                if let Some(next) = const_base.checked_add(addr) {
                    *const_base = next;
                    true
                } else {
                    false
                }
            } else if selector_term.is_none() {
                *selector_term = Some(other);
                true
            } else {
                false
            }
        }
    }
}

/// Strip the scale multiply/shift from a "scaled selector" expression,
/// returning the underlying selector.
///
/// Accepted inner patterns:
/// - `selector * Const(_scale)`
/// - `Const(_scale) * selector`
/// - `selector << Const(_log2)`
/// - `selector` (scale = 1; no extra operation)
fn extract_unscaled_selector(expr: &PreHirExpr) -> Option<(&PreHirExpr, u64, bool)> {
    match expr {
        // selector * scale  or  scale * selector
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs,
            rhs,
            ..
        } => {
            if let PreHirExpr::Const(scale, _) = rhs.as_ref() {
                u64::try_from(*scale)
                    .ok()
                    .map(|scale| (lhs.as_ref(), scale, true))
            } else if let PreHirExpr::Const(scale, _) = lhs.as_ref() {
                u64::try_from(*scale)
                    .ok()
                    .map(|scale| (rhs.as_ref(), scale, true))
            } else {
                None
            }
        }
        // selector << log2(scale)
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs,
            rhs,
            ..
        } => {
            let PreHirExpr::Const(log2_scale, _) = rhs.as_ref() else {
                return None;
            };
            let shift = u32::try_from(*log2_scale).ok()?;
            1u64.checked_shl(shift)
                .map(|scale| (lhs.as_ref(), scale, false))
        }
        // scale == 1: selector directly (any non-constant expression)
        other if !matches!(other, PreHirExpr::Const(..)) => Some((other, 1, false)),
        _ => None,
    }
}

pub(super) fn proves_single_target_dispatcher_surface(
    switch_expr: &PreHirExpr,
    targets: &[u64],
    current_block: u64,
    options: &NirRenderOptions,
) -> bool {
    if targets.len() != 1 || targets[0] != current_block {
        return false;
    }
    has_jump_table_surface(switch_expr, options)
}

/// Whether `switch_expr` is a relative table (`base + table[idx]`), the only
/// kind a dispatch may be looked through to on successors alone: its targets
/// come from the lifter, not from a decoded table, so nothing else remembers
/// it. An absolute table that decoded keeps its targets in the builder.
pub(super) fn is_relative_table_surface(
    switch_expr: &PreHirExpr,
    options: &NirRenderOptions,
) -> bool {
    recover_switch_discriminant(switch_expr, options)
        .is_some_and(|recovered| recovered.relative_entries)
}

pub(super) fn has_jump_table_surface(switch_expr: &PreHirExpr, options: &NirRenderOptions) -> bool {
    recover_switch_discriminant(switch_expr, options).is_some()
        || is_mapped_global_load_source(switch_expr, options)
}

fn is_mapped_global_load_source(expr: &PreHirExpr, options: &NirRenderOptions) -> bool {
    match expr {
        PreHirExpr::Load { ptr, .. } => extract_mapped_global_address(ptr, options).is_some(),
        PreHirExpr::Cast { expr: inner, .. } => is_mapped_global_load_source(inner, options),
        _ => false,
    }
}

fn extract_mapped_global_address(expr: &PreHirExpr, options: &NirRenderOptions) -> Option<u64> {
    let addr = extract_const_address(expr)?;
    options.is_mapped_global(addr).then_some(addr)
}

pub(super) fn split_selector_base_offset(expr: &PreHirExpr) -> Option<(PreHirExpr, i64)> {
    extract_min_val_sub(peel_casts(expr))
}

/// Detect `expr = orig - min_val` where `min_val` is a non-zero constant.
///
/// Returns `(orig_expr, min_val)` when matched, `None` otherwise.
fn extract_min_val_sub(expr: &PreHirExpr) -> Option<(PreHirExpr, i64)> {
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs,
        rhs,
        ..
    } = expr
    else {
        return None;
    };
    let PreHirExpr::Const(min_val, _) = rhs.as_ref() else {
        return None;
    };
    // min_val == 0 means no adjustment; treat as unrecovered.
    if *min_val == 0 {
        return None;
    }
    Some((*lhs.clone(), *min_val))
}

/// Peel one layer of zero-extension or truncation cast from `expr`.
///
/// The compiler commonly inserts a cast like `(ulong)selector` to widen the
/// selector to pointer width for the table address computation.  Removing it
/// gives us the original switch variable.
fn peel_cast(expr: &PreHirExpr) -> &PreHirExpr {
    match expr {
        PreHirExpr::Cast {
            ty: NirType::Int { .. } | NirType::Bool,
            expr: inner,
        } => inner.as_ref(),
        _ => expr,
    }
}

fn peel_casts(mut expr: &PreHirExpr) -> &PreHirExpr {
    while let PreHirExpr::Cast {
        ty: NirType::Int { .. } | NirType::Bool,
        expr: inner,
    } = expr
    {
        expr = inner.as_ref();
    }
    expr
}

fn peel_callable_target_mask(expr: &PreHirExpr) -> &PreHirExpr {
    let expr = peel_casts(expr);
    let PreHirExpr::Binary {
        op: PreHirBinaryOp::And,
        lhs,
        rhs,
        ..
    } = expr
    else {
        return expr;
    };
    if is_callable_target_mask(rhs) {
        return peel_casts(lhs);
    }
    if is_callable_target_mask(lhs) {
        return peel_casts(rhs);
    }
    expr
}

fn is_callable_target_mask(expr: &PreHirExpr) -> bool {
    matches!(
        peel_casts(expr),
        PreHirExpr::Const(0xffff_fffe, _) | PreHirExpr::Const(-2, _)
    )
}

fn extract_const_address(expr: &PreHirExpr) -> Option<u64> {
    match peel_casts(expr) {
        PreHirExpr::Const(value, _) if *value >= 0 => Some(*value as u64),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } => extract_const_address(lhs)?.checked_add(extract_const_address(rhs)?),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs,
            rhs,
            ..
        } => extract_const_address(lhs)?.checked_sub(extract_const_address(rhs)?),
        // A table base scaled by one (`base * 1`) survives lowering when the
        // addressing mode carried a scale on a constant register.
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs,
            rhs,
            ..
        } => extract_const_address(lhs)?.checked_mul(extract_const_address(rhs)?),
        // Split immediate materializations (e.g. RISC-V `lui + addi`,
        // `(4096 << 12) + 344`) arrive un-folded inside jump-table loads.
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs,
            rhs,
            ..
        } => {
            let base = extract_const_address(lhs)?;
            let shift = u32::try_from(extract_const_address(rhs)?).ok()?;
            base.checked_shl(shift)
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs,
            rhs,
            ..
        } => Some(extract_const_address(lhs)? | extract_const_address(rhs)?),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::midend::ir::{NirRenderOptions, StructuringEngineKind};

    fn options_with_section(start: u64, end: u64) -> NirRenderOptions {
        NirRenderOptions {
            pe_x64_only: false,
            is_64bit: true,
            is_big_endian: false,
            pointer_size: 8,
            format: "PE64".to_owned(),
            image_base: 0x400000,
            sections: vec![(start, end)],
            region_linearize_structuring: false,
            force_linear_structuring: false,
            conservative_irreducible_fallback: false,
            structuring_engine: StructuringEngineKind::GraphCollapseV1,
            global_names: Default::default(),
            global_sizes: Default::default(),
            relocation_names: Default::default(),
            calling_convention: crate::midend::support::CallingConvention::WindowsX64,
            ..Default::default()
        }
    }

    fn uint64() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }
    fn uint32() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn load(ptr: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Load {
            ptr: Box::new(ptr),
            ty: uint64(),
        }
    }

    fn load32(ptr: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Load {
            ptr: Box::new(ptr),
            ty: uint32(),
        }
    }

    fn add(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: uint64(),
        }
    }

    fn mul(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: uint64(),
        }
    }

    fn sub(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: uint32(),
        }
    }

    fn shl(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: uint64(),
        }
    }

    fn cst(v: i64) -> PreHirExpr {
        PreHirExpr::Const(v, uint64())
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_owned())
    }

    fn cast_u64(inner: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Cast {
            ty: uint64(),
            expr: Box::new(inner),
        }
    }

    fn sext_u64(inner: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
            expr: Box::new(inner),
        }
    }

    fn int(bits: u32, signed: bool) -> NirType {
        NirType::Int { bits, signed }
    }

    fn cast(bits: u32, signed: bool, inner: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Cast {
            ty: int(bits, signed),
            expr: Box::new(inner),
        }
    }

    fn load_n(bits: u32, ptr: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Load {
            ptr: Box::new(ptr),
            ty: int(bits, false),
        }
    }

    fn and(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: uint64(),
        }
    }

    /// AArch64 `ldrb w, [T, i]; add x, BASE, w, lsl #2` as the builder
    /// lowers it: `BASE + ((ulong)(uchar)*(uchar *)(T + (i << 0)) << 2)`.
    fn byte_table(entry: PreHirExpr) -> PreHirExpr {
        add(cst(0x210d5c), shl(entry, cst(2)))
    }

    fn byte_entry() -> PreHirExpr {
        load_n(8, add(cst(0x200120), shl(var("sel"), cst(0))))
    }

    // A narrow table stores offsets the code widens and scales, not
    // displacements; it is a relative table whose entries say how.
    #[test]
    fn a_scaled_byte_table_is_a_relative_table_of_narrow_entries() {
        let opts = options_with_section(0x200000, 0x220000);
        let expr = byte_table(cast(64, false, cast(8, false, byte_entry())));
        let recovered = recover_switch_discriminant(&expr, &opts).expect("a byte table");
        assert!(recovered.relative_entries);
        assert_eq!(recovered.table_base, 0x200120);
        assert_eq!(recovered.target_base, Some(0x210d5c));
        assert_eq!(recovered.discriminant, var("sel"));
        assert_eq!(
            recovered.narrow_entry,
            Some(NarrowRelativeEntry {
                width: 1,
                signed: false,
                scale: 4,
            })
        );
    }

    // The table reader decodes 4- and 8-byte entries; it must not take a
    // byte table, which it would read four entries at a time.
    #[test]
    fn the_wide_table_reader_takes_no_narrow_entries() {
        let opts = options_with_section(0x200000, 0x220000);
        let narrow = byte_table(cast(64, false, cast(8, false, byte_entry())));
        let narrow = recover_switch_discriminant(&narrow, &opts).expect("a byte table");
        assert_eq!(narrow.wide_entry_width(8), None);
        let wide = load32(add(cst(0x200120), shl(var("sel"), cst(2))));
        let wide = recover_switch_discriminant(&wide, &opts).expect("a 4-byte table");
        assert_eq!(wide.narrow_entry, None);
        assert_eq!(wide.wide_entry_width(8), Some(4));
    }

    // `(long)(char)x` sign-extends: the extension is the narrow type's.
    #[test]
    fn a_signed_narrow_type_sign_extends_the_entry() {
        let opts = options_with_section(0x200000, 0x220000);
        let halfword = load_n(16, add(cst(0x200120), shl(var("sel"), cst(1))));
        let expr = byte_table(cast(64, true, cast(16, true, halfword)));
        let narrow = recover_switch_discriminant(&expr, &opts)
            .and_then(|recovered| recovered.narrow_entry)
            .expect("a halfword table");
        assert_eq!(
            narrow,
            NarrowRelativeEntry {
                width: 2,
                signed: true,
                scale: 4
            }
        );
    }

    // A mask that keeps exactly the loaded bits is a zero-extension; one that
    // drops some of them makes the entry something the table does not hold.
    #[test]
    fn a_mask_narrower_than_the_entry_is_not_a_table() {
        let opts = options_with_section(0x200000, 0x220000);
        let keeps_all = byte_table(and(cast(32, true, byte_entry()), cst(0xff)));
        assert_eq!(
            recover_switch_discriminant(&keeps_all, &opts).and_then(|r| r.narrow_entry),
            Some(NarrowRelativeEntry {
                width: 1,
                signed: false,
                scale: 4
            })
        );
        let drops_bits = byte_table(and(cast(32, false, byte_entry()), cst(0xf)));
        assert_eq!(recover_switch_discriminant(&drops_bits, &opts), None);
    }

    // A narrow entry whose index steps by some other width is not entry `i`.
    #[test]
    fn a_narrow_entry_indexed_by_another_stride_is_not_a_table() {
        let opts = options_with_section(0x200000, 0x220000);
        let strided = load_n(8, add(cst(0x200120), shl(var("sel"), cst(2))));
        let expr = byte_table(cast(64, false, strided));
        assert_eq!(recover_switch_discriminant(&expr, &opts), None);
    }

    // A 4-byte displacement scaled before the add is no shape a table has.
    #[test]
    fn a_scaled_wide_displacement_is_not_a_table() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let entry = load32(add(cst(0x40b000), mul(var("sel"), cst(4))));
        let expr = add(cst(0x40b000), shl(sext_u64(entry), cst(2)));
        assert_eq!(recover_switch_discriminant(&expr, &opts), None);
    }

    // A relative table qualifies for look-through on successors alone; an
    // absolute one (`table[idx] & ~1` on Thumb) does not.
    #[test]
    fn only_a_relative_table_is_a_look_through_surface() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let sel = var("sel");
        let absolute = load(add(cst(0x40b000), mul(sel.clone(), cst(8))));
        let relative = add(load32(add(cst(0x40b000), mul(sel, cst(4)))), cst(0x40b000));
        assert!(!is_relative_table_surface(&absolute, &opts));
        assert!(is_relative_table_surface(&relative, &opts));
    }

    // switch_expr = Load32(0x40b000 + sel * 4 + 0x40b000 * 1) + 0x40b000: a
    // relative table whose base reached the address as `base * 1`.
    // expected: the table base is found, discriminant = sel
    #[test]
    fn a_table_base_scaled_by_one_is_still_a_constant() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let sel = var("sel");
        let addr = add(mul(sel.clone(), cst(4)), mul(cst(0x40b000), cst(1)));
        let expr = add(load32(addr), cst(0x40b000));
        let recovered = recover_switch_discriminant(&expr, &opts).expect("a relative table");
        assert_eq!(recovered.discriminant, sel);
        assert_eq!(recovered.table_base, 0x40b000);
        assert!(recovered.relative_entries);
    }

    // switch_expr = Load(0x40b000 + sel * 8)
    // expected: discriminant = sel, min_val = 0
    #[test]
    fn recovers_basic_mul8_pattern() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let sel = var("sel");
        let expr = load(add(cst(0x40b000), mul(sel.clone(), cst(8))));
        let result = recover_switch_discriminant(&expr, &opts);
        assert!(result.is_some());
        let recovered = result.unwrap();
        assert_eq!(recovered.discriminant, sel);
        assert_eq!(recovered.min_val, 0);
        assert_eq!(recovered.target_base, None);
        assert!(!recovered.relative_entries);
        assert_eq!(recovered.proof_kind, DispatcherProofKind::JumpTable);
    }

    // switch_expr = Load(0x40b000 + (sel - 5) * 8)
    // expected: discriminant = sel, min_val = 5
    #[test]
    fn recovers_min_val_sub_pattern() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let orig = var("orig");
        let adj_sel = sub(orig.clone(), cst(5));
        let expr = load(add(cst(0x40b000), mul(adj_sel, cst(8))));
        let result = recover_switch_discriminant(&expr, &opts);
        assert!(result.is_some());
        let recovered = result.unwrap();
        assert_eq!(recovered.discriminant, orig);
        assert_eq!(recovered.min_val, 5);
        assert_eq!(recovered.target_base, None);
        assert!(!recovered.relative_entries);
        assert_eq!(recovered.proof_kind, DispatcherProofKind::JumpTable);
    }

    #[test]
    fn split_selector_base_offset_peels_casts() {
        let orig = var("orig");
        let adj_sel = cast_u64(sub(orig.clone(), cst(160)));
        let recovered = split_selector_base_offset(&adj_sel).expect("selector offset");
        assert_eq!(recovered.0, orig);
        assert_eq!(recovered.1, 160);
    }

    // switch_expr = Load(0x40b000 + (ulonglong)sel * 8)
    // expected: discriminant = sel (cast peeled), min_val = 0
    #[test]
    fn peels_cast_from_selector() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let inner_sel = var("sel");
        let expr = load(add(cst(0x40b000), mul(cast_u64(inner_sel.clone()), cst(8))));
        let result = recover_switch_discriminant(&expr, &opts);
        assert!(result.is_some());
        let recovered = result.unwrap();
        assert_eq!(recovered.discriminant, inner_sel);
        assert_eq!(recovered.min_val, 0);
    }

    // switch_expr = Load(0x40b000 + sel << 3)
    // expected: discriminant = sel, min_val = 0
    #[test]
    fn recovers_shl3_pattern() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let sel = var("sel");
        let expr = load(add(cst(0x40b000), shl(sel.clone(), cst(3))));
        let result = recover_switch_discriminant(&expr, &opts);
        assert!(result.is_some());
        let recovered = result.unwrap();
        assert_eq!(recovered.discriminant, sel);
        assert_eq!(recovered.min_val, 0);
        assert_eq!(recovered.target_base, None);
        assert!(!recovered.relative_entries);
        assert_eq!(
            recovered.proof_kind,
            DispatcherProofKind::ConstantStrideIndex
        );
    }

    #[test]
    fn recovers_selector_with_split_constant_base_chain() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let sel = var("sel");
        let expr = load32(add(
            cst(0x40af00),
            add(cst(0x100), shl(sel.clone(), cst(2))),
        ));
        let result = recover_switch_discriminant(&expr, &opts);
        assert!(result.is_some());
        let recovered = result.unwrap();
        assert_eq!(recovered.discriminant, sel);
        assert_eq!(recovered.min_val, 0);
        assert_eq!(recovered.table_base, 0x40b000);
        assert_eq!(recovered.entry_size, 4);
    }

    #[test]
    fn recovers_arm_callable_masked_jump_table_target() {
        let opts = options_with_section(0x100000, 0x101000);
        let sel = var("sel");
        let table_load = load32(add(cst(0x100024), shl(sel.clone(), cst(2))));
        let expr = PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(table_load),
            rhs: Box::new(cst(0xffff_fffe)),
            ty: uint64(),
        };
        let result = recover_switch_discriminant(&expr, &opts);
        assert!(result.is_some());
        let recovered = result.unwrap();
        assert_eq!(recovered.discriminant, sel);
        assert_eq!(recovered.table_base, 0x100024);
        assert_eq!(recovered.entry_size, 4);
    }

    #[test]
    fn recovers_selector_when_outer_load_is_cast() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let sel = var("sel");
        let expr = cast_u64(load32(add(
            cst(0x40af00),
            add(cst(0x100), shl(sel.clone(), cst(2))),
        )));
        let result = recover_switch_discriminant(&expr, &opts);
        assert!(result.is_some());
        let recovered = result.unwrap();
        assert_eq!(recovered.discriminant, sel);
        assert_eq!(recovered.min_val, 0);
        assert_eq!(recovered.table_base, 0x40b000);
        assert_eq!(recovered.entry_size, 4);
    }

    // Base address NOT in a section → should return None
    #[test]
    fn rejects_unmapped_base() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let sel = var("sel");
        // table_base = 0x200000 which is not in the section
        let expr = load(add(cst(0x200000_i64), mul(sel, cst(8))));
        let result = recover_switch_discriminant(&expr, &opts);
        assert!(result.is_none());
    }

    // Commuted: (sel * 8) + table_base
    #[test]
    fn recovers_commuted_add_pattern() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let sel = var("sel");
        let expr = load(add(mul(sel.clone(), cst(8)), cst(0x40b000)));
        let result = recover_switch_discriminant(&expr, &opts);
        assert!(result.is_some());
        let recovered = result.unwrap();
        assert_eq!(recovered.discriminant, sel);
        assert_eq!(recovered.min_val, 0);
        assert_eq!(recovered.target_base, None);
        assert!(!recovered.relative_entries);
        assert_eq!(recovered.proof_kind, DispatcherProofKind::JumpTable);
    }

    #[test]
    fn recovers_relative_entry_jump_table_pattern() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let sel = var("sel");
        let table_base = add(cst(0x409000), cst(0x2000));
        let indexed = add(table_base.clone(), mul(sel.clone(), cst(4)));
        let expr = add(table_base, sext_u64(load32(indexed)));
        let result = recover_switch_discriminant(&expr, &opts);
        assert!(result.is_some());
        let recovered = result.unwrap();
        assert_eq!(recovered.discriminant, sel);
        assert_eq!(recovered.min_val, 0);
        assert_eq!(recovered.table_base, 0x40b000);
        assert_eq!(recovered.target_base, Some(0x40b000));
        assert!(recovered.relative_entries);
        assert_eq!(recovered.entry_size, 4);
        assert_eq!(recovered.proof_kind, DispatcherProofKind::JumpTable);
    }

    // Not a Load expression → should return None
    #[test]
    fn named_table_base_symbol_and_ptr_offset_recover_discriminant() {
        let u64_ty = uint64();
        let entry = PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::PtrOffset {
                    base: Box::new(PreHirExpr::AddressOfGlobal(
                        "fission_symbol_run_x2E_t".to_string(),
                    )),
                    offset: 0x10,
                }),
                rhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Mul,
                    lhs: Box::new(PreHirExpr::Var("opcode".to_string())),
                    rhs: Box::new(PreHirExpr::Const(8, u64_ty.clone())),
                    ty: u64_ty.clone(),
                }),
                ty: u64_ty.clone(),
            }),
            ty: u64_ty,
        };
        let opts = options_with_section(0x1000100, 0x1000200);
        assert!(recover_switch_discriminant(&entry, &opts).is_none());

        let restored = restore_table_base_symbols(
            entry,
            &|name| (name == "fission_symbol_run_x2E_t").then_some(0x1000150),
            false,
        );
        let recovered = recover_switch_discriminant(&restored, &opts)
            .expect("named jump-table base should recover discriminant");
        assert_eq!(recovered.table_base, 0x1000160);
        assert_eq!(recovered.entry_size, 8);
        assert_eq!(
            recovered.discriminant,
            PreHirExpr::Var("opcode".to_string())
        );
    }

    #[test]
    fn rejects_non_load_expr() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let expr = var("x");
        assert!(recover_switch_discriminant(&expr, &opts).is_none());
    }

    #[test]
    fn proves_single_target_self_loop_dispatcher_from_global_load() {
        let opts = options_with_section(0x40b000, 0x40c000);
        let expr = load(cst(0x40b120));
        assert!(proves_single_target_dispatcher_surface(
            &expr,
            &[0x5000],
            0x5000,
            &opts
        ));
        assert!(!proves_single_target_dispatcher_surface(
            &expr,
            &[0x5010],
            0x5000,
            &opts
        ));
    }

    #[test]
    fn a_literal_table_base_is_restored_to_its_address_only_inside_a_load() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let table = || PreHirExpr::AddressOfGlobal("\"D \"".to_string());
        let entry = |base: PreHirExpr| PreHirExpr::Load {
            ptr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(base),
                rhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Mul,
                    lhs: Box::new(PreHirExpr::Var("idx".to_string())),
                    rhs: Box::new(PreHirExpr::Const(8, u64_ty.clone())),
                    ty: u64_ty.clone(),
                }),
                ty: u64_ty.clone(),
            }),
            ty: u64_ty.clone(),
        };
        let known = std::collections::HashMap::from([("\"D \"".to_string(), Some(0x1002044u64))]);
        let opts = options_with_section(0x1002000, 0x1003000);

        // The literal hid the table: nothing to recover from.
        assert!(recover_switch_discriminant(&entry(table()), &opts).is_none());
        let restored = restore_literal_table_bases(entry(table()), &known, false);
        let selector = recover_switch_discriminant(&restored, &opts).expect("table recovered");
        assert_eq!(selector.table_base, 0x1002044);

        // A literal that is not under a load keeps meaning the string.
        let bare = restore_literal_table_bases(table(), &known, false);
        assert!(matches!(bare, PreHirExpr::AddressOfGlobal(_)));
        // One text at several addresses is ambiguous, so it is left alone.
        let ambiguous = std::collections::HashMap::from([("\"D \"".to_string(), None)]);
        let kept = restore_literal_table_bases(entry(table()), &ambiguous, false);
        assert!(recover_switch_discriminant(&kept, &opts).is_none());

        // Named global symbol tables (e.g. computed-goto `static const void *t[]`)
        // resolve unambiguously inside a load's address, not outside it.
        let sym = || PreHirExpr::AddressOfGlobal("fission_symbol_run_x2E_t".to_string());
        let mut sym_opts = options_with_section(0x1000000, 0x1001000);
        sym_opts
            .global_names
            .insert(0x1000160, "fission_symbol_run_x2E_t".to_string());
        let restore = |expr, opts: &NirRenderOptions| {
            let index = fission_midend_core::ir::GlobalNameIndex::of(&opts.global_names);
            restore_table_base_symbols(
                expr,
                &|name| match index.addresses(name) {
                    [single] => Some(*single),
                    _ => None,
                },
                false,
            )
        };
        let sym_restored = restore(entry(sym()), &sym_opts);
        let sym_sel = recover_switch_discriminant(&sym_restored, &sym_opts).expect("sym table");
        assert_eq!(sym_sel.table_base, 0x1000160);
        let bare_sym = restore(sym(), &sym_opts);
        assert!(matches!(bare_sym, PreHirExpr::AddressOfGlobal(_)));
        // Negative control: ambiguous symbol name shared by two addresses stays unresolved.
        sym_opts
            .global_names
            .insert(0x1000260, "fission_symbol_run_x2E_t".to_string());
        let dup_sym = restore(entry(sym()), &sym_opts);
        assert!(recover_switch_discriminant(&dup_sym, &sym_opts).is_none());
    }

    #[test]
    fn recovers_discriminant_through_shifted_upper_immediate_table_base() {
        let u64_ty = NirType::Int {
            bits: 64,
            signed: false,
        };
        let shl = |lhs: PreHirExpr, rhs: PreHirExpr| PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: u64_ty.clone(),
        };
        let or_op = |lhs: PreHirExpr, rhs: PreHirExpr| PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: u64_ty.clone(),
        };
        let and_op = |lhs: PreHirExpr, rhs: PreHirExpr| PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            ty: u64_ty.clone(),
        };
        let c = |v: i64| PreHirExpr::Const(v, u64_ty.clone());

        // RISC-V `lui + addi`: ((0x1000 << 12) + 0x158) + ((a & 7) << 2)
        let rv_base = add(shl(c(0x1000), c(12)), c(0x158));
        let rv_idx = shl(and_op(PreHirExpr::Var("a".to_string()), c(7)), c(2));
        let rv_expr = load32(add(rv_idx, rv_base));
        let rv_opts = options_with_section(0x1000000, 0x1001000);
        let rv_sel = recover_switch_discriminant(&rv_expr, &rv_opts).expect("riscv table");
        assert_eq!(rv_sel.table_base, 0x1000158);
        assert_eq!(rv_sel.min_val, 0);
        assert_eq!(
            rv_sel.discriminant,
            and_op(PreHirExpr::Var("a".to_string()), c(7))
        );

        // MIPS `lui + lw` with low-bit clear mask: -2 & *(uint *)(((a & 7) << 2) + ((1 << 16) | 0x168))
        let mips_base = or_op(shl(c(1), c(16)), c(0x168));
        let mips_idx = shl(and_op(PreHirExpr::Var("a".to_string()), c(7)), c(2));
        let mips_expr = and_op(c(-2), load32(add(mips_idx, mips_base)));
        let mips_opts = options_with_section(0x10000, 0x11000);
        let mips_sel = recover_switch_discriminant(&mips_expr, &mips_opts).expect("mips table");
        assert_eq!(mips_sel.table_base, 0x10168);
        assert_eq!(
            mips_sel.discriminant,
            and_op(PreHirExpr::Var("a".to_string()), c(7))
        );

        // Negative control: unmapped shifted base must still be rejected.
        let unmapped = load32(add(
            shl(PreHirExpr::Var("a".to_string()), c(2)),
            add(shl(c(0xdead), c(12)), c(0x10)),
        ));
        assert!(recover_switch_discriminant(&unmapped, &rv_opts).is_none());
    }

    #[test]
    fn split_immediate_shl_add_table_base_recovers_discriminant() {
        let opts = options_with_section(0x1000000, 0x1001000);
        let shl_base = add(
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(PreHirExpr::Const(0x1000, uint64())),
                rhs: Box::new(PreHirExpr::Const(12, uint64())),
                ty: uint64(),
            },
            PreHirExpr::Const(0x158, uint64()),
        );
        let scaled_idx = PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs: Box::new(PreHirExpr::Var("idx".to_string())),
            rhs: Box::new(PreHirExpr::Const(2, uint64())),
            ty: uint64(),
        };
        let load_expr = load32(add(
            PreHirExpr::Const(0, uint64()),
            add(scaled_idx, shl_base),
        ));
        let recovered = recover_switch_discriminant(&load_expr, &opts)
            .expect("split lui+addi table base should recover selector");
        assert_eq!(recovered.table_base, 0x1000158);
        assert_eq!(recovered.entry_size, 4);
        assert_eq!(recovered.discriminant, PreHirExpr::Var("idx".to_string()));
    }
}
