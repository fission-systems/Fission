use super::*;

/// The constant space as a bound constant handle names it. Every immediate
/// operand binds one, so the name is shared rather than allocated per operand.
fn const_space() -> CompiledSpaceRef {
    static NAME: std::sync::LazyLock<std::sync::Arc<str>> =
        std::sync::LazyLock::new(|| "const".into());
    CompiledSpaceRef {
        name: std::sync::Arc::clone(&NAME),
        index: 0,
        word_size: 0,
        addr_size: 0,
    }
}

pub(super) fn fixed_handle_for_const_value(value: u64, size: u32) -> RuntimeFixedHandle {
    RuntimeFixedHandle {
        space: Some(const_space()),
        size,
        offset_space: None,
        offset_offset: value,
        offset_size: size,
        temp_space: None,
        temp_offset: 0,
        fixable: true,
    }
}

pub(super) fn u64_to_i64_bits(value: u64) -> i64 {
    i64::from_ne_bytes(value.to_ne_bytes())
}

pub(super) fn i64_to_u64_bits(value: i64) -> u64 {
    u64::from_ne_bytes(value.to_ne_bytes())
}

pub(super) fn fixed_handle_from_resolved_varnode(
    varnode: &crate::compiler::CompiledResolvedVarnode,
) -> RuntimeFixedHandle {
    RuntimeFixedHandle {
        space: Some(varnode.space.clone()),
        size: varnode.size,
        offset_space: None,
        offset_offset: varnode.offset,
        offset_size: varnode.size,
        temp_space: None,
        temp_offset: 0,
        fixable: true,
    }
}

pub(super) fn handle_selector_index_in_space(
    space: &CompiledSpaceTpl,
    selector: CompiledHandleSelector,
) -> Option<usize> {
    let CompiledSpaceTpl::Const(const_tpl) = space else {
        return None;
    };
    handle_selector_index(const_tpl, selector)
}

pub(super) fn negative_handle_selector_index_in_space(
    space: &CompiledSpaceTpl,
    selector: CompiledHandleSelector,
) -> Option<i64> {
    let CompiledSpaceTpl::Const(const_tpl) = space else {
        return None;
    };
    let CompiledConstTpl::Handle {
        handle_index,
        selector: actual_selector,
        plus,
    } = const_tpl.as_ref()
    else {
        return None;
    };
    if *actual_selector == selector && plus.is_none() && *handle_index < 0 {
        Some(*handle_index)
    } else {
        None
    }
}

pub(super) fn matches_handle_selector(
    const_tpl: &CompiledConstTpl,
    handle_index: usize,
    selector: CompiledHandleSelector,
) -> bool {
    handle_selector_index(const_tpl, selector).is_some_and(|idx| idx == handle_index)
}

pub(super) fn handle_selector_index(
    const_tpl: &CompiledConstTpl,
    expected_selector: CompiledHandleSelector,
) -> Option<usize> {
    let CompiledConstTpl::Handle {
        handle_index,
        selector,
        plus,
    } = const_tpl
    else {
        return None;
    };
    if *selector != expected_selector || plus.is_some() || *handle_index < 0 {
        return None;
    }
    nonnegative_handle_index(*handle_index)
}

/// The handle an offset ConstTpl reads, when it reads the handle's offset:
/// `[handle:offset]` gives `(index, None)`, `[handle:offset+plus]` (a bit range
/// of the operand, `m128[0,64]`) gives `(index, Some(plus))`. Ghidra
/// `VarnodeTpl.isDynamic` keys on the offset being a handle of either kind.
pub(super) fn offset_handle_selector(const_tpl: &CompiledConstTpl) -> Option<(usize, Option<u64>)> {
    let CompiledConstTpl::Handle {
        handle_index,
        selector,
        plus,
    } = const_tpl
    else {
        return None;
    };
    let plus = match (selector, plus) {
        (CompiledHandleSelector::Offset, None) => None,
        (CompiledHandleSelector::OffsetPlus, Some(plus)) => Some(*plus),
        _ => return None,
    };
    Some((nonnegative_handle_index(*handle_index)?, plus))
}

fn nonnegative_handle_index(handle_index: i64) -> Option<usize> {
    if handle_index < 0 {
        return None;
    }
    match usize::try_from(handle_index) {
        Ok(index) => Some(index),
        Err(_) => None,
    }
}

pub(super) fn matches_negative_handle_selector(
    const_tpl: &CompiledConstTpl,
    handle_index: i64,
    expected_selector: CompiledHandleSelector,
) -> bool {
    let CompiledConstTpl::Handle {
        handle_index: actual_handle_index,
        selector,
        plus,
    } = const_tpl
    else {
        return false;
    };
    *actual_handle_index == handle_index && *selector == expected_selector && plus.is_none()
}

pub(super) fn checked_handle_index(handle_index: i64, role: &str) -> Result<usize> {
    if handle_index < 0 {
        bail!("{role} handle index {handle_index} is negative");
    }
    usize::try_from(handle_index)
        .map_err(|_| anyhow!("{role} handle index {handle_index} does not fit usize"))
}

pub(super) fn build_operand_section_index(operand_index: usize) -> Result<i32> {
    i32::try_from(operand_index)
        .map_err(|_| anyhow!("BUILD operand index {operand_index} exceeds i32"))
}

pub(super) fn exported_build_handle_key(operand_index: usize) -> Result<i64> {
    let index = i64::try_from(operand_index)
        .map_err(|_| anyhow!("BUILD operand index {operand_index} exceeds i64"))?;
    index
        .checked_add(1)
        .and_then(i64::checked_neg)
        .ok_or_else(|| anyhow!("BUILD operand index {operand_index} cannot form handle key"))
}

#[cfg(test)]
mod tests {
    use super::{
        build_operand_section_index, checked_handle_index, exported_build_handle_key,
        i64_to_u64_bits, nonnegative_handle_index, u64_to_i64_bits,
    };

    #[test]
    fn handle_index_helpers_fail_closed_on_invalid_values() {
        assert_eq!(checked_handle_index(3, "test").unwrap(), 3);
        assert!(checked_handle_index(-1, "test").is_err());
        assert_eq!(nonnegative_handle_index(3), Some(3));
        assert_eq!(nonnegative_handle_index(-1), None);

        assert_eq!(build_operand_section_index(7).unwrap(), 7);
        assert!(build_operand_section_index(i32::MAX as usize + 1).is_err());

        assert_eq!(exported_build_handle_key(0).unwrap(), -1);
        assert_eq!(exported_build_handle_key(2).unwrap(), -3);
    }

    #[test]
    fn constant_conversion_preserves_u64_bit_pattern() {
        assert_eq!(u64_to_i64_bits(0), 0);
        assert_eq!(u64_to_i64_bits(u64::MAX), -1);
        assert_eq!(u64_to_i64_bits(0x8000_0000_0000_0000), i64::MIN);
        assert_eq!(i64_to_u64_bits(0), 0);
        assert_eq!(i64_to_u64_bits(-1), u64::MAX);
        assert_eq!(i64_to_u64_bits(i64::MIN), 0x8000_0000_0000_0000);
    }

    #[test]
    fn handle_selector_index_source_has_no_silent_conversion_drop() {
        let source = include_str!("handles.rs");
        let silent_selector_conversion = ["usize::try_from(*handle_index)", ".ok()"].join("");

        assert!(
            !source.contains(&silent_selector_conversion),
            "HandleTpl selector indexes must use the named nonnegative conversion helper"
        );
    }
}
