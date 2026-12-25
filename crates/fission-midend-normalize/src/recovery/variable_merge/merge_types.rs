use crate::HashMap;
use crate::prelude::*;

pub(super) fn unify_types_for_merge(t1: &NirType, t2: &NirType) -> Option<NirType> {
    if *t1 == NirType::Unknown {
        return Some(t2.clone());
    }
    if *t2 == NirType::Unknown {
        return Some(t1.clone());
    }
    match (t1, t2) {
        (
            NirType::Int {
                bits: b1,
                signed: s1,
            },
            NirType::Int {
                bits: b2,
                signed: s2,
            },
        ) => Some(NirType::Int {
            bits: (*b1).max(*b2),
            signed: *s1 || *s2,
        }),
        (NirType::Ptr(p1), NirType::Ptr(p2)) => {
            let inner = unify_types_for_merge(p1, p2)?;
            Some(NirType::Ptr(Box::new(inner)))
        }
        (t1, t2) if t1 == t2 => Some(t1.clone()),
        _ => None,
    }
}

pub(super) fn force_unify_types_for_merge(t1: &NirType, t2: &NirType) -> NirType {
    if let Some(unified) = unify_types_for_merge(t1, t2) {
        return unified;
    }
    let size1 = type_byte_size(t1).unwrap_or(4);
    let size2 = type_byte_size(t2).unwrap_or(4);
    if size1 >= size2 {
        t1.clone()
    } else {
        t2.clone()
    }
}

/// How much a local's type says it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Width {
    /// 0 or 1, which is less than a byte holds.
    Bool,
    Bytes(u32),
}

/// The width of each local whose type says one.
pub(super) fn declared_widths(locals: &[PreHirBinding], is_64bit: bool) -> HashMap<&str, Width> {
    let width = |ty: &NirType| match ty {
        NirType::Bool => Some(Width::Bool),
        NirType::Ptr(_) if !is_64bit => Some(Width::Bytes(4)),
        ty => type_byte_size(ty).map(Width::Bytes),
    };
    locals
        .iter()
        .filter_map(|local| Some((local.name.as_str(), width(&local.ty)?)))
        .collect()
}

/// Whether `a` and `b` are as wide as each other, as far as their types say. A
/// copy between two widths cuts or extends the value, so the two are not equal
/// after it and one variable cannot do for both.
pub(super) fn same_width(widths: &HashMap<&str, Width>, a: &str, b: &str) -> bool {
    widths.get(a).zip(widths.get(b)).is_none_or(|(a, b)| a == b)
}

pub(super) fn type_byte_size(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } => Some(bits / 8),
        NirType::Ptr(_) => Some(8),
        NirType::Aggregate { size, .. } => Some(*size),
        NirType::Vector(shape) => Some(shape.bytes() as u32),
        NirType::Float { bits } => Some(bits / 8),
        NirType::Unknown => None,
    }
}
