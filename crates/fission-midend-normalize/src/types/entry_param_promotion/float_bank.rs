//! Formals of floating-point argument registers.
//!
//! The builder leaves one variable per register view that still holds the
//! caller's value ([`NirBindingOrigin::EntryFloatRegister`]). Only those
//! variables make float formals: a register's name says nothing about whose
//! value it holds.
//!
//! Where float and integer registers are counted separately (SysV AMD64,
//! AAPCS64, ARM hard-float), the bank is filled in order, so the positions
//! decide the formals: a body that reads the second register has a first
//! float parameter too, whether or not it uses it. The formals follow the
//! integer ones; the order the source interleaved the two kinds in is not
//! recoverable.
//!
//! Where the two share their slots (Win64, MIPS64), the position is the slot,
//! and a formal is numbered as the integer register of the same slot would be.
//! An argument arrives in one register of its slot, except that a Win64
//! variadic callee finds a floating-point one in both. Only there does the
//! integer side's formal hold the float argument too, and the float read is a
//! view of its storage. Elsewhere an integer formal the body mentions is
//! another argument, and the float read stays unrecovered; one the body never
//! mentions only holds the slot open (a stack parameter needs a formal for
//! every slot before it), and takes the float type.
//!
//! A floating-point read is the parameter itself and takes its name. A read
//! of the bits, or at another width, sees the parameter's storage: C would
//! convert the value if the name were simply replaced. Such a read keeps a
//! variable of its own, set once on entry (`bits1 = *(uint *)&param_1`),
//! which is how the source of these functions is written as well.

use super::{
    abi_pointer_size, abi_state_for_func, ensure_param_binding, next_formal_param_slot,
    remove_local_binding, stmt_assigns_var,
};
use crate::analysis::defuse::{DefUseRefMap, names_read_by_initializers};
use crate::recovery::contains_label;
use fission_midend_core::AbiState;
use fission_midend_core::ir::{NirBindingOrigin, NirType};
use fission_midend_prehir::util::{is_pure_intrinsic_call, rename_vars_in_function_refs};
use fission_midend_prehir::{PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt};
use std::ops::Range;
use std::rc::Rc;

/// A view of a bank register the body reads with its entry value.
struct EntryRead {
    name: String,
    ty: NirType,
    bits: u32,
    positions: Range<usize>,
}

/// A formal a float read can see, and the bank positions it arrived in.
struct BankFormal {
    slot: usize,
    bits: u32,
    positions: Range<usize>,
    /// Its type is a float of `bits` bits, so a read of the number is the
    /// formal itself.
    is_float: bool,
}

/// Give every entry value of a float argument register its formal. Returns how
/// many formals and views were made. `dual_passed` says the callee gets a
/// floating-point argument in the integer register of its slot too.
pub(super) fn promote_float_param_registers(func: &mut PreHirFunction, dual_passed: bool) -> usize {
    if func.float_param_offsets.is_empty() {
        return 0;
    }
    let abi = abi_state_for_func(func);
    if func.float_shares_int_slots {
        name_untouched_returns(func, &abi);
    }
    let mut reads = entry_reads(func, &abi);
    if reads.is_empty() {
        return 0;
    }
    // Widest read of a register first: it decides the formal's width.
    reads.sort_by(|lhs, rhs| {
        (lhs.positions.start, rhs.bits, &lhs.name).cmp(&(rhs.positions.start, lhs.bits, &rhs.name))
    });

    let (formals, mut promotions) = if func.float_shares_int_slots {
        shared_slot_formals(func, &reads, dual_passed)
    } else {
        independent_bank_formals(func, &abi, &reads)
    };

    let mut renames = Vec::new();
    let mut entry_views = Vec::new();
    for read in reads {
        let Some(formal) = formals.iter().find(|formal| {
            formal.positions.start <= read.positions.start
                && read.positions.end <= formal.positions.end
        }) else {
            continue;
        };
        let param = format!("param_{}", formal.slot + 1);
        let reads_param =
            formal.is_float && matches!(read.ty, NirType::Float { bits } if bits == formal.bits);
        // A formal the body writes no longer holds the entry value everywhere.
        if reads_param && !func.body.iter().any(|stmt| stmt_assigns_var(stmt, &param)) {
            remove_local_binding(func, &read.name);
            renames.push((read.name, param));
            continue;
        }
        let value = if reads_param {
            PreHirExpr::Var(param)
        } else {
            let Some(view) = storage_view(func.is_big_endian, &param, formal, &read) else {
                continue;
            };
            view
        };
        let view_name = unused_view_name(func, formal.slot, read.bits, &read.ty);
        if let Some(local) = func.locals.iter_mut().find(|local| local.name == read.name) {
            local.name = view_name.clone();
            local.ty = read.ty.clone();
            local.surface_type_name = None;
            local.origin = Some(NirBindingOrigin::Temp);
        }
        entry_views.push(PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(view_name.clone()),
            rhs: value,
        });
        renames.push((read.name, view_name));
        promotions += 1;
    }
    if !renames.is_empty() {
        rename_vars_in_function_refs(func, &renames);
    }
    func.body.splice(0..0, entry_views);
    promotions
}

/// Formals of an independent bank: filled in order after the formals the
/// function already has.
fn independent_bank_formals(
    func: &mut PreHirFunction,
    abi: &AbiState,
    reads: &[EntryRead],
) -> (Vec<BankFormal>, usize) {
    let mut formals = existing_formals(func, abi);
    let mut slot = next_formal_param_slot(func);
    let mut next_position = formals.last().map_or(0, |formal| formal.positions.end);
    let mut promotions = 0usize;
    for read in reads {
        while next_position <= read.positions.start {
            if func
                .variadic_fixed_arity
                .is_some_and(|fixed_arity| slot >= fixed_arity)
            {
                break;
            }
            let bits = formal_width_at(abi, next_position, read);
            ensure_param_binding(func, slot, NirType::Float { bits });
            let end = next_position + abi.independent_float_bank_span(bits);
            formals.push(BankFormal {
                slot,
                bits,
                positions: next_position..end,
                is_float: true,
            });
            next_position = end;
            slot += 1;
            promotions += 1;
        }
    }
    (formals, promotions)
}

/// Formals of shared slots: the position is the slot. A slot without a formal
/// gets a float one, as wide as the widest read of it, and so does a slot
/// whose formal nothing mentions. A float formal it already has is the
/// argument; an integer one the body uses is it only when `dual_passed`.
fn shared_slot_formals(
    func: &mut PreHirFunction,
    reads: &[EntryRead],
    dual_passed: bool,
) -> (Vec<BankFormal>, usize) {
    let pointer_bits = abi_pointer_size(func.is_64bit, func.calling_convention) * 8;
    let mut formals: Vec<BankFormal> = Vec::new();
    let mut promotions = 0usize;
    for read in reads {
        let slot = read.positions.start;
        if formals.iter().any(|formal| formal.slot == slot) {
            continue;
        }
        let param = format!("param_{}", slot + 1);
        let held = func.params.iter().find(|binding| binding.name == param);
        let named = func
            .variadic_fixed_arity
            .is_none_or(|fixed_arity| slot < fixed_arity);
        let (bits, is_float) = match held.map(|binding| &binding.ty) {
            Some(NirType::Float { bits }) => (*bits, true),
            Some(NirType::Int { bits, .. }) if dual_passed => (*bits, false),
            Some(NirType::Ptr(_) | NirType::Unknown) if dual_passed => (pointer_bits, false),
            None if named => {
                ensure_param_binding(func, slot, NirType::Float { bits: read.bits });
                promotions += 1;
                (read.bits, true)
            }
            Some(_) if named && is_placeholder(func, &param) => {
                for binding in func.params.iter_mut().filter(|b| b.name == param) {
                    binding.ty = NirType::Float { bits: read.bits };
                }
                promotions += 1;
                (read.bits, true)
            }
            // Another register's argument, a type whose storage is not known
            // here, or part of the variadic tail.
            _ => continue,
        };
        formals.push(BankFormal {
            slot,
            bits,
            positions: slot..slot + 1,
            is_float,
        });
    }
    (formals, promotions)
}

/// Whether the formal `name` only holds its slot open: it has no declared
/// type and nothing in the function reads or writes it.
fn is_placeholder(func: &PreHirFunction, name: &str) -> bool {
    let body = DefUseRefMap::build(&func.body);
    !body.use_count.contains_key(name)
        && !body.def_count.contains_key(name)
        && !names_read_by_initializers(func).contains(name)
        && func
            .params
            .iter()
            .any(|param| param.name == name && param.surface_type_name.is_none())
}

/// The entry values the body still mentions.
fn entry_reads(func: &PreHirFunction, abi: &AbiState) -> Vec<EntryRead> {
    // Every expression, loop and switch conditions included.
    let used = DefUseRefMap::build_uses(&func.body);
    func.locals
        .iter()
        .filter_map(|local| {
            let Some(NirBindingOrigin::EntryFloatRegister { position, bits }) = local.origin else {
                return None;
            };
            // The register gives the width; a wider type is what an
            // expression around the read converted the value to.
            let ty = match local.ty {
                NirType::Float { .. } => NirType::Float { bits },
                NirType::Int { signed, .. } => NirType::Int { bits, signed },
                _ => return None,
            };
            // A shared slot is one position whatever the width.
            let span = if func.float_shares_int_slots {
                1
            } else {
                abi.independent_float_bank_span(bits)
            };
            used.contains_key(local.name.as_str()).then(|| EntryRead {
                name: local.name.clone(),
                ty,
                bits,
                positions: position..position + span,
            })
        })
        .collect()
}

/// Give a float argument register that is returned by name the value the
/// caller passed, where only conditions have run on the way to the `return`.
///
/// The builder refuses such a read when another path writes the register, but
/// that path has returned by itself: a write that reached this `return` would
/// be a statement on the way to it. Another returned value has to be a float of
/// the same width, which says the function returns through a float register
/// and not the bits through an integer one.
fn name_untouched_returns(func: &mut PreHirFunction, abi: &AbiState) {
    let mut registers: Vec<(String, usize, u32)> = func
        .locals
        .iter()
        .filter(|local| local.initializer.is_none())
        .filter_map(|local| {
            let slot = abi.float_param_slot_for_name(&local.name)?;
            let bits = abi.float_param_bits_for_name(&local.name)?;
            matches!(bits, 32 | 64).then(|| (local.name.clone(), slot, bits))
        })
        .collect();
    if registers.is_empty() || contains_label(&func.body) {
        return;
    }
    let mut returns = Vec::new();
    reached_returns(&mut func.body.clone(), true, &mut |value, untouched| {
        returns.push((value.clone(), untouched));
    });
    registers.retain(|(name, _, bits)| {
        let is_returned = |(value, untouched): &(Option<PreHirExpr>, bool)| {
            *untouched && returns_name(value.as_ref(), name)
        };
        let mut others = returns.iter().filter(|r| !is_returned(r)).peekable();
        returns.iter().any(is_returned)
            && others.peek().is_some()
            && others.all(|(value, _)| {
                value
                    .as_ref()
                    .is_some_and(|value| is_float_value(func, value, *bits))
            })
    });
    for (register, position, bits) in registers {
        let entry = format!("in_{register}");
        reached_returns(&mut func.body, true, &mut |value, untouched| {
            if untouched && returns_name(value.as_ref(), &register) {
                *value = Some(PreHirExpr::Var(entry.clone()));
            }
        });
        if !func.locals.iter().any(|local| local.name == entry) {
            func.locals.push(PreHirBinding {
                name: entry,
                ty: NirType::Float { bits },
                surface_type_name: None,
                origin: Some(NirBindingOrigin::EntryFloatRegister { position, bits }),
                initializer: None,
            });
        }
    }
}

/// Visit every reachable `return` with whether only conditions ran on the way
/// to it. `None` when no path leaves `stmts` at the end, else whether every
/// path that does is still untouched.
fn reached_returns(
    stmts: &mut [PreHirStmt],
    mut untouched: bool,
    visit: &mut dyn FnMut(&mut Option<PreHirExpr>, bool),
) -> Option<bool> {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Return(value, _) => {
                visit(value, untouched);
                return None;
            }
            PreHirStmt::Block(body) => {
                untouched =
                    reached_returns(Rc::<Vec<PreHirStmt>>::make_mut(body), untouched, visit)?;
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                untouched &= runs_nothing(cond);
                let then_end =
                    reached_returns(Rc::<Vec<PreHirStmt>>::make_mut(then_body), untouched, visit);
                let else_end =
                    reached_returns(Rc::<Vec<PreHirStmt>>::make_mut(else_body), untouched, visit);
                if then_end.is_none() && else_end.is_none() {
                    return None;
                }
                untouched = then_end.unwrap_or(true) && else_end.unwrap_or(true);
            }
            PreHirStmt::While { body, .. }
            | PreHirStmt::DoWhile { body, .. }
            | PreHirStmt::For { body, .. } => {
                untouched = false;
                reached_returns(Rc::<Vec<PreHirStmt>>::make_mut(body), untouched, visit);
            }
            PreHirStmt::Switch { cases, default, .. } => {
                untouched = false;
                for case in cases {
                    reached_returns(
                        Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                        untouched,
                        visit,
                    );
                }
                reached_returns(Rc::<Vec<PreHirStmt>>::make_mut(default), untouched, visit);
            }
            _ => untouched = false,
        }
    }
    Some(untouched)
}

/// Whether evaluating `cond` leaves every register as it was: it calls nothing.
fn runs_nothing(cond: &PreHirExpr) -> bool {
    match cond {
        PreHirExpr::Var(_)
        | PreHirExpr::Const(..)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::AddressOfGlobal(_) => true,
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => runs_nothing(expr),
        PreHirExpr::Load { ptr, .. } => runs_nothing(ptr),
        PreHirExpr::PtrOffset { base, .. } | PreHirExpr::FieldAccess { base, .. } => {
            runs_nothing(base)
        }
        PreHirExpr::Binary { lhs, rhs, .. } => runs_nothing(lhs) && runs_nothing(rhs),
        PreHirExpr::Index { base, index, .. } => runs_nothing(base) && runs_nothing(index),
        // How a floating-point comparison spells an unordered operand.
        PreHirExpr::Call { target, args, .. } => {
            (target == "__isnan" || is_pure_intrinsic_call(target)) && args.iter().all(runs_nothing)
        }
        _ => false,
    }
}

fn returns_name(value: Option<&PreHirExpr>, name: &str) -> bool {
    matches!(value, Some(PreHirExpr::Var(returned)) if returned == name)
}

/// Whether `value` is a floating-point number of `bits` bits.
fn is_float_value(func: &PreHirFunction, value: &PreHirExpr, bits: u32) -> bool {
    let float = NirType::Float { bits };
    match value {
        PreHirExpr::Var(name) => func
            .params
            .iter()
            .chain(&func.locals)
            .any(|binding| binding.name == *name && binding.ty == float),
        PreHirExpr::Binary { ty, .. }
        | PreHirExpr::Unary { ty, .. }
        | PreHirExpr::Cast { ty, .. }
        | PreHirExpr::Load { ty, .. }
        | PreHirExpr::Const(_, ty) => *ty == float,
        _ => false,
    }
}

/// Width of the formal that starts at `position`, on the way to `read`. A
/// parameter the body never reads is taken to be as wide as the next one, or
/// single precision where that does not fit.
fn formal_width_at(abi: &AbiState, position: usize, read: &EntryRead) -> u32 {
    let span = abi.independent_float_bank_span(read.bits);
    if position == read.positions.start
        || (position.is_multiple_of(span) && position + span <= read.positions.start)
    {
        read.bits
    } else {
        32
    }
}

/// The float formals the function already has, in bank order.
fn existing_formals(func: &PreHirFunction, abi: &AbiState) -> Vec<BankFormal> {
    let mut slots: Vec<(usize, u32)> = func
        .params
        .iter()
        .filter_map(|param| match (&param.ty, param.origin) {
            (NirType::Float { bits }, Some(NirBindingOrigin::ParamIndex(slot))) => {
                Some((slot, *bits))
            }
            _ => None,
        })
        .collect();
    slots.sort_unstable();
    let mut position = 0usize;
    slots
        .into_iter()
        .map(|(slot, bits)| {
            let span = abi.independent_float_bank_span(bits);
            let start = position.next_multiple_of(span);
            position = start + span;
            BankFormal {
                slot,
                bits,
                positions: start..position,
                is_float: true,
            }
        })
        .collect()
}

/// `*(ty *)&param`, addressing the bytes the register read shares with it.
fn storage_view(
    is_big_endian: bool,
    param: &str,
    formal: &BankFormal,
    read: &EntryRead,
) -> Option<PreHirExpr> {
    // Every ISA here makes a narrower register the low part of the wider one.
    let low_byte = u32::try_from(read.positions.start - formal.positions.start).ok()? * 4;
    let (width, formal_width) = (read.bits / 8, formal.bits / 8);
    // A formal that does not hold every byte of the read does not hold its
    // value.
    let above = formal_width.checked_sub(low_byte + width)?;
    let offset = if is_big_endian { above } else { low_byte };
    let address = PreHirExpr::AddressOfLocal(param.to_string());
    let ptr = if offset == 0 {
        address
    } else {
        PreHirExpr::PtrOffset {
            base: Box::new(address),
            offset: i64::from(offset),
        }
    };
    Some(PreHirExpr::Load {
        ptr: Box::new(ptr),
        ty: read.ty.clone(),
    })
}

/// `bits1` for the bits of `param_1`, `low1` for a narrower number in them;
/// the width follows where the plain name is taken.
fn unused_view_name(func: &PreHirFunction, slot: usize, bits: u32, ty: &NirType) -> String {
    let kind = if matches!(ty, NirType::Float { .. }) {
        "low"
    } else {
        "bits"
    };
    let plain = format!("{kind}{}", slot + 1);
    std::iter::once(plain.clone())
        .chain(std::iter::once(format!("{plain}_{bits}")))
        .chain((2..).map(|serial| format!("{plain}_{bits}_{serial}")))
        .find(|name| {
            !func.locals.iter().any(|local| local.name == *name)
                && !func.params.iter().any(|param| param.name == *name)
        })
        .expect("the serial numbers are unbounded")
}

#[cfg(test)]
mod tests {
    use super::super::apply_entry_param_promotion_pass;
    use super::*;
    use fission_midend_core::CallingConvention;

    const UINT: NirType = NirType::Int {
        bits: 32,
        signed: false,
    };

    fn entry_value(name: &str, position: usize, bits: u32, ty: NirType) -> PreHirBinding {
        PreHirBinding {
            name: name.to_string(),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::EntryFloatRegister { position, bits }),
            initializer: None,
        }
    }

    fn entry_float(name: &str, position: usize, bits: u32) -> PreHirBinding {
        entry_value(name, position, bits, NirType::Float { bits })
    }

    fn store_from(name: &str) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("p".to_string())),
                ty: NirType::Unknown,
            },
            rhs: PreHirExpr::Var(name.to_string()),
        }
    }

    /// A function that stores each of `locals` in turn.
    fn arm_function(locals: Vec<PreHirBinding>) -> PreHirFunction {
        let mut body: Vec<_> = locals.iter().map(|local| store_from(&local.name)).collect();
        body.push(PreHirStmt::Return(None, Default::default()));
        PreHirFunction {
            name: "f".to_string(),
            locals,
            body,
            calling_convention: CallingConvention::Arm32,
            is_64bit: false,
            int_param_offsets: vec![0x20, 0x24, 0x28, 0x2c],
            float_param_offsets: (0..16).map(|index| 0x300 + 4 * index).collect(),
            float_shares_int_slots: false,
            ..Default::default()
        }
    }

    fn aarch64_function(locals: Vec<PreHirBinding>) -> PreHirFunction {
        PreHirFunction {
            calling_convention: CallingConvention::AArch64,
            is_64bit: true,
            int_param_offsets: (0..8).map(|index| 0x4000 + 8 * index).collect(),
            float_param_offsets: (0..8).map(|index| 0x5000 + 0x20 * index).collect(),
            ..arm_function(locals)
        }
    }

    fn signature(func: &PreHirFunction) -> Vec<(&str, NirType)> {
        func.params
            .iter()
            .map(|param| (param.name.as_str(), param.ty.clone()))
            .collect()
    }

    fn stored_name(stmt: &PreHirStmt) -> &str {
        match stmt {
            PreHirStmt::Assign {
                rhs: PreHirExpr::Var(name),
                ..
            } => name,
            other => panic!("not a store of a name: {other:?}"),
        }
    }

    /// `name = *(ty *)((char *)&param + offset)`
    fn storage_view_of(stmt: &PreHirStmt) -> (&str, &NirType, &str, i64) {
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs: PreHirExpr::Load { ptr, ty },
            ..
        } = stmt
        else {
            panic!("not a view: {stmt:?}");
        };
        match &**ptr {
            PreHirExpr::AddressOfLocal(param) => (name, ty, param, 0),
            PreHirExpr::PtrOffset { base, offset } => match &**base {
                PreHirExpr::AddressOfLocal(param) => (name, ty, param, *offset),
                other => panic!("not an address: {other:?}"),
            },
            other => panic!("not an address: {other:?}"),
        }
    }

    const FLOAT: NirType = NirType::Float { bits: 32 };
    const DOUBLE: NirType = NirType::Float { bits: 64 };

    #[test]
    fn a_floating_point_read_becomes_the_formal() {
        let mut func = arm_function(vec![entry_float("in_d0", 0, 64)]);

        assert!(apply_entry_param_promotion_pass(&mut func));

        assert_eq!(signature(&func), [("param_1", DOUBLE)]);
        assert_eq!(func.params[0].origin, Some(NirBindingOrigin::ParamIndex(0)));
        assert!(func.locals.is_empty());
        assert_eq!(stored_name(&func.body[0]), "param_1");
    }

    /// The name of a register says nothing about whose value it holds.
    #[test]
    fn a_register_name_alone_is_not_a_formal() {
        let mut local = entry_float("d0", 0, 64);
        local.origin = Some(NirBindingOrigin::TempPreserved);
        let mut func = arm_function(vec![local]);

        assert!(!apply_entry_param_promotion_pass(&mut func));

        assert!(func.params.is_empty());
        assert_eq!(stored_name(&func.body[0]), "d0");
    }

    #[test]
    fn float_formals_follow_the_integer_formals() {
        let mut func = arm_function(vec![entry_float("in_d0", 0, 64)]);
        func.body.insert(
            0,
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Var("r0".to_string()),
            },
        );

        assert!(apply_entry_param_promotion_pass(&mut func));

        assert_eq!(func.params.len(), 2);
        assert!(matches!(func.params[0].ty, NirType::Int { .. }));
        assert_eq!(func.params[1].ty, DOUBLE);
        assert_eq!(stored_name(&func.body[1]), "param_2");
    }

    #[test]
    fn the_bank_order_decides_the_formals() {
        let mut func = arm_function(vec![
            entry_float("in_s1", 1, 32),
            entry_float("in_s0", 0, 32),
        ]);

        assert!(apply_entry_param_promotion_pass(&mut func));

        assert_eq!(func.params.len(), 2);
        assert_eq!(stored_name(&func.body[0]), "param_2");
        assert_eq!(stored_name(&func.body[1]), "param_1");
    }

    /// The caller filled the first register, whether or not the body reads it.
    #[test]
    fn a_position_the_body_skips_is_still_a_formal() {
        let mut func = aarch64_function(vec![entry_float("in_s2", 2, 32)]);

        assert!(apply_entry_param_promotion_pass(&mut func));

        assert_eq!(
            signature(&func),
            [("param_1", FLOAT), ("param_2", FLOAT), ("param_3", FLOAT)]
        );
        assert_eq!(stored_name(&func.body[0]), "param_3");
    }

    #[test]
    fn a_read_of_the_bits_keeps_a_variable_set_on_entry() {
        let mut func = aarch64_function(vec![
            entry_value("in_s0_bits", 0, 32, UINT),
            entry_float("in_s0", 0, 32),
        ]);

        assert!(apply_entry_param_promotion_pass(&mut func));

        assert_eq!(signature(&func), [("param_1", FLOAT)]);
        assert_eq!(
            storage_view_of(&func.body[0]),
            ("bits1", &UINT, "param_1", 0)
        );
        assert_eq!(stored_name(&func.body[1]), "bits1");
        assert_eq!(stored_name(&func.body[2]), "param_1");
        assert_eq!(func.locals.len(), 1);
        assert_eq!(func.locals[0].origin, Some(NirBindingOrigin::Temp));
    }

    /// The low half of a double is not the double's value converted.
    #[test]
    fn a_narrower_read_sees_the_storage_of_the_widest_formal() {
        let locals = || {
            vec![
                entry_float("in_d0", 0, 64),
                entry_float("in_s0", 0, 32),
                entry_float("in_s1", 1, 32),
            ]
        };

        let mut func = arm_function(locals());
        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(signature(&func), [("param_1", DOUBLE)]);
        assert_eq!(
            storage_view_of(&func.body[0]),
            ("low1", &FLOAT, "param_1", 0)
        );
        assert_eq!(
            storage_view_of(&func.body[1]),
            ("low1_32", &FLOAT, "param_1", 4)
        );
        assert_eq!(stored_name(&func.body[2]), "param_1");

        let mut func = arm_function(locals());
        func.is_big_endian = true;
        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(storage_view_of(&func.body[0]).3, 4);
        assert_eq!(storage_view_of(&func.body[1]).3, 0);
    }

    /// Type inference may widen the variable to what an expression converts
    /// it to; the register still says how wide the argument was.
    #[test]
    fn the_register_decides_the_width() {
        let mut func = aarch64_function(vec![entry_value("in_s0", 0, 32, DOUBLE)]);

        assert!(apply_entry_param_promotion_pass(&mut func));

        assert_eq!(signature(&func), [("param_1", FLOAT)]);
        assert_eq!(stored_name(&func.body[0]), "param_1");
    }

    /// Win64: parameter `i` arrives in RCX/RDX/R8/R9 or XMM`i`.
    fn win64_function(locals: Vec<PreHirBinding>) -> PreHirFunction {
        PreHirFunction {
            calling_convention: CallingConvention::WindowsX64,
            is_64bit: true,
            int_param_offsets: vec![0x08, 0x10, 0x80, 0x88],
            float_param_offsets: (0..4).map(|index| 0x1200 + 0x40 * index).collect(),
            float_shares_int_slots: true,
            ..arm_function(locals)
        }
    }

    /// Big-endian MIPS64: parameter `i` arrives in `a0..` or `f12..`.
    fn mips64_function(locals: Vec<PreHirBinding>) -> PreHirFunction {
        PreHirFunction {
            calling_convention: CallingConvention::Mips64,
            is_64bit: true,
            is_big_endian: true,
            int_param_offsets: (4..12).map(|index| 8 * index).collect(),
            float_param_offsets: (0..8).map(|index| 0x1060 + 8 * index).collect(),
            float_shares_int_slots: true,
            ..arm_function(locals)
        }
    }

    fn integer_param(slot: usize, ty: NirType) -> PreHirBinding {
        PreHirBinding {
            name: format!("param_{}", slot + 1),
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(slot)),
            initializer: None,
        }
    }

    const ULONG: NirType = NirType::Int {
        bits: 64,
        signed: false,
    };

    /// An unrecovered read of XMM0 has the register's name but no entry
    /// value. Printing it as the parameter of the same slot turned
    /// `movups (%rdx),%xmm0; movups %xmm0,(%rcx)` into `*a1 = a1`.
    #[test]
    fn a_shared_slot_register_name_is_not_the_parameter_of_its_slot() {
        let mut local = entry_float("xmm0_qa", 0, 64);
        local.origin = Some(NirBindingOrigin::TempPreserved);
        let mut func = win64_function(vec![local]);
        func.params
            .push(integer_param(0, NirType::Ptr(Box::new(ULONG))));
        func.body[0] = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("param_1".to_string())),
                ty: NirType::Unknown,
            },
            rhs: PreHirExpr::Var("xmm0_qa".to_string()),
        };

        apply_entry_param_promotion_pass(&mut func);

        assert_eq!(func.params.len(), 1);
        assert_eq!(stored_name(&func.body[0]), "xmm0_qa");
        assert!(func.locals.iter().any(|local| local.name == "xmm0_qa"));
    }

    /// Nor is it a parameter of a slot the integer side does not use.
    #[test]
    fn a_shared_slot_register_name_alone_is_not_a_formal() {
        let mut local = entry_float("xmm1_qa", 1, 64);
        local.origin = Some(NirBindingOrigin::TempPreserved);
        let mut func = win64_function(vec![local]);

        assert!(!apply_entry_param_promotion_pass(&mut func));

        assert!(func.params.is_empty());
        assert_eq!(stored_name(&func.body[0]), "xmm1_qa");
    }

    /// `mulss %xmm1, %xmm0`: the body writes XMM0, which still holds the
    /// first argument where it is read.
    #[test]
    fn a_shared_slot_argument_the_body_overwrites_is_still_a_formal() {
        let mut func = win64_function(vec![
            entry_float("in_xmm0_da", 0, 32),
            entry_float("in_xmm1_da", 1, 32),
        ]);
        func.body = vec![PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xmm0_da".to_string()),
            rhs: PreHirExpr::Binary {
                op: fission_midend_prehir::PreHirBinaryOp::Mul,
                lhs: Box::new(PreHirExpr::Var("in_xmm0_da".to_string())),
                rhs: Box::new(PreHirExpr::Var("in_xmm1_da".to_string())),
                ty: FLOAT,
            },
        }];

        assert!(apply_entry_param_promotion_pass(&mut func));

        assert_eq!(signature(&func), [("param_1", FLOAT), ("param_2", FLOAT)]);
        let PreHirStmt::Assign {
            rhs: PreHirExpr::Binary { lhs, rhs, .. },
            ..
        } = &func.body[0]
        else {
            panic!("the product is gone: {:?}", func.body);
        };
        assert_eq!(**lhs, PreHirExpr::Var("param_1".to_string()));
        assert_eq!(**rhs, PreHirExpr::Var("param_2".to_string()));
    }

    /// The slot is the position: a lone read of the third register names the
    /// third parameter, as a lone read of R8 does.
    #[test]
    fn a_shared_slot_formal_is_numbered_by_its_slot() {
        let mut func = win64_function(vec![entry_float("in_xmm2_qa", 2, 64)]);

        assert!(apply_entry_param_promotion_pass(&mut func));

        assert_eq!(signature(&func), [("param_3", DOUBLE)]);
        assert_eq!(func.params[0].origin, Some(NirBindingOrigin::ParamIndex(2)));
        assert_eq!(stored_name(&func.body[0]), "param_3");
    }

    /// `movd %xmm0, %eax` and `mfc1` move the bits, not the converted value.
    #[test]
    fn a_shared_slot_read_of_the_bits_is_a_view_of_the_formal() {
        let mut func = win64_function(vec![entry_value("in_xmm0_da_bits", 0, 32, UINT)]);
        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(signature(&func), [("param_1", FLOAT)]);
        assert_eq!(
            storage_view_of(&func.body[0]),
            ("bits1", &UINT, "param_1", 0)
        );
        assert_eq!(stored_name(&func.body[1]), "bits1");

        // The double's low word is at its end on a big-endian target.
        let mut func = mips64_function(vec![
            entry_float("in_f12", 0, 64),
            entry_value("in_f12_32_bits", 0, 32, UINT),
        ]);
        assert!(apply_entry_param_promotion_pass(&mut func));
        assert_eq!(signature(&func), [("param_1", DOUBLE)]);
        assert_eq!(
            storage_view_of(&func.body[0]),
            ("bits1", &UINT, "param_1", 4)
        );
    }

    /// A Win64 variadic callee finds a floating-point argument in both
    /// registers of its slot. Where the integer side holds the slot, the float
    /// read is a view of that formal, not a conversion of its value.
    #[test]
    fn a_shared_slot_the_integer_side_holds_is_read_as_storage() {
        let mut func = win64_function(vec![entry_float("in_xmm0_qa", 0, 64)]);
        func.params.push(integer_param(0, ULONG));
        func.variadic_fixed_arity = Some(1);

        assert!(apply_entry_param_promotion_pass(&mut func));

        assert_eq!(signature(&func), [("param_1", ULONG)]);
        assert_eq!(
            storage_view_of(&func.body[0]),
            ("low1", &DOUBLE, "param_1", 0)
        );
        assert_eq!(stored_name(&func.body[1]), "low1");
    }

    /// Anywhere else an argument is in one register of its slot, so an integer
    /// formal there is another argument's bits (or not an argument at all).
    #[test]
    fn a_shared_slot_the_integer_side_holds_is_no_view_without_dual_passing() {
        let win64 = win64_function(vec![entry_float("in_xmm0_qa", 0, 64)]);
        // MIPS64 passes a variadic callee's named arguments in one register.
        let mut mips64 = mips64_function(vec![entry_float("in_f12", 0, 64)]);
        mips64.variadic_fixed_arity = Some(1);
        for mut func in [win64, mips64] {
            func.params.push(integer_param(0, ULONG));
            func.body.insert(0, store_from("param_1"));
            let name = func.locals[0].name.clone();

            apply_entry_param_promotion_pass(&mut func);

            assert_eq!(signature(&func), [("param_1", ULONG)]);
            assert_eq!(stored_name(&func.body[1]), name);
        }
    }

    /// A stack parameter makes the integer side give each register slot
    /// before it a formal the body never mentions. Such a formal holds no
    /// argument, so the float register of its slot does.
    #[test]
    fn a_shared_slot_formal_the_body_never_mentions_is_the_float_argument() {
        for mut func in [
            win64_function(vec![
                entry_float("in_xmm0_da", 0, 32),
                entry_value("in_xmm1_da_bits", 1, 32, UINT),
            ]),
            mips64_function(vec![
                entry_float("in_xmm0_da", 0, 32),
                entry_value("in_xmm1_da_bits", 1, 32, UINT),
            ]),
        ] {
            for slot in 0..2 {
                func.params.push(integer_param(slot, ULONG));
            }

            assert!(apply_entry_param_promotion_pass(&mut func));

            assert_eq!(signature(&func), [("param_1", FLOAT), ("param_2", FLOAT)]);
            assert_eq!(
                storage_view_of(&func.body[0]),
                ("bits2", &UINT, "param_2", 0)
            );
            assert_eq!(stored_name(&func.body[1]), "param_1");
            assert_eq!(stored_name(&func.body[2]), "bits2");
        }
    }

    /// A read of R8 or R9 is not a declared variadic arity: any function with
    /// a third integer parameter has one.
    #[test]
    fn a_read_of_r8_does_not_put_a_float_argument_in_an_integer_formal() {
        let mut func = win64_function(vec![entry_float("in_xmm0_qa", 0, 64)]);
        func.params.push(integer_param(0, ULONG));
        func.body.insert(0, store_from("r8"));
        func.body.insert(0, store_from("param_1"));
        let name = func.locals[0].name.clone();

        apply_entry_param_promotion_pass(&mut func);

        assert_eq!(signature(&func), [("param_1", ULONG)]);
        assert_eq!(stored_name(&func.body[2]), name);
    }

    /// A declared type is not a placeholder, mentioned or not.
    #[test]
    fn a_declared_formal_the_body_never_mentions_keeps_its_type() {
        let mut func = win64_function(vec![entry_float("in_xmm0_qa", 0, 64)]);
        let mut declared = integer_param(0, ULONG);
        declared.surface_type_name = Some("handle_t".to_string());
        func.params.push(declared);
        let name = func.locals[0].name.clone();

        apply_entry_param_promotion_pass(&mut func);

        assert_eq!(signature(&func), [("param_1", ULONG)]);
        assert_eq!(stored_name(&func.body[0]), name);
    }

    /// A formal narrower than the read does not hold the value.
    #[test]
    fn a_read_wider_than_the_slots_formal_stays_unrecovered() {
        let int32 = NirType::Int {
            bits: 32,
            signed: true,
        };
        let mut func = win64_function(vec![entry_float("in_xmm0_qa", 0, 64)]);
        func.params.push(integer_param(0, int32.clone()));
        func.variadic_fixed_arity = Some(1);

        apply_entry_param_promotion_pass(&mut func);

        assert_eq!(signature(&func), [("param_1", int32)]);
        assert_eq!(stored_name(&func.body[0]), "in_xmm0_qa");
    }

    #[test]
    fn a_variadic_prefix_takes_no_shared_slot_formals() {
        let mut func = win64_function(vec![
            entry_float("in_xmm0_qa", 0, 64),
            entry_float("in_xmm1_qa", 1, 64),
        ]);
        func.variadic_fixed_arity = Some(1);

        assert!(apply_entry_param_promotion_pass(&mut func));

        assert_eq!(signature(&func), [("param_1", DOUBLE)]);
        assert_eq!(stored_name(&func.body[1]), "in_xmm1_qa");
    }

    /// An argument a loop stores on every iteration is read only inside it.
    #[test]
    fn an_entry_value_read_only_inside_a_loop_is_a_formal() {
        for mut func in [
            aarch64_function(vec![entry_float("in_d0", 0, 64)]),
            win64_function(vec![entry_float("in_d0", 1, 64)]),
        ] {
            func.body = vec![PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Var("more".to_string()),
                body: vec![store_from("in_d0")].into(),
            }];

            assert!(apply_entry_param_promotion_pass(&mut func));

            assert_eq!(func.params.len(), 1, "{:?}", func.calling_convention);
            assert_eq!(func.params[0].ty, DOUBLE);
        }
    }

    /// `if (more) { return param_3 - param_4; } return xmm1_qa;`: the path
    /// that reaches the last `return` has run nothing, so XMM1 still holds
    /// the second argument there. Anything that could have replaced it on the
    /// way, and a function whose other return is not a float, ends that.
    #[test]
    fn a_shared_slot_register_returned_untouched_is_the_float_argument() {
        let guard = |value: PreHirExpr| PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("more".to_string()),
            then_body: vec![PreHirStmt::Return(Some(value), Default::default())].into(),
            else_body: Vec::new().into(),
        };
        let number = || PreHirExpr::Const(0, DOUBLE);
        let integer = || PreHirExpr::Const(0, ULONG);
        let call = || {
            PreHirStmt::Expr(
                PreHirExpr::Call {
                    origin: None,
                    target: "g".to_string(),
                    args: Vec::new(),
                    ty: NirType::Unknown,
                },
                Default::default(),
            )
        };
        let returned = |before: Vec<PreHirStmt>, other: PreHirExpr| {
            let mut register = entry_value("xmm1_qa", 0, 64, ULONG);
            register.origin = None;
            let mut func = win64_function(vec![register]);
            func.body = before;
            func.body.push(guard(other));
            func.body.push(PreHirStmt::Return(
                Some(PreHirExpr::Var("xmm1_qa".to_string())),
                Default::default(),
            ));
            apply_entry_param_promotion_pass(&mut func);
            let Some(PreHirStmt::Return(Some(PreHirExpr::Var(name)), _)) = func.body.last() else {
                panic!("no return: {:?}", func.body);
            };
            name.clone()
        };

        assert_eq!(returned(Vec::new(), number()), "param_2");
        assert_eq!(returned(vec![store_from("p")], number()), "xmm1_qa");
        assert_eq!(returned(vec![call()], number()), "xmm1_qa");
        assert_eq!(returned(Vec::new(), integer()), "xmm1_qa");
    }

    #[test]
    fn a_variadic_prefix_takes_no_float_formals() {
        let mut func = aarch64_function(vec![entry_float("in_s0", 0, 32)]);
        func.variadic_fixed_arity = Some(0);

        apply_entry_param_promotion_pass(&mut func);

        assert!(func.params.is_empty());
        assert_eq!(stored_name(&func.body[0]), "in_s0");
    }
}
