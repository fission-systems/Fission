//! Formals of the float bank of an ABI whose float and integer registers are
//! counted separately (SysV AMD64, AAPCS64, ARM hard-float).
//!
//! The builder leaves one variable per register view that still holds the
//! caller's value ([`NirBindingOrigin::EntryFloatRegister`]). The bank is
//! filled in order, so the positions decide the formals: a body that reads
//! the second register has a first float parameter too, whether or not it
//! uses it. The formals follow the integer ones; the order the source
//! interleaved the two kinds in is not recoverable.
//!
//! A floating-point read is the parameter itself and takes its name. A read
//! of the bits, or at another width, sees the parameter's storage: C would
//! convert the value if the name were simply replaced. Such a read keeps a
//! variable of its own, set once on entry (`bits1 = *(uint *)&param_1`),
//! which is how the source of these functions is written as well.

use super::{
    abi_state_for_func, ensure_param_binding, next_formal_param_slot, remove_local_binding,
    stmt_assigns_var,
};
use crate::HashSet;
use fission_midend_core::AbiState;
use fission_midend_core::ir::{NirBindingOrigin, NirType};
use fission_midend_prehir::util::rename_vars_in_function_refs;
use fission_midend_prehir::{PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt};
use std::ops::Range;

/// A view of a bank register the body reads with its entry value.
struct EntryRead {
    name: String,
    ty: NirType,
    bits: u32,
    positions: Range<usize>,
}

/// A float formal and the bank positions it arrived in.
struct BankFormal {
    slot: usize,
    bits: u32,
    positions: Range<usize>,
}

/// Give every entry value of the float bank its formal. Returns how many
/// formals and views were made.
pub(super) fn promote_independent_float_param_registers(func: &mut PreHirFunction) -> usize {
    if func.float_param_offsets.is_empty() || func.float_shares_int_slots {
        return 0;
    }
    let abi = abi_state_for_func(func);
    let mut reads = entry_reads(func, &abi);
    if reads.is_empty() {
        return 0;
    }
    // Widest read of a register first: it decides the formal's width.
    reads.sort_by(|lhs, rhs| {
        (lhs.positions.start, rhs.bits, &lhs.name).cmp(&(rhs.positions.start, lhs.bits, &rhs.name))
    });

    // The reads of the whole bank are named in one go, so a float formal the
    // function already has came in elsewhere: in an integer register or on
    // the stack, where the arguments the bank has no room for go. It takes no
    // position here.
    let mut formals: Vec<BankFormal> = Vec::new();
    let mut slot = next_formal_param_slot(func);
    let mut next_position = 0usize;
    let mut promotions = 0usize;
    for read in &reads {
        while next_position <= read.positions.start {
            if func
                .variadic_fixed_arity
                .is_some_and(|fixed_arity| slot >= fixed_arity)
            {
                break;
            }
            let bits = formal_width_at(&abi, next_position, read);
            ensure_param_binding(func, slot, NirType::Float { bits });
            let end = next_position + abi.independent_float_bank_span(bits);
            formals.push(BankFormal {
                slot,
                bits,
                positions: next_position..end,
            });
            next_position = end;
            slot += 1;
            promotions += 1;
        }
    }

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
        let reads_param = matches!(read.ty, NirType::Float { bits } if bits == formal.bits);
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

/// The entry values the body still mentions.
fn entry_reads(func: &PreHirFunction, abi: &AbiState) -> Vec<EntryRead> {
    let mut used = HashSet::default();
    for stmt in &func.body {
        super::collect_var_names_in_stmt(stmt, &mut used);
    }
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
            used.contains(local.name.as_str()).then(|| EntryRead {
                name: local.name.clone(),
                ty,
                bits,
                positions: position..position + abi.independent_float_bank_span(bits),
            })
        })
        .collect()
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
    let offset = if is_big_endian {
        formal_width.checked_sub(low_byte + width)?
    } else {
        low_byte
    };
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
    use fission_midend_prehir::PreHirBinding;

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

    /// The bank has room for so many; the rest of the float arguments arrive
    /// on the stack, and the builder has bound them by then.
    #[test]
    fn a_float_argument_on_the_stack_takes_no_bank_position() {
        let mut func = arm_function(vec![
            entry_float("in_d0", 0, 64),
            entry_float("in_d1", 2, 64),
        ]);
        func.params.push(PreHirBinding {
            name: "param_5".to_string(),
            ty: DOUBLE,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(4)),
            initializer: None,
        });
        func.body.insert(0, store_from("param_5"));

        assert!(apply_entry_param_promotion_pass(&mut func));

        let stored: Vec<&str> = func.body[..3].iter().map(stored_name).collect();
        assert_eq!(stored, ["param_5", "param_6", "param_7"]);
        assert_eq!(
            signature(&func),
            [
                ("param_5", DOUBLE),
                ("param_6", DOUBLE),
                ("param_7", DOUBLE)
            ]
        );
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

    #[test]
    fn a_variadic_prefix_takes_no_float_formals() {
        let mut func = aarch64_function(vec![entry_float("in_s0", 0, 32)]);
        func.variadic_fixed_arity = Some(0);

        apply_entry_param_promotion_pass(&mut func);

        assert!(func.params.is_empty());
        assert_eq!(stored_name(&func.body[0]), "in_s0");
    }
}
