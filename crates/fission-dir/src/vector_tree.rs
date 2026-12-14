//! Lane-typed execution of explicitly typed, straight-line vector leaves.
//!
//! This uses the actual PreHIR/HIR expression and binding types, not opaque
//! aggregates or an i64 carrier. It is deliberately not the general concrete
//! tier: only explicit bounded vector memory is admitted; calls, control flow
//! and scalar/vector conversion are refused.

use crate::emu_driver::{EmulatorHarness, TypedByteCallOutcome};
use crate::vector_value::{LaneOp, LanePredicate, VectorValue};
use anyhow::{Context, Result, bail, ensure};
use fission_emulator::RunOutcome;
use fission_emulator::arch::typed_abi::{AbiBytes, AbiType};
use fission_emulator::arch::{DefaultNan, NanPolicy};
use fission_emulator::softfloat::FpContext;
use fission_midend_core::ir::NirType;
use fission_midend_core::vector::VectorType;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

#[derive(Debug, Clone, Copy)]
pub struct VectorFpPolicy {
    pub nan: NanPolicy,
    pub default_nan: DefaultNan,
    pub context: FpContext,
}

#[derive(Debug, PartialEq, Eq)]
pub struct VectorTreeResult {
    pub returned: VectorValue,
    /// Explicit tree-side IEEE sticky flags, not machine MXCSR/FPCR/FPSR.
    pub fp: FpContext,
}

/// An independently typed vector argument or a pointer to that exact shape.
/// Pointer bindings are immutable, and only direct loads/stores are admitted.
#[derive(Debug, Clone)]
pub enum VectorTreeInput {
    Vector(VectorValue),
    Pointer { address: u64, pointee: VectorType },
}

/// Effects for a bounded leaf observation; not a whole-function proof.
#[derive(Debug, PartialEq, Eq)]
pub struct VectorMemoryEffects {
    pub returned: VectorValue,
    pub memory: BTreeMap<u64, u8>,
    pub written: BTreeSet<u64>,
    pub read: BTreeSet<u64>,
}

struct TreeRun {
    effects: VectorMemoryEffects,
    fp: FpContext,
}

struct Env {
    types: BTreeMap<String, VectorType>,
    values: BTreeMap<String, VectorValue>,
    fp: Option<VectorFpPolicy>,
    pointers: BTreeMap<String, (u64, VectorType)>,
    memory: BTreeMap<u64, u8>,
    written: BTreeSet<u64>,
    read: BTreeSet<u64>,
}

impl Env {
    fn shape(&self, ty: &NirType) -> Result<VectorType> {
        let NirType::Vector(shape) = ty else {
            bail!("vector tree requires an explicit vector type");
        };
        ensure!(
            !shape.lane().is_float() || self.fp.is_some(),
            "FP vector tree requires an explicit FP policy"
        );
        Ok(*shape)
    }

    fn declare(&mut self, name: &str, ty: &NirType) -> Result<()> {
        let shape = self.shape(ty)?;
        ensure!(
            !self.pointers.contains_key(name) && self.types.insert(name.into(), shape).is_none(),
            "duplicate vector binding {name}"
        );
        Ok(())
    }

    fn assign(&mut self, name: &str, value: VectorValue) -> Result<()> {
        ensure!(
            self.types.get(name) == Some(&value.ty()),
            "vector assignment shape mismatch for {name}"
        );
        self.values.insert(name.into(), value);
        Ok(())
    }

    fn pointer(&self, name: &str, shape: VectorType) -> Result<u64> {
        let &(address, pointee) = self.pointers.get(name).context("unknown vector pointer")?;
        ensure!(pointee == shape, "vector pointer shape mismatch");
        Ok(address)
    }

    fn access(&self, address: u64, shape: VectorType) -> Result<Range<u64>> {
        let end = address
            .checked_add(shape.bytes() as u64)
            .context("vector memory address wraps")?;
        let range = address..end;
        ensure!(
            range.clone().all(|addr| self.memory.contains_key(&addr)),
            "vector memory access outside declared image"
        );
        Ok(range)
    }

    fn load(&mut self, address: u64, shape: VectorType) -> Result<VectorValue> {
        let range = self.access(address, shape)?;
        let bytes = range.clone().map(|addr| self.memory[&addr]).collect();
        self.read.extend(range);
        VectorValue::new(shape, bytes)
    }

    fn store(&mut self, address: u64, value: &VectorValue) -> Result<()> {
        let range = self.access(address, value.ty())?;
        for (addr, byte) in range.zip(value.bytes().iter().copied()) {
            self.memory.insert(addr, byte);
            self.written.insert(addr);
        }
        Ok(())
    }

    fn binary(&mut self, lhs: &VectorValue, rhs: &VectorValue, op: LaneOp) -> Result<VectorValue> {
        let mut context = self.fp.map_or_else(FpContext::default, |p| p.context);
        let (nan, dn) = self
            .fp
            .map_or((NanPolicy::Unverified, DefaultNan::Unverified), |p| {
                (p.nan, p.default_nan)
            });
        let result = lhs.binary(rhs, op, nan, dn, &mut context)?;
        if let Some(fp) = &mut self.fp {
            fp.context = context;
        }
        Ok(result)
    }
}

macro_rules! tree {
    ($module:ident, $($ir:ident)::+, $function:ident, $expr:ident, $stmt:ident, $lvalue:ident, $op:ident, $unary:ident) => {
        mod $module {
            use super::*;
            use $($ir)::+::{$function, $expr, $stmt, $lvalue, $op, $unary};

            fn address(e: &$expr, shape: VectorType, env: &Env) -> Result<u64> {
                // Pointer offsets are byte displacements; other arithmetic,
                // address-of and pointer casts have no admitted contract.
                match e {
                    $expr::Var(name) => env.pointer(name, shape),
                    $expr::PtrOffset { base, offset } => {
                        let $expr::Var(name) = base.as_ref() else {
                            bail!("nested vector pointer expression");
                        };
                        env.pointer(name, shape)?.checked_add_signed(*offset)
                            .context("vector pointer offset wraps")
                    }
                    _ => bail!("unsupported vector memory address"),
                }
            }

            fn expression(e: &$expr, env: &mut Env, depth: usize) -> Result<VectorValue> {
                ensure!(depth < 128, "vector expression nesting budget exceeded");
                match e {
                    $expr::Var(name) => env.values.get(name).cloned()
                        .with_context(|| format!("undefined vector binding {name}")),
                    $expr::Load { ptr, ty } => {
                        let shape = env.shape(ty)?;
                        let address = address(ptr, shape, env)?;
                        env.load(address, shape)
                    }
                    $expr::Unary { op, expr, ty } => {
                        let expected = env.shape(ty)?;
                        let value = expression(expr, env, depth + 1)?;
                        ensure!(value.ty() == expected, "vector unary result shape mismatch");
                        match op {
                            $unary::Neg => value.negate(),
                            $unary::BitNot => value.bit_not(),
                            _ => bail!("unsupported vector unary operation {op:?}"),
                        }
                    }
                    $expr::Binary { op, lhs, rhs, ty } => {
                        let shape = env.shape(ty)?;
                        let a = expression(lhs, env, depth + 1)?;
                        let b = expression(rhs, env, depth + 1)?;
                        let result = match op {
                            $op::Add => env.binary(&a, &b, LaneOp::Add)?,
                            $op::Sub => env.binary(&a, &b, LaneOp::Sub)?,
                            $op::Mul => env.binary(&a, &b, LaneOp::Mul)?,
                            $op::Div => env.binary(&a, &b, LaneOp::Div)?,
                            $op::And => env.binary(&a, &b, LaneOp::BitAnd)?,
                            $op::Or => env.binary(&a, &b, LaneOp::BitOr)?,
                            $op::Xor => env.binary(&a, &b, LaneOp::BitXor)?,
                            $op::Shl => env.binary(&a, &b, LaneOp::Shl)?,
                            $op::Shr => env.binary(&a, &b, LaneOp::LogicalShr)?,
                            $op::Sar => env.binary(&a, &b, LaneOp::ArithmeticShr)?,
                            $op::Eq | $op::Ne | $op::Lt | $op::Le | $op::Gt | $op::Ge
                            | $op::SLt | $op::SLe | $op::SGt | $op::SGe => {
                                // FP predicates require instruction-specific signaling
                                // exception semantics, not only full-lane mask bits.
                                ensure!(!a.ty().lane().is_float(), "FP vector predicate flags unmodeled");
                                let (lhs, rhs, pred) = match op {
                                    $op::Eq => (&a, &b, LanePredicate::Equal),
                                    $op::Ne => (&a, &b, LanePredicate::NotEqual),
                                    $op::Lt => (&a, &b, LanePredicate::UnsignedLess),
                                    $op::Gt => (&b, &a, LanePredicate::UnsignedLess),
                                    $op::Le => (&a, &b, LanePredicate::UnsignedLessEqual),
                                    $op::Ge => (&b, &a, LanePredicate::UnsignedLessEqual),
                                    $op::SLt => (&a, &b, LanePredicate::SignedLess),
                                    $op::SGt => (&b, &a, LanePredicate::SignedLess),
                                    $op::SLe => (&a, &b, LanePredicate::SignedLessEqual),
                                    $op::SGe => (&b, &a, LanePredicate::SignedLessEqual),
                                    _ => unreachable!(),
                                };
                                lhs.compare(rhs, pred)?
                            }
                            _ => bail!("unsupported vector binary operation {op:?}"),
                        };
                        ensure!(result.ty() == shape, "vector result type does not match lane semantics");
                        Ok(result)
                    }
                    // No implicit scalar splats or numerical/bitwise casts
                    // between distinct vector shapes in this narrow evaluator.
                    $expr::Cast { ty, expr } => {
                        let expected = env.shape(ty)?;
                        let value = expression(expr, env, depth + 1)?;
                        ensure!(expected == value.ty(), "vector cast requires explicit conversion semantics");
                        Ok(value)
                    }
                    _ => bail!("unsupported vector expression (constant, memory, call or control flow)"),
                }
            }

            pub(super) fn run(func: &$function, args: &[VectorTreeInput], fp: Option<VectorFpPolicy>,
                image: &[(u64, u8)]) -> Result<TreeRun> {
                ensure!(!func.is_big_endian && func.variadic_fixed_arity.is_none(),
                    "vector tree requires fixed, little-endian prototype");
                ensure!(args.len() == func.params.len(), "vector argument count mismatch");
                let mut env = Env {
                    types: BTreeMap::new(), values: BTreeMap::new(), fp,
                    pointers: BTreeMap::new(), memory: image.iter().copied().collect(),
                    written: BTreeSet::new(), read: BTreeSet::new(),
                };
                let ret_shape = env.shape(&func.return_type)?;
                for (param, arg) in func.params.iter().zip(args) {
                    ensure!(param.initializer.is_none(), "vector parameter initializer unsupported");
                    match arg {
                        VectorTreeInput::Vector(value) => {
                            env.declare(&param.name, &param.ty)?;
                            env.assign(&param.name, value.clone())?;
                        }
                        VectorTreeInput::Pointer { address, pointee } => {
                            ensure!(param.ty == NirType::Ptr(Box::new(NirType::Vector(*pointee))),
                                "vector pointer prototype mismatch");
                            env.shape(&NirType::Vector(*pointee))?;
                            ensure!(!env.types.contains_key(&param.name)
                                && env.pointers.insert(param.name.clone(), (*address, *pointee)).is_none(),
                                "duplicate vector pointer binding");
                        }
                    }
                }
                for local in &func.locals {
                    env.declare(&local.name, &local.ty)?;
                }
                for local in &func.locals {
                    if let Some(initializer) = &local.initializer {
                        let value = expression(initializer, &mut env, 0)?;
                        env.assign(&local.name, value)?;
                    }
                }
                for stmt in &func.body {
                    match stmt {
                        $stmt::Assign { lhs: $lvalue::Var(name), rhs, .. } => {
                            let value = expression(rhs, &mut env, 0)?;
                            env.assign(name, value)?;
                        }
                        $stmt::Assign { lhs: $lvalue::Deref { ptr, ty }, rhs, .. } => {
                            let shape = env.shape(ty)?;
                            let address = address(ptr, shape, &env)?;
                            let value = expression(rhs, &mut env, 0)?;
                            ensure!(value.ty() == shape, "vector store shape mismatch");
                            env.store(address, &value)?;
                        }
                        $stmt::Return(Some(expr), _) => {
                            let returned = expression(expr, &mut env, 0)?;
                            ensure!(returned.ty() == ret_shape, "vector return shape mismatch");
                            return Ok(TreeRun {
                                effects: VectorMemoryEffects {
                                    returned, memory: env.memory, written: env.written, read: env.read,
                                },
                                fp: env.fp.map_or_else(FpContext::default, |p| p.context),
                            });
                        }
                        _ => bail!("unsupported vector statement (memory, call or control flow)"),
                    }
                }
                bail!("vector tree did not return a value")
            }
        }
    };
}

tree!(
    hir,
    fission_midend_core::ir,
    HirFunction,
    HirExpr,
    HirStmt,
    HirLValue,
    HirBinaryOp,
    HirUnaryOp
);
tree!(
    prehir,
    fission_midend_prehir,
    PreHirFunction,
    PreHirExpr,
    PreHirStmt,
    PreHirLValue,
    PreHirBinaryOp,
    PreHirUnaryOp
);

/// Evaluate explicit vector HIR; FP requires a caller-supplied policy.
pub fn evaluate_hir(
    func: &fission_midend_core::ir::HirFunction,
    args: &[VectorValue],
    fp: Option<VectorFpPolicy>,
) -> Result<VectorTreeResult> {
    ensure!(
        !func.has_unknown_arity_prototype,
        "unknown vector prototype"
    );
    let args: Vec<_> = args.iter().cloned().map(VectorTreeInput::Vector).collect();
    let run = hir::run(func, &args, fp, &[])?;
    Ok(VectorTreeResult {
        returned: run.effects.returned,
        fp: run.fp,
    })
}

/// Evaluate explicit vector PreHIR independently through the same lane contract.
pub fn evaluate_prehir(
    func: &fission_midend_prehir::PreHirFunction,
    args: &[VectorValue],
    fp: Option<VectorFpPolicy>,
) -> Result<VectorTreeResult> {
    let args: Vec<_> = args.iter().cloned().map(VectorTreeInput::Vector).collect();
    let run = prehir::run(func, &args, fp, &[])?;
    Ok(VectorTreeResult {
        returned: run.effects.returned,
        fp: run.fp,
    })
}

fn abi_type(shape: VectorType) -> AbiType {
    match shape.bytes() {
        8 => AbiType::Vector64,
        16 => AbiType::Vector128,
        32 => AbiType::Vector256,
        64 => AbiType::Vector512,
        _ => unreachable!("checked vector shape"),
    }
}

#[derive(Debug)]
pub enum VectorReturnObservation {
    Returned {
        machine: VectorValue,
        prehir: VectorValue,
        hir: VectorValue,
    },
    NonReturning(RunOutcome),
}

impl VectorReturnObservation {
    pub fn return_agrees(&self) -> bool {
        matches!(self, Self::Returned { machine, prehir, hir } if machine == prehir && machine == hir)
    }
}

/// Compare the full machine return carrier for one trusted fixed integer
/// vector prototype. Does not make an equivalence claim about memory, calls,
/// saved registers or FP status; FP vectors require separate machine-state
/// observation and are intentionally not admitted here.
pub fn observe_integer_vector_return(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &fission_midend_prehir::PreHirFunction,
    hir: &fission_midend_core::ir::HirFunction,
    args: &[VectorValue],
    return_shape: VectorType,
) -> Result<VectorReturnObservation> {
    ensure!(
        hir.is_64bit && prehir.is_64bit,
        "vector ABI observation requires 64-bit target"
    );
    ensure!(
        hir.return_type == NirType::Vector(return_shape) && prehir.return_type == hir.return_type,
        "vector return shapes differ from trusted prototype"
    );
    let prehir = evaluate_prehir(prehir, args, None)?.returned;
    let hir = evaluate_hir(hir, args, None)?.returned;
    let args = args
        .iter()
        .map(|v| {
            AbiBytes::new(abi_type(v.ty()), v.bytes().to_vec()).context("invalid ABI byte vector")
        })
        .collect::<Result<Vec<_>>>()?;
    match harness.call_typed_bytes(address, &args, Some(abi_type(return_shape)))? {
        TypedByteCallOutcome::Returned(Some(machine)) => {
            ensure!(
                machine.ty() == abi_type(return_shape),
                "machine vector carrier type mismatch"
            );
            Ok(VectorReturnObservation::Returned {
                machine: VectorValue::new(return_shape, machine.bytes().to_vec())?,
                prehir,
                hir,
            })
        }
        TypedByteCallOutcome::Returned(None) => bail!("machine did not return a vector value"),
        TypedByteCallOutcome::Other(outcome) => Ok(VectorReturnObservation::NonReturning(outcome)),
    }
}

#[derive(Debug)]
pub enum VectorEffectObservation {
    Returned {
        machine: Box<VectorMemoryEffects>,
        prehir: Box<VectorMemoryEffects>,
        hir: Box<VectorMemoryEffects>,
    },
    NonReturning(RunOutcome),
}

impl VectorEffectObservation {
    pub fn observed_effects_agree(&self) -> bool {
        matches!(self, Self::Returned { machine, prehir, hir } if machine == prehir && machine == hir)
    }
}

/// Observe full integer vector return bytes, final bytes in independently
/// supplied mapped ranges, and distinct read/write footprints. The machine
/// must be a decoded leaf. Does not compare access order, multiplicity, calls
/// or FP status; out-of-range memory accesses are refused instead of hidden.
pub fn observe_integer_vector_effects(
    harness: &mut EmulatorHarness,
    address: u64,
    prehir: &fission_midend_prehir::PreHirFunction,
    hir: &fission_midend_core::ir::HirFunction,
    args: &[VectorTreeInput],
    return_shape: VectorType,
    ranges: &[Range<u64>],
) -> Result<VectorEffectObservation> {
    ensure!(
        hir.is_64bit && prehir.is_64bit && !hir.has_unknown_arity_prototype,
        "vector memory observation requires a known 64-bit prototype"
    );
    ensure!(
        !return_shape.lane().is_float()
            && hir.return_type == NirType::Vector(return_shape)
            && prehir.return_type == hir.return_type,
        "vector memory return shape differs from trusted integer prototype"
    );
    let addresses = crate::typed_scalar::observed_addresses(ranges)?;
    let image = harness.typed_observation_image(&addresses)?;
    let prehir = prehir::run(prehir, args, None, &image)?.effects;
    let hir = hir::run(hir, args, None, &image)?.effects;
    let raw = args
        .iter()
        .map(|arg| {
            match arg {
                VectorTreeInput::Vector(value) => {
                    AbiBytes::new(abi_type(value.ty()), value.bytes().to_vec())
                }
                VectorTreeInput::Pointer { address, .. } => {
                    AbiBytes::new(AbiType::I64, address.to_le_bytes().to_vec())
                }
            }
            .context("invalid vector memory ABI carrier")
        })
        .collect::<Result<Vec<_>>>()?;
    let (outcome, written, read) = harness.call_typed_bytes_observed_leaf(
        address,
        &raw,
        abi_type(return_shape),
        &addresses,
    )?;
    match outcome {
        TypedByteCallOutcome::Returned(Some(returned)) => {
            ensure!(
                returned.ty() == abi_type(return_shape),
                "machine vector carrier mismatch"
            );
            let mut memory = BTreeMap::new();
            for &addr in &addresses {
                let bytes = harness.read_memory(addr, 1)?;
                let byte = *bytes
                    .first()
                    .context("missing observed vector memory byte")?;
                memory.insert(addr, byte);
            }
            Ok(VectorEffectObservation::Returned {
                machine: Box::new(VectorMemoryEffects {
                    returned: VectorValue::new(return_shape, returned.bytes().to_vec())?,
                    memory,
                    written,
                    read,
                }),
                prehir: Box::new(prehir),
                hir: Box::new(hir),
            })
        }
        TypedByteCallOutcome::Returned(None) => bail!("machine returned no vector"),
        TypedByteCallOutcome::Other(outcome) => Ok(VectorEffectObservation::NonReturning(outcome)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_midend_core::ir::{HirBinaryOp, HirExpr, HirFunction, HirStmt, NirBinding};
    use fission_midend_core::vector::LaneType;
    use fission_midend_prehir::ir::{PreHirBinding, PreHirFunction, hir_stmts_to_prehir_stmts};

    fn pair(shape: VectorType, op: HirBinaryOp) -> (HirFunction, PreHirFunction) {
        let ty = NirType::Vector(shape);
        let params: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|name| NirBinding {
                name: name.into(),
                ty: ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            })
            .collect();
        let body = vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op,
                lhs: Box::new(HirExpr::Var("a".into())),
                rhs: Box::new(HirExpr::Var("b".into())),
                ty: ty.clone(),
            }),
            Default::default(),
        )];
        let pre = PreHirFunction {
            params: params
                .iter()
                .map(|b| PreHirBinding {
                    name: b.name.clone(),
                    ty: b.ty.clone(),
                    surface_type_name: None,
                    origin: None,
                    initializer: None,
                })
                .collect(),
            return_type: ty.clone(),
            body: hir_stmts_to_prehir_stmts(body.clone()),
            ..Default::default()
        };
        let hir = HirFunction {
            params,
            return_type: ty,
            body,
            ..Default::default()
        };
        (hir, pre)
    }

    #[test]
    fn bounded_vector_memory_tracks_same_value_accesses() {
        let shape = VectorType::new(LaneType::I8, 32).unwrap();
        let mut env = Env {
            types: BTreeMap::new(),
            values: BTreeMap::new(),
            fp: None,
            pointers: BTreeMap::new(),
            memory: (0x100..0x120).map(|a| (a, 0)).collect(),
            written: BTreeSet::new(),
            read: BTreeSet::new(),
        };
        let zero = VectorValue::new(shape, vec![0; 32]).unwrap();
        assert_eq!(env.load(0x100, shape).unwrap(), zero);
        assert_eq!(env.read.len(), 32);
        let before = env.memory.clone();
        env.store(0x100, &zero).unwrap();
        assert_eq!(env.memory, before);
        assert_eq!(env.written.len(), 32);
        assert!(env.store(0x101, &zero).is_err());
        assert!(env.load(u64::MAX - 15, shape).is_err());
        assert_eq!(env.memory, before);
    }

    #[test]
    fn wide_tree_lanes_do_not_carry_into_neighbors_or_truncate() {
        let shape = VectorType::new(LaneType::I8, 64).unwrap();
        let (hir, pre) = pair(shape, HirBinaryOp::Add);
        let args = [
            VectorValue::new(shape, vec![0xff; 64]).unwrap(),
            VectorValue::new(shape, (0..64).collect()).unwrap(),
        ];
        let h = evaluate_hir(&hir, &args, None).unwrap();
        let p = evaluate_prehir(&pre, &args, None).unwrap();
        assert_eq!(h, p);
        assert_eq!(
            h.returned.bytes(),
            &(0..64u8).map(|b| b.wrapping_sub(1)).collect::<Vec<_>>()
        );
        let bad_shape = VectorType::new(LaneType::I16, 32).unwrap();
        let mut bad = args.clone();
        bad[0] = VectorValue::new(bad_shape, vec![0xff; 64]).unwrap();
        assert!(evaluate_hir(&hir, &bad, None).is_err());
    }

    #[test]
    fn fp_tree_requires_policy_and_tracks_lane_flags() {
        let shape = VectorType::new(LaneType::F32, 4).unwrap();
        let (hir, pre) = pair(shape, HirBinaryOp::Add);
        let v = |x: u32| VectorValue::new(shape, x.to_le_bytes().repeat(4)).unwrap();
        let args = [v(0x3f800000), v(0x33800000)];
        assert!(evaluate_hir(&hir, &args, None).is_err());
        let fp = VectorFpPolicy {
            nan: NanPolicy::FirstOperand,
            default_nan: DefaultNan::Negative,
            context: FpContext {
                rounding: fission_emulator::softfloat::RoundingMode::TowardPositive,
                ..Default::default()
            },
        };
        let h = evaluate_hir(&hir, &args, Some(fp)).unwrap();
        assert_eq!(h, evaluate_prehir(&pre, &args, Some(fp)).unwrap());
        assert_eq!(h.returned, v(0x3f800001));
        assert!(h.fp.flags.inexact);
    }

    #[test]
    fn vector_shifts_and_ordered_masks_preserve_lane_boundaries() {
        let shape = VectorType::new(LaneType::I32, 8).unwrap();
        let v = |bits: [u32; 8]| {
            VectorValue::new(shape, bits.into_iter().flat_map(u32::to_le_bytes).collect()).unwrap()
        };
        let a = v([1, 0x8000_0000, 0x8000_0000, 3, 5, 0xffff_ffff, 4, 7]);
        let b = v([0, 1, 32, 31, 33, u32::MAX, 4, 2]);
        for (op, expected) in [
            (HirBinaryOp::Shl, [1, 0, 0, 0x8000_0000, 0, 0, 64, 28]),
            (HirBinaryOp::Shr, [1, 0x4000_0000, 0, 0, 0, 0, 0, 1]),
            (
                HirBinaryOp::Sar,
                [1, 0xc000_0000, u32::MAX, 0, 0, u32::MAX, 0, 1],
            ),
            (
                HirBinaryOp::Le,
                [0, 0, 0, u32::MAX, u32::MAX, u32::MAX, u32::MAX, 0],
            ),
            (
                HirBinaryOp::SLe,
                [
                    0,
                    u32::MAX,
                    u32::MAX,
                    u32::MAX,
                    u32::MAX,
                    u32::MAX,
                    u32::MAX,
                    0,
                ],
            ),
            (
                HirBinaryOp::Ge,
                [
                    u32::MAX,
                    u32::MAX,
                    u32::MAX,
                    0,
                    0,
                    u32::MAX,
                    u32::MAX,
                    u32::MAX,
                ],
            ),
            (
                HirBinaryOp::SGe,
                [u32::MAX, 0, 0, 0, 0, u32::MAX, u32::MAX, u32::MAX],
            ),
        ] {
            let (hir, pre) = pair(shape, op);
            let args = [a.clone(), b.clone()];
            let h = evaluate_hir(&hir, &args, None).unwrap();
            assert_eq!(h, evaluate_prehir(&pre, &args, None).unwrap());
            assert_eq!(h.returned, v(expected), "{op:?}");
        }
    }

    #[test]
    fn vector_unary_negation_and_complement_are_explicitly_typed() {
        use fission_midend_core::ir::HirUnaryOp;
        let shape = VectorType::new(LaneType::I8, 16).unwrap();
        let (mut hir, mut pre) = pair(shape, HirBinaryOp::Add);
        let a = VectorValue::new(shape, (0..16).collect()).unwrap();
        for (op, expected) in [
            (
                HirUnaryOp::Neg,
                (0..16u8).map(|x| 0u8.wrapping_sub(x)).collect::<Vec<_>>(),
            ),
            (
                HirUnaryOp::BitNot,
                (0..16u8).map(|x| !x).collect::<Vec<_>>(),
            ),
        ] {
            hir.body = vec![HirStmt::Return(
                Some(HirExpr::Unary {
                    op,
                    expr: Box::new(HirExpr::Var("a".into())),
                    ty: NirType::Vector(shape),
                }),
                Default::default(),
            )];
            pre.body = hir_stmts_to_prehir_stmts(hir.body.clone());
            let args = [a.clone(), a.clone()];
            let h = evaluate_hir(&hir, &args, None).unwrap();
            assert_eq!(h, evaluate_prehir(&pre, &args, None).unwrap());
            assert_eq!(h.returned.bytes(), expected.as_slice());
        }
        let fp_shape = VectorType::new(LaneType::F32, 2).unwrap();
        let raw = [0x7fa0_0001u32, 0x8000_0000];
        let fp = VectorValue::new(
            fp_shape,
            raw.into_iter().flat_map(u32::to_le_bytes).collect(),
        )
        .unwrap();
        assert!(fp.bit_not().is_err());
        assert_eq!(fp.negate().unwrap().extract(0).unwrap(), 0xffa0_0001);
        assert_eq!(fp.negate().unwrap().extract(1).unwrap(), 0);
    }

    #[test]
    fn refuses_calls_and_non_vector_result_types() {
        let shape = VectorType::new(LaneType::I32, 4).unwrap();
        let (mut hir, _) = pair(shape, HirBinaryOp::Xor);
        let args = [
            VectorValue::new(shape, vec![0; 16]).unwrap(),
            VectorValue::new(shape, vec![1; 16]).unwrap(),
        ];
        hir.body = vec![HirStmt::Return(
            Some(HirExpr::Call {
                target: "unknown".into(),
                origin: None,
                args: vec![],
                ty: NirType::Vector(shape),
            }),
            Default::default(),
        )];
        assert!(evaluate_hir(&hir, &args, None).is_err());
        hir.return_type = NirType::Int {
            bits: 64,
            signed: false,
        };
        assert!(evaluate_hir(&hir, &args, None).is_err());
    }
}
