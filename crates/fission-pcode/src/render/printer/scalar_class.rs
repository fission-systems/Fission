//! Whether C reads a scalar as an integer or as a float, and the spelling
//! that keeps a memory access a bit copy.
//!
//! The tree's loads and stores move bits: a numeric conversion is always an
//! explicit cast. C converts between a float and an integer object on
//! assignment, so where the class of a `*p` differs from the class of the
//! value it moves, the access names a pointer type that matches the value, as
//! in `*(float *)p = x`.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScalarClass {
    Integer,
    Float,
}

impl ScalarClass {
    fn of(ty: &NirType) -> Option<Self> {
        match ty {
            NirType::Float { .. } => Some(Self::Float),
            NirType::Bool | NirType::Int { .. } | NirType::Ptr(_) => Some(Self::Integer),
            NirType::Unknown | NirType::Aggregate { .. } | NirType::Vector(_) => None,
        }
    }

    /// The scalar type of this class that is `bits` wide, where C has one.
    fn sized(self, bits: u32) -> Option<NirType> {
        match self {
            Self::Float if matches!(bits, 32 | 64) => Some(NirType::Float { bits }),
            Self::Integer if matches!(bits, 8 | 16 | 32 | 64) => Some(NirType::Int {
                bits,
                signed: false,
            }),
            _ => None,
        }
    }
}

fn scalar_bits(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Int { bits, .. } | NirType::Float { bits } => Some(*bits),
        NirType::Bool => Some(8),
        _ => None,
    }
}

const CLASS_DEPTH: usize = 8;

impl PrintCtx<'_> {
    /// The class of what a bare `*name` or `name[i]` reads. A surface type
    /// name says what it means and the recovered type does not, so it has no
    /// class here.
    fn declared_pointee_class(&self, name: &str) -> Option<ScalarClass> {
        let ty = *self.var_types.get(name)?;
        let NirType::Ptr(pointee) = ty else {
            return None;
        };
        if self
            .decl_type_text
            .get(name)
            .is_some_and(|declared| *declared != print_type(ty))
        {
            return None;
        }
        ScalarClass::of(pointee)
    }

    /// Whether a float access spelled with the bare `name` would read an
    /// integer.
    pub(super) fn float_access_through_integer_pointee(
        &self,
        name: &str,
        access_ty: &NirType,
    ) -> bool {
        matches!(access_ty, NirType::Float { .. })
            && self.declared_pointee_class(name) == Some(ScalarClass::Integer)
    }

    /// The class of the printed `*ptr` for an access of `ty`.
    fn deref_class(&self, ptr: &HirExpr, ty: &NirType) -> Option<ScalarClass> {
        if self.address_access_name(ptr, ty).is_some() {
            return None;
        }
        match peel_simple_deref_target(ptr) {
            Some(name) if self.simple_deref_target_matches_access(ptr, ty) => {
                self.declared_pointee_class(name)
            }
            _ => ScalarClass::of(ty),
        }
    }

    /// The class of the printed `base[index]` for elements of `elem_ty`.
    fn index_class(&self, base: &HirExpr, elem_ty: &NirType) -> Option<ScalarClass> {
        match base {
            HirExpr::Var(name)
                if !self.direct_var_has_aggregate_access_mismatch(name, elem_ty)
                    && !self.direct_var_has_scalar_access_width_mismatch(name, elem_ty)
                    && !self.float_access_through_integer_pointee(name, elem_ty) =>
            {
                self.declared_pointee_class(name)
            }
            HirExpr::AddressOfGlobal(_) => None,
            _ => ScalarClass::of(elem_ty),
        }
    }

    /// The class C gives `expr` as printed, where the tree and the
    /// declarations say.
    fn printed_class(&self, expr: &HirExpr, depth: usize) -> Option<ScalarClass> {
        use HirBinaryOp as Op;
        if depth > CLASS_DEPTH {
            return None;
        }
        match expr {
            HirExpr::Var(name) => ScalarClass::of(self.var_types.get(name.as_str())?),
            // Zero has the same bits either way.
            HirExpr::Const(0, _) => None,
            HirExpr::Const(_, ty)
            | HirExpr::Cast { ty, .. }
            | HirExpr::Call { ty, .. }
            | HirExpr::FieldAccess { ty, .. } => ScalarClass::of(ty),
            HirExpr::Load { ptr, ty } => self.deref_class(ptr, ty),
            HirExpr::Index { base, elem_ty, .. } => self.index_class(base, elem_ty),
            HirExpr::Unary {
                op: HirUnaryOp::Not,
                ..
            }
            | HirExpr::Binary {
                op:
                    Op::LogicalAnd
                    | Op::LogicalOr
                    | Op::Eq
                    | Op::Ne
                    | Op::Lt
                    | Op::Le
                    | Op::Gt
                    | Op::Ge
                    | Op::SLt
                    | Op::SLe
                    | Op::SGt
                    | Op::SGe,
                ..
            }
            | HirExpr::AddressOfGlobal(_)
            | HirExpr::AddressOfLocal(_)
            | HirExpr::PtrOffset { .. } => Some(ScalarClass::Integer),
            HirExpr::Unary { expr, ty, .. } => self.arithmetic_class(&[expr], ty, depth),
            HirExpr::Binary { lhs, rhs, ty, .. } => self.arithmetic_class(&[lhs, rhs], ty, depth),
            HirExpr::Select {
                then_expr,
                else_expr,
                ..
            } => {
                let class = self.printed_class(then_expr, depth + 1);
                (class == self.printed_class(else_expr, depth + 1))
                    .then_some(class)
                    .flatten()
            }
            HirExpr::AggregateCopy { .. } => None,
        }
    }

    /// C computes in float when any operand is one.
    fn arithmetic_class(
        &self,
        operands: &[&HirExpr],
        ty: &NirType,
        depth: usize,
    ) -> Option<ScalarClass> {
        let float = matches!(ty, NirType::Float { .. })
            || operands
                .iter()
                .any(|operand| self.printed_class(operand, depth + 1) == Some(ScalarClass::Float));
        if float {
            Some(ScalarClass::Float)
        } else {
            ScalarClass::of(ty)
        }
    }

    /// `*ptr` through a `wanted` pointer of the access's width, where the
    /// ordinary spelling has the other class.
    fn retyped_deref(&self, ptr: &HirExpr, ty: &NirType, wanted: ScalarClass) -> Option<String> {
        if self.deref_class(ptr, ty)? == wanted {
            return None;
        }
        let ty = wanted.sized(scalar_bits(ty)?)?;
        let ptr = print_expr_with_ctx(ptr, self);
        Some(format!("*({} *)({ptr})", print_type(&ty)))
    }

    /// [`Self::retyped_deref`] for `base[index]`.
    fn retyped_index(
        &self,
        base: &HirExpr,
        index: &HirExpr,
        elem_ty: &NirType,
        wanted: ScalarClass,
    ) -> Option<String> {
        if self.index_class(base, elem_ty)? == wanted {
            return None;
        }
        let ty = wanted.sized(scalar_bits(elem_ty)?)?;
        let base = print_expr_with_ctx(base, self);
        let mut subscript = print_expr_with_ctx(index, self);
        if self.operand_prints_as_pointer(index) {
            subscript = format!("(unsigned long long){subscript}");
        }
        Some(format!("(({} *)({base}))[{subscript}]", print_type(&ty)))
    }

    /// The lvalue of a store of `rhs`, where the ordinary one would convert
    /// the value instead of copying its bits.
    pub(super) fn bit_preserving_store_target(
        &self,
        lhs: &HirLValue,
        rhs: &HirExpr,
    ) -> Option<String> {
        match lhs {
            HirLValue::Deref { ptr, ty } => {
                self.retyped_deref(ptr, ty, self.printed_class(rhs, 0)?)
            }
            HirLValue::Index {
                base,
                index,
                elem_ty,
            } => self.retyped_index(base, index, elem_ty, self.printed_class(rhs, 0)?),
            HirLValue::Var(_) | HirLValue::FieldAccess { .. } => None,
        }
    }

    /// A memory read that is assigned or returned as it is, into an object of
    /// type `into`, where the ordinary spelling would convert the value.
    pub(super) fn bit_preserving_read(&self, expr: &HirExpr, into: &NirType) -> Option<String> {
        let wanted = ScalarClass::of(into)?;
        match expr {
            HirExpr::Load { ptr, ty } => self.retyped_deref(ptr, ty, wanted),
            HirExpr::Index {
                base,
                index,
                elem_ty,
            } => self.retyped_index(base, index, elem_ty, wanted),
            _ => None,
        }
    }
}
