//! What a pointer operand does to a C operator.
//!
//! The IR computes an integer node in bytes and a pointer node in elements of
//! its own pointee (`HirExpr::Binary`), one byte where that pointee is unknown
//! ([`node_counts_bytes`]). C reads an operand by the type its text has, so a
//! node that counts bytes steps a `T *` through `uint8_t *` and converts the
//! result back to `T *`, and an integer or signed operator reads a pointer as
//! an integer. Either way the expression keeps the C type it had, so whatever
//! receives it stays as it was.

use super::*;
use fission_midend_core::ir::string_literal_c_pointer_type;

/// Whether an addition or subtraction typed `node` moves a pointer by bytes,
/// whatever type the pointer is declared with: an integer node does, and so
/// does a pointer node whose pointee is one byte or unknown. Such a node was
/// typed while its pointer still was a byte pointer.
pub(crate) fn node_counts_bytes(node: &NirType) -> bool {
    match node {
        NirType::Int { .. } => true,
        NirType::Ptr(pointee) => matches!(
            pointee.as_ref(),
            NirType::Unknown | NirType::Int { bits: 8, .. }
        ),
        _ => false,
    }
}

/// A C pointer type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CPointer {
    /// How C spells it.
    pub(super) name: String,
    /// Arithmetic on it counts bytes.
    pub(super) byte: bool,
}

impl CPointer {
    /// A pointer to objects of the type spelled `pointee`.
    fn to(pointee: &str) -> Self {
        Self {
            name: format!("{pointee} *"),
            byte: is_byte_sized(pointee),
        }
    }

    /// `uint8_t *`
    pub(super) fn bytes() -> Self {
        Self::to("uint8_t")
    }

    /// A pointer whose type cannot be spelled here. `void *` converts to any
    /// object pointer, and the size of what it points at is not known.
    pub(super) fn unknown() -> Self {
        Self {
            name: "void *".to_string(),
            byte: false,
        }
    }
}

/// Whether arithmetic on a pointer to `pointee` counts bytes.
fn is_byte_sized(pointee: &str) -> bool {
    let words: Vec<&str> = pointee
        .split_whitespace()
        .filter(|word| !matches!(*word, "const" | "volatile"))
        .collect();
    matches!(
        words.as_slice(),
        ["char" | "uchar" | "uint8_t" | "int8_t" | "undefined" | "undefined1"]
            | ["void" | "bool" | "_Bool"]
            | ["signed" | "unsigned", "char"]
    )
}

/// The pointer type of a value of recovered type `ty`, as a cast spells it.
pub(super) fn type_pointer(ty: &NirType) -> Option<CPointer> {
    let NirType::Ptr(pointee) = ty else {
        return None;
    };
    Some(CPointer {
        name: print_type(ty),
        byte: is_byte_sized(&print_type(pointee)),
    })
}

/// The pointer a string literal decays to.
pub(super) fn literal_pointer(name: &str) -> Option<CPointer> {
    let ty = string_literal_c_pointer_type(name)?;
    // The output does not declare `char16_t`; its code units are `ushort`.
    let name = if ty.contains("char16_t") {
        "const ushort *"
    } else {
        ty
    };
    Some(CPointer {
        name: name.to_string(),
        byte: name == "const char *",
    })
}

/// The pointer type the node itself spells, for the printer that has no
/// declarations.
pub(super) fn node_pointer(expr: &HirExpr) -> Option<CPointer> {
    fn at(expr: &HirExpr, depth: usize) -> Option<CPointer> {
        if depth > 8 {
            return None;
        }
        match expr {
            HirExpr::Cast { ty, .. }
            | HirExpr::Const(_, ty)
            | HirExpr::Call { ty, .. }
            | HirExpr::Load { ty, .. }
            | HirExpr::Index { elem_ty: ty, .. } => type_pointer(ty),
            HirExpr::Binary {
                op: HirBinaryOp::Add,
                lhs,
                rhs,
                ..
            } => at(lhs, depth + 1).or_else(|| at(rhs, depth + 1)),
            HirExpr::Binary {
                op: HirBinaryOp::Sub,
                lhs,
                rhs,
                ..
            } => at(lhs, depth + 1).filter(|_| at(rhs, depth + 1).is_none()),
            _ => None,
        }
    }
    at(expr, 0)
}

/// `left op right`.
fn joined(left: &Printed, op: HirBinaryOp, right: &Printed) -> Printed {
    let prec = binary_precedence(op);
    let text = format!(
        "{} {} {}",
        left.at(prec),
        print_binary_op(op),
        right.at(prec + 1)
    );
    Printed::new(text, prec)
}

/// A byte pointer stepped by an integer.
fn byte_sum(left: Printed, op: HirBinaryOp, right: Printed) -> Printed {
    joined(&left, op, &right).pointing(Some(CPointer::bytes()))
}

/// `bytes` converted back to `pointer`, the type C gave the node.
fn converted(pointer: CPointer, bytes: Printed) -> Printed {
    let mut printed = Printed::new(format!("({}){}", pointer.name, bytes.at(110)), 110);
    printed.pointer = Some(pointer);
    printed.bytes = Some(Box::new(bytes));
    printed
}

/// `printed` converted to `uint8_t *`.
fn to_bytes(printed: &Printed) -> Printed {
    Printed::new(format!("(uint8_t *){}", printed.at(110)), 110).pointing(Some(CPointer::bytes()))
}

/// `printed` as a pointer that steps by bytes.
fn byte_pointer(printed: Printed) -> Printed {
    let printed = printed.unconverted();
    match &printed.pointer {
        Some(pointer) if pointer.byte => printed,
        _ => to_bytes(&printed),
    }
}

/// `printed` as `uint8_t *`: C subtracts only pointers to one type.
fn uint8_pointer(printed: &Printed) -> Printed {
    let printed = printed.clone().unconverted();
    if printed.pointer == Some(CPointer::bytes()) {
        printed
    } else {
        to_bytes(&printed)
    }
}

/// For an object C declares an integer: a byte difference that was converted
/// back to a pointer stays the integer it is.
pub(super) fn integer_form(printed: Printed) -> Printed {
    match &printed.bytes {
        Some(bytes) if bytes.pointer.is_none() => (**bytes).clone(),
        _ => printed,
    }
}

/// The address a byte-stepped result holds, as an integer object takes it: C
/// refuses to convert the pointer the result was converted back to.
pub(super) fn integer_address(value: &Printed) -> Option<String> {
    let bytes = value.bytes.as_deref().filter(|_| value.pointer.is_some())?;
    Some(format!("(unsigned long long){}", bytes.at(110)))
}

/// A binary operator node.
#[derive(Clone, Copy)]
pub(super) struct BinaryNode<'a> {
    pub(super) op: HirBinaryOp,
    pub(super) lhs: &'a HirExpr,
    pub(super) rhs: &'a HirExpr,
    pub(super) ty: &'a NirType,
}

/// How an integer or signed operator reads a pointer operand.
#[derive(Clone, Copy)]
struct IntegerRead {
    signed: bool,
    /// C takes no pointer there at all. Otherwise it would compare one
    /// unsigned.
    refused: bool,
}

impl IntegerRead {
    /// How the operator of `node` reads its operands, when it is an integer or
    /// signed one.
    fn of(node: BinaryNode<'_>) -> Option<Self> {
        let signed = match node.op {
            HirBinaryOp::Sar
            | HirBinaryOp::SLt
            | HirBinaryOp::SLe
            | HirBinaryOp::SGt
            | HirBinaryOp::SGe => true,
            HirBinaryOp::Div | HirBinaryOp::Mod => {
                matches!(node.ty, NirType::Int { signed: true, .. })
            }
            HirBinaryOp::Mul
            | HirBinaryOp::And
            | HirBinaryOp::Or
            | HirBinaryOp::Xor
            | HirBinaryOp::Shl
            | HirBinaryOp::Shr => false,
            _ => return None,
        };
        Some(Self {
            signed,
            refused: rejects_pointer_operands(node.op),
        })
    }
}

/// A `+` or `-` node with both operands printed.
pub(super) struct Additive<'a> {
    pub(super) node: BinaryNode<'a>,
    pub(super) left: &'a Printed,
    pub(super) right: &'a Printed,
    /// The right side is already printed as an integer.
    pub(super) rhs_cast: bool,
}

impl Additive<'_> {
    /// The pointer type C's own operator gives the node, when it steps `left`
    /// and `right`.
    fn kept_pointer(&self, left: Option<CPointer>, right: Option<CPointer>) -> Option<CPointer> {
        let sum = self.node.op == HirBinaryOp::Add;
        match (left, right) {
            (Some(left), None) => Some(left),
            (Some(left), Some(_)) if sum || self.rhs_cast => Some(left),
            (None, right) if sum && !self.rhs_cast => right,
            _ => None,
        }
    }
}

/// How `lhs + rhs` or `lhs - rhs` is printed.
pub(super) enum Step {
    /// C's own operator computes the node, and gives it this pointer type.
    Keep(Option<CPointer>),
    /// The node computed in bytes.
    Bytes(Printed),
}

/// The pointer C steps for the operand `expr`, printed as `printed`.
fn stepping(expr: &HirExpr, printed: &Printed) -> Option<CPointer> {
    let address = matches!(
        expr,
        HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_)
    );
    // `as_byte_address` spells `&x` as a byte pointer.
    if address && printed.text.starts_with('&') {
        Some(CPointer::bytes())
    } else {
        printed.pointer.clone()
    }
}

/// Whether the text `operand` is the name of a pointer variable.
fn printed_operand_is_pointer_var(operand: &str, ctx: &PrintCtx<'_>) -> bool {
    ctx.var_types
        .get(operand)
        .is_some_and(|ty| matches!(ty, NirType::Ptr(_)))
}

impl PrintCtx<'_> {
    /// The declared type text of the object `name`, with its recovered type.
    fn declaration(&self, name: &str) -> Option<(&str, Option<&NirType>)> {
        match self.var_types.get(name).copied() {
            Some(ty) => Some((self.decl_type_text.get(name)?, Some(ty))),
            None => Some((self.global_decl_text.get(name)?, None)),
        }
    }

    /// The pointer C reads a value declared `text` as: a pointer, or an array,
    /// which decays to one. `ty` decides for a type name that is not C's own.
    fn declared_pointer(&self, text: &str, ty: Option<&NirType>) -> Option<CPointer> {
        let text = text.trim();
        if let Some((element, rest)) = text.split_once('[') {
            // `T [2][3]` decays to a pointer to an array, which has no short
            // spelling.
            return Some(if rest.contains('[') {
                CPointer::unknown()
            } else {
                CPointer::to(element.trim_end())
            });
        }
        if let Some(pointee) = text.strip_suffix('*') {
            return Some(CPointer {
                name: text.to_string(),
                byte: is_byte_sized(pointee),
            });
        }
        let value_type = self.target.declared_int(text).is_some()
            || matches!(text, "bool" | "_Bool" | "float" | "double" | "long double")
            || is_aggregate_type_name(text);
        // A function pointer, or a type name standing for a pointer.
        let pointer = text.contains('*') || matches!(ty, Some(NirType::Ptr(_))) && !value_type;
        pointer.then(|| CPointer {
            name: text.to_string(),
            byte: false,
        })
    }

    /// The pointer C reads the variable, global or literal `name` as.
    pub(super) fn var_pointer(&self, name: &str) -> Option<CPointer> {
        match self.declaration(name) {
            Some((text, ty)) => self.declared_pointer(text, ty),
            None => literal_pointer(name),
        }
    }

    /// The pointer `*name` or `name[i]` reads, when the element is one.
    pub(super) fn element_pointer(&self, name: &str) -> Option<CPointer> {
        let (text, ty) = self.declaration(name)?;
        let element = match ty {
            Some(NirType::Ptr(element)) => Some(element.as_ref()),
            _ => None,
        };
        let text = text.trim();
        let pointee = text
            .split_once('[')
            .map(|(element, _)| element)
            .or_else(|| text.strip_suffix('*'));
        match pointee {
            Some(pointee) => self.declared_pointer(pointee.trim_end(), element),
            // A type name hides the element: the recovered type says.
            None => element.and_then(type_pointer),
        }
    }

    /// The type of `&name`.
    pub(super) fn address_pointer(&self, name: &str) -> CPointer {
        match self.declaration(name) {
            Some((text, _)) if !text.contains('[') => CPointer::to(text.trim()),
            _ => CPointer::unknown(),
        }
    }

    /// `printed`, a pointer, read as the pointer-sized integer.
    pub(super) fn pointer_integer(&self, printed: Printed, signed: bool) -> Printed {
        let bits = self.target.pointer_bits.unwrap_or(64);
        let operand = printed.at(110);
        let (text, c_bits) = match (signed, bits) {
            (false, _) => (format!("(unsigned long long){operand}"), 64),
            (true, 32) => (format!("(int)(unsigned long long){operand}"), 32),
            (true, _) => (format!("(long long){operand}"), 64),
        };
        let c = CInt {
            bits: c_bits,
            signed: Some(signed),
        };
        Printed::new(text, 110).with(Some(Scalar::held(c, bits, Some(signed))))
    }

    /// The width and signedness of `expr` when it is an operator node narrower
    /// than a pointer. C computes such a node as a full pointer when an operand
    /// of it is one, but the node's value is only its own low bits. A `?:` is
    /// left as it is: the builder is known to type a 32-bit one that holds a
    /// pointer.
    pub(super) fn narrow_node(&self, expr: &HirExpr) -> Option<(u32, bool)> {
        match expr {
            HirExpr::Binary {
                ty: NirType::Int { bits, signed },
                ..
            } if *bits < self.target.pointer_bits.unwrap_or(64) => Some((*bits, *signed)),
            _ => None,
        }
    }

    /// `printed`, the pointer `expr` prints as, read as an integer of the
    /// node's width.
    pub(super) fn operand_integer(
        &self,
        expr: &HirExpr,
        printed: Printed,
        signed: bool,
    ) -> Printed {
        let mut read = self.pointer_integer(printed.unconverted(), signed);
        if let Some((bits, tagged)) = self.narrow_node(expr)
            && let Some(value) = read.scalar
        {
            // A signed tag alone extends nothing (see `implicit_sign`): a cast
            // or a comparison asks for it ([`Printed::extended_by`]).
            read.scalar = Some(Scalar::dirty(value.c, bits, (!tagged).then_some(false)));
        }
        read
    }

    /// The operand `expr` of an integer or signed operator, which reads it as
    /// `read` says.
    fn integer_operand(&self, expr: &HirExpr, printed: Printed, read: IntegerRead) -> Printed {
        let pointer = printed.pointer.is_some()
            || read.refused
                && (self.operand_prints_as_pointer(expr)
                    || printed_operand_is_pointer_var(&printed.text, self));
        if pointer {
            self.operand_integer(expr, printed, read.signed)
        } else {
            printed
        }
    }

    /// Both operands of `node`, the pointers among them read as integers where
    /// the operator is an integer or signed one.
    pub(super) fn read_as_integers(
        &self,
        node: BinaryNode<'_>,
        left: Printed,
        right: Printed,
    ) -> (Printed, Printed) {
        let Some(read) = IntegerRead::of(node) else {
            return (left, right);
        };
        (
            self.integer_operand(node.lhs, left, read),
            self.integer_operand(node.rhs, right, read),
        )
    }

    /// Whether C refuses the pointer on the right of `node`.
    fn refuses_right_pointer(&self, node: BinaryNode<'_>) -> bool {
        // Pointer plus pointer, and pointer minus pointer of unrelated
        // types, are both things C will not do. One side becomes an
        // integer and the operation keeps the meaning the machine gave it.
        // C subtracts an integer from a pointer and one pointer from
        // another, but never a pointer from an integer -- so a pointer on
        // the right of `-` always has to become one. Addition is
        // commutative and only pointer *plus pointer* is out of bounds.
        self.operand_prints_as_pointer(node.rhs)
            && match node.op {
                HirBinaryOp::Sub => true,
                HirBinaryOp::Add => self.operand_prints_as_pointer(node.lhs),
                _ => false,
            }
    }

    /// Whether the right side of `node` is an integer in the result although it
    /// printed as a pointer: the pointer of `integer - pointer`, and a node
    /// narrower than a pointer added to or taken from one.
    fn integer_in_result(&self, node: BinaryNode<'_>, left: &Printed, right: &Printed) -> bool {
        if !matches!(node.ty, NirType::Int { .. }) || right.pointer.is_none() {
            return false;
        }
        match node.op {
            HirBinaryOp::Sub if left.pointer.is_none() => true,
            HirBinaryOp::Add | HirBinaryOp::Sub => {
                left.pointer.is_some() && self.narrow_node(node.rhs).is_some()
            }
            _ => false,
        }
    }

    /// The right operand of `node` as its operator takes it, and whether its
    /// text still has to be cast to an integer.
    pub(super) fn right_operand(
        &self,
        node: BinaryNode<'_>,
        left: &Printed,
        right: Printed,
    ) -> (Printed, bool) {
        let rhs_cast = self.refuses_right_pointer(node);
        // A right side that is an integer in the result is converted here,
        // before the node is typed, so that the operator above reads the type C
        // gives the node. So is one that C refuses and that has no pointer on
        // its left.
        let refused_alone = rhs_cast && left.pointer.is_none();
        if !refused_alone && !self.integer_in_result(node, left, &right) {
            return (right, rhs_cast);
        }
        let read = self.operand_integer(node.rhs, right, false);
        match node.ty {
            NirType::Int { bits, .. } => (widen_operand(read, *bits), false),
            _ => (read, false),
        }
    }

    /// Two byte pointers subtract to the distance in bytes, a `ptrdiff_t`.
    fn byte_difference(&self, left: Printed, right: Printed, ty: &NirType) -> Printed {
        let bits = self.target.pointer_bits.unwrap_or(64);
        let scalar = match ty {
            NirType::Int {
                bits: width,
                signed,
            } => {
                let c = CInt {
                    bits,
                    signed: Some(true),
                };
                Some(Scalar::held(c, (*width).min(bits), Some(*signed)))
            }
            _ => None,
        };
        joined(&left, HirBinaryOp::Sub, &right).with(scalar)
    }

    /// The side added or subtracted: an integer, widened to the node's `bits`.
    /// `cast`: it is already printed as an integer.
    fn byte_count(&self, printed: &Printed, cast: bool, bits: u32) -> Printed {
        if cast || printed.pointer.is_some() {
            self.pointer_integer(printed.clone().unconverted(), false)
        } else {
            widen_operand(printed.clone(), bits)
        }
    }

    /// `p + n` or `p - n`, where C would scale `n` by the elements of `p`.
    fn offset_from_left(
        &self,
        additive: &Additive<'_>,
        pointer: &CPointer,
        bits: u32,
    ) -> Option<Printed> {
        if pointer.byte {
            return None;
        }
        let left = byte_pointer(additive.left.clone());
        let count = self.byte_count(additive.right, additive.rhs_cast, bits);
        let bytes = byte_sum(left, additive.node.op, count);
        Some(converted(pointer.clone(), bytes))
    }

    /// `n + p`, where C would scale `n` by the elements of `p`.
    fn offset_from_right(
        &self,
        additive: &Additive<'_>,
        pointer: &CPointer,
        bits: u32,
    ) -> Option<Printed> {
        if additive.rhs_cast || pointer.byte {
            return None;
        }
        let count = self.byte_count(additive.left, false, bits);
        let right = byte_pointer(additive.right.clone());
        let bytes = byte_sum(count, additive.node.op, right);
        Some(converted(pointer.clone(), bytes))
    }

    /// `p + q`, whose right side is added as an integer.
    fn pointer_sum(&self, additive: &Additive<'_>, pointer: &CPointer) -> Option<Printed> {
        // C's own operator adds an integer to a byte pointer.
        if pointer.byte && additive.rhs_cast {
            return None;
        }
        let left = byte_pointer(additive.left.clone());
        let count = self.pointer_integer(additive.right.clone().unconverted(), false);
        Some(if pointer.byte {
            // C cannot add two pointers.
            joined(&left, additive.node.op, &count).pointing(Some(pointer.clone()))
        } else {
            converted(pointer.clone(), byte_sum(left, additive.node.op, count))
        })
    }

    /// `p - q`, for `pointer` minus `other`.
    fn pointer_difference(
        &self,
        additive: &Additive<'_>,
        pointer: &CPointer,
        other: &CPointer,
    ) -> Option<Printed> {
        // C's own `p - q` counts elements, which are bytes for two byte
        // pointers of one type. A right side that is to become an integer only
        // needs a byte pointer on the left.
        let own = pointer.byte && (additive.rhs_cast || pointer == other);
        if own {
            return None;
        }
        let distance = self.byte_difference(
            uint8_pointer(additive.left),
            uint8_pointer(additive.right),
            additive.node.ty,
        );
        // The right side was to become an integer, which C then scales by
        // the left side's elements.
        Some(if additive.rhs_cast {
            converted(pointer.clone(), distance)
        } else {
            distance
        })
    }

    /// The node computed in bytes, when C's own operator on the pointers it
    /// steps, `left` and `right`, would not compute it.
    fn computed_in_bytes(
        &self,
        additive: &Additive<'_>,
        left: Option<&CPointer>,
        right: Option<&CPointer>,
    ) -> Option<Printed> {
        let node = additive.node.ty;
        if !node_counts_bytes(node) {
            return None;
        }
        // The width the integer side is added at.
        let bits = match node {
            NirType::Int { bits, .. } => *bits,
            _ => self.target.pointer_bits.unwrap_or(64),
        };
        match (additive.node.op, left, right) {
            (_, Some(left), None) => self.offset_from_left(additive, left, bits),
            (HirBinaryOp::Add, None, Some(right)) => self.offset_from_right(additive, right, bits),
            (HirBinaryOp::Add, Some(left), Some(_)) => self.pointer_sum(additive, left),
            (_, Some(left), Some(right)) => self.pointer_difference(additive, left, right),
            (_, None, _) => None,
        }
    }

    /// `lhs op rhs` for `+` and `-`.
    pub(super) fn byte_step(&self, additive: &Additive<'_>) -> Step {
        let left = stepping(additive.node.lhs, additive.left);
        let right = stepping(additive.node.rhs, additive.right);
        match self.computed_in_bytes(additive, left.as_ref(), right.as_ref()) {
            Some(bytes) => Step::Bytes(bytes),
            None => Step::Keep(additive.kept_pointer(left, right)),
        }
    }
}
