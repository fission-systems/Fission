//! What a pointer operand does to a C operator.
//!
//! The IR computes an integer node in bytes and a pointer node in elements
//! (`HirExpr::Binary`). C reads an operand by the type its text has, so an
//! integer node over a `T *` steps it through `uint8_t *` and converts the
//! result back to `T *`, and an integer or signed operator reads a pointer as
//! an integer. Either way the expression keeps the C type it had, so whatever
//! receives it stays as it was.

use super::*;
use fission_midend_core::ir::string_literal_c_pointer_type;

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

/// How `lhs + rhs` or `lhs - rhs` is printed.
pub(super) enum Step {
    /// C's own operator computes the node, and gives it this pointer type.
    Keep(Option<CPointer>),
    /// The node computed in bytes.
    Bytes(Printed),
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

    /// The operand `expr` of an integer or signed operator. `refused`: C takes
    /// no pointer there at all. Otherwise it would compare one unsigned.
    pub(super) fn integer_operand(
        &self,
        expr: &HirExpr,
        printed: Printed,
        refused: bool,
        signed: bool,
    ) -> Printed {
        let pointer = printed.pointer.is_some()
            || refused
                && (self.operand_prints_as_pointer(expr)
                    || printed_operand_is_pointer_var(&printed.text, self));
        if pointer {
            self.operand_integer(expr, printed, signed)
        } else {
            printed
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

    /// `lhs op rhs` for `+` and `-`. `rhs_cast`: the right side is already
    /// printed as an integer.
    pub(super) fn byte_step(
        &self,
        op: HirBinaryOp,
        ty: &NirType,
        (lhs, left): (&HirExpr, &Printed),
        (rhs, right): (&HirExpr, &Printed),
        rhs_cast: bool,
    ) -> Step {
        let stepping = |expr: &HirExpr, printed: &Printed| match expr {
            // `as_byte_address` spells `&x` as a byte pointer.
            HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_)
                if printed.text.starts_with('&') =>
            {
                Some(CPointer::bytes())
            }
            _ => printed.pointer.clone(),
        };
        let pointers = (stepping(lhs, left), stepping(rhs, right));
        let sum = op == HirBinaryOp::Add;
        let kept = match &pointers {
            (Some(l), None) => Some(l.clone()),
            (Some(l), Some(_)) if sum || rhs_cast => Some(l.clone()),
            (None, Some(r)) if sum && !rhs_cast => Some(r.clone()),
            _ => None,
        };
        let NirType::Int { bits, .. } = ty else {
            return Step::Keep(kept);
        };
        // The side added or subtracted: an integer, widened as the node says.
        let count = |printed: &Printed, cast: bool| {
            if cast || printed.pointer.is_some() {
                self.pointer_integer(printed.clone().unconverted(), false)
            } else {
                widen_operand(printed.clone(), *bits)
            }
        };
        let stepped = |printed: &Printed| byte_pointer(printed.clone());
        let bytes = match pointers {
            (Some(l), None) if !l.byte => {
                converted(l, byte_sum(stepped(left), op, count(right, rhs_cast)))
            }
            (None, Some(r)) if sum && !rhs_cast && !r.byte => {
                converted(r, byte_sum(count(left, false), op, stepped(right)))
            }
            (Some(l), Some(_)) if sum && !l.byte => {
                converted(l, byte_sum(stepped(left), op, count(right, true)))
            }
            // C cannot add two pointers.
            (Some(l), Some(_)) if sum && !rhs_cast => {
                joined(&stepped(left), op, &count(right, true)).pointing(Some(l))
            }
            // The right side was to become an integer, which C then scales by
            // the left side's elements.
            (Some(l), Some(_)) if !sum && rhs_cast && !l.byte => converted(
                l,
                self.byte_difference(uint8_pointer(left), uint8_pointer(right), ty),
            ),
            // C's own `p - q` counts elements.
            (Some(l), Some(r)) if !sum && !rhs_cast && !(l.byte && l == r) => {
                self.byte_difference(uint8_pointer(left), uint8_pointer(right), ty)
            }
            _ => return Step::Keep(kept),
        };
        Step::Bytes(bytes)
    }
}
