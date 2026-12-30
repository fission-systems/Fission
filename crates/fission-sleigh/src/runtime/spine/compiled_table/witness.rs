//! One decode by the processor's path, with what a proof about the bytes asks:
//! the text, the constructors bound, how far the binding read and which
//! operands are relative to the instruction's address.

use anyhow::{anyhow, Result};

use super::context::CompiledInstructionContext;
use super::{clear_bind_cache, decoded_instruction_from_state, root_bindings, ConstructorIndex};
use crate::compiler::{
    CompiledFrontend, CompiledHandleTemplate, CompiledOperandSpec,
    CompiledPatternExpression as Expression,
};
use crate::runtime::spine::RuntimeConstructState;
use crate::runtime::ConstructorKey;

/// What an address operand is relative to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    /// The instruction's address.
    Instruction,
    /// The address's 4 KiB page, `address & !0xfff`.
    Page,
}

impl Base {
    /// What an operand of an instruction at `address` is relative to.
    pub(crate) fn of(self, address: u64) -> u64 {
        match self {
            Self::Instruction => address,
            Self::Page => address & !0xfff,
        }
    }
}

/// What one decode says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Witness {
    pub length: usize,
    pub mnemonic: String,
    pub operands_text: String,
    /// The constructors bound, the root first and then each operand's, depth
    /// first, each with the byte offset its pattern starts at. A wrapper that
    /// was replaced is not among them.
    pub constructors: Vec<(ConstructorKey, usize)>,
    /// One entry per operand expression that reads the address: what it is
    /// relative to, or `None` when it is not a base plus a part that reads no
    /// address.
    pub address_bases: Vec<Option<Base>>,
    /// How many bytes from the start the binding read.
    pub read_end: usize,
}

/// The decode of `bytes` at `address` under the default context.
pub(crate) fn witness(
    compiled: &CompiledFrontend,
    index: &ConstructorIndex,
    bytes: &[u8],
    address: u64,
) -> Result<Witness> {
    clear_bind_cache();
    let mut ctx = CompiledInstructionContext::parse(bytes, address)?;
    ctx.context_register = compiled.default_context;
    ctx.context_known_mask = compiled.default_context_known_mask;
    let (state, read_end, _) = root_bindings::bind_witnessed(compiled, &ctx, bytes, address)?;
    let state = state?;
    let decoded = decoded_instruction_from_state(compiled, address, bytes, &ctx, &state, true)?;
    let mut constructors = Vec::new();
    let mut address_bases = Vec::new();
    walk(index, &state, &mut constructors, &mut address_bases)?;
    Ok(Witness {
        length: decoded.length,
        mnemonic: decoded.mnemonic,
        operands_text: decoded.operands_text,
        constructors,
        address_bases,
        read_end,
    })
}

fn walk(
    index: &ConstructorIndex,
    state: &RuntimeConstructState,
    constructors: &mut Vec<(ConstructorKey, usize)>,
    address_bases: &mut Vec<Option<Base>>,
) -> Result<()> {
    let key = index.key(&state.constructor).ok_or_else(|| {
        anyhow!(
            "a bound constructor of subtable {} is not in the tables",
            state.subtable_id
        )
    })?;
    constructors.push((key.clone(), state.absolute_offset));
    let operands = &state.constructor.constructor_template.handles;
    for handle in &state.handles {
        if let Some(expression) = expression_of(&handle.spec) {
            if reads_address(expression, operands) {
                address_bases.push(base_of(expression, operands));
            }
        }
        if let Some(operand) = &handle.subtable_state {
            walk(index, operand, constructors, address_bases)?;
        }
    }
    Ok(())
}

fn expression_of(spec: &CompiledOperandSpec) -> Option<&Expression> {
    match spec {
        CompiledOperandSpec::SlaPatternExpression { expr, .. }
        | CompiledOperandSpec::SlaValueMapExpression { expr, .. }
        | CompiledOperandSpec::SlaVarnodeListExpression { expr, .. } => Some(expr),
        _ => None,
    }
}

/// Whether `expression`, in a constructor with `operands`, depends on where the
/// instruction is. A subtable operand's value might, so it counts.
fn reads_address(expression: &Expression, operands: &[CompiledHandleTemplate]) -> bool {
    use Expression as E;
    match expression {
        E::InstStart | E::InstNext | E::InstNext2 => true,
        E::Constant(_) | E::TokenField { .. } | E::ContextField { .. } => false,
        E::OperandValue { index } => operands
            .iter()
            .find(|operand| operand.operand_index == *index)
            .is_none_or(|operand| match operand.spec.as_ref() {
                CompiledOperandSpec::SubtableEvaluation { .. } => true,
                spec => expression_of(spec).is_some_and(|inner| reads_address(inner, operands)),
            }),
        E::Add(a, b)
        | E::Sub(a, b)
        | E::Mul(a, b)
        | E::Div(a, b)
        | E::LeftShift(a, b)
        | E::RightShift(a, b)
        | E::And(a, b)
        | E::Or(a, b)
        | E::Xor(a, b) => reads_address(a, operands) || reads_address(b, operands),
        E::Negate(a) | E::Not(a) => reads_address(a, operands),
    }
}

/// The base of an `expression` that is a base plus a part reading no address.
fn base_of(expression: &Expression, operands: &[CompiledHandleTemplate]) -> Option<Base> {
    let Expression::Add(a, b) = expression else {
        return None;
    };
    [(a, b), (b, a)]
        .into_iter()
        .find_map(|(term, rest)| base_term(term).filter(|_| !reads_address(rest, operands)))
}

/// `inst_start`, or its page as `inst_start & !0xfff`.
fn base_term(term: &Expression) -> Option<Base> {
    match term {
        Expression::InstStart => Some(Base::Instruction),
        Expression::And(a, b) => [(a, b), (b, a)]
            .into_iter()
            .any(|(start, mask)| **start == Expression::InstStart && constant(mask) == Some(!0xfff))
            .then_some(Base::Page),
        _ => None,
    }
}

/// The value of an expression written with constants only.
fn constant(expression: &Expression) -> Option<i64> {
    match expression {
        Expression::Constant(value) => Some(*value),
        Expression::Not(inner) => constant(inner).map(|value| !value),
        Expression::Negate(inner) => constant(inner).map(i64::wrapping_neg),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::Expression as E;
    use super::*;

    fn pair(f: fn(Box<E>, Box<E>) -> E, a: E, b: E) -> E {
        f(Box::new(a), Box::new(b))
    }

    #[test]
    fn only_a_base_plus_an_address_free_part_has_a_base() {
        let field = || E::Constant(8);
        let page = |mask| pair(E::And, E::InstStart, mask);
        let cases = [
            (pair(E::Add, E::InstStart, field()), Some(Base::Instruction)),
            (pair(E::Add, field(), E::InstStart), Some(Base::Instruction)),
            (
                pair(E::Add, page(E::Constant(!0xfff)), field()),
                Some(Base::Page),
            ),
            (
                pair(E::Add, page(E::Not(Box::new(E::Constant(0xfff)))), field()),
                Some(Base::Page),
            ),
            (pair(E::Add, page(E::Constant(!0xffff)), field()), None),
            (pair(E::Add, E::InstStart, E::InstStart), None),
            (pair(E::Add, E::InstStart, E::InstNext), None),
            (pair(E::Add, E::InstNext, field()), None),
            (pair(E::Sub, E::InstStart, field()), None),
            (E::InstStart, None),
        ];
        for (expression, base) in cases {
            assert!(reads_address(&expression, &[]), "{expression:?}");
            assert_eq!(base_of(&expression, &[]), base, "{expression:?}");
        }
        assert!(!reads_address(&pair(E::Add, field(), field()), &[]));
    }
}
