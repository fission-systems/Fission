// Modified for Fission from kuna's decompiler/crates/kuna-sleigh/src/slghsymbol.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
//! SLEIGH symbols, constructor patterns and runtime instruction dispatch.
//!
//! Port of `decompiler/cpp/slghsymbol.{hh,cc}`. [`SleighSymbol`] pairs a
//! name/id/scope header with a [`SymbolKind`]. [`SymbolTable`] owns symbols
//! and scopes; constructor and operand references use IDs resolved through
//! that table rather than C++ pointers.
//!
//! The compiler builds patterns and decision trees here, then purges and
//! renumbers the table for serialization. Decoding restores symbol headers
//! before their contents so cross-references can be validated.
//!
//! Constructor p-code uses handles into the template arena. Encoding borrows
//! the templates; decoding adds them through [`SleighBaseTrans`]. Runtime
//! pattern resolution and context changes use [`SymbolWalker`] and
//! [`SymbolWalkerChange`].
//!
//! Names and print pieces are byte strings. Printed output converts names
//! lossily to UTF-8 (`.sla` identifiers are ASCII).

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::rc::Rc;

use crate::base::address::Address;
use crate::base::error::{SlaError, SlaResult};
use crate::base::marshal::{Decoder, Encoder};
use crate::base::space::AddrSpace;
use crate::base::types::Wrap;
use crate::num::opcodes::{OpcodeDecoder, OpcodeEncoder};
use crate::num::pcoderaw::VarnodeData;

use crate::sleigh::context::{FixedHandle, Token};
use crate::sleigh::fdlibm_log;
use crate::sleigh::semantics::{ConstTpl, ConstType, ConstructTpl, VarnodeTpl};
use crate::sleigh::slghpatexpress::{
    ConstantValue, ContextField, EndInstructionValue, EqId, EquationArena, Next2InstructionValue,
    OperandResolve, OperandResolveSink, OperandValue, OperandValueResolver, PatternExpression,
    PatternExpressionContext, PatternValue, StartInstructionValue, TokenPattern,
};
use crate::sleigh::slghpattern::{DisjointPattern, Pattern};

/// SLA IDs used by the symbol system.
pub use crate::sleigh::slaformat::ids as sla;

// ---------------------------------------------------------------------------
// Boundaries
// ---------------------------------------------------------------------------

/// Identifies a [`Constructor`] without a pointer: the owning
/// `SubtableSymbol` id plus the constructor id within that table (the same
/// currency [`OperandValue`] uses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConstructorRef {
    /// Symbol id of the owning `SubtableSymbol`.
    pub table_id: u32,
    /// Constructor id within the subtable (C++ `Constructor::getId`).
    pub ct_id: u32,
}

/// Walker operations used by symbol resolution and printing: operand traversal,
/// resolved handles, address spaces, flow addresses and instruction/context bits.
/// Runtime parser walkers implement this extension of [`PatternExpressionContext`].
pub trait SymbolWalker: PatternExpressionContext {
    /// C++ `ParserWalker::pushOperand(int4 i)`.
    fn push_operand(&mut self, i: i32) -> SlaResult<()>;
    /// C++ `ParserWalker::popOperand()`.
    fn pop_operand(&mut self) -> SlaResult<()>;
    /// C++ `ParserWalker::getConstructor()`: the constructor resolved at the
    /// current point, identified by (table id, constructor id).
    fn get_constructor(&self) -> SlaResult<ConstructorRef>;
    /// C++ `ParserWalker::getFixedHandle(int4 i)` (the resolved handle of
    /// child operand `i`; returned by value instead of const reference).
    fn get_fixed_handle(&self, i: i32) -> SlaResult<FixedHandle>;
    /// Borrow a resolved handle when its storage belongs to the walker.
    fn borrow_fixed_handle(&self, i: i32) -> SlaResult<Cow<'_, FixedHandle>> {
        self.get_fixed_handle(i).map(Cow::Owned)
    }
    /// C++ `ParserWalker::getConstSpace()`.
    fn get_const_space(&self) -> Rc<AddrSpace>;
    /// C++ `ParserWalker::getCurSpace()`.
    fn get_cur_space(&self) -> Rc<AddrSpace>;
    /// C++ `ParserWalker::getDestAddr()` (`ParserContext` may throw).
    fn get_dest_addr(&self) -> SlaResult<Address>;
    /// C++ `ParserWalker::getRefAddr()` (`ParserContext` may throw).
    fn get_ref_addr(&self) -> SlaResult<Address>;
    /// C++ `ParserWalker::getInstructionBits(int4 startbit,int4 size)`.
    fn get_instruction_bits(&self, startbit: i32, size: i32) -> SlaResult<u32>;
    /// C++ `ParserWalker::getContextBits(int4 startbit,int4 size)`.
    fn get_context_bits(&self, startbit: i32, size: i32) -> SlaResult<u32>;
}

/// Mirror of C++ `ParserWalkerChange` for the context-command apply path
/// (`ContextOp::apply` / `ContextCommit::apply`).
pub trait SymbolWalkerChange: SymbolWalker {
    /// C++ `walker.getParserContext()->setContextWord(i,val,mask)`.
    fn set_context_word(&mut self, i: i32, val: u32, mask: u32);
    /// C++ `walker.getParserContext()->addCommit(sym,num,mask,flow,point)`:
    /// `sym` is passed as its symbol id; the implementor supplies the
    /// current point (`walker.getPoint()`) itself.
    fn add_commit(&mut self, symbol_id: u32, num: i32, mask: u32, flow: bool);
}

/// Opaque handle to a `ConstructTpl` decoded through the
/// [`SleighBaseTrans`] boundary (an index into the implementor's template
/// storage).
pub type ConstructTplHandle = usize;

/// Supplies the constant space and constructor-template storage for symbol
/// decoding. Symbol-id resolution stays inside [`SymbolTable`].
pub trait SleighBaseTrans {
    /// C++ `trans->getConstantSpace()`.
    fn get_constant_space(&self) -> Rc<AddrSpace>;
    /// C++ `ConstructTpl().decode(decoder)` inside `Constructor::decode`:
    /// the implementor decodes one `ConstructTpl` element from the stream,
    /// stores it, and returns `(section_id, handle)` where `section_id < 0`
    /// means the main section.
    fn decode_construct_tpl(
        &mut self,
        decoder: &mut dyn OpcodeDecoder,
    ) -> SlaResult<(i32, ConstructTplHandle)>;
}

// ---------------------------------------------------------------------------
// SymbolType + small helpers
// ---------------------------------------------------------------------------

/// Symbol categories matching C++ `SleighSymbol::symbol_type`, including
/// compiler-only symbols and the reserved `Dummy` category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolType {
    /// C++ `space_symbol`
    Space,
    /// C++ `token_symbol`
    Token,
    /// C++ `userop_symbol`
    UserOp,
    /// C++ `value_symbol`
    Value,
    /// C++ `valuemap_symbol`
    ValueMap,
    /// C++ `name_symbol`
    Name,
    /// C++ `varnode_symbol`
    Varnode,
    /// C++ `varnodelist_symbol`
    VarnodeList,
    /// C++ `operand_symbol`
    Operand,
    /// C++ `start_symbol`
    Start,
    /// C++ `end_symbol`
    End,
    /// C++ `next2_symbol`
    Next2,
    /// C++ `subtable_symbol`
    Subtable,
    /// C++ `macro_symbol`
    Macro,
    /// C++ `section_symbol`
    Section,
    /// C++ `bitrange_symbol`
    Bitrange,
    /// C++ `context_symbol`
    Context,
    /// C++ `epsilon_symbol`
    Epsilon,
    /// C++ `label_symbol`
    Label,
    /// C++ `flowdest_symbol`
    FlowDest,
    /// C++ `flowref_symbol`
    FlowRef,
    /// C++ `dummy_symbol`
    Dummy,
}

/// Lossy text rendering of a byte-string symbol name for error messages and
/// printed output (`.sla` identifiers are ASCII in practice).
fn name_text(name: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(name)
}

/// Remap an operand value's owning-subtable id within a pattern value.
fn remap_patval_table(pv: Option<&mut PatternValue>, map: &impl Fn(u32) -> u32) {
    if let Some(PatternValue::OperandValue(ov)) = pv {
        ov.set_table_id(map(ov.table_id()));
    }
}

/// C++ `s << "0x" << hex << val` / `s << "-0x" << hex << -val` idiom shared
/// by the `print` methods (ValueSymbol, ValueMapSymbol, OperandSymbol).
fn push_hex_intb(s: &mut String, val: i64) {
    if val >= 0 {
        write!(s, "0x{val:x}").expect("writing to a String cannot fail");
    } else {
        // C++ `-val`: UB on i64::MIN there, wrapping here; ostream then
        // prints the (possibly still negative) intb as its unsigned
        // representation, which is what {:x} on i64 produces.
        write!(s, "-0x{:x}", val.wrapping_neg()).expect("writing to a String cannot fail");
    }
}

/// C++ `s << "0x" << hex << (intb)offset` idiom of the address-printing
/// symbols (Start/End/Next2/FlowDest/FlowRef): ostream prints the signed
/// value as its unsigned 64-bit representation, i.e. the raw offset.
fn push_hex_offset(s: &mut String, offset: u64) {
    write!(s, "0x{offset:x}").expect("writing to a String cannot fail");
}

/// C++ `(PatternValue *)PatternExpression::decodeExpression(decoder,trans)`:
/// the cast is unchecked in C++ (UB on a non-value expression); the port
/// reports a decoder error instead.
fn decode_pattern_value(
    decoder: &mut dyn Decoder,
    trans: &dyn OperandValueResolver,
) -> SlaResult<PatternValue> {
    match PatternExpression::decode_expression(decoder, trans)? {
        PatternExpression::Value(v) => Ok(v),
        _ => Err(SlaError::decoder(
            "Expecting pattern value (C++ casts unchecked)",
        )),
    }
}

/// C++ static `calc_maskword(int4 sbit,int4 ebit,int4 &num,int4 &shift,
/// uintm &mask)` (slghsymbol.cc): locate a context bit-field within one
/// machine int.  Returns `(num, shift, mask)`.
fn calc_maskword(mut sbit: i32, mut ebit: i32) -> SlaResult<(i32, i32, u32)> {
    let num = sbit / 32; // 8*sizeof(uintm)
    if num != ebit / 32 {
        return Err(SlaError::sleigh(
            "Context field not contained within one machine int",
        ));
    }
    sbit -= num * 32;
    ebit -= num * 32;
    let shift = 32 - ebit - 1;
    // uintm >> (sbit+shift), << shift: counts are in [0,31] for valid
    // fields; an invalid field is UB in C++ and resolves x86-masked here.
    // i32 -> u32 shift-count casts: non-negative for valid fields.
    let mut mask = (!0u32).wshr((sbit + shift) as u32);
    mask = mask.wshl(shift as u32);
    Ok((num, shift, mask))
}

mod compiler_symbols;
mod constructor;
mod decision;
mod sleigh_symbol;
mod symbols;
mod table;
mod table_build;
mod table_codec;

pub use self::compiler_symbols::*;
pub use self::constructor::*;
pub use self::decision::*;
pub use self::sleigh_symbol::*;
pub use self::symbols::*;
pub use self::table::*;
