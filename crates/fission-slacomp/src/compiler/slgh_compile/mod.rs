// Modified for Fission from kuna's decompiler/crates/kuna-slacomp/src/slgh_compile.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
//! SLEIGH compilation driver, ported from Ghidra's slgh_compile.cc.
//!
//! Owns symbols and semantic-value arenas, implements the scanner/parser
//! callbacks, and runs consistency checks, pattern construction, decision-tree
//! generation and unique-space allocation before emitting the compiled image.

use std::collections::BTreeMap;
use std::rc::Rc;

use crate::base::error::SlaResult;
use crate::base::space::AddrSpace;

use crate::num::opcodes::OpCode;

use crate::sleigh::pcodecompile::{
    ExprTree, Location, PcodeCompile, PcodeCompileSymbol, StarQuality,
};
use crate::sleigh::semantics::{
    ConstTpl, ConstType, ConstructTpl, HandleTpl, OpTpl, VarnodeTpl, BUILD, CROSSBUILD, DELAY_SLOT,
    LABELBUILD, MACROBUILD,
};
use crate::sleigh::sleighbase::SleighBase;
use crate::sleigh::slghpatexpress::{
    ConstantValue, ContextField, EquationArena, PatternEquation, PatternExpression, PatternValue,
};
use crate::sleigh::slghsymbol::{
    BitrangeSymbol, Constructor, ConstructorRef, ContextChange, ContextCommit, ContextOp,
    DecisionProperties, LabelTableSymbol, MacroSymbol, SectionSymbol, SleighSymbol, SymbolKind,
    SymbolType,
};

use crate::compiler::pcodecompile_actions::{CompilerHost, SleighPcode};
use crate::compiler::slghparse::{ConstOp, FieldQual, ParserActions, PcodeOpc, SpaceQual};
use crate::compiler::slghscan::{ScannerHost, SymbolTokenKind};

/// A symbol's id in the `kuna_sleigh` `SymbolTable` (`symbollist` index).
/// Replaces the C++ `SleighSymbol *` / `*Symbol` return/param types.
pub type SymbolId = u32;

/// Sentinel returned by `resolve_symbol` for a name that does not resolve.
const NO_SYMBOL: SymbolId = u32::MAX;

// ---------------------------------------------------------------------------
// SleighCompile -- the driver (slgh_compile.hh:302-484)
// ---------------------------------------------------------------------------

/// SLEIGH specification compiler: parses `.slaspec` and produces `.sla`
/// (`SleighCompile : public SleighBase`, slgh_compile.hh:302).
#[derive(Default)]
pub struct SleighCompile {
    /// The p-code parsing sub-engine (`SleighPcode pcode`, slgh_compile.hh:307).
    pub pcode: SleighPcode,

    /// The shared SLEIGH base (symbol table, address spaces, root, templates).
    pub base: SleighBase,

    /// Pattern-equation arena indexed by the parser's `peq_*` handles.
    arena: EquationArena,
    /// Pattern-expression arena indexed by the parser's `pexp_*` handles.
    patexp: Vec<PatternExpression>,

    /// Parser semantic values share one arena; taking a slot consumes its value.
    rtl_arena: Vec<Option<RtlValue>>,
    /// `ContextChange *` arena (`context_mod`/`context_set` vec elements).
    contextchange_arena: Vec<Option<ContextChange>>,
    /// ConsistencyChecker unnecessary-ext/trunc-to-COPY conversion count
    /// (the C++ `ConsistencyChecker::unnecessarypcode`; bumped by
    /// `deal_with_unnecessary_*`, read after `test_size_restrictions`).
    cc_unnecessary: i32,
    /// Finalized macro bodies shared with their symbols; index = macro id.
    macro_bodies: Vec<Rc<ConstructTpl>>,
    /// `maxdelayslotbytes` (slgh_compile.hh): largest delay slot seen.
    maxdelayslotbytes: u32,
    /// `unique_allocatemask` (slgh_compile.hh): set when a crossbuild needs the
    /// unique-space crossbuild region carved out.
    unique_allocatemask: u32,
    /// p-code compile defaultspace cache (C++ `SleighPcode` inherits the
    /// `defaultspace`/`constantspace`/`uniqspace` members of `PcodeCompile`).
    default_space: Option<Rc<AddrSpace>>,

    // --- parse-time state (slgh_compile.hh:309-334) ---
    preproc_defines: BTreeMap<Vec<u8>, Vec<u8>>,
    contexttable: Vec<FieldContext>,
    /// Number of tokens defined so far (`tokentable.size()`).
    token_count: u32,
    /// Subtable symbol ids (`tables`).
    tables: Vec<SymbolId>,
    /// Section symbol ids (`sections`).
    sections: Vec<SymbolId>,
    /// Stack of `with` blocks (`withstack`).
    withstack: Vec<WithBlock>,
    /// Runtime constructor references indexed by parser handles.
    constructor_refs: Vec<ConstructorRef>,
    /// Current Constructor id being defined (`curct`).
    curct: Option<u32>,
    /// Current macro symbol id being defined (`curmacro`).
    curmacro: Option<SymbolId>,
    /// Whether the context layout has been locked (`contextlock`).
    contextlock: bool,
    relpath: Vec<Vec<u8>>,
    filename: Vec<Vec<u8>>,
    lineno: Vec<i32>,
    symbol_loc: BTreeMap<SymbolId, Location>,
    userop_count: i32,
    warnunnecessarypcode: bool,
    warndeadtemps: bool,
    lenientconflicterrors: bool,
    warnalllocalcollisions: bool,
    warnallnops: bool,
    failinsensitivedups: bool,
    debugoutput: bool,
    noplist: Vec<Vec<u8>>,
    /// Number of fatal errors (`errors`).
    errors: i32,
    constant_space: Option<Rc<AddrSpace>>,
    unique_space: Option<Rc<AddrSpace>>,
    /// Directory that relative spec and `@include` paths are opened from, in
    /// place of the process's working directory. The paths recorded in the
    /// `.sla` stay as written, so compiling `x.slaspec` with this set to its
    /// directory records what `sleigh x.slaspec` run from there records.
    base_dir: Option<std::path::PathBuf>,
    /// Where diagnostics go: `None` prints them to stderr, as `sleigh` does;
    /// `Some` collects them for a library caller ([`Self::collect_diagnostics`]).
    diagnostics: Option<Vec<String>>,
    /// Fatal scanner diagnostic pending delivery through `SleighScanner::next_token`.
    scanner_error: Option<crate::base::error::SlaError>,
    /// How spec and `@include` files are read: `None` reads the host file
    /// system; `Some` is a library caller's reader ([`Self::set_source_reader`]).
    reader: Option<crate::SourceReader>,
}

mod builders;
mod crossbuild;
mod entry;
mod helpers;
mod host_impls;
mod operand_actions;
mod parser_actions;
mod pcode_sections;
mod post_parse;
mod types;

use helpers::*;
use types::RtlValue;
pub use types::{FieldContext, FieldQuality, SectionVector, SpaceQuality, SpaceType, WithBlock};
