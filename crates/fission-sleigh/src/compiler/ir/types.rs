use std::collections::{BTreeMap, BTreeSet};

use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

/// A fact derived from the immutable compiled data around it, computed on
/// first use and kept. It is not part of that data: serde and rkyv skip it,
/// and equality ignores it, so a value that has computed it and one that has
/// not compare equal.
pub struct DerivedOnce<T>(std::sync::OnceLock<T>);

impl<T> Default for DerivedOnce<T> {
    fn default() -> Self {
        Self(std::sync::OnceLock::new())
    }
}

impl<T: Copy> DerivedOnce<T> {
    pub fn get(&self) -> Option<T> {
        self.0.get().copied()
    }

    pub fn set(&self, value: T) {
        let _ = self.0.set(value);
    }
}

impl<T> DerivedOnce<T> {
    /// The value, computed by `init` on first use.
    pub fn get_or_init(&self, init: impl FnOnce() -> T) -> &T {
        self.0.get_or_init(init)
    }
}

impl<T: Clone> Clone for DerivedOnce<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> PartialEq for DerivedOnce<T> {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl<T> Eq for DerivedOnce<T> {}

impl<T> std::fmt::Debug for DerivedOnce<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DerivedOnce")
    }
}

/// State a runtime keeps beside the compiled data it decodes with, attached on
/// first use. Like [`DerivedOnce`] it is not part of that data: serde skips
/// it and equality ignores it. Unlike a derived fact it is not copied: a clone
/// of the data can be edited, and what a runtime learned from the original is
/// not known to hold for the copy, so a clone starts with nothing attached.
#[derive(Default)]
pub struct RuntimeAttachment(std::sync::OnceLock<Box<dyn Attached>>);

/// What can be attached: shareable between decoding threads, and still
/// consistent for the next decode when one of them panicked, as the compiled
/// data itself is.
pub trait Attached:
    std::any::Any + Send + Sync + std::panic::UnwindSafe + std::panic::RefUnwindSafe
{
    fn as_any(&self) -> &dyn std::any::Any;
}

impl<T> Attached for T
where
    T: std::any::Any + Send + Sync + std::panic::UnwindSafe + std::panic::RefUnwindSafe,
{
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl RuntimeAttachment {
    /// The attached value, made by `init` on first use. One runtime owns the
    /// slot, so there is one type in it; `None` if another type is there.
    pub fn get_or_attach<T: Attached>(&self, init: impl FnOnce() -> T) -> Option<&T> {
        let attached: &dyn Attached = &**self.0.get_or_init(|| Box::new(init()));
        attached.as_any().downcast_ref::<T>()
    }
}

impl Clone for RuntimeAttachment {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl PartialEq for RuntimeAttachment {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for RuntimeAttachment {}

impl std::fmt::Debug for RuntimeAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RuntimeAttachment")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSubtableDefinition {
    pub name: String,
    #[serde(default)]
    pub sla_subtable_id: u32,
    #[serde(default)]
    pub constructors_by_sla_id: BTreeMap<u32, usize>,
    /// Immutable executable metadata shared by selected runtime states;
    /// built in memory, or decoded on first use from a runtime artifact.
    pub constructors: super::constructors::ExecutableConstructors,
    pub decision_tree: CompiledDecisionTree,
    /// Whether decoding this subtable consumes sequential instruction bytes
    /// (`token::subtable_consumes_sequential_bytes` from depth 0).
    #[serde(skip)]
    pub consumes_sequential_bytes: DerivedOnce<bool>,
    /// The name this table is looked up by, as decoded states and the parser
    /// path record it: one allocation per table rather than one per decode.
    #[serde(skip)]
    pub shared_name: DerivedOnce<std::sync::Arc<str>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledFrontend {
    pub arch: String,
    pub default_context: crate::packed_context::ContextWords,
    pub default_context_known_mask: crate::packed_context::ContextWords,
    pub entry_spec: String,
    pub entry_id: String,
    pub include_manifest: Vec<String>,
    pub defines: Vec<(String, String)>,
    pub definitions: Vec<CompiledSpecDefinition>,
    pub macros: Vec<CompiledMacro>,
    pub constructors: Vec<CompiledConstructor>,
    pub subtables: BTreeMap<String, CompiledSubtableDefinition>,
    pub language_layout: CompiledLanguageLayout,
    pub construct_templates: Vec<CompiledConstructTpl>,
    pub pcode_ops: Vec<CompiledPcodeOp>,
    pub pattern_nodes: Vec<CompiledPatternNode>,
    /// Address spaces decoded from the `.sla` file (index → space ref).
    #[serde(default)]
    pub sla_spaces: BTreeMap<u64, CompiledSpaceRef>,
    /// Index of the SLA root `defaultspace` attribute (e.g. `rom` for word-addressed
    /// Harvard specs like PDK, or `ram` for Von Neumann specs).
    #[serde(default)]
    pub sla_default_space_index: Option<u64>,
    /// Index of the unique (temporary) address space derived from `.sla`.
    /// Replaces the hardcoded `UNIQUE_SPACE_ID = 3` constant.
    #[serde(default)]
    pub sla_unique_space_index: u64,
    /// Index of the register address space derived from `.sla`.
    #[serde(default)]
    pub sla_register_space_index: u64,
    /// Base offset for unique temporary varnode allocation (`uniqbase` from `.sla`).
    #[serde(default)]
    pub sla_uniqbase: u64,
    /// Ghidra unique allocation mask (`ATTR_UNIQMASK`); used with instruction PC for temp bases.
    #[serde(default = "default_sla_uniqmask")]
    pub sla_uniqmask: u64,
    /// Instruction alignment in bytes (`define alignment=N;` in the spec,
    /// `align` on the `.sla` root). A resyncing sweep never steps by less.
    #[serde(default = "default_sla_alignment")]
    pub sla_alignment: u64,
    /// Per-word mask of flowing SLEIGH context bits (`ATTR_FLOW`, true unless `noflow`).
    #[serde(default)]
    pub sla_context_flow_mask: Vec<u32>,
    /// The `.sla`'s named register varnodes, `(space index, offset, size,
    /// name)` sorted by key, for printing a register that an operand computes
    /// rather than names (Dalvik's `reg = (n * 4) + 0x1000; export
    /// *[register]:4 reg`). Where several names share a varnode, the least.
    #[serde(default)]
    pub sla_register_names: Vec<(u64, u64, u32, std::sync::Arc<str>)>,
    /// User-defined p-code operations (`<userop_head>` index -> name).
    /// `Arc`, not a bare map: this is the whole SLA spec's userop table
    /// (unchanged for the lifetime of a compiled frontend), cloned into
    /// `RuntimeExecutionDetails` on EVERY instruction lift -- an `Arc`
    /// clone there is a refcount bump instead of a full `BTreeMap` deep
    /// copy per instruction, which profiling showed dominating whole-
    /// binary analyses (e.g. `no_return_functions_for`) that lift every
    /// function.
    #[serde(default)]
    pub userops: std::sync::Arc<BTreeMap<u32, String>>,
    /// Direct lookup cache for low SLA space indices (< 32).
    #[serde(skip)]
    pub fast_spaces: DerivedOnce<Vec<Option<CompiledSpaceRef>>>,
    /// The decoder's bindings of the instructions it has already seen in this
    /// frontend (`runtime::spine::compiled_table::root_bindings`).
    #[serde(skip)]
    pub root_bindings: RuntimeAttachment,
}

fn default_sla_uniqmask() -> u64 {
    0
}

fn default_sla_alignment() -> u64 {
    1
}

impl CompiledFrontend {
    pub fn sla_space(&self, index: u64) -> Option<&CompiledSpaceRef> {
        if index < 32 {
            let fast = self.fast_spaces.get_or_init(|| {
                let len = self
                    .sla_spaces
                    .keys()
                    .copied()
                    .filter(|&k| k < 32)
                    .max()
                    .map_or(0, |k| k as usize + 1);
                let mut table = vec![None; len];
                for (&k, v) in &self.sla_spaces {
                    if (k as usize) < table.len() {
                        table[k as usize] = Some(v.clone());
                    }
                }
                table
            });
            return fast.get(index as usize).and_then(Option::as_ref);
        }
        self.sla_spaces.get(&index)
    }
    /// Ghidra `ConstTpl.J_CURSPACE` / `ParserWalker.getCurSpace()`: the default
    /// non-const address space for pcode emission (typically `ram`).
    ///
    /// Algorithm: honor `sla_default_space_index` when set in `.sla`; otherwise
    /// prefer the SLA space named `ram`, then the first space that is not `const`,
    /// `unique`, or `register`. No numeric index guess.
    pub fn sla_default_cur_space_index(&self) -> anyhow::Result<u64> {
        if let Some(idx) = self.sla_default_space_index {
            if self.sla_spaces.contains_key(&idx) {
                return Ok(idx);
            }
        }
        if let Some((idx, _)) = self.sla_spaces.iter().find(|(_, s)| &*s.name == "ram") {
            return Ok(*idx);
        }
        self.sla_spaces
            .iter()
            .find(|(_, s)| &*s.name != "const" && &*s.name != "unique" && &*s.name != "register")
            .map(|(idx, _)| *idx)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "SLA space table has no ram or other default address space for CurSpace"
                )
            })
    }

    /// Whether `address` lies past the end of the code space `space_index`.
    ///
    /// The loader puts a relocatable object at an address of its own choosing,
    /// which a 16-bit code space (AVR, MSP430) may not reach. Addresses such an
    /// instruction computes from its own are as far outside, and wrapping them
    /// into the space would send every branch out of its function. Only the
    /// space instructions live in qualifies.
    pub(crate) fn is_outside_code_space(&self, space_index: u64, address: u64) -> bool {
        if self.sla_default_cur_space_index().ok() != Some(space_index) {
            return false;
        }
        self.sla_space(space_index).is_some_and(|space| {
            matches!(space.addr_size, 1..=7)
                && address >= (1u64 << (space.addr_size * 8)) * u64::from(space.word_size.max(1))
        })
    }

    /// Addressable unit size in bytes of the default space (`1` for byte-addressed
    /// spaces such as `ram`, `2` for word-addressed code spaces such as `PDK` `rom`).
    pub fn sla_default_space_word_size(&self) -> u64 {
        let Ok(idx) = self.sla_default_cur_space_index() else {
            return 1;
        };
        self.sla_spaces
            .get(&idx)
            .map(|space| u64::from(space.word_size).max(1))
            .unwrap_or(1)
    }

    /// Pointer size in bytes for [`Self::sla_default_cur_space_index`]'s space.
    pub fn sla_default_cur_space_pointer_size(&self) -> anyhow::Result<u32> {
        let idx = self.sla_default_cur_space_index()?;
        let space = self
            .sla_spaces
            .get(&idx)
            .ok_or_else(|| anyhow::anyhow!("CurSpace index {idx} missing from sla_spaces"))?;
        if space.addr_size == 0 {
            anyhow::bail!(
                "SLA space {} has addr_size=0 (cannot resolve CurSpaceSize)",
                space.name
            );
        }
        Ok(space.addr_size)
    }

    /// Returns the pointer/address size in bytes for the RAM (default data) space.
    /// This is ATTRIB_SIZE in Ghidra (e.g. 4 for 32-bit, 8 for 64-bit).
    pub fn sla_ram_address_size(&self) -> anyhow::Result<u32> {
        self.sla_spaces
            .values()
            .find(|s| {
                &*s.name == "ram"
                    || (&*s.name != "const" && &*s.name != "unique" && &*s.name != "register")
            })
            .map(|s| s.addr_size)
            .filter(|&sz| sz > 0)
            .ok_or_else(|| anyhow::anyhow!("SLA RAM/default address space size is missing"))
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledLanguageLayout {
    pub address_spaces: Vec<CompiledAddressSpace>,
    pub registers: Vec<CompiledRegister>,
    pub token_fields: Vec<CompiledTokenField>,
    pub context_fields: Vec<CompiledContextField>,
    pub subtables: Vec<CompiledSubtable>,
    pub display_templates: Vec<CompiledDisplayTemplate>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledAddressSpace {
    pub name: String,
    pub source: String,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledRegister {
    pub name: String,
    pub source: String,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledTokenField {
    pub name: String,
    pub bit_offset: u32,
    pub bit_width: u32,
    pub source: String,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledContextField {
    pub name: String,
    pub bit_offset: u32,
    pub bit_width: u32,
    pub source: String,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledSubtable {
    pub name: String,
    pub source: String,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledDisplayTemplate {
    pub constructor_hash: u64,
    #[serde(default)]
    pub pieces: Vec<CompiledDisplayPiece>,
    #[serde(default)]
    pub first_whitespace: Option<usize>,
    #[serde(default)]
    pub flowthru_operand_index: Option<usize>,
    pub display: String,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub enum CompiledDisplayPiece {
    Literal(String),
    OperandRef(usize),
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledSpecDefinition {
    pub kind: String,
    pub source: String,
    pub statement: String,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledMacro {
    pub name: String,
    pub source: String,
    pub body_line_count: usize,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub enum CompiledContextCommitTarget {
    OperandHandle { hand_index: u32 },
    InstStart,
    InstNext,
}

/// Deferred global context change (Ghidra `ContextCommit` / `globalset` statement).
///
/// When a constructor fires, its `context_commits` are queued. After the instruction
/// is decoded, `apply_context_commits()` resolves each commit's target address from the
/// fixed handle of the referenced symbol and writes the context bits to the context
/// cache for future instructions at that address.
#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledContextCommit {
    /// Symbol table ID of the target TripleSymbol (raw SLA `ATTR_ID`). Used for tracing.
    pub symbol_id: u32,
    pub target: CompiledContextCommitTarget,
    /// Word index within the context register (Ghidra `ATTR_NUMBER`).
    pub word_index: u32,
    /// Bit mask of the context bits to commit (Ghidra `ATTR_MASK`).
    pub mask: u32,
    /// Number of the owning constructor's `context_changes` that precede this
    /// commit in the SLA context list. Ghidra snapshots the committed value at
    /// this point (`ParserContext::addCommit`), not after later context ops have
    /// restored temporary fields.
    #[serde(default)]
    pub change_index: u32,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledContextOp {
    pub bit_offset: u32,
    pub bit_width: u32,
    pub value: u64,
    pub word_index: u32,
    pub mask: u64,
    pub shift: i32,
    pub expr: Option<CompiledPatternExpression>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledConstructor {
    pub mnemonic: String,
    pub display: String,
    pub source: String,
    pub control_flow: ControlFlowClass,
    pub pattern_signature: String,
    pub semantic_template: CompiledSemanticTemplate,
    pub with_stack: Vec<String>,
    pub semantic_ops: Vec<String>,
    pub signature_hash: u64,
    pub context_changes: Vec<CompiledContextOp>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledExecutableConstructor {
    pub constructor_id: u32,
    #[serde(default)]
    pub sla_identity: Option<CompiledSlaConstructorIdentity>,
    #[serde(default)]
    pub sla_decode_status: CompiledSlaDecodeStatus,
    pub mnemonic: String,
    pub source: String,
    pub display: String,
    // `Arc<..>`, matching `constructor_template` above: cloned into every
    // `RuntimeConstructState` produced by `walk()` (the runtime decode hot
    // path), so an owned deep-clone here meant re-copying the whole display
    // piece list per constructor match.
    #[serde(default = "default_arc_display_template")]
    pub display_template: std::sync::Arc<CompiledDisplayTemplate>,
    pub signature_hash: u64,
    pub minimum_length: u32,
    pub context_changes: Vec<CompiledContextOp>,
    /// Deferred global context commits (Ghidra `globalset` / `ContextCommit`).
    #[serde(default)]
    pub context_commits: Vec<CompiledContextCommit>,
    pub matcher: CompiledPatternMatcher,
    pub opsize_variants: Vec<u8>,
    pub operand_specs: Vec<CompiledOperandSpec>,
    // Same reasoning as `display_template` above.
    #[serde(default)]
    pub display_operands: std::sync::Arc<Vec<CompiledDisplayOperand>>,
    pub construct_tpl_kind: CompiledConstructTplKind,
    // `Arc<..>` rather than an owned value: `RuntimeConstructState` (the
    // owned result of walking a constructor -- see `construct.rs`) clones
    // this out of the long-lived, immutable compiled spec on *every*
    // constructor match during decode (the runtime hot path), so an owned
    // deep-clone here meant re-copying this whole handles/decode_steps tree
    // per match. An Arc clone is a refcount bump.
    pub constructor_template: std::sync::Arc<CompiledConstructorTemplate>,
    /// Named p-code sections from Ghidra's `namedtempl`.
    /// Index corresponds to the section number (ATTR_SECTION value).
    #[serde(default)]
    pub named_templates: Vec<Option<CompiledConstructTpl>>,
    pub runtime_ready: bool,
    pub unsupported_template_kind: Option<String>,
    /// Whether this constructor's operands consume sequential instruction
    /// bytes (`token::constructor_consumes_sequential_operand_bytes`).
    #[serde(skip)]
    #[rkyv(with = rkyv::with::Skip)]
    pub consumes_sequential_operand_bytes: DerivedOnce<bool>,
    /// Which operand handles `constructor_template` references
    /// (`runtime_index::constructor_template_handle_reference_bitmap`), or
    /// `None` if computing that failed.
    #[serde(skip)]
    #[rkyv(with = rkyv::with::Skip)]
    pub handle_references: DerivedOnce<Option<std::sync::Arc<[bool]>>>,
    /// The operand spec of the handle this constructor exports when walked.
    #[serde(skip)]
    #[rkyv(with = rkyv::with::Skip)]
    pub export_handle_spec: DerivedOnce<std::sync::Arc<CompiledOperandSpec>>,
    /// Cached check for `DescendSubtable { replace_current: true, .. }` in `decode_steps`.
    #[serde(skip)]
    #[rkyv(with = rkyv::with::Skip)]
    pub replace_current_wrapper: DerivedOnce<bool>,
    /// Cached sum of operand handle `minimum_length` values for root `InstNext` estimation.
    #[serde(skip)]
    #[rkyv(with = rkyv::with::Skip)]
    pub unbound_min_length: DerivedOnce<usize>,
}

impl CompiledExecutableConstructor {
    #[inline]
    pub fn is_replace_current_wrapper(&self) -> bool {
        *self.replace_current_wrapper.get_or_init(|| {
            self.constructor_template.decode_steps.iter().any(|step| {
                matches!(
                    step,
                    CompiledOperandDecodeStep::DescendSubtable {
                        replace_current: true,
                        ..
                    }
                )
            })
        })
    }

    #[inline]
    pub fn cached_unbound_min_length(&self) -> usize {
        *self.unbound_min_length.get_or_init(|| {
            self.constructor_template
                .handles
                .iter()
                .map(|handle| handle.minimum_length as usize)
                .sum()
        })
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledSlaConstructorIdentity {
    #[serde(default)]
    pub subtable_id: u32,
    pub subtable_name: String,
    pub constructor_id: u32,
    pub constructor_slot: usize,
    #[serde(default)]
    pub source_file: String,
    #[serde(default)]
    pub source_line: u64,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum CompiledSlaDecodeStatus {
    Decoded,
    Unsupported,
}

impl Default for CompiledSlaDecodeStatus {
    fn default() -> Self {
        Self::Decoded
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledDisplayOperand {
    pub operand_index: usize,
    pub kind: CompiledDisplayOperandKind,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub enum CompiledDisplayOperandKind {
    Generic,
    Subtable,
    ValueHex,
    NameTable(Vec<String>),
    ValueMap(Vec<i64>),
    VarnodeList(Vec<String>),
}

fn default_arc_display_template() -> std::sync::Arc<CompiledDisplayTemplate> {
    std::sync::Arc::new(CompiledDisplayTemplate::empty())
}

impl CompiledDisplayTemplate {
    pub fn empty() -> Self {
        Self {
            constructor_hash: 0,
            pieces: Vec::new(),
            first_whitespace: None,
            flowthru_operand_index: None,
            display: String::new(),
        }
    }

    pub fn from_literal_display(display: String) -> Self {
        Self {
            display,
            ..Self::empty()
        }
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledDecisionTree {
    pub root_node_index: usize,
    pub root_buckets: Vec<CompiledDecisionBucket>,
    pub nodes: Vec<CompiledDecisionNode>,
    pub decision_node_count: usize,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledDecisionBucket {
    pub key: String,
    pub node_index: usize,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledDecisionNode {
    pub probe: CompiledDecisionProbe,
    pub branches: Vec<CompiledDecisionEdge>,
    pub leaf_constructor_indexes: Vec<usize>,
    pub leaf_entries: Vec<CompiledDecisionLeafEntry>,
    /// The constructor indexes a selection at this terminal records in its
    /// match trace, shared by every selection made here.
    #[serde(skip)]
    #[rkyv(with = rkyv::with::Skip)]
    pub shared_leaf_constructor_indexes: DerivedOnce<std::sync::Arc<[usize]>>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledDecisionEdge {
    pub value: u8,
    pub next_node_index: usize,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledDecisionLeafEntry {
    #[serde(default)]
    pub subtable_id: u32,
    #[serde(default)]
    pub constructor_id: u32,
    pub constructor_index: usize,
    // `Arc<..>`: cloned into `RuntimeMatchTrace.matched_leaf_pattern` on
    // every successful decision-tree terminal match (the runtime decode hot
    // path), and `CompiledDisjointPattern::Or` can nest arbitrarily deep.
    pub pattern: std::sync::Arc<CompiledDisjointPattern>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
#[rkyv(
    serialize_bounds(__S: rkyv::ser::Writer + rkyv::ser::Allocator),
    deserialize_bounds(__D::Error: rkyv::rancor::Source),
    bytecheck(bounds(__C: rkyv::validation::ArchiveContext)),
)]
pub enum CompiledDisjointPattern {
    Instruction(CompiledPatternBlock),
    Context(CompiledPatternBlock),
    Combine {
        context: CompiledPatternBlock,
        instruction: CompiledPatternBlock,
    },
    Or(#[rkyv(omit_bounds)] Vec<CompiledDisjointPattern>),
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledPatternBlock {
    pub offset: i32,
    pub nonzero_size: i32,
    pub mask_words: Vec<u32>,
    pub value_words: Vec<u32>,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum CompiledDecisionProbe {
    Terminal,
    InstructionBitSlice { offset: u8, mask: u8, shift: u8 },
    ContextBitSlice { offset: u8, mask: u8, shift: u8 },
    SlaInstructionBits { start_bit: u32, bit_size: u32 },
    SlaContextBits { start_bit: u32, bit_size: u32 },
    TerminalPatternCheck,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum PatternConstraint {
    Instruction { offset: u32, mask: u64, value: u64 },
    Context { offset: u32, mask: u64, value: u64 },
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub enum CompiledPatternMatcher {
    ExactBytes(Vec<u8>),
    RowCc { prefix: Vec<u8>, row: u8 },
    RowPage { row: u8, page: u8 },
    BitConstraints(Vec<PatternConstraint>),
}

impl CompiledPatternMatcher {
    pub fn key(&self) -> String {
        match self {
            Self::ExactBytes(bytes) => bytes
                .first()
                .map(|byte| format!("byte_{byte:02x}"))
                .unwrap_or_else(|| "empty".to_string()),
            Self::RowCc { prefix, row } => {
                if prefix.is_empty() {
                    format!("row_{row}")
                } else {
                    format!("row_{row}_after_{:02x}", prefix[prefix.len() - 1])
                }
            }
            Self::RowPage { row, page } => format!("row_{row}_page_{page}"),
            Self::BitConstraints(constraints) => {
                let mut hash = 0u64;
                for constraint in constraints {
                    match constraint {
                        PatternConstraint::Instruction {
                            offset,
                            mask,
                            value,
                        } => {
                            hash ^= (*offset as u64) ^ *mask ^ *value;
                        }
                        PatternConstraint::Context {
                            offset,
                            mask,
                            value,
                        } => {
                            hash ^= (*offset as u64) ^ *mask ^ *value ^ 0x12345678;
                        }
                    }
                }
                format!("bits_{hash:016x}")
            }
        }
    }
}

fn default_offsetbase() -> i32 {
    -1
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub enum CompiledOperandSpec {
    SlaTokenField {
        big_endian: bool,
        sign_bit: bool,
        bit_start: u32,
        bit_end: u32,
        byte_start: u32,
        byte_end: u32,
        shift: i32,
        /// Byte offset of this token field's token from the start of the parent constructor.
        /// Mirrors OperandSymbol.reloffset in Ghidra (ATTRIB_OFF). Used in non-shared-cursor
        /// architectures so that `ctx.cursor + reloffset + byte_start` gives the correct
        /// absolute instruction-stream byte position (matches Ghidra's `point.getOffset() + bytestart`).
        #[serde(default)]
        reloffset: i32,
        /// Base operand index for the offset, or -1 if relative to constructor start.
        /// Derived from `ATTRIB_BASE` in Ghidra's SLA (OperandSymbol.offsetbase).
        #[serde(default = "default_offsetbase")]
        offsetbase: i32,
    },
    SlaVarnodeList {
        big_endian: bool,
        sign_bit: bool,
        bit_start: u32,
        bit_end: u32,
        byte_start: u32,
        byte_end: u32,
        shift: i32,
        /// Indexed by the attach table's selector. `None` is a `_` hole, which
        /// has no register: selecting it makes the instruction invalid.
        entries: Vec<Option<CompiledResolvedVarnode>>,
        /// See `SlaTokenField::reloffset`.
        #[serde(default)]
        reloffset: i32,
        /// See `SlaTokenField::offsetbase`.
        #[serde(default = "default_offsetbase")]
        offsetbase: i32,
    },
    SlaVarnodeListExpression {
        expr: CompiledPatternExpression,
        /// See `SlaVarnodeList::entries`.
        entries: Vec<Option<CompiledResolvedVarnode>>,
        /// See `SlaTokenField::reloffset`.
        #[serde(default)]
        reloffset: i32,
        /// See `SlaTokenField::offsetbase`.
        #[serde(default = "default_offsetbase")]
        offsetbase: i32,
    },
    SlaValueMap {
        big_endian: bool,
        sign_bit: bool,
        bit_start: u32,
        bit_end: u32,
        byte_start: u32,
        byte_end: u32,
        shift: i32,
        values: Vec<i64>,
        /// See `SlaTokenField::reloffset`.
        #[serde(default)]
        reloffset: i32,
        /// See `SlaTokenField::offsetbase`.
        #[serde(default = "default_offsetbase")]
        offsetbase: i32,
    },
    SlaValueMapExpression {
        expr: CompiledPatternExpression,
        values: Vec<i64>,
        /// See `SlaTokenField::reloffset`.
        #[serde(default)]
        reloffset: i32,
        /// See `SlaTokenField::offsetbase`.
        #[serde(default = "default_offsetbase")]
        offsetbase: i32,
    },
    SlaFixedVarnode {
        varnode: CompiledResolvedVarnode,
    },
    ContextFieldExtraction {
        bit_offset: u32,
        bit_width: u32,
        sign_extend: bool,
    },
    SubtableEvaluation {
        table_name: String,
        /// Byte offset of this operand's token from the start of the parent constructor.
        /// Derived from `ATTRIB_OFF` in Ghidra's SLA (OperandSymbol.reloffset).
        /// Used to position the sub-walker's cursor for non-shared-token-cursor architectures.
        #[serde(default)]
        reloffset: i32,
        /// Base operand index for the offset, or -1 if relative to constructor start.
        /// Derived from `ATTRIB_BASE` in Ghidra's SLA (OperandSymbol.offsetbase).
        #[serde(default = "default_offsetbase")]
        offsetbase: i32,
    },
    SlaPatternExpression {
        expr: CompiledPatternExpression,
        /// See `SlaTokenField::reloffset`. Used for non-shared-cursor architectures when
        /// the expression is a direct TokenField (e.g. `imm32` as a sequential operand).
        #[serde(default)]
        reloffset: i32,
        /// See `SlaTokenField::offsetbase`.
        #[serde(default = "default_offsetbase")]
        offsetbase: i32,
    },
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledResolvedVarnode {
    // `Arc<str>` rather than `String`: this struct is cloned on every
    // decoded operand that names a fixed register (the runtime decode
    // hot path -- see `walker.rs`'s `decode_operand`), so a `String` here
    // meant a fresh heap allocation + memcpy per clone. An `Arc<str>`
    // clone is just a refcount bump.
    pub name: std::sync::Arc<str>,
    pub space: CompiledSpaceRef,
    pub offset: u64,
    pub size: u32,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledConstructorTemplate {
    pub handles: Vec<CompiledHandleTemplate>,
    pub decode_steps: Vec<CompiledOperandDecodeStep>,
    pub num_labels: u32,
    #[serde(default)]
    pub result: Option<CompiledHandleTpl>,
    pub ops: Vec<CompiledOpTpl>,
    pub template_source: CompiledTemplateSource,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledHandleTemplate {
    pub operand_index: usize,
    // `Arc<..>` rather than an owned value: cloned on every decoded operand
    // (see `decode_operand`'s `RuntimeHandle` construction in walker.rs,
    // whose `spec` field matches this) -- some variants (e.g.
    // `SlaPatternExpression`) embed an arbitrarily deep expression tree, so
    // an owned deep-clone here meant re-copying that tree per operand.
    pub spec: std::sync::Arc<CompiledOperandSpec>,
    /// Ghidra OperandSymbol.minimumlength, in bytes. Used when building
    /// ConstructState-compatible operand lengths before parent length calculation.
    #[serde(default)]
    pub minimum_length: u32,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub enum CompiledOperandDecodeStep {
    DecodeOperand {
        operand_index: usize,
    },
    DescendSubtable {
        table_name: String,
        replace_current: bool,
    },
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
#[rkyv(
    serialize_bounds(__S: rkyv::ser::Writer),
    deserialize_bounds(__D::Error: rkyv::rancor::Source),
    bytecheck(bounds(__C: rkyv::validation::ArchiveContext)),
)]
pub enum CompiledPatternExpression {
    Constant(i64),
    InstStart,
    InstNext,
    InstNext2,
    TokenField {
        big_endian: bool,
        sign_bit: bool,
        bit_start: u32,
        bit_end: u32,
        byte_start: u32,
        byte_end: u32,
        shift: i32,
    },
    ContextField {
        sign_bit: bool,
        bit_start: u32,
        bit_end: u32,
        byte_start: u32,
        byte_end: u32,
        shift: i32,
    },
    OperandValue {
        index: usize,
    },
    Add(
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
    ),
    Sub(
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
    ),
    Mul(
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
    ),
    Div(
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
    ),
    LeftShift(
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
    ),
    RightShift(
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
    ),
    And(
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
    ),
    Or(
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
    ),
    Xor(
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
        #[rkyv(omit_bounds)] Box<CompiledPatternExpression>,
    ),
    Negate(#[rkyv(omit_bounds)] Box<CompiledPatternExpression>),
    Not(#[rkyv(omit_bounds)] Box<CompiledPatternExpression>),
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledConstructTpl {
    pub constructor_hash: u64,
    pub num_labels: u32,
    #[serde(default)]
    pub result: Option<CompiledHandleTpl>,
    pub ops: Vec<CompiledOpTpl>,
}

impl CompiledConstructTpl {
    pub fn ghidra_template_shape_error(&self) -> Option<&'static str> {
        if let Some(result) = &self.result {
            if let Some(reason) = result.ghidra_template_shape_error() {
                return Some(reason);
            }
        }
        self.ops
            .iter()
            .find_map(CompiledOpTpl::ghidra_template_shape_error)
    }

    pub fn uses_only_ghidra_template_shapes(&self) -> bool {
        self.ghidra_template_shape_error().is_none()
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum CompiledTemplateSource {
    SpecDerived,
    /// The spec declares the constructor `unimpl`: there is no ConstructTpl to
    /// emit. The constructor still decodes and displays, but lifting it is an
    /// error, never an instruction without effects.
    Unimplemented,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledOpTpl {
    /// Flat pcode opcode integer from SLA `ATTRIB_CODE` (Ghidra `PcodeOp` encoding).
    #[serde(default)]
    pub sla_raw_pcode_opcode: u32,
    pub opcode: CompiledOpTplOpcode,
    pub output: Option<CompiledVarnodeTpl>,
    pub inputs: Vec<CompiledVarnodeTpl>,
    pub label: Option<CompiledLabelRef>,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum CompiledOpTplOpcode {
    Copy,
    Load,
    Store,
    IntAdd,
    IntSub,
    IntCarry,
    IntSCarry,
    IntSBorrow,
    Int2Comp,
    IntNegate,
    IntAnd,
    IntOr,
    IntXor,
    IntMult,
    IntDiv,
    IntSDiv,
    IntRem,
    IntSRem,
    IntLeft,
    IntRight,
    IntSRight,
    IntEqual,
    IntNotEqual,
    IntLess,
    IntLessEqual,
    IntSLess,
    IntSLessEqual,
    BoolNegate,
    BoolXor,
    BoolAnd,
    BoolOr,
    PopCount,
    LzCount,
    Cast,
    FloatEqual,
    FloatNotEqual,
    FloatLess,
    FloatLessEqual,
    FloatNan,
    FloatAdd,
    FloatDiv,
    FloatMult,
    FloatSub,
    FloatNeg,
    FloatAbs,
    FloatSqrt,
    FloatInt2Float,
    FloatFloat2Float,
    FloatTrunc,
    FloatCeil,
    FloatFloor,
    FloatRound,
    IntZExt,
    IntSExt,
    Subpiece,
    Piece,
    SegmentOp,
    CPoolRef,
    New,
    Insert,
    Extract,
    Branch,
    BranchInd,
    CBranch,
    Call,
    CallInd,
    Return,
    CallOther,
    Build,
    /// Ghidra `PcodeEmit.appendCrossBuild`: `PTRSUB` placeholder in ConstructTpl.
    CrossBuild,
    /// Ghidra `PcodeEmit.delaySlot`: `INDIRECT` placeholder in ConstructTpl.
    DelaySlotIndirect,
    Label,
    Unsupported,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub enum CompiledVarnodeTpl {
    Varnode {
        space: CompiledSpaceTpl,
        offset: Box<CompiledConstTpl>,
        size: Box<CompiledConstTpl>,
    },
    HandleTpl(Box<CompiledHandleTpl>),
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledHandleTpl {
    pub space: Option<CompiledSpaceTpl>,
    pub size: Option<CompiledConstTpl>,
    pub ptr_space: Option<CompiledSpaceTpl>,
    pub ptr_offset: Option<CompiledConstTpl>,
    pub ptr_size: Option<CompiledConstTpl>,
    pub temp_space: Option<CompiledSpaceTpl>,
    pub temp_offset: Option<CompiledConstTpl>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub enum CompiledSpaceTpl {
    SpaceRef(CompiledSpaceRef),
    Const(Box<CompiledConstTpl>),
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub enum CompiledConstTpl {
    Real {
        value: u64,
    },
    Handle {
        handle_index: i64,
        selector: CompiledHandleSelector,
        plus: Option<u64>,
    },
    Integer {
        value: i64,
        size: u32,
    },
    Relative {
        value: u64,
    },
    InstStart,
    InstNext,
    InstNext2,
    CurSpace,
    CurSpaceSize,
    SpaceId(CompiledSpaceRef),
    FlowRef,
    FlowRefSize,
    FlowDest,
    FlowDestSize,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledSpaceRef {
    pub name: std::sync::Arc<str>,
    pub index: u64,
    /// Addressable unit size in bytes (ATTRIB_WORDSIZE in Ghidra).
    /// 1 for byte-addressed spaces (RAM, register). Defaults to 1.
    #[serde(default = "default_word_size")]
    pub word_size: u32,
    /// Pointer/address size in bytes (ATTRIB_SIZE in Ghidra).
    /// 4 for 32-bit address spaces, 8 for 64-bit. Defaults to 0 (unknown).
    #[serde(default)]
    pub addr_size: u32,
}

fn default_word_size() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_frontend_with_spaces(spaces: BTreeMap<u64, CompiledSpaceRef>) -> CompiledFrontend {
        CompiledFrontend {
            arch: "test".to_string(),
            default_context: Default::default(),
            default_context_known_mask: Default::default(),
            entry_spec: "test.slaspec".to_string(),
            entry_id: "test".to_string(),
            include_manifest: Vec::new(),
            defines: Vec::new(),
            definitions: Vec::new(),
            macros: Vec::new(),
            constructors: Vec::new(),
            subtables: BTreeMap::new(),
            language_layout: CompiledLanguageLayout {
                address_spaces: Vec::new(),
                registers: Vec::new(),
                token_fields: Vec::new(),
                context_fields: Vec::new(),
                subtables: Vec::new(),
                display_templates: Vec::new(),
            },
            construct_templates: Vec::new(),
            pcode_ops: Vec::new(),
            pattern_nodes: Vec::new(),
            sla_spaces: spaces,
            sla_default_space_index: None,
            sla_unique_space_index: 0,
            sla_register_space_index: 0,
            sla_uniqbase: 0,
            sla_uniqmask: default_sla_uniqmask(),
            sla_alignment: default_sla_alignment(),
            sla_context_flow_mask: Vec::new(),
            sla_register_names: Vec::new(),
            userops: std::sync::Arc::new(BTreeMap::new()),
            fast_spaces: Default::default(),
            root_bindings: Default::default(),
        }
    }

    #[test]
    fn default_sla_uniqmask_matches_ghidra_absent_attribute() {
        let frontend = minimal_frontend_with_spaces(BTreeMap::new());

        assert_eq!(default_sla_uniqmask(), 0);
        assert_eq!(frontend.sla_uniqmask, 0);
    }

    #[test]
    fn sla_ram_address_size_fails_closed_when_space_metadata_is_missing() {
        let frontend = minimal_frontend_with_spaces(BTreeMap::new());

        let error = frontend
            .sla_ram_address_size()
            .expect_err("missing SLA RAM metadata must fail closed");

        assert!(
            error
                .to_string()
                .contains("SLA RAM/default address space size is missing"),
            "{error:#}"
        );
    }

    #[test]
    fn sla_ram_address_size_rejects_zero_sized_default_space() {
        let mut spaces = BTreeMap::new();
        spaces.insert(
            1,
            CompiledSpaceRef {
                name: "ram".into(),
                index: 1,
                word_size: 1,
                addr_size: 0,
            },
        );
        let frontend = minimal_frontend_with_spaces(spaces);

        assert!(frontend.sla_ram_address_size().is_err());
    }

    #[test]
    fn sla_ram_address_size_uses_decoded_sla_space_size() {
        let mut spaces = BTreeMap::new();
        spaces.insert(
            1,
            CompiledSpaceRef {
                name: "ram".into(),
                index: 1,
                word_size: 1,
                addr_size: 4,
            },
        );
        let frontend = minimal_frontend_with_spaces(spaces);

        assert_eq!(frontend.sla_ram_address_size().expect("ram size"), 4);
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledLabelRef {
    pub name: String,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum CompiledHandleSelector {
    Space,
    Offset,
    Size,
    OffsetPlus,
}

impl CompiledOpTpl {
    pub fn uses_only_ghidra_template_shapes(&self) -> bool {
        self.ghidra_template_shape_error().is_none()
    }

    pub fn ghidra_template_shape_error(&self) -> Option<&'static str> {
        if let Some(output) = &self.output {
            if let Some(reason) = output.ghidra_template_shape_error() {
                return Some(reason);
            }
        }
        self.inputs
            .iter()
            .find_map(CompiledVarnodeTpl::ghidra_template_shape_error)
    }
}

impl CompiledVarnodeTpl {
    pub fn is_ghidra_template_shape(&self) -> bool {
        self.ghidra_template_shape_error().is_none()
    }

    pub fn ghidra_template_shape_error(&self) -> Option<&'static str> {
        match self {
            Self::Varnode { .. } => None,
            Self::HandleTpl(handle) => handle.ghidra_template_shape_error(),
        }
    }
}

impl CompiledConstructorTemplate {
    pub fn ghidra_template_shape_error(&self) -> Option<&'static str> {
        if let Some(result) = &self.result {
            if let Some(reason) = result.ghidra_template_shape_error() {
                return Some(reason);
            }
        }
        self.ops
            .iter()
            .find_map(CompiledOpTpl::ghidra_template_shape_error)
    }

    pub fn uses_only_ghidra_template_shapes(&self) -> bool {
        self.ghidra_template_shape_error().is_none()
    }
}

impl CompiledHandleTpl {
    pub fn ghidra_template_shape_error(&self) -> Option<&'static str> {
        None
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum CompiledArithmeticOpcode {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Mul,
    Shl,
    Shr,
    Sar,
    Inc,
    Dec,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum CompiledConstructTplKind {
    Generic,
}

impl CompiledConstructTplKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
        }
    }
}

impl CompiledDecisionProbe {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Terminal => "terminal",
            Self::InstructionBitSlice { .. } => "instruction_bit_slice",
            Self::ContextBitSlice { .. } => "context_bit_slice",
            Self::SlaInstructionBits { .. } => "sla_instruction_bits",
            Self::SlaContextBits { .. } => "sla_context_bits",
            Self::TerminalPatternCheck => "terminal_pattern_check",
        }
    }
}

impl CompiledTemplateSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SpecDerived => "spec_derived",
            Self::Unimplemented => "unimplemented",
        }
    }

    /// Whether the constructor came from the `.sla` tables, with or without a
    /// p-code body. Operand decoding is the same for both.
    pub fn is_spec_derived(self) -> bool {
        matches!(self, Self::SpecDerived | Self::Unimplemented)
    }
}

impl CompiledOpTplOpcode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Copy => "COPY",
            Self::Load => "LOAD",
            Self::Store => "STORE",
            Self::IntAdd => "INT_ADD",
            Self::IntSub => "INT_SUB",
            Self::IntCarry => "INT_CARRY",
            Self::IntSCarry => "INT_SCARRY",
            Self::IntSBorrow => "INT_SBORROW",
            Self::Int2Comp => "INT_2COMP",
            Self::IntNegate => "INT_NEGATE",
            Self::IntAnd => "INT_AND",
            Self::IntOr => "INT_OR",
            Self::IntXor => "INT_XOR",
            Self::IntMult => "INT_MULT",
            Self::IntDiv => "INT_DIV",
            Self::IntSDiv => "INT_SDIV",
            Self::IntRem => "INT_REM",
            Self::IntSRem => "INT_SREM",
            Self::IntLeft => "INT_LEFT",
            Self::IntRight => "INT_RIGHT",
            Self::IntSRight => "INT_SRIGHT",
            Self::IntEqual => "INT_EQUAL",
            Self::IntNotEqual => "INT_NOTEQUAL",
            Self::IntLess => "INT_LESS",
            Self::IntLessEqual => "INT_LESSEQUAL",
            Self::IntSLess => "INT_SLESS",
            Self::IntSLessEqual => "INT_SLESSEQUAL",
            Self::BoolNegate => "BOOL_NEGATE",
            Self::BoolXor => "BOOL_XOR",
            Self::BoolAnd => "BOOL_AND",
            Self::BoolOr => "BOOL_OR",
            Self::PopCount => "POPCOUNT",
            Self::LzCount => "LZCOUNT",
            Self::Cast => "CAST",
            Self::FloatEqual => "FLOAT_EQUAL",
            Self::FloatNotEqual => "FLOAT_NOTEQUAL",
            Self::FloatLess => "FLOAT_LESS",
            Self::FloatLessEqual => "FLOAT_LESSEQUAL",
            Self::FloatNan => "FLOAT_NAN",
            Self::FloatAdd => "FLOAT_ADD",
            Self::FloatDiv => "FLOAT_DIV",
            Self::FloatMult => "FLOAT_MULT",
            Self::FloatSub => "FLOAT_SUB",
            Self::FloatNeg => "FLOAT_NEG",
            Self::FloatAbs => "FLOAT_ABS",
            Self::FloatSqrt => "FLOAT_SQRT",
            Self::FloatInt2Float => "FLOAT_INT2FLOAT",
            Self::FloatFloat2Float => "FLOAT_FLOAT2FLOAT",
            Self::FloatTrunc => "FLOAT_TRUNC",
            Self::FloatCeil => "FLOAT_CEIL",
            Self::FloatFloor => "FLOAT_FLOOR",
            Self::FloatRound => "FLOAT_ROUND",
            Self::IntZExt => "INT_ZEXT",
            Self::IntSExt => "INT_SEXT",
            Self::Subpiece => "SUBPIECE",
            Self::Piece => "PIECE",
            Self::SegmentOp => "SEGMENTOP",
            Self::CPoolRef => "CPOOLREF",
            Self::New => "NEW",
            Self::Insert => "INSERT",
            Self::Extract => "EXTRACT",
            Self::Branch => "BRANCH",
            Self::BranchInd => "BRANCHIND",
            Self::CBranch => "CBRANCH",
            Self::Call => "CALL",
            Self::CallInd => "CALLIND",
            Self::Return => "RETURN",
            Self::CallOther => "CALLOTHER",
            Self::Build => "BUILD",
            Self::CrossBuild => "CROSSBUILD",
            Self::DelaySlotIndirect => "DELAYSLOT_INDIRECT",
            Self::Label => "LABEL",
            Self::Unsupported => "UNSUPPORTED",
        }
    }
}

impl CompiledArithmeticOpcode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Sub => "sub",
            Self::And => "and",
            Self::Or => "or",
            Self::Xor => "xor",
            Self::Mul => "mul",
            Self::Shl => "shl",
            Self::Shr => "shr",
            Self::Sar => "sar",
            Self::Inc => "inc",
            Self::Dec => "dec",
        }
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledSemanticTemplate {
    pub status: String,
    pub action_hash: u64,
    pub op_count: usize,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledPcodeOp {
    pub name: String,
    pub defined_in: String,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Archive, RkyvSerialize, RkyvDeserialize,
)]
pub struct CompiledPatternNode {
    pub node_id: String,
    pub source: String,
    pub mnemonic: String,
    pub with_depth: usize,
    pub control_flow: ControlFlowClass,
}

#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    Archive,
    RkyvSerialize,
    RkyvDeserialize,
)]
pub enum ControlFlowClass {
    None,
    Branch,
    ConditionalBranch,
    Call,
    Return,
    Mixed,
}

impl ControlFlowClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Branch => "branch",
            Self::ConditionalBranch => "conditional_branch",
            Self::Call => "call",
            Self::Return => "return",
            Self::Mixed => "mixed",
        }
    }
}

#[cfg(test)]
mod constructor_ownership_tests {
    use super::*;

    // Pre-sharing cache representation: serde encodes values, not Arc identity.
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct LegacySubtable {
        name: String,
        sla_subtable_id: u32,
        constructors_by_sla_id: BTreeMap<u32, usize>,
        constructors: Vec<CompiledExecutableConstructor>,
        decision_tree: CompiledDecisionTree,
    }

    #[test]
    fn constructor_ownership_preserves_legacy_json_and_bincode_both_directions() {
        let compiled = crate::compiler::compile_x86_64_frontend().unwrap();
        for table in compiled.subtables.values() {
            let legacy = LegacySubtable {
                name: table.name.clone(),
                sla_subtable_id: table.sla_subtable_id,
                constructors_by_sla_id: table.constructors_by_sla_id.clone(),
                constructors: table
                    .constructors
                    .expect_built()
                    .iter()
                    .map(|value| (**value).clone())
                    .collect(),
                decision_tree: table.decision_tree.clone(),
            };
            let old_json = serde_json::to_vec(&legacy).unwrap();
            let new_json = serde_json::to_vec(table).unwrap();
            assert_eq!(old_json, new_json);
            assert_eq!(
                serde_json::from_slice::<CompiledSubtableDefinition>(&old_json).unwrap(),
                *table
            );
            assert_eq!(
                serde_json::from_slice::<LegacySubtable>(&new_json).unwrap(),
                legacy
            );
            let old_binary = bincode::serialize(&legacy).unwrap();
            let new_binary = bincode::serialize(table).unwrap();
            assert_eq!(old_binary, new_binary);
            assert_eq!(
                bincode::deserialize::<CompiledSubtableDefinition>(&old_binary).unwrap(),
                *table
            );
            assert_eq!(
                bincode::deserialize::<LegacySubtable>(&new_binary).unwrap(),
                legacy
            );
        }
    }

    #[test]
    fn constructor_table_push_keeps_shared_metadata() {
        let compiled = crate::compiler::compile_x86_64_frontend().unwrap();
        let mut table = compiled.subtables["instruction"].clone();
        // Shared references may occur naturally after cloning a compiled table.
        let first = table.constructors.get(0).unwrap().unwrap().clone();
        table.constructors.push(first);
        let decoded = bincode::deserialize::<CompiledSubtableDefinition>(
            &bincode::serialize(&table).unwrap(),
        )
        .unwrap();
        assert_eq!(decoded, table);
        assert!(std::sync::Arc::ptr_eq(
            table.constructors.get(0).unwrap().unwrap(),
            table
                .constructors
                .get(table.constructors.len() - 1)
                .unwrap()
                .unwrap()
        ));
    }
}
