//! Typed report contract for `fission_cli leads` (schema `fission.leads.v1`).
//!
//! Addresses are serialized as `0x…` strings so 64-bit values survive JSON
//! consumers that read numbers as doubles. Every list is in a deterministic
//! order; nothing here depends on hash iteration order.

use serde::{Serialize, Serializer};

use crate::analysis::xref_coverage::XrefAnalysisReport;

pub const LEADS_SCHEMA: &str = "fission.leads.v1";

pub(crate) fn hex_u64<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format!("0x{value:x}"))
}

pub(crate) fn hex_opt_u64<S: Serializer>(
    value: &Option<u64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => hex_u64(value, serializer),
        None => serializer.serialize_none(),
    }
}

fn hex_vec<S: Serializer>(values: &[u64], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(values.iter().map(|value| format!("0x{value:x}")))
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Why a value could not be given a concrete origin. Each is an explicit
/// "unknown", never a guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownReason {
    /// A register that is not an argument slot was read before any write.
    EntryLiveIn,
    /// A caller-saved register read after a call that does not return in it.
    ClobberedByCall,
    /// The defining p-code op is outside the modelled subset.
    UnsupportedOp,
    /// The reaching definition wrote only part of the value (a narrower
    /// register or an overlapping, differently sized stack store).
    PartialWrite,
    /// A frame slot below the incoming-argument area read before any store.
    UninitializedStackSlot,
    /// A load whose address is outside every mapped section.
    UnmappedLoad,
    /// The value is updated around a loop.
    LoopCarried,
    /// More alternatives reached the use than the lattice keeps.
    TooManyAlternatives,
    /// The per-query work budget ran out.
    BudgetExhausted,
    /// The value is defined further back than the walk follows (a chain
    /// of definitions or blocks deeper than its depth bound).
    DepthLimit,
    /// The stack pointer after a call needs `extrapop`, which the prototype
    /// leaves unknown.
    StackPointerAfterCallUnknown,
    /// A stack argument slot whose stack pointer could not be tracked.
    StackSlotUnresolved,
    /// The function could not be lifted completely.
    LiftIncomplete,
    /// The call lies inside its function's known extent, but the lift from
    /// the entry did not reach it (e.g. behind an unresolved jump table).
    CallNotLifted,
    /// The call lies past the end of the nearest preceding function (or that
    /// function's extent is unknown) and its lift does not reach the call:
    /// the code belongs to a function discovery did not find.
    OutsideDiscoveredFunction,
    /// The prototype names no stack-argument base, so slot N is unplaceable.
    NoStackArgumentModel,
    /// A `printf`-style format was not a string literal, so its variadic
    /// slots are not known.
    FormatNotLiteral,
}

/// Where an argument value came from, as seen at the call instruction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OriginKind {
    /// Constant pointer to a NUL-terminated printable string in a mapped,
    /// non-writable, non-executable section.
    StringLiteral {
        #[serde(serialize_with = "hex_u64")]
        address: u64,
        text: String,
    },
    Constant {
        #[serde(serialize_with = "hex_u64")]
        value: u64,
    },
    /// Constant pointer into mapped data that is not a string literal.
    DataAddress {
        #[serde(serialize_with = "hex_u64")]
        address: u64,
        section: String,
    },
    /// Constant pointer into an executable section.
    CodeAddress {
        #[serde(serialize_with = "hex_u64")]
        address: u64,
    },
    /// Address of this function's frame: entry stack pointer + `offset`.
    FrameAddress {
        offset: i64,
    },
    /// The function's own integer argument slot `index`, as it was at entry.
    Parameter {
        index: usize,
    },
    /// The return register written by the call at `call_site`.
    CallReturn {
        #[serde(serialize_with = "hex_u64")]
        call_site: u64,
        #[serde(serialize_with = "hex_opt_u64")]
        callee: Option<u64>,
        callee_name: Option<String>,
    },
    /// Loaded from writable mapped memory at a constant address.
    Global {
        #[serde(serialize_with = "hex_u64")]
        address: u64,
    },
    /// Loaded through a pointer whose own origin is `base`.
    Memory {
        base: Box<ArgumentOrigin>,
    },
    Unknown {
        reason: UnknownReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ArgumentOrigin {
    #[serde(flatten)]
    pub kind: OriginKind,
    /// Constant displacement added to a `parameter` / `call_return` value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
    /// The value passed through non-constant arithmetic (`base + i`).
    #[serde(skip_serializing_if = "is_false")]
    pub adjusted: bool,
}

/// How a source taints data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceTaint {
    /// The return value carries the input (`getenv`).
    Return,
    /// The buffer passed in this argument slot receives the input (`recv` slot 1).
    OutSlot(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallKind {
    Call,
    /// A jump to the import from the end of a function (sibling call).
    TailJump,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TruncationReason {
    /// `--max-depth` caller hops were followed.
    Depth,
    /// A function had more callers than `--max-callers`.
    Callers,
    /// The per-site node budget ran out while expanding flows.
    Visited,
    /// The value was already on this flow (a recursion cycle).
    Cycle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FunctionRef {
    #[serde(serialize_with = "hex_u64")]
    pub address: u64,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SiteArgument {
    pub slot: usize,
    /// Register name or `stack+N` (relative to the stack pointer at the call).
    pub storage: String,
    /// The `printf` conversion consuming this slot, for a variadic slot
    /// derived from a literal format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversion: Option<String>,
    /// One entry per distinct definition reaching the call; sorted.
    pub origins: Vec<ArgumentOrigin>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum FlowStep {
    /// Start: argument `slot` of the sink call.
    SinkArgument {
        slot: usize,
        /// The `printf` conversion consuming this slot, for a variadic slot.
        #[serde(skip_serializing_if = "Option::is_none")]
        conversion: Option<String>,
    },
    /// The value is the parameter `index` of `function`.
    Parameter {
        #[serde(serialize_with = "hex_u64")]
        function: u64,
        index: usize,
    },
    /// Followed to a caller: argument `slot` of the call at `call_site`.
    CallerArgument {
        #[serde(serialize_with = "hex_u64")]
        function: u64,
        #[serde(serialize_with = "hex_u64")]
        call_site: u64,
        slot: usize,
    },
    /// A local buffer was also passed, in `slot`, to an earlier call.
    BufferWriter {
        #[serde(serialize_with = "hex_u64")]
        function: u64,
        #[serde(serialize_with = "hex_u64")]
        call_site: u64,
        callee: String,
        slot: usize,
    },
    /// That writer copies or formats its argument `slot` into the buffer.
    CopiedFrom {
        #[serde(serialize_with = "hex_u64")]
        call_site: u64,
        slot: usize,
        /// The `printf` conversion consuming this slot, when formatted.
        #[serde(skip_serializing_if = "Option::is_none")]
        conversion: Option<String>,
    },
    /// The value was loaded through a pointer; following the pointer.
    Dereference,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlowEnd {
    /// Reached an input source.
    Source {
        name: String,
        #[serde(serialize_with = "hex_u64")]
        function: u64,
        #[serde(serialize_with = "hex_u64")]
        call_site: u64,
        taint: SourceTaint,
    },
    StringLiteral {
        #[serde(serialize_with = "hex_u64")]
        address: u64,
        text: String,
    },
    Constant {
        #[serde(serialize_with = "hex_u64")]
        value: u64,
    },
    DataAddress {
        #[serde(serialize_with = "hex_u64")]
        address: u64,
        section: String,
    },
    CodeAddress {
        #[serde(serialize_with = "hex_u64")]
        address: u64,
    },
    /// A frame buffer with no recognized writer before the use.
    LocalBuffer {
        #[serde(serialize_with = "hex_u64")]
        function: u64,
        offset: i64,
    },
    Global {
        #[serde(serialize_with = "hex_u64")]
        address: u64,
    },
    /// The return value of a call that is not a source (not descended in v1).
    ReturnOfFunction {
        #[serde(serialize_with = "hex_u64")]
        call_site: u64,
        #[serde(serialize_with = "hex_opt_u64")]
        callee: Option<u64>,
        name: Option<String>,
    },
    /// The buffer was handed to a call whose effect is not modelled.
    PassedToFunction {
        #[serde(serialize_with = "hex_u64")]
        call_site: u64,
        #[serde(serialize_with = "hex_opt_u64")]
        callee: Option<u64>,
        name: Option<String>,
        slot: usize,
    },
    /// A parameter of a function with no indexed caller.
    EntryParameter {
        #[serde(serialize_with = "hex_u64")]
        function: u64,
        index: usize,
    },
    Unknown {
        reason: UnknownReason,
    },
    Truncated {
        reason: TruncationReason,
    },
}

impl FlowEnd {
    pub fn is_source(&self) -> bool {
        matches!(self, Self::Source { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Flow {
    pub steps: Vec<FlowStep>,
    pub end: FlowEnd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SinkSite {
    pub sink: String,
    #[serde(serialize_with = "hex_u64")]
    pub sink_address: u64,
    #[serde(serialize_with = "hex_u64")]
    pub call_site: u64,
    /// The containing function; `null` when the call is outside every
    /// discovered function (`unanalyzed: outside_discovered_function`).
    pub function: Option<FunctionRef>,
    pub call_kind: CallKind,
    /// Set when the containing function could not be analyzed; arguments
    /// and flows are then empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unanalyzed: Option<UnknownReason>,
    pub arguments: Vec<SiteArgument>,
    /// Source-ending flows first, then the rest; each group sorted.
    pub flows: Vec<Flow>,
    /// Flows found but not emitted because of `--max-flows`.
    pub flows_truncated: usize,
    pub source_reached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogMatch {
    pub name: String,
    /// Sink: argument slots reported. Empty for sources.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub taints: Option<SourceTaint>,
    /// Addresses (import stubs / slots) the name resolved to. Empty means
    /// the name was not found in this binary.
    #[serde(serialize_with = "hex_vec")]
    pub addresses: Vec<u64>,
}

/// A call-graph-only path: `functions[0]` directly calls `source`, each
/// function calls the next, and the last directly calls `sink`. Weaker
/// evidence than a flow: no data relation is claimed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct CallPath {
    pub source: String,
    pub sink: String,
    #[serde(serialize_with = "hex_vec")]
    pub functions: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AbiSummary {
    pub language: String,
    pub compiler_spec: String,
    pub calling_convention: String,
    pub pointer_size: u32,
    pub argument_registers: Vec<String>,
    pub stack_argument_base: Option<i64>,
    pub stack_pointer: Option<String>,
    pub return_register: Option<String>,
    /// Size of the return address on the stack (`extrapop` from the cspec),
    /// or `None` when the convention leaves it unknown or keeps it off the
    /// stack (for example in a link register).
    pub return_address_stack_size: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LeadsBudgets {
    /// Caller hops followed from a parameter.
    pub max_depth: usize,
    /// Flows emitted per sink site.
    pub max_flows: usize,
    /// Callers followed per hop.
    pub max_callers: usize,
    /// Flow-graph nodes expanded per sink site.
    pub max_visited: usize,
    /// Simple call-graph paths emitted in total.
    pub max_call_paths: usize,
}

impl Default for LeadsBudgets {
    fn default() -> Self {
        Self {
            max_depth: 4,
            max_flows: 16,
            max_callers: 16,
            max_visited: 512,
            max_call_paths: 256,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LeadsCoverage {
    /// Discovered non-import functions.
    pub functions: usize,
    /// Functions lifted for this query (only the ones a lead touched).
    pub lifted: usize,
    /// Functions whose lift failed or stopped early.
    pub lift_failed: usize,
    pub sink_sites: usize,
    pub sites_with_source: usize,
    pub sites_unanalyzed: usize,
    /// Sink call instructions with no discovered containing function,
    /// including those reported as `outside_discovered_function`.
    pub sites_without_function: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct LeadsReport {
    pub schema: &'static str,
    /// Always "leads": candidates to inspect, never vulnerability verdicts.
    pub nature: &'static str,
    pub abi: AbiSummary,
    pub budgets: LeadsBudgets,
    pub sinks: Vec<CatalogMatch>,
    pub sources: Vec<CatalogMatch>,
    pub sites: Vec<SinkSite>,
    pub call_paths: Vec<CallPath>,
    /// Paths found beyond `max_call_paths`.
    pub call_paths_truncated: usize,
    /// False when the path search stopped on its node budget, so more
    /// paths may exist than were counted.
    pub call_paths_complete: bool,
    pub coverage: LeadsCoverage,
    pub analysis: XrefAnalysisReport,
}
