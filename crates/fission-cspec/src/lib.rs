//! Ghidra-style `.cspec` (Compiler Specification) parser for Fission.
//!
//! # Ghidra Design
//!
//! Ghidra's `CompilerSpec` reads XML from a `.cspec` file and associates it with a
//! `SleighLanguage`. Register names in `<prototype>` entries (e.g. `<register name="RDI"/>`)
//! are resolved against the language's compiled register table backed by `ELEM_VARNODE_SYM`
//! in the `.sla` file.
//!
//! # Fission Design
//!
//! We follow the same two-step pipeline:
//! 1. Parse `.cspec` XML to extract register **names** in prototype input/output/killedbycall/unaffected.
//! 2. Resolve names to `(offset, size)` via the `SlaRegisterMap` (populated from `ELEM_VARNODE_SYM`).
//!
//! Callers who already have the `CompiledSlaTemplateLibrary` can call
//! [`CspecDocument::load_and_resolve`] to get a fully resolved [`ResolvedCspec`].
//!
//! Callers must populate cspec fields from `crates/fission-sleigh/specs/languages` before ABI-sensitive
//! lowering (see [`apply::apply_cspec_for_options`]).

// Same lint posture as when this code lived in `fission-pcode`: it was written
// under these allows, and the split is not the place to change them.
#![allow(clippy::all)]
#![allow(dead_code)]
#![allow(unused_imports)]
#![allow(unused_variables)]
#![allow(unused_assignments)]
#![forbid(unsafe_code)]

pub use fission_core::CallingConvention;
pub use fission_midend_core::ir::NirRenderOptions;

pub(crate) type HashMap<K, V> = std::collections::HashMap<K, V, rustc_hash::FxBuildHasher>;
pub(crate) type HashSet<K> = std::collections::HashSet<K, rustc_hash::FxBuildHasher>;

use std::path::Path;

pub mod apply;
pub mod cpool_tags;
pub mod dwarf_regs;
pub mod ldefs;
pub mod loader;
pub mod pspec;
pub mod register_model;
pub use register_model::{
    RegisterModel, RegisterNamer, register_model_for_abi, register_model_for_language,
    register_namer_for_abi, register_namer_from_options,
};
mod entry_arity;
mod entry_fp;
pub use entry_arity::{
    ArgumentTransfer, EntryRegisterParamUse, ForwardedArgumentSlots,
    infer_entry_register_param_arity, infer_entry_register_param_use,
    infer_x86_32_register_param_offsets,
};
pub use entry_fp::{EntryFpEvidence, EntryFpRead, infer_entry_fp_reads};
mod result_registers;
mod stack_frame;
pub use result_registers::registers_written_for_the_caller;
pub use stack_frame::{
    PoppedJump, ReturnAddressSlot, call_stack_alignment, popped_jumps, summarize_callee_stack_frame,
};
mod slaspec_cache;
mod slaspec_parse;
/// Test helpers that populate the SLA register map and cspec from the
/// checked-in specs. Public (and not `cfg(test)`) because `fission-pcode`'s own
/// tests call them; production code has no reason to.
#[doc(hidden)]
pub mod test_maps;
mod xml_scan;

/// A name → (offset_in_register_space, size_in_bytes) lookup table.
/// Populated from `ELEM_VARNODE_SYM` in the compiled `.sla` artifact.
pub type SlaRegisterMap = HashMap<String, (u64, u32)>;

// ── Raw .cspec structures ─────────────────────────────────────────────────────

/// A `<pentry>` within a prototype — either a named register or a stack slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CspecPentry {
    /// `<pentry><register name="RDI"/></pentry>` — a named hardware register.
    Register {
        /// Register name as written in the `.cspec` `<register>` element.
        name: String,
        /// Optional `metatype` from parent `<pentry>` (e.g. `"float"`). None means any.
        metatype: Option<String>,
        /// Optional `storage` from parent `<pentry>` (e.g. `"hiddenret"`).
        storage: Option<String>,
        /// Index of the enclosing `<group>`, if any. Pentries sharing a group
        /// are alternative storage for the *same* parameter slot -- the Win64
        /// shape, where slot 0 is `XMM0_Qa` for a float and `RCX` otherwise.
        /// `None` on an ungrouped pentry (SysV), where each class advances its
        /// own independent sequence.
        group: Option<usize>,
    },
    /// `<pentry align="16" maxsize="16000"><addr space="register" offset="0x100000"/></pentry>`
    /// — a register-space parameter bank stepped by `align` (used by WebAssembly).
    RegisterRange {
        /// Starting byte offset within the register space.
        offset: u64,
        /// Byte stride between consecutive parameter slots.
        align: u64,
        /// Total bank size declared by the parent `<pentry>`.
        maxsize: u64,
        /// Optional `metatype` from parent `<pentry>`.
        metatype: Option<String>,
        /// Optional `storage` from parent `<pentry>`.
        storage: Option<String>,
    },
    /// `<pentry><addr space="stack" offset="8"/></pentry>` — a stack slot.
    Stack {
        /// Signed byte offset within the stack space.
        offset: i64,
    },
    /// `<pentry><addr space="join" piece1=".." piece2=".."/></pentry>` -- an
    /// output split across registers.
    ///
    /// The names are the `piece*` attribute values, sorted by name rather
    /// than kept in piece order.
    OutputJoin { register_names: Vec<String> },
}

/// A `<prototype>` block within a `<compiler_spec>`.
#[derive(Debug, Clone)]
pub struct CspecPrototype {
    /// Prototype name, e.g. `"__stdcall"`, `"__cdecl"`, `"MSABI"`.
    pub name: String,
    /// Stack shift applied after CALL (`extrapop`), or `None` for `"unknown"` / omitted.
    pub extrapop: Option<i64>,
    /// Ordered input parameter locations.
    pub input: Vec<CspecPentry>,
    /// Ordered output (return value) locations.
    pub output: Vec<CspecPentry>,
    /// Registers preserved across calls (callee-saved / unaffected).
    pub unaffected: Vec<String>,
    /// Registers clobbered by call (caller-saved / killed-by-call).
    pub killedbycall: Vec<String>,
}

/// A `<callfixup name="...">` block: a named set of known trampoline/helper
/// target symbols (e.g. `__chkstk`, `__alloca_probe`) the compiler spec
/// declares special call-site handling for, plus (unparsed -- see module
/// doc) the raw p-code effect body Ghidra would inject in their place.
///
/// Fission only reuses the *name coverage* (`targets`) to generalize what
/// was previously a hand-transcribed, hardcoded target list
/// (`entry_analysis.rs`'s old `CHKSTK32_TARGETS`); the actual stack-
/// adjustment effect for the fixups Fission's builder cares about stays
/// hand-coded Rust, keyed by `name`, not by interpreting `pcode_body`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspecCallFixup {
    /// Fixup name, e.g. `"alloca_probe"`.
    pub name: String,
    /// Target symbol names this fixup applies to, e.g. `["__alloca_probe",
    /// "__alloca_probe_8", "__alloca_probe_16", "__chkstk"]`.
    pub targets: Vec<String>,
}

/// A `<callotherfixup targetop="...">` block: how a decompiler should read a
/// user-defined p-code op (CALLOTHER), as Ghidra applies it.
///
/// Fission honors fixups whose `<body>` has no effect the decompiler models:
/// an empty/comment-only body, or one whose only statements are identity
/// register copies (`r0 = r0;`). Such a userop is dropped from decompilation
/// (the emulator still executes it). A non-empty effectful body is recorded
/// but not interpreted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspecCallOtherFixup {
    /// The userop name the fixup replaces, e.g. `"x87CheckPending"`.
    pub targetop: String,
    /// The `<body>` is empty/comment-only or only identity register copies,
    /// the upstream `.cspec` spelling of a decompiler NOP (`setISAMode`).
    pub noop_body: bool,
}

/// Known bits of one register in a register state (`<register name="..."
/// mask="..." value="..."/>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspecRegisterBits {
    /// The register name, resolved against the SLEIGH register map by the consumer.
    pub register: String,
    /// Bits whose value the state fixes.
    pub mask: u64,
    /// The values of those bits.
    pub value: u64,
}

/// Fission's `<fission_register_state>` extension: register bits the calling
/// convention fixes at function entry and after a call returns.
///
/// Ghidra's `<tracked_set>` gives whole-register values at entry only. This
/// element states partial values (a 3-bit field of a status word) and the
/// alternatives a call may return in (an empty x87 stack, or one or two values
/// on it), which a decompiler uses to prove instruction-local fault checks
/// cannot fire. Each alternative lists the facts that hold together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CspecRegisterState {
    /// `<entry>`: the state at function entry.
    pub entry: Vec<CspecRegisterBits>,
    /// `<callreturn><state>...</state>...</callreturn>`: the states a call may
    /// return in. Empty: nothing is known after a call.
    pub call_return: Vec<Vec<CspecRegisterBits>>,
}

/// Parsed contents of a `.cspec` file.
#[derive(Debug, Clone)]
pub struct CspecDocument {
    /// Register name used as the stack pointer (from `<stackpointer register="..."/>`).
    pub stackpointer: Option<String>,
    /// The default calling convention prototype (from `<default_proto>`).
    pub default_proto: Option<CspecPrototype>,
    /// All named prototypes (including the default).
    pub prototypes: Vec<CspecPrototype>,
    /// All `<callfixup>` blocks in the document.
    pub callfixups: Vec<CspecCallFixup>,
    /// All `<callotherfixup>` blocks in the document.
    pub callotherfixups: Vec<CspecCallOtherFixup>,
    /// The `<fission_register_state>` element, if any.
    pub register_state: CspecRegisterState,
}

impl CspecDocument {
    /// Target symbol names (leading underscores stripped, matching
    /// `entry_analysis.rs`'s existing comparison convention) for the
    /// callfixup literally named `name`, or an empty slice if this document
    /// has no such fixup.
    pub fn callfixup_targets(&self, name: &str) -> Vec<String> {
        self.callfixups
            .iter()
            .find(|fixup| fixup.name == name)
            .map(|fixup| {
                fixup
                    .targets
                    .iter()
                    .map(|t| t.trim_start_matches('_').to_string())
                    .collect()
            })
            .unwrap_or_default()
    }
}

// ── Resolved structures ───────────────────────────────────────────────────────

/// A resolved prototype — register names have been translated to REGISTER-space offsets.
#[derive(Debug, Clone)]
pub struct ResolvedPrototype {
    /// Name of the source calling-convention prototype.
    pub name: String,
    /// Ordered integer (non-float) parameter register offsets, in REGISTER space.
    pub int_param_offsets: Vec<u64>,
    /// Ordered float parameter register offsets, in REGISTER space. These are
    /// the `metatype="float"` `<pentry>` registers the integer list drops.
    ///
    /// How the two lists line up is `float_shares_int_slots`: under Win64 the
    /// `<group>` element pairs `XMM0_Qa` with `RCX` as the *one* first
    /// parameter, so index i here and index i there name the same slot. SysV
    /// groups nothing -- an SSE argument and an INTEGER argument each advance
    /// their own counter, so the lists are independent sequences.
    pub float_param_offsets: Vec<u64>,
    /// True when `<group>` pairs each float entry with an integer entry, so
    /// the two offset lists are alternatives for one slot rather than two
    /// independent sequences.
    pub float_shares_int_slots: bool,
    /// `.cspec`/`.sla`-resolved register aliases and bit widths per float/vector
    /// parameter slot, parallel to `float_param_offsets`.
    pub float_param_regs: Vec<Vec<fission_midend_core::FloatParamReg>>,
    /// Integer return register offset in REGISTER space (primary slot).
    pub return_offset: Option<u64>,
    /// The second integer `<output>` register, which holds the other half of
    /// a result twice the register width (`v0:v1`, `r3:r4`).
    pub return_second_offset: Option<u64>,
    /// Float/double return register offset in REGISTER space (e.g. x86's
    /// `ST0`), from the `<output>` prototype's `metatype="float"` pentry.
    /// Distinct from `return_offset` -- a function can return through either
    /// depending on its return type, and both can be live in the same
    /// prototype (x86's own `x86gcc.cspec` lists ST0 *and* EAX as separate
    /// `<output>` pentries for exactly this reason).
    pub float_return_offset: Option<u64>,
    /// Register byte ranges observable at return, including joined outputs,
    /// preserved registers, and the stack pointer. `None` means incomplete evidence.
    pub return_live_outs: Option<Vec<(u64, u32)>>,
    /// Stack pointer offset in REGISTER space.
    pub stack_pointer_offset: Option<u64>,
    /// Byte offset where stack parameters begin (from stack `<pentry>`).
    pub stack_arg_base: Option<i64>,
    /// Return-address size on stack (`extrapop` / `stackshift` from the prototype),
    /// or `None` when the prototype specifies `"unknown"`.
    pub extrapop: Option<i64>,
    /// Callee-saved register offsets.
    pub unaffected_offsets: Vec<u64>,
    /// Caller-saved register offsets.
    pub killedbycall_offsets: Vec<u64>,
}

/// A fully resolved `.cspec` document: register names → REGISTER-space offsets.
#[derive(Debug, Clone)]
pub struct ResolvedCspec {
    /// Stack pointer offset in REGISTER space resolved from the `.cspec` `<stackpointer>`.
    pub stack_pointer_offset: Option<u64>,
    /// Resolved default calling-convention prototype, if present.
    pub default_proto: Option<ResolvedPrototype>,
    /// Carried through unchanged from the raw `CspecDocument` -- target
    /// symbol names need no register resolution.
    pub callfixups: Vec<CspecCallFixup>,
    /// Carried through unchanged from the raw `CspecDocument`.
    pub callotherfixups: Vec<CspecCallOtherFixup>,
    /// Carried through unchanged; register names are resolved by the consumer.
    pub register_state: CspecRegisterState,
}

impl ResolvedCspec {
    /// Userop names whose `<callotherfixup>` body has no modeled effect
    /// (empty, comments, or identity register copies): CALLOTHERs a
    /// decompiler drops.
    pub fn callother_noops(&self) -> Vec<String> {
        self.callotherfixups
            .iter()
            .filter(|fixup| fixup.noop_body)
            .map(|fixup| fixup.targetop.clone())
            .collect()
    }

    /// See `CspecDocument::callfixup_targets`.
    pub fn callfixup_targets(&self, name: &str) -> Vec<String> {
        self.callfixups
            .iter()
            .find(|fixup| fixup.name == name)
            .map(|fixup| {
                fixup
                    .targets
                    .iter()
                    .map(|t| t.trim_start_matches('_').to_string())
                    .collect()
            })
            .unwrap_or_default()
    }
}

// ── Parser ────────────────────────────────────────────────────────────────────

impl CspecDocument {
    /// Parse a `.cspec` file from disk.
    pub fn parse_file(path: &Path) -> Option<Self> {
        let contents = fission_core::resource_fs::read_to_string(path).ok()?;
        Self::parse_str(&contents)
    }

    /// Parse a `.cspec` XML string.
    pub fn parse_str(xml: &str) -> Option<Self> {
        Some(CspecParser::new(xml).parse())
    }

    /// Parse the `.cspec` file and resolve register names using `reg_map`.
    pub fn load_and_resolve(path: &Path, reg_map: &SlaRegisterMap) -> Option<ResolvedCspec> {
        let doc = Self::parse_file(path)?;
        Some(doc.resolve(reg_map))
    }

    /// Resolve register names to offsets using the provided `SlaRegisterMap`.
    pub fn resolve(&self, reg_map: &SlaRegisterMap) -> ResolvedCspec {
        let sp_offset = self
            .stackpointer
            .as_deref()
            .and_then(|name| resolve_reg_offset(name, reg_map));

        let default_proto = self.default_proto.as_ref().map(|proto| {
            resolve_prototype(proto, sp_offset, self.stackpointer.as_deref(), reg_map)
        });

        ResolvedCspec {
            stack_pointer_offset: sp_offset,
            default_proto,
            callfixups: self.callfixups.clone(),
            callotherfixups: self.callotherfixups.clone(),
            register_state: self.register_state.clone(),
        }
    }
}

// ── Resolution helpers ────────────────────────────────────────────────────────

fn resolve_reg_offset(name: &str, reg_map: &SlaRegisterMap) -> Option<u64> {
    resolve_reg_storage(name, reg_map).map(|(offset, _)| offset)
}

fn resolve_reg_storage(name: &str, reg_map: &SlaRegisterMap) -> Option<(u64, u32)> {
    // Try exact name first, then case variants (.cspec uses uppercase, SLA may vary).
    reg_map
        .get(name)
        .or_else(|| reg_map.get(&name.to_ascii_uppercase()))
        .or_else(|| reg_map.get(&name.to_ascii_lowercase()))
        .copied()
}

fn resolve_float_param_aliases(
    primary_name: &str,
    offset: u64,
    primary_size: u32,
    reg_map: &SlaRegisterMap,
) -> Vec<fission_midend_core::FloatParamReg> {
    let mut out = vec![fission_midend_core::FloatParamReg {
        name: primary_name.to_string(),
        bits: primary_size.saturating_mul(8),
    }];
    let mut seen_lower = std::collections::HashSet::new();
    seen_lower.insert(primary_name.to_ascii_lowercase());
    let mut extras: Vec<fission_midend_core::FloatParamReg> = reg_map
        .iter()
        .filter(|&(name, &(off, size))| {
            off == offset
                && (matches!(size, 4 | 8 | 16) || size == primary_size)
                && !seen_lower.contains(&name.to_ascii_lowercase())
        })
        .map(|(name, &(_, size))| fission_midend_core::FloatParamReg {
            name: name.clone(),
            bits: size.saturating_mul(8),
        })
        .collect();
    // Deterministic ordering: widest aliases first, then lexical name.
    extras.sort_by(|a, b| b.bits.cmp(&a.bits).then_with(|| a.name.cmp(&b.name)));
    for extra in extras {
        if seen_lower.insert(extra.name.to_ascii_lowercase()) {
            out.push(extra);
        }
    }
    out
}

fn resolve_prototype(
    proto: &CspecPrototype,
    sp_offset: Option<u64>,
    stack_pointer: Option<&str>,
    reg_map: &SlaRegisterMap,
) -> ResolvedPrototype {
    let mut int_param_offsets = Vec::new();
    for pentry in &proto.input {
        match pentry {
            CspecPentry::Register {
                name,
                metatype,
                storage,
                ..
            } => {
                if metatype.as_deref() == Some("float")
                    || storage.as_deref() == Some("float")
                    || storage.as_deref() == Some("hiddenret")
                {
                    continue;
                }
                if let Some(off) = resolve_reg_offset(name, reg_map) {
                    int_param_offsets.push(off);
                }
            }
            CspecPentry::RegisterRange {
                offset,
                align,
                maxsize,
                metatype,
                storage,
            } => {
                if metatype.as_deref() == Some("float")
                    || storage.as_deref() == Some("float")
                    || storage.as_deref() == Some("hiddenret")
                {
                    continue;
                }
                if *align == 0 {
                    int_param_offsets.push(*offset);
                    continue;
                }
                const MAX_REGISTER_RANGE_SLOTS: u64 = 64;
                let count = maxsize.div_ceil(*align).clamp(1, MAX_REGISTER_RANGE_SLOTS);
                for slot in 0..count {
                    let Some(addr) = slot.checked_mul(*align).and_then(|d| offset.checked_add(d))
                    else {
                        break;
                    };
                    int_param_offsets.push(addr);
                }
            }
            CspecPentry::Stack { .. } | CspecPentry::OutputJoin { .. } => {}
        }
    }

    // Float alternatives, dropped from `int_param_offsets` above. When the
    // prototype uses `<group>`, order them by group index so slot i lines up
    // with `int_param_offsets[i]`; otherwise keep document order.
    let mut grouped_floats: Vec<(Option<usize>, u64, Vec<fission_midend_core::FloatParamReg>)> =
        proto
            .input
            .iter()
            .filter_map(|pentry| {
                let CspecPentry::Register {
                    name,
                    metatype,
                    storage,
                    group,
                } = pentry
                else {
                    return None;
                };
                if metatype.as_deref() != Some("float") && storage.as_deref() != Some("float") {
                    return None;
                }
                let (off, size) = resolve_reg_storage(name, reg_map)?;
                let aliases = resolve_float_param_aliases(name, off, size, reg_map);
                Some((*group, off, aliases))
            })
            .collect();
    let float_shares_int_slots =
        !grouped_floats.is_empty() && grouped_floats.iter().all(|(g, _, _)| g.is_some());
    if float_shares_int_slots {
        grouped_floats.sort_by_key(|(g, _, _)| g.unwrap_or(usize::MAX));
    } else {
        // A register listed once per width (s390x `f0s`, then `f0`) takes one
        // argument; its entry already knows the other widths as aliases.
        let mut listed = std::collections::HashSet::new();
        grouped_floats.retain(|(_, off, _)| listed.insert(*off));
    }
    let mut float_param_offsets = Vec::with_capacity(grouped_floats.len());
    let mut float_param_regs = Vec::with_capacity(grouped_floats.len());
    for (_, off, aliases) in grouped_floats {
        float_param_offsets.push(off);
        float_param_regs.push(aliases);
    }

    let stack_arg_base = proto.input.iter().find_map(|pentry| {
        if let CspecPentry::Stack { offset } = pentry {
            Some(*offset)
        } else {
            None
        }
    });

    let return_offset = proto.output.iter().find_map(|pentry| {
        if let CspecPentry::Register {
            name,
            metatype,
            storage,
            ..
        } = pentry
        {
            if metatype.as_deref() == Some("float") || storage.as_deref() == Some("float") {
                return None;
            }
            resolve_reg_offset(name, reg_map)
        } else {
            None
        }
    });

    let return_second_offset = proto
        .output
        .iter()
        .filter_map(|pentry| match pentry {
            CspecPentry::Register {
                name,
                metatype,
                storage,
                ..
            } if metatype.as_deref() != Some("float")
                && !matches!(storage.as_deref(), Some("float" | "hiddenret")) =>
            {
                resolve_reg_offset(name, reg_map)
            }
            _ => None,
        })
        .nth(1);

    let float_return_offset = proto.output.iter().find_map(|pentry| {
        if let CspecPentry::Register {
            name,
            metatype,
            storage,
            ..
        } = pentry
        {
            if metatype.as_deref() != Some("float") && storage.as_deref() != Some("float") {
                return None;
            }
            resolve_reg_offset(name, reg_map)
        } else {
            None
        }
    });

    let unaffected_offsets = proto
        .unaffected
        .iter()
        .filter_map(|name| resolve_reg_offset(name, reg_map))
        .collect();

    let killedbycall_offsets = proto
        .killedbycall
        .iter()
        .filter_map(|name| resolve_reg_offset(name, reg_map))
        .collect();

    let mut live_out_names = Vec::new();
    for output in &proto.output {
        match output {
            CspecPentry::Register { name, .. } => live_out_names.push(name.as_str()),
            CspecPentry::OutputJoin { register_names } => {
                live_out_names.extend(register_names.iter().map(String::as_str));
            }
            CspecPentry::Stack { .. } | CspecPentry::RegisterRange { .. } => {}
        }
    }
    let return_live_outs = (!live_out_names.is_empty())
        .then(|| {
            let mut registers = live_out_names
                .into_iter()
                .chain(proto.unaffected.iter().map(String::as_str))
                .chain(stack_pointer)
                .map(|name| resolve_reg_storage(name, reg_map))
                .collect::<Option<Vec<_>>>()?;
            registers.sort_unstable();
            registers.dedup();
            Some(registers)
        })
        .flatten();

    ResolvedPrototype {
        name: proto.name.clone(),
        int_param_offsets,
        float_param_offsets,
        float_shares_int_slots,
        float_param_regs,
        return_offset,
        return_second_offset,
        float_return_offset,
        return_live_outs,
        stack_pointer_offset: sp_offset,
        stack_arg_base,
        extrapop: proto.extrapop,
        unaffected_offsets,
        killedbycall_offsets,
    }
}

// ── State-machine XML parser ──────────────────────────────────────────────────
// We use a hand-written state machine because:
// 1. Zero external deps (xml-rs / quick-xml are not in scope).
// 2. .cspec files are small, well-formed XML — no need for a full parser.
// 3. We need to track parent–child context (pentry → register / addr).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseState {
    Root,
    DefaultProto,
    Prototype,
    Input,
    Output,
    Unaffected,
    KilledByCall,
    /// Inside a `<pentry>` — accumulates `metatype` for next register/addr child.
    Pentry,
    /// Inside a `<callfixup name="...">` — accumulates `<target name="..."/>`
    /// children. The `<pcode><body>...</body></pcode>` child (its CDATA
    /// body already skipped whole by the tokenizer) falls through the
    /// open/close catch-alls harmlessly -- deliberately not modeled as a
    /// state, see the module doc's "not attempting to interpret" note.
    CallFixup,
}

/// Every `<callotherfixup targetop="...">` in `xml`, with whether its
/// `<body>` is empty. The tokenizer drops CDATA, so this reads the raw text.
fn parse_callother_fixups(xml: &str) -> Vec<CspecCallOtherFixup> {
    const OPEN: &str = "<callotherfixup";
    const CLOSE: &str = "</callotherfixup>";
    let mut fixups = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(OPEN) {
        let element = &rest[start..];
        let Some(tag_end) = element.find('>') else {
            break;
        };
        let end = element
            .find(CLOSE)
            .map_or(element.len(), |i| i + CLOSE.len());
        rest = &element[end..];
        // `<callotherfixup` inside a comment is not an element.
        if xml_scan_in_comment(xml, xml.len() - element.len()) {
            continue;
        }
        let Some(targetop) = crate::xml_scan::extract_attr(&element[..tag_end], "targetop") else {
            continue;
        };
        let content = &element[..end];
        let body = content
            .find("<body>")
            .and_then(|open| {
                let inner = &content[open + "<body>".len()..];
                inner.find("</body>").map(|close| &inner[..close])
            })
            .unwrap_or("");
        fixups.push(CspecCallOtherFixup {
            targetop: targetop.to_string(),
            noop_body: body_is_noop(body),
        });
    }
    fixups
}

/// The first `<fission_register_state>` element of `xml` outside a comment.
fn parse_register_state(xml: &str) -> CspecRegisterState {
    const OPEN: &str = "<fission_register_state>";
    const CLOSE: &str = "</fission_register_state>";
    let mut search = 0;
    let element = loop {
        let Some(found) = xml[search..].find(OPEN) else {
            return CspecRegisterState::default();
        };
        let start = search + found;
        search = start + OPEN.len();
        if xml_scan_in_comment(xml, start) {
            continue;
        }
        let inner = &xml[search..];
        break strip_xml_comments(&inner[..inner.find(CLOSE).unwrap_or(inner.len())]);
    };
    let section = |text: &str, open: &str, close: &str| -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find(open) {
            let inner = &rest[start + open.len()..];
            let end = inner.find(close).unwrap_or(inner.len());
            out.push(inner[..end].to_string());
            rest = &inner[(end + close.len()).min(inner.len())..];
        }
        out
    };
    let entry = section(&element, "<entry>", "</entry>")
        .first()
        .map(|body| parse_register_bits(body))
        .unwrap_or_default();
    let call_return = section(&element, "<callreturn>", "</callreturn>")
        .first()
        .map(|body| {
            section(body, "<state>", "</state>")
                .iter()
                .map(|state| parse_register_bits(state))
                .collect()
        })
        .unwrap_or_default();
    CspecRegisterState { entry, call_return }
}

/// Every `<register name mask value/>` in `body`; entries with a missing or
/// malformed attribute are skipped.
fn parse_register_bits(body: &str) -> Vec<CspecRegisterBits> {
    let number = |text: &str| -> Option<u64> {
        let text = text.trim();
        match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            Some(hex) => u64::from_str_radix(hex, 16).ok(),
            None => text.parse().ok(),
        }
    };
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(start) = rest.find("<register") {
        let tag = &rest[start..];
        let end = tag.find('>').unwrap_or(tag.len());
        let attrs = &tag[..end];
        rest = &tag[end..];
        let field = |name| crate::xml_scan::extract_attr(attrs, name);
        if let (Some(register), Some(mask), Some(value)) = (
            field("name"),
            field("mask").and_then(number),
            field("value").and_then(number),
        ) {
            out.push(CspecRegisterBits {
                register: register.to_string(),
                mask,
                value,
            });
        }
    }
    out
}

/// `text` without its XML comments.
fn strip_xml_comments(text: &str) -> String {
    let mut text = text.to_string();
    while let Some(open) = text.find("<!--") {
        let close = text[open..]
            .find("-->")
            .map_or(text.len(), |i| open + i + "-->".len());
        text.replace_range(open..close, "");
    }
    text
}

/// Whether `offset` lies inside an XML comment of `xml`.
fn xml_scan_in_comment(xml: &str, offset: usize) -> bool {
    let before = &xml[..offset];
    match (before.rfind("<!--"), before.rfind("-->")) {
        (Some(open), Some(close)) => open > close,
        (Some(_), None) => true,
        _ => false,
    }
}

/// Whether a `<callotherfixup>` body has no modeled effect: it holds no
/// p-code, or only identity register copies (`r0 = r0;`, the upstream ARM,
/// MIPS and Xtensa spelling of a decompiler NOP). XML comments, CDATA
/// markers and `#` SLEIGH comments are ignored.
fn body_is_noop(body: &str) -> bool {
    let mut text = body.to_string();
    while let Some(open) = text.find("<!--") {
        let close = text[open..]
            .find("-->")
            .map_or(text.len(), |i| open + i + "-->".len());
        text.replace_range(open..close, "");
    }
    let text = text.replace("<![CDATA[", " ").replace("]]>", " ");
    let code: String = text
        .lines()
        .map(|line| line.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    code.split(';').all(|statement| {
        let statement = statement.trim();
        if statement.is_empty() {
            return true;
        }
        let Some((lhs, rhs)) = statement.split_once('=') else {
            return false;
        };
        if rhs.contains('=') {
            return false;
        }
        let (lhs, rhs) = (lhs.trim(), rhs.trim());
        lhs == rhs && is_register_lvalue(lhs)
    })
}

/// A p-code register lvalue: `r0`, `v0`, `t0`, optionally with a `:size`
/// suffix (`r0:4`). Rejects constants, dereferences and expressions so an
/// identity check cannot accept a real operation.
fn is_register_lvalue(text: &str) -> bool {
    let mut parts = text.splitn(2, ':');
    let name = parts.next().unwrap_or("");
    let mut chars = name.chars();
    if !chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    match parts.next() {
        None => true,
        Some(size) => !size.is_empty() && size.chars().all(|c| c.is_ascii_digit()),
    }
}

struct CspecParser<'a> {
    xml: &'a str,
    state_stack: Vec<ParseState>,
    state: ParseState,

    // Accumulated document
    stackpointer: Option<String>,
    default_proto: Option<CspecPrototype>,
    prototypes: Vec<CspecPrototype>,
    callfixups: Vec<CspecCallFixup>,
    cur_proto: Option<CspecPrototype>,
    cur_callfixup: Option<CspecCallFixup>,
    cur_pentry_metatype: Option<String>,
    cur_pentry_storage: Option<String>,
    cur_pentry_align: Option<u64>,
    cur_pentry_maxsize: Option<u64>,
    cur_io: Option<IoKind>,
    cur_group: Option<usize>,
    next_group_id: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IoKind {
    Input,
    Output,
}

impl<'a> CspecParser<'a> {
    fn new(xml: &'a str) -> Self {
        Self {
            xml,
            state_stack: Vec::new(),
            state: ParseState::Root,
            stackpointer: None,
            default_proto: None,
            prototypes: Vec::new(),
            callfixups: Vec::new(),
            cur_proto: None,
            cur_callfixup: None,
            cur_pentry_metatype: None,
            cur_pentry_storage: None,
            cur_pentry_align: None,
            cur_pentry_maxsize: None,
            cur_io: None,
            cur_group: None,
            next_group_id: 0,
        }
    }

    fn parse(mut self) -> CspecDocument {
        let tokens = tokenize_xml(self.xml);
        for token in &tokens {
            match token {
                XmlToken::Open { name, attrs } => self.handle_open(name, attrs),
                XmlToken::Close { name } => self.handle_close(name),
                XmlToken::SelfClose { name, attrs } => {
                    self.handle_open(name, attrs);
                    self.handle_close(name);
                }
            }
        }
        CspecDocument {
            stackpointer: self.stackpointer,
            default_proto: self.default_proto,
            prototypes: self.prototypes,
            callfixups: self.callfixups,
            callotherfixups: parse_callother_fixups(self.xml),
            register_state: parse_register_state(self.xml),
        }
    }

    fn handle_open(&mut self, name: &str, attrs: &HashMap<String, String>) {
        match name {
            "stackpointer" => {
                if let Some(reg) = attrs.get("register") {
                    self.stackpointer = Some(reg.clone());
                }
            }
            "default_proto" => {
                self.push(ParseState::DefaultProto);
            }
            "prototype" if matches!(self.state, ParseState::Root | ParseState::DefaultProto) => {
                let proto_name = attrs.get("name").cloned().unwrap_or_default();
                let extrapop = attrs.get("extrapop").and_then(|v| parse_signed_i64(v));
                self.cur_proto = Some(CspecPrototype {
                    name: proto_name,
                    extrapop,
                    input: Vec::new(),
                    output: Vec::new(),
                    unaffected: Vec::new(),
                    killedbycall: Vec::new(),
                });
                self.push(ParseState::Prototype);
            }
            "input" if self.state == ParseState::Prototype => {
                self.cur_io = Some(IoKind::Input);
                self.push(ParseState::Input);
            }
            "output" if self.state == ParseState::Prototype => {
                self.cur_io = Some(IoKind::Output);
                self.push(ParseState::Output);
            }
            "unaffected" if self.state == ParseState::Prototype => {
                self.push(ParseState::Unaffected);
            }
            "killedbycall" if self.state == ParseState::Prototype => {
                self.push(ParseState::KilledByCall);
            }
            "group" if matches!(self.state, ParseState::Input | ParseState::Output) => {
                // Not a parse state of its own: `<pentry>` children still match
                // on Input/Output. We only need the slot index it stamps.
                self.cur_group = Some(self.next_group_id);
                self.next_group_id += 1;
            }
            "pentry" if matches!(self.state, ParseState::Input | ParseState::Output) => {
                self.cur_pentry_metatype = attrs.get("metatype").cloned();
                self.cur_pentry_storage = attrs.get("storage").cloned();
                self.cur_pentry_align = attrs
                    .get("align")
                    .and_then(|v| parse_signed_i64(v))
                    .and_then(|n| u64::try_from(n).ok());
                self.cur_pentry_maxsize = attrs
                    .get("maxsize")
                    .and_then(|v| parse_signed_i64(v))
                    .and_then(|n| u64::try_from(n).ok());
                self.push(ParseState::Pentry);
            }
            "register" if self.state == ParseState::Pentry => {
                if let Some(reg_name) = attrs.get("name") {
                    let pentry = CspecPentry::Register {
                        name: reg_name.clone(),
                        metatype: self.cur_pentry_metatype.clone(),
                        storage: self.cur_pentry_storage.clone(),
                        group: self.cur_group,
                    };
                    if let Some(proto) = self.cur_proto.as_mut() {
                        match self.cur_io {
                            Some(IoKind::Input) => proto.input.push(pentry),
                            Some(IoKind::Output) => proto.output.push(pentry),
                            None => {}
                        }
                    }
                }
            }
            "addr" if self.state == ParseState::Pentry => {
                if let Some(proto) = self.cur_proto.as_mut() {
                    match (self.cur_io, attrs.get("space").map(String::as_str)) {
                        // A `storage="hiddenret"` stack pentry says where a
                        // hidden struct-return pointer lives (SPARC's
                        // `[sp + 64]`); it holds no parameter, as the
                        // register form of one does not.
                        (Some(IoKind::Input), Some("stack"))
                            if self.cur_pentry_storage.as_deref() != Some("hiddenret") =>
                        {
                            if let Some(offset) =
                                attrs.get("offset").and_then(|v| parse_signed_i64(v))
                            {
                                proto.input.push(CspecPentry::Stack { offset });
                            }
                        }
                        (Some(IoKind::Input), Some("register"))
                            if self.cur_pentry_storage.as_deref() != Some("hiddenret") =>
                        {
                            if let Some(offset) = attrs
                                .get("offset")
                                .and_then(|v| parse_signed_i64(v))
                                .and_then(|n| u64::try_from(n).ok())
                            {
                                let align = self.cur_pentry_align.unwrap_or(0);
                                let maxsize = self.cur_pentry_maxsize.unwrap_or(align);
                                proto.input.push(CspecPentry::RegisterRange {
                                    offset,
                                    align,
                                    maxsize,
                                    metatype: self.cur_pentry_metatype.clone(),
                                    storage: self.cur_pentry_storage.clone(),
                                });
                            }
                        }
                        (Some(IoKind::Output), Some("join")) => {
                            let mut register_names: Vec<_> = attrs
                                .iter()
                                .filter(|(key, _)| key.starts_with("piece"))
                                .map(|(_, value)| value.clone())
                                .collect();
                            register_names.sort_unstable();
                            proto
                                .output
                                .push(CspecPentry::OutputJoin { register_names });
                        }
                        _ => {}
                    }
                }
            }
            "register"
                if matches!(
                    self.state,
                    ParseState::Unaffected | ParseState::KilledByCall
                ) =>
            {
                if let Some(reg_name) = attrs.get("name") {
                    if let Some(proto) = self.cur_proto.as_mut() {
                        match self.state {
                            ParseState::Unaffected => proto.unaffected.push(reg_name.clone()),
                            ParseState::KilledByCall => proto.killedbycall.push(reg_name.clone()),
                            _ => {}
                        }
                    }
                }
            }
            "callfixup" if self.state == ParseState::Root => {
                let fixup_name = attrs.get("name").cloned().unwrap_or_default();
                self.cur_callfixup = Some(CspecCallFixup {
                    name: fixup_name,
                    targets: Vec::new(),
                });
                self.push(ParseState::CallFixup);
            }
            "target" if self.state == ParseState::CallFixup => {
                if let Some(target_name) = attrs.get("name") {
                    if let Some(fixup) = self.cur_callfixup.as_mut() {
                        fixup.targets.push(target_name.clone());
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_close(&mut self, name: &str) {
        match name {
            "default_proto" if self.state == ParseState::DefaultProto => {
                self.pop();
            }
            "callfixup" if self.state == ParseState::CallFixup => {
                self.pop();
                if let Some(fixup) = self.cur_callfixup.take() {
                    self.callfixups.push(fixup);
                }
            }
            "prototype" if self.state == ParseState::Prototype => {
                self.pop();
                if let Some(proto) = self.cur_proto.take() {
                    let is_default = self.state == ParseState::DefaultProto
                        || matches!(
                            self.state_stack.last().copied(),
                            Some(ParseState::DefaultProto)
                        )
                        || self.default_proto.is_none() && self.prototypes.is_empty();
                    if is_default {
                        self.default_proto = Some(proto.clone());
                    }
                    self.prototypes.push(proto);
                }
            }
            "group" if matches!(self.state, ParseState::Input | ParseState::Output) => {
                self.cur_group = None;
            }
            "input" if self.state == ParseState::Input => {
                self.cur_io = None;
                self.cur_group = None;
                self.next_group_id = 0;
                self.pop();
            }
            "output" if self.state == ParseState::Output => {
                self.cur_io = None;
                self.cur_group = None;
                self.next_group_id = 0;
                self.pop();
            }
            "unaffected" if self.state == ParseState::Unaffected => {
                self.pop();
            }
            "killedbycall" if self.state == ParseState::KilledByCall => {
                self.pop();
            }
            "pentry" if self.state == ParseState::Pentry => {
                self.cur_pentry_metatype = None;
                self.cur_pentry_storage = None;
                self.cur_pentry_align = None;
                self.cur_pentry_maxsize = None;
                self.pop();
            }
            _ => {}
        }
    }

    fn push(&mut self, new_state: ParseState) {
        self.state_stack.push(self.state);
        self.state = new_state;
    }

    fn pop(&mut self) {
        if let Some(prev) = self.state_stack.pop() {
            self.state = prev;
        }
    }
}

// ── Tokenizer ─────────────────────────────────────────────────────────────────

#[derive(Debug)]
enum XmlToken {
    Open {
        name: String,
        attrs: HashMap<String, String>,
    },
    Close {
        name: String,
    },
    SelfClose {
        name: String,
        attrs: HashMap<String, String>,
    },
}

fn parse_signed_i64(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('-') {
        let rest = rest.trim_start();
        if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
            return i64::from_str_radix(&format!("-{hex}"), 16).ok();
        }
        return s.parse::<i64>().ok();
    }
    let rest = s.strip_prefix('+').unwrap_or(s);
    if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).ok()
    } else {
        rest.parse::<i64>().ok()
    }
}

fn tokenize_xml(xml: &str) -> Vec<XmlToken> {
    let mut tokens = Vec::new();
    let bytes = xml.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        i += 1; // skip '<'
        // `<![CDATA[...]]>` (used by `<callfixup><pcode><body>` raw p-code
        // text) needs its own terminator: real bodies contain bare `>`
        // characters (confirmed in `x86win.cspec`'s callfixup entries,
        // e.g. comparison-shaped p-code), so treating it as an ordinary
        // `<!...>` comment/PI (stop at the first `>`) truncates mid-body and
        // desyncs every token after it for the rest of the document.
        if xml[i.saturating_sub(1)..].starts_with("<![CDATA[") {
            i += "![CDATA[".len();
            if let Some(end) = xml[i..].find("]]>") {
                i += end + "]]>".len();
            } else {
                i = bytes.len();
            }
            continue;
        }
        // XML comments run until `-->`, even when commented-out tags contain `>`.
        if xml[i..].starts_with("!--") {
            i += "!--".len();
            if let Some(end) = xml[i..].find("-->") {
                i += end + "-->".len();
            } else {
                i = bytes.len();
            }
            continue;
        }
        // Skip processing instructions (`<?...?>`) and other `<!...>` directives.
        if i < bytes.len() && bytes[i] == b'?' {
            if let Some(end) = xml[i..].find("?>") {
                i += end + "?>".len();
            } else {
                i = bytes.len();
            }
            continue;
        }
        if i < bytes.len() && bytes[i] == b'!' {
            while i < bytes.len() && bytes[i] != b'>' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        let Some(end) = xml[i..].find('>') else {
            break;
        };
        let inner = xml[i..i + end].trim();
        i += end + 1;

        if inner.is_empty() {
            continue;
        }

        let closing = inner.starts_with('/');
        if closing {
            let name = inner[1..].trim().to_string();
            tokens.push(XmlToken::Close { name });
            continue;
        }

        let self_closing = inner.ends_with('/');
        let body = if self_closing {
            inner[..inner.len() - 1].trim()
        } else {
            inner
        };

        let (name, attrs) = parse_tag_body(body);
        if name.is_empty() {
            continue;
        }
        if self_closing {
            tokens.push(XmlToken::SelfClose { name, attrs });
        } else {
            tokens.push(XmlToken::Open { name, attrs });
        }
    }
    tokens
}

fn parse_tag_body(body: &str) -> (String, HashMap<String, String>) {
    let name_end = body
        .char_indices()
        .find_map(|(idx, ch)| ch.is_whitespace().then_some(idx))
        .unwrap_or(body.len());
    let name = body[..name_end].to_string();
    let mut attrs = HashMap::default();
    let mut rest = body[name_end..].trim_start();

    while !rest.is_empty() {
        let Some(eq_idx) = rest.find('=') else { break };
        let key = rest[..eq_idx].trim().to_string();
        let after_eq = rest[eq_idx + 1..].trim_start();
        if !after_eq.starts_with('"') {
            break;
        }
        let after_quote = &after_eq[1..];
        let Some(val_end) = after_quote.find('"') else {
            break;
        };
        let value = after_quote[..val_end].to_string();
        if !key.is_empty() {
            attrs.insert(key, value);
        }
        rest = after_quote[val_end + 1..].trim_start();
    }
    (name, attrs)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_no_effect_callotherfixup_body_is_a_decompiler_noop() {
        let xml = r#"<compiler_spec>
  <!-- <callotherfixup targetop="commented"><pcode><body><![CDATA[ ]]></body></pcode></callotherfixup> -->
  <callotherfixup targetop="x87CheckPending">
    <pcode>
      <body><![CDATA[
        # checked only by the emulator
      ]]></body>
    </pcode>
  </callotherfixup>
  <callotherfixup targetop="setISAMode">
    <pcode incidentalcopy="true">
      <input name="newTB"/>
      <!-- NOP -->
      <body><![CDATA[
        r0 = r0;
      ]]></body>
    </pcode>
  </callotherfixup>
  <callotherfixup targetop="rotateRegWindow">
    <pcode><body><![CDATA[
      t0:4 = t0:4;
    ]]></body></pcode>
  </callotherfixup>
  <callotherfixup targetop="saveCallerState">
    <pcode><body><![CDATA[
      tmpptr:4 = 0;
    ]]></body></pcode>
  </callotherfixup>
  <callotherfixup targetop="copyRegister">
    <pcode><body><![CDATA[
      r0 = r1;
    ]]></body></pcode>
  </callotherfixup>
  <callotherfixup targetop="mixedBody">
    <pcode><body><![CDATA[
      r0 = r0;
      r1 = r2;
    ]]></body></pcode>
  </callotherfixup>
</compiler_spec>"#;
        let doc = CspecDocument::parse_str(xml).expect("parse");
        assert_eq!(
            doc.callotherfixups,
            vec![
                CspecCallOtherFixup {
                    targetop: "x87CheckPending".to_string(),
                    noop_body: true,
                },
                CspecCallOtherFixup {
                    targetop: "setISAMode".to_string(),
                    noop_body: true,
                },
                CspecCallOtherFixup {
                    targetop: "rotateRegWindow".to_string(),
                    noop_body: true,
                },
                CspecCallOtherFixup {
                    targetop: "saveCallerState".to_string(),
                    noop_body: false,
                },
                CspecCallOtherFixup {
                    targetop: "copyRegister".to_string(),
                    noop_body: false,
                },
                CspecCallOtherFixup {
                    targetop: "mixedBody".to_string(),
                    noop_body: false,
                },
            ]
        );
        let resolved = doc.resolve(&SlaRegisterMap::default());
        assert_eq!(
            resolved.callother_noops(),
            vec![
                "x87CheckPending".to_string(),
                "setISAMode".to_string(),
                "rotateRegWindow".to_string(),
            ]
        );
    }

    #[test]
    fn pa_risc_prototype_has_no_preserved_scratch_and_returns_a_pair() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-sleigh/specs/languages/PA-RISC/pa-risc32.cspec");
        let doc = CspecDocument::parse_file(&path).expect("parse pa-risc32.cspec");
        let proto = doc.default_proto.expect("default prototype");
        for scratch in ["r1", "rp", "r19", "r20", "r21", "r22", "r31"] {
            assert!(
                !proto.unaffected.iter().any(|name| name == scratch),
                "{scratch} is caller-saved"
            );
        }
        assert!(proto.output.iter().any(|entry| matches!(
            entry,
            CspecPentry::OutputJoin { register_names } if register_names == &["r28", "r29"]
        )));
    }

    /// `f0s` and `f0` are one argument register at two widths: `f(double a,
    /// double b)` has two parameters, not a third between them.
    #[test]
    fn a_float_register_listed_at_two_widths_is_one_argument_position() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-sleigh/specs/languages/s390x/s390x.cspec");
        let doc = CspecDocument::parse_file(&path).expect("parse s390x.cspec");
        let proto = doc.default_proto.expect("default prototype");
        let mut registers = SlaRegisterMap::default();
        for number in 0..8u64 {
            registers.insert(format!("f{number}"), (0x1000 + 16 * number, 8));
            registers.insert(format!("f{number}s"), (0x1000 + 16 * number, 4));
        }

        let resolved = resolve_prototype(&proto, None, None, &registers);

        assert!(!resolved.float_shares_int_slots);
        assert_eq!(
            resolved.float_param_offsets,
            [0x1000, 0x1020, 0x1040, 0x1060]
        );
        for (position, widths) in resolved.float_param_regs.iter().enumerate() {
            let names: Vec<&str> = widths.iter().map(|reg| reg.name.as_str()).collect();
            let number = 2 * position;
            assert_eq!(names, [format!("f{number}s"), format!("f{number}")]);
        }
    }

    #[test]
    fn upstream_decoder_only_userops_resolve_as_decompiler_noops() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-sleigh/specs/languages");
        for (dir, file, userop) in [
            ("ARM", "ARM.cspec", "setISAMode"),
            ("MIPS", "mips32le.cspec", "setISAMode"),
            ("Xtensa", "xtensa.cspec", "rotateRegWindow"),
            ("Xtensa", "xtensa.cspec", "restoreRegWindow"),
            ("SuperH4", "SuperH4_le.cspec", "exchangeFPRbanks"),
            ("SuperH4", "SuperH4_be.cspec", "exchangeFPRbanks"),
        ] {
            let path = root.join(dir).join(file);
            let doc = CspecDocument::parse_file(&path)
                .unwrap_or_else(|| panic!("parse {}", path.display()));
            let noops = doc.resolve(&SlaRegisterMap::default()).callother_noops();
            assert!(
                noops.iter().any(|name| name == userop),
                "{} should mark {userop} as a decompiler no-op; got {noops:?}",
                path.display()
            );
        }
    }

    #[test]
    fn the_register_state_lists_entry_facts_and_call_return_alternatives() {
        let xml = r#"<compiler_spec>
  <!-- <fission_register_state><entry><register name="X" mask="1" value="1"/></entry></fission_register_state> -->
  <fission_register_state>
    <entry>
      <register name="FPUTagWord" mask="0xffff" value="0xffff"/>
      <!-- <register name="Commented" mask="1" value="1"/> -->
      <register name="FPUStatusWord" mask="0x3800" value="0"/>
      <register name="NoValue" mask="0x1"/>
    </entry>
    <callreturn>
      <state>
        <register name="FPUTagWord" mask="0xffff" value="0xffff"/>
      </state>
      <state>
        <register name="FPUTagWord" mask="0x3fff" value="0x3fff"/>
        <register name="FPUStatusWord" mask="0x3800" value="0x3800"/>
      </state>
    </callreturn>
  </fission_register_state>
</compiler_spec>"#;
        let bits = |register: &str, mask, value| CspecRegisterBits {
            register: register.to_string(),
            mask,
            value,
        };
        let doc = CspecDocument::parse_str(xml).expect("parse");
        assert_eq!(
            doc.register_state,
            CspecRegisterState {
                entry: vec![
                    bits("FPUTagWord", 0xffff, 0xffff),
                    bits("FPUStatusWord", 0x3800, 0),
                ],
                call_return: vec![
                    vec![bits("FPUTagWord", 0xffff, 0xffff)],
                    vec![
                        bits("FPUTagWord", 0x3fff, 0x3fff),
                        bits("FPUStatusWord", 0x3800, 0x3800),
                    ],
                ],
            }
        );
        assert_eq!(
            CspecDocument::parse_str("<compiler_spec/>")
                .expect("parse")
                .register_state,
            CspecRegisterState::default()
        );
    }

    /// Approximate x86-64 SLA register offsets (from ELEM_VARNODE_SYM in the .sla file).
    fn make_x64_reg_map() -> SlaRegisterMap {
        let mut m = SlaRegisterMap::default();
        m.insert("RAX".into(), (0x00, 8));
        m.insert("RCX".into(), (0x08, 8));
        m.insert("RDX".into(), (0x10, 8));
        m.insert("RBX".into(), (0x18, 8));
        m.insert("RSP".into(), (0x20, 8));
        m.insert("RBP".into(), (0x28, 8));
        m.insert("RSI".into(), (0x30, 8));
        m.insert("RDI".into(), (0x38, 8));
        m.insert("R8".into(), (0x80, 8));
        m.insert("R9".into(), (0x88, 8));
        m.insert("R10".into(), (0x90, 8));
        m.insert("R11".into(), (0x98, 8));
        m.insert("R12".into(), (0xa0, 8));
        m.insert("R13".into(), (0xa8, 8));
        m.insert("R14".into(), (0xb0, 8));
        m.insert("R15".into(), (0xb8, 8));
        m
    }

    /// Confirms `callfixup`/`target` parsing against the real, checked-in
    /// `x86win.cspec` -- not a synthetic fragment, since the whole point is
    /// generalizing `entry_analysis.rs`'s old hardcoded `CHKSTK32_TARGETS`
    /// to whatever this exact file actually lists. Also exercises the CDATA
    /// tokenizer fix (this file's `alloca_probe` fixup is followed by
    /// several more `<callfixup>` blocks with `>`-containing p-code bodies
    /// -- `security_check_cookie`, the last in the file -- so a mis-skipped
    /// CDATA body would either lose targets or silently truncate the
    /// document before reaching it).
    #[test]
    fn parses_real_x86win_cspec_callfixups() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .expect("workspace root")
            .to_path_buf();
        let path = root
            .join("crates/fission-sleigh/specs")
            .join("languages")
            .join("x86")
            .join("x86win.cspec");
        assert!(
            path.exists(),
            "{} is committed under crates/fission-sleigh/specs; a missing copy is a broken checkout",
            path.display()
        );
        let doc = CspecDocument::parse_file(&path).expect("parse x86win.cspec");

        let mut targets = doc.callfixup_targets("alloca_probe");
        targets.sort();
        assert_eq!(
            targets,
            vec![
                "alloca_probe",
                "alloca_probe_16",
                "alloca_probe_8",
                "chkstk"
            ]
        );

        // The last callfixup in the file (past several CDATA bodies with
        // bare `>` characters) must still be reachable.
        assert!(
            !doc.callfixup_targets("security_check_cookie").is_empty(),
            "security_check_cookie callfixup should still parse after earlier CDATA bodies"
        );
    }

    /// Smoke test with a fragment that matches the actual .cspec structure (pentry > register).
    #[test]
    fn parses_sysv_gcc_fragment() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<compiler_spec>
  <stackpointer register="RSP" space="ram"/>
  <default_proto>
    <prototype name="__stdcall" extrapop="8" stackshift="8">
      <input>
        <pentry minsize="4" maxsize="8" metatype="float">
          <register name="XMM0_Qa"/>
        </pentry>
        <pentry minsize="1" maxsize="8">
          <register name="RDI"/>
        </pentry>
        <pentry minsize="1" maxsize="8">
          <register name="RSI"/>
        </pentry>
        <pentry minsize="1" maxsize="8">
          <register name="RDX"/>
        </pentry>
        <pentry minsize="1" maxsize="8">
          <register name="RCX"/>
        </pentry>
        <pentry minsize="1" maxsize="8">
          <register name="R8"/>
        </pentry>
        <pentry minsize="1" maxsize="8">
          <register name="R9"/>
        </pentry>
        <pentry minsize="1" maxsize="500" align="8">
          <addr offset="8" space="stack"/>
        </pentry>
      </input>
      <output>
        <pentry minsize="1" maxsize="8">
          <register name="RAX"/>
        </pentry>
      </output>
      <unaffected>
        <register name="RBX"/>
        <register name="RSP"/>
        <register name="RBP"/>
        <register name="R12"/>
        <register name="R13"/>
        <register name="R14"/>
        <register name="R15"/>
      </unaffected>
      <killedbycall>
        <register name="RAX"/>
        <register name="RDX"/>
      </killedbycall>
    </prototype>
  </default_proto>
</compiler_spec>"#;

        let doc = CspecDocument::parse_str(xml).expect("parse should succeed");
        assert_eq!(doc.stackpointer.as_deref(), Some("RSP"), "stackpointer");
        let proto = doc.default_proto.as_ref().expect("default_proto missing");
        assert_eq!(proto.name, "__stdcall");

        // float pentries are not in integer params
        let int_inputs: Vec<_> = proto
            .input
            .iter()
            .filter(|p| {
                if let CspecPentry::Register { metatype, .. } = p {
                    metatype.as_deref() != Some("float")
                } else {
                    true
                }
            })
            .collect();
        // RDI, RSI, RDX, RCX, R8, R9, stack pentry = 7
        assert_eq!(int_inputs.len(), 7, "expected 7 non-float input pentries");

        // Stack pentry exists
        let has_stack = proto
            .input
            .iter()
            .any(|p| matches!(p, CspecPentry::Stack { .. }));
        assert!(has_stack, "expected stack pentry in input");

        // Resolve against SLA register map
        let reg_map = make_x64_reg_map();
        let resolved = doc.resolve(&reg_map);
        assert_eq!(resolved.stack_pointer_offset, Some(0x20), "RSP offset");

        let rp = resolved.default_proto.expect("resolved proto");
        // Integer params: RDI=0x38, RSI=0x30, RDX=0x10, RCX=0x08, R8=0x80, R9=0x88
        assert_eq!(
            rp.int_param_offsets,
            vec![0x38, 0x30, 0x10, 0x08, 0x80, 0x88],
            "sysv integer param offsets"
        );
        assert_eq!(rp.return_offset, Some(0x00), "RAX return");
        assert_eq!(rp.stack_arg_base, Some(8), "stack arg base");
        assert_eq!(rp.extrapop, Some(8), "return-address stack size");
        assert!(rp.unaffected_offsets.contains(&0x20), "RSP is callee-saved");
        assert!(
            rp.killedbycall_offsets.contains(&0x00),
            "RAX is caller-saved"
        );
    }

    #[test]
    fn resolve_reg_offset_case_insensitive() {
        let mut reg_map = SlaRegisterMap::default();
        reg_map.insert("RAX".into(), (0x00, 8));
        assert_eq!(resolve_reg_offset("rax", &reg_map), Some(0x00));
        assert_eq!(resolve_reg_offset("RAX", &reg_map), Some(0x00));
    }

    #[test]
    fn resolves_joined_outputs_and_preserved_registers_as_return_live_outs() {
        let document = CspecDocument::parse_str(
            r#"<compiler_spec>
                <stackpointer register="sp"/>
                <default_proto><prototype name="test">
                    <output>
                        <pentry><addr space="join" piece1="r1" piece2="r0"/></pentry>
                        <pentry metatype="float"><register name="f0"/></pentry>
                    </output>
                    <unaffected><register name="saved"/></unaffected>
                </prototype></default_proto>
            </compiler_spec>"#,
        )
        .expect("parse prototype");
        let mut registers = SlaRegisterMap::from_iter([
            ("R0".into(), (0, 4)),
            ("R1".into(), (4, 4)),
            ("SP".into(), (8, 4)),
            ("F0".into(), (16, 8)),
            ("SAVED".into(), (24, 4)),
        ]);
        let resolve = |registers: &SlaRegisterMap| {
            document
                .resolve(registers)
                .default_proto
                .unwrap()
                .return_live_outs
        };
        assert_eq!(
            resolve(&registers),
            Some(vec![(0, 4), (4, 4), (8, 4), (16, 8), (24, 4)])
        );
        registers.remove("R1");
        assert_eq!(resolve(&registers), None);
    }
}

#[cfg(test)]
mod group_slot_tests {
    use super::*;
    use std::path::Path;

    fn specs_dir() -> Option<std::path::PathBuf> {
        let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fission-sleigh/specs/languages/x86");
        d.is_dir().then(|| d)
    }

    /// Win64 pairs each float pentry with an integer pentry via `<group>`, so
    /// the slot lists line up index-for-index.
    #[test]
    fn win64_groups_pair_xmm_with_int_per_slot() {
        let Some(dir) = specs_dir() else { return };
        let doc = CspecDocument::parse_file(&dir.join("x86-64-win.cspec")).expect("parse");
        let proto = doc.default_proto.expect("default_proto");
        let floats: Vec<_> = proto
            .input
            .iter()
            .filter_map(|p| match p {
                CspecPentry::Register {
                    name,
                    metatype,
                    group,
                    ..
                } if metatype.as_deref() == Some("float") => Some((name.clone(), *group)),
                _ => None,
            })
            .collect();
        assert_eq!(
            floats,
            vec![
                ("XMM0_Qa".to_string(), Some(0)),
                ("XMM1_Qa".to_string(), Some(1)),
                ("XMM2_Qa".to_string(), Some(2)),
                ("XMM3_Qa".to_string(), Some(3)),
            ],
        );
    }

    /// SysV groups nothing: the classes are independent sequences, so a float
    /// pentry carries no group and must not be read as slot 0's alternative.
    #[test]
    fn sysv_leaves_float_pentries_ungrouped() {
        let Some(dir) = specs_dir() else { return };
        let doc = CspecDocument::parse_file(&dir.join("x86-64-gcc.cspec")).expect("parse");
        let proto = doc.default_proto.expect("default_proto");
        assert!(proto.input.iter().all(|p| matches!(
            p,
            CspecPentry::Stack { .. } | CspecPentry::Register { group: None, .. }
        )));
    }
}

#[cfg(test)]
mod arm_stack_pentry_tests {
    use super::*;
    use std::path::Path;

    /// ARM's own `.cspec` says where stack-passed arguments begin, so the ABI
    /// data behind `param_5` is present in the resolved prototype.
    ///
    /// This pins the cspec half of the entry-stack recovery contract. The
    /// consumer must use this value together with the four resolved integer
    /// register slots and pointer size; it must not infer the base from an
    /// ARM-specific address pattern.
    #[test]
    fn arm_default_proto_declares_a_stack_argument_base() {
        let dir =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../fission-sleigh/specs/languages/ARM");
        assert!(
            dir.is_dir(),
            "ARM sleigh specs are committed and must be present: {dir:?}"
        );

        let doc = CspecDocument::parse_file(&dir.join("ARM.cspec")).expect("parse ARM.cspec");
        let proto = doc.default_proto.as_ref().expect("ARM default_proto");

        let stack_pentry = proto.input.iter().find_map(|pentry| match pentry {
            CspecPentry::Stack { offset } => Some(*offset),
            CspecPentry::Register { .. }
            | CspecPentry::RegisterRange { .. }
            | CspecPentry::OutputJoin { .. } => None,
        });
        assert_eq!(
            stack_pentry,
            Some(0),
            "ARM.cspec declares <addr offset=\"0\" space=\"stack\"/> for overflow args"
        );

        let mut reg_map = SlaRegisterMap::default();
        for i in 0..13_u64 {
            reg_map.insert(format!("r{i}"), (0x20 + i * 4, 4));
        }
        reg_map.insert("sp".into(), (0x54, 4));
        reg_map.insert("lr".into(), (0x58, 4));

        let resolved = doc.resolve(&reg_map);
        let rp = resolved
            .default_proto
            .expect("ARM prototype resolves against a register map");
        assert_eq!(
            rp.stack_arg_base,
            Some(0),
            "stack_arg_base is the value the abi.rs consumers would use"
        );
        assert_eq!(
            rp.extrapop,
            Some(0),
            "ARM pushes no return address on the stack"
        );
    }

    #[test]
    fn extrapop_unknown_hex_stack_offsets_comments_and_float_storage_parse_accurately() {
        let xml = r#"<compiler_spec>
  <stackpointer register="ESP" space="ram"/>
  <!-- <prototype name="__bogus" extrapop="99"><input><pentry><addr space="stack" offset="0x40"/></pentry></input></prototype> -->
  <default_proto>
    <prototype name="__stdcall" extrapop="unknown" stackshift="4">
      <input>
        <pentry minsize="1" maxsize="4"><addr space="stack" offset="0x10"/></pentry>
        <pentry minsize="1" maxsize="4"><addr space="stack" offset="-0x8"/></pentry>
      </input>
      <output>
        <pentry minsize="4" maxsize="8" storage="float"><register name="ST0"/></pentry>
        <pentry minsize="1" maxsize="4"><register name="EAX"/></pentry>
      </output>
    </prototype>
  </default_proto>
</compiler_spec>"#;

        let doc = CspecDocument::parse_str(xml).expect("parse cspec");
        assert!(doc.prototypes.iter().all(|p| p.name != "__bogus"));
        let raw = doc.default_proto.as_ref().expect("default_proto");
        assert_eq!(raw.extrapop, None);
        assert_eq!(
            raw.input,
            vec![
                CspecPentry::Stack { offset: 0x10 },
                CspecPentry::Stack { offset: -0x8 },
            ]
        );

        let mut reg_map = SlaRegisterMap::default();
        reg_map.insert("ESP".into(), (0x10, 4));
        reg_map.insert("EAX".into(), (0x00, 4));
        reg_map.insert("ST0".into(), (0x1100, 10));
        let resolved = doc.resolve(&reg_map);
        let rp = resolved.default_proto.expect("resolved");
        assert_eq!(rp.extrapop, None);
        assert_eq!(rp.stack_arg_base, Some(0x10));
        assert_eq!(rp.return_offset, Some(0x00));
        assert_eq!(rp.float_return_offset, Some(0x1100));
    }

    /// SPARC's `.cspec` lists where a hidden struct-return pointer lives (a
    /// stack `<pentry storage="hiddenret">`) before the parameters' stack
    /// pentry. That slot holds no parameter: counting stack arguments from it
    /// put SPARC64's seventh argument at `param_31`.
    #[test]
    fn hidden_return_stack_slot_is_not_the_stack_argument_base() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<compiler_spec>
  <stackpointer register="sp" space="ram"/>
  <default_proto>
    <prototype name="__stdcall" extrapop="0" stackshift="0">
      <input>
        <pentry minsize="8" maxsize="8" storage="hiddenret"><addr offset="0x7ef" space="stack"/></pentry>
        <pentry minsize="1" maxsize="8" extension="inttype"><register name="o0"/></pentry>
        <pentry minsize="1" maxsize="500" align="8"><addr offset="0x8af" space="stack"/></pentry>
      </input>
      <output>
        <pentry minsize="1" maxsize="8"><register name="o0"/></pentry>
      </output>
    </prototype>
  </default_proto>
</compiler_spec>"#;
        let doc = CspecDocument::parse_str(xml).expect("parse cspec");
        let mut reg_map = SlaRegisterMap::default();
        reg_map.insert("sp".into(), (0x70, 8));
        reg_map.insert("o0".into(), (0x40, 8));
        let rp = doc.resolve(&reg_map).default_proto.expect("resolved");
        assert_eq!(rp.stack_arg_base, Some(0x8af));
        assert_eq!(rp.int_param_offsets, vec![0x40]);
    }
}

/// Seed [`NirRenderOptions`] from a loaded binary and populate SLA register map.
///
/// Prefer this over bare [`NirRenderOptions::from_loaded_binary`] when register
/// naming / cspec data is needed (the core constructor stays resource-free).
///
/// The seeded options are a function of the binary's inner data: its symbol,
/// string and function tables become `global_names`, which is thousands of
/// entries on a real binary. Every function render and every callee preview
/// asked for them, so they are kept per inner-data snapshot and copied out.
pub fn seed_nir_render_options(binary: &fission_loader::loader::LoadedBinary) -> NirRenderOptions {
    let cached = SEEDED_OPTIONS
        .lock()
        .expect("seeded options cache poisoned")
        .iter()
        .find(|(snapshot, _)| binary.is_inner_snapshot(snapshot))
        .map(|(_, options)| std::sync::Arc::clone(options));
    let seeded = match cached {
        Some(seeded) => seeded,
        None => {
            let mut options = NirRenderOptions::from_loaded_binary(binary);
            apply::ensure_sla_register_map(&mut options);
            if options.calling_convention == CallingConvention::Generic {
                apply::ensure_cspec(&mut options, &SlaRegisterMap::default());
            }
            let seeded = std::sync::Arc::new(options);
            let mut cache = SEEDED_OPTIONS
                .lock()
                .expect("seeded options cache poisoned");
            // A snapshot nobody holds any more can never be asked for again.
            cache.retain(|(snapshot, _)| snapshot.strong_count() > 0);
            if cache.len() >= SEEDED_OPTIONS_KEPT {
                cache.remove(0);
            }
            cache.push((binary.inner_snapshot(), std::sync::Arc::clone(&seeded)));
            seeded
        }
    };
    let mut options = (*seeded).clone();
    // Read from the environment per call, as `from_loaded_binary` does.
    options.selection_axis = fission_midend_core::ir::SelectionAxis::from_env();
    options
}

/// A namer that tells `binary`'s stack and frame registers from the others by
/// the language's register model alone.
///
/// It answers for them as one made from [`seed_nir_render_options`] does, may
/// name a part of a vector register differently, and knows no parameter or
/// return registers. Those options take, and keep, a copy of the image's
/// symbols and strings and of the register map.
pub fn register_namer_for_binary(binary: &fission_loader::loader::LoadedBinary) -> RegisterNamer {
    let language_id = binary
        .load_spec()
        .map(|spec| spec.pair.language_id.as_str().to_string())
        .or_else(|| binary.sleigh_language_id().map(str::to_string));
    RegisterNamer::from_options(&NirRenderOptions {
        calling_convention: NirRenderOptions::calling_convention_of(binary),
        language_id,
        is_64bit: binary.is_64bit,
        pointer_size: if binary.is_64bit { 8 } else { 4 },
        is_big_endian: !binary.is_little_endian(),
        ..NirRenderOptions::default()
    })
}

type SeededOptions = (
    std::sync::Weak<fission_loader::loader::types::LoadedBinaryInner>,
    std::sync::Arc<NirRenderOptions>,
);

/// Snapshots kept: a session works on one binary at a time, a few at most.
const SEEDED_OPTIONS_KEPT: usize = 4;

static SEEDED_OPTIONS: std::sync::Mutex<Vec<SeededOptions>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
mod register_namer_tests {
    use super::*;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};
    use fission_pcode_ir::Varnode;
    use fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID;

    /// The register model alone says as much about the stack and frame
    /// registers as the seeded options do.
    #[test]
    fn a_binarys_namer_tells_the_registers_the_seeded_one_does() {
        for (language, is_64bit) in [
            ("x86:LE:64:default", true),
            ("x86:LE:32:default", false),
            ("AARCH64:LE:64:v8A", true),
            ("ARM:LE:32:v8", false),
        ] {
            let binary = LoadedBinaryBuilder::new("namer.elf".into(), DataBuffer::Heap(vec![]))
                .format("ELF")
                .arch_spec(language)
                .is_64bit(is_64bit)
                .build()
                .expect("fixture should build");
            let seeded = RegisterNamer::from_options(&seed_nir_render_options(&binary));
            let namer = register_namer_for_binary(&binary);
            let model = register_model_for_language(language).expect("register model");
            let (mut stack, mut frame) = (0, 0);
            for (offset, own_size) in model.to_offset_map().into_keys() {
                for size in [1, 2, 4, 8, own_size] {
                    let vn = Varnode {
                        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                        offset,
                        size,
                        is_constant: false,
                        constant_val: 0,
                    };
                    let is_stack = namer.is_stack_pointer_varnode(&vn);
                    let is_frame = namer.is_frame_pointer_varnode(&vn);
                    assert_eq!(is_stack, seeded.is_stack_pointer_varnode(&vn), "{vn:?}");
                    assert_eq!(is_frame, seeded.is_frame_pointer_varnode(&vn), "{vn:?}");
                    stack += usize::from(is_stack);
                    frame += usize::from(is_frame);
                }
            }
            assert!(stack > 0 && frame > 0, "{language}");
        }
    }
}

#[cfg(test)]
mod seeded_options_tests {
    use super::seed_nir_render_options;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

    fn binary() -> fission_loader::loader::LoadedBinary {
        let mut binary = LoadedBinaryBuilder::new("seeded.elf".into(), DataBuffer::Heap(vec![]))
            .format("ELF")
            .build()
            .expect("fixture should build");
        binary.global_symbols.insert(0x4000, "first".to_string());
        binary
    }

    /// Asking twice for an unchanged binary gives the same options.
    #[test]
    fn an_unchanged_binary_seeds_the_same_options() {
        let binary = binary();
        let first = seed_nir_render_options(&binary);
        let second = seed_nir_render_options(&binary);
        assert_eq!(first, second);
        assert_eq!(
            first.global_names.get(&0x4000).map(String::as_str),
            Some("first")
        );
    }

    /// The kept options belong to one snapshot of the binary: a symbol added
    /// afterwards must show up, and a clone taken before the change must
    /// keep seeing the options of its own snapshot.
    #[test]
    fn a_changed_binary_is_seeded_again() {
        let mut binary = binary();
        let before = binary.clone();
        let stale = seed_nir_render_options(&binary);
        assert!(!stale.global_names.contains_key(&0x5000));

        binary.global_symbols.insert(0x5000, "second".to_string());

        let fresh = seed_nir_render_options(&binary);
        assert_eq!(
            fresh.global_names.get(&0x5000).map(String::as_str),
            Some("second")
        );
        assert!(
            !seed_nir_render_options(&before)
                .global_names
                .contains_key(&0x5000)
        );
    }

    /// The same change made while no other handle shares the data mutates in
    /// place as far as the caller can tell; the snapshot token must still
    /// tell the two states apart.
    #[test]
    fn an_in_place_change_is_seeded_again() {
        let mut binary = binary();
        assert!(
            !seed_nir_render_options(&binary)
                .global_names
                .contains_key(&0x6000)
        );
        binary.global_symbols.insert(0x6000, "third".to_string());
        assert_eq!(
            seed_nir_render_options(&binary)
                .global_names
                .get(&0x6000)
                .map(String::as_str),
            Some("third")
        );
    }

    #[test]
    fn rare_languages_seed_sla_registers_without_x86_pollution() {
        use fission_core::architecture::{
            ArchitectureDescriptor, BinaryLoadSpec, CompilerSpecId, GhidraLanguageId,
            LanguageCompilerSpecPair,
        };

        for (lang_id, compiler_id, bitness, is_be, expected_reg, expected_ptr_size) in [
            ("RISCV:LE:64:default", "gcc", 64u8, false, "a0", 8u32),
            ("sparc:BE:64:default", "default", 64u8, true, "o0", 8u32),
            ("eBPF:BE:64:default", "default", 64u8, true, "r1", 8u32),
            ("6502:LE:16:default", "default", 16u8, false, "a", 2u32),
        ] {
            let binary = LoadedBinaryBuilder::new("rare.elf".into(), DataBuffer::Heap(vec![]))
                .format("ELF")
                .architecture(ArchitectureDescriptor {
                    processor: "test".to_string(),
                    endian: if is_be { "big" } else { "little" }.to_string(),
                    bitness,
                    variant: "default".to_string(),
                    abi: None,
                    raw_machine: "ELF".to_string(),
                })
                .load_spec(BinaryLoadSpec {
                    format: "ELF".to_string(),
                    image_base: 0,
                    pair: LanguageCompilerSpecPair {
                        language_id: GhidraLanguageId(lang_id.to_string()),
                        compiler_spec_id: CompilerSpecId(compiler_id.to_string()),
                    },
                    preferred: true,
                    source: "test".to_string(),
                })
                .build()
                .expect("fixture should build");

            let opts = seed_nir_render_options(&binary);
            // Which convention these languages get is `NirRenderOptions`'
            // choice (the format's fallback until a measurement moves them);
            // the register model below comes from the language either way.
            assert_eq!(opts.pointer_size, expected_ptr_size, "{lang_id}");
            let sla_map = opts
                .sla_register_map
                .as_ref()
                .expect("sla_register_map seeded");
            assert!(
                sla_map.values().any(|name| name == expected_reg),
                "{lang_id} should contain {expected_reg}, got {sla_map:?}"
            );
            assert!(
                !sla_map
                    .values()
                    .any(|name| matches!(name.as_str(), "rax" | "esp")),
                "{lang_id} leaked x86 registers into sla_register_map: {sla_map:?}"
            );
        }
    }

    #[test]
    fn resolve_prototype_populates_float_param_regs_for_grouped_non_x86_abis() {
        use crate::{CspecPentry, CspecPrototype, SlaRegisterMap, resolve_prototype};

        let mut reg_map = SlaRegisterMap::default();
        reg_map.insert("a0".to_string(), (0x20, 8));
        reg_map.insert("a1".to_string(), (0x28, 8));
        reg_map.insert("f12".to_string(), (0x1060, 8));
        reg_map.insert("f12_s".to_string(), (0x1060, 4));
        reg_map.insert("f13".to_string(), (0x1068, 8));
        reg_map.insert("q12".to_string(), (0x1060, 16));
        reg_map.insert("r29".to_string(), (0xe8, 8));

        let proto = CspecPrototype {
            name: "__stdcall".to_string(),
            extrapop: Some(0),
            input: vec![
                CspecPentry::Register {
                    name: "f12".to_string(),
                    metatype: Some("float".to_string()),
                    storage: None,
                    group: Some(0),
                },
                CspecPentry::Register {
                    name: "a0".to_string(),
                    metatype: None,
                    storage: None,
                    group: Some(0),
                },
                CspecPentry::Register {
                    name: "f13".to_string(),
                    metatype: Some("float".to_string()),
                    storage: None,
                    group: Some(1),
                },
                CspecPentry::Register {
                    name: "a1".to_string(),
                    metatype: None,
                    storage: None,
                    group: Some(1),
                },
            ],
            output: Vec::new(),
            unaffected: Vec::new(),
            killedbycall: Vec::new(),
        };

        let resolved = resolve_prototype(&proto, Some(0xe8), Some("r29"), &reg_map);
        assert!(resolved.float_shares_int_slots);
        assert_eq!(resolved.float_param_offsets, vec![0x1060, 0x1068]);
        assert_eq!(resolved.float_param_regs.len(), 2);
        // Primary cspec name comes first, then same-offset aliases sorted deterministically.
        assert_eq!(resolved.float_param_regs[0][0].name, "f12");
        assert_eq!(resolved.float_param_regs[0][0].bits, 64);
        assert!(
            resolved.float_param_regs[0]
                .iter()
                .any(|r| r.name == "f12_s" && r.bits == 32)
        );
        assert!(
            resolved.float_param_regs[0]
                .iter()
                .any(|r| r.name == "q12" && r.bits == 128)
        );
        assert_eq!(resolved.float_param_regs[1][0].name, "f13");
    }

    #[test]
    fn parses_register_space_pentry_bank_with_align_and_maxsize() {
        use crate::{CspecDocument, SlaRegisterMap, resolve_prototype};
        let xml = r#"
<compiler_spec>
  <default_proto>
    <prototype name="__wasm" extrapop="0" stackshift="0">
      <input>
        <pentry minsize="1" maxsize="16000" align="16">
          <addr offset="0x100000" space="register"/>
        </pentry>
      </input>
      <output>
        <pentry minsize="1" maxsize="4"><register name="ri0"/></pentry>
      </output>
    </prototype>
  </default_proto>
</compiler_spec>
"#;
        let doc = CspecDocument::parse_str(xml).expect("parse cspec");
        let proto = doc.default_proto.expect("default_proto");
        let mut reg_map = SlaRegisterMap::default();
        reg_map.insert("ri0".to_string(), (0x1000, 4));
        let resolved = resolve_prototype(&proto, None, None, &reg_map);
        assert_eq!(resolved.int_param_offsets.len(), 64);
        assert_eq!(resolved.int_param_offsets[0], 0x100000);
        assert_eq!(resolved.int_param_offsets[1], 0x100010);
        assert_eq!(resolved.int_param_offsets[63], 0x100000 + 63 * 16);
        assert_eq!(resolved.return_offset, Some(0x1000));
    }
}
