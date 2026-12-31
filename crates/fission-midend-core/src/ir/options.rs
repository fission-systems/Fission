use super::*;
use fission_loader::loader::types::LoaderSymbolKind;

/// The language the final surface is printed in.
///
/// There is one output surface (ADR 0015): one structured tree, after HIR
/// presentation. This selects only the syntax that tree is printed in; it
/// changes no structuring, normalization or presentation decision, so the
/// statements and their order are the same in every language. C is the
/// default and the scored surface.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum OutputLanguage {
    #[default]
    C,
    Go,
    Rust,
    Python,
    /// Experimental textual LLVM IR (ADR 0037). Not a semantic-equivalence
    /// claim; the module is only checked for IR well-formedness.
    #[serde(rename = "llvm-ir")]
    LlvmIr,
}

impl OutputLanguage {
    /// Every language, in the order the CLI lists them.
    pub const ALL: [Self; 5] = [Self::C, Self::Go, Self::Rust, Self::Python, Self::LlvmIr];

    /// The spelling the CLI flag and the JSON contract use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Go => "go",
            Self::Rust => "rust",
            Self::Python => "python",
            Self::LlvmIr => "llvm-ir",
        }
    }

    /// Inverse of [`Self::as_str`].
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|language| language.as_str() == name)
    }
}

/// What a structuring is being selected *for*.
///
/// There is one output surface and one structuring per function, selected
/// on `NodeEstimate`. `Jumps` is the pre-2026-09-06 objective, kept as an
/// explicit option so a caller (or a measurement) can ask for it; nothing in
/// the pipeline selects it on its own any more. It lives on the render
/// options rather than in an environment variable so the choice travels with
/// the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum SelectionAxis {
    /// Fewest CFG nodes as Joern counts them -- the axis VJ-GED scores.
    /// Keeps a jump when removing it would cost more than it saves.
    #[default]
    NodeEstimate,
    /// Fewest jumps. Easier to read, and what this pipeline optimised for
    /// everywhere before the node model was fitted.
    Jumps,
}

/// The axis does the driver assignment on its own. Measured by recording
/// which alternative structurer wins under each, over two binaries:
///
/// ```text
///                          libopencm3   crazyflie
///   Jumps          DREAM            12          14
///                  DREAM-hier        6           7
///                  MatchFold        10          13
///                  baseline kept     1           5
///
///   NodeEstimate   baseline kept    24          35
///                  DREAM             2           3
///                  MatchFold         3           1
/// ```
///
/// DREAM exists to eliminate jumps, so it wins where jumps are what is
/// counted. Under `NodeEstimate` the baseline linear/SESE structuring is
/// already the fewest-node answer 83-90% of the time and the alternatives
/// are refused. Assigning drivers to layers by hand would only restate
/// this.

impl SelectionAxis {
    /// `FISSION_SELECT_BY_NODE_ESTIMATE=0` restores the pre-2026-09-06 rule.
    pub fn from_env() -> Self {
        static AXIS: std::sync::OnceLock<SelectionAxis> = std::sync::OnceLock::new();
        *AXIS.get_or_init(|| match std::env::var("FISSION_SELECT_BY_NODE_ESTIMATE") {
            Ok(v) if matches!(v.as_str(), "0" | "false" | "FALSE" | "no" | "NO") => Self::Jumps,
            _ => Self::NodeEstimate,
        })
    }
}

/// Deterministic work limits for the decompilation pipeline.
///
/// Each limit counts a unit of work, never elapsed time, so how far an attempt
/// gets -- and therefore the decompiled output -- does not depend on machine
/// speed or load. They bound super-linear searches; a function that reaches
/// one takes the pipeline's existing fail-closed or degraded path for that
/// stage. The defaults are the values these limits had as module constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ResourceLimits {
    /// Checkpoint calls across one whole structuring attempt, counted from the
    /// start of `CollapseDriver::run` by every `IfLoweringBudget` and the
    /// direct loop-lowering checkpoints together.
    pub structuring_total_work: u64,
    /// Checkpoint calls inside one `try_lower_*` condition-recovery attempt.
    pub condition_recovery_subcalls: usize,
    /// SESE region-proof attempts before structuring gives up the region.
    pub sese_region_proof_calls: u64,
    /// Varnode-lowering steps within one call trace before lowering stops
    /// following definitions.
    pub varnode_lowering_work: u64,
    // The three stage budgets below fail the whole function closed (typed
    // `budget_exhausted`, assembly fallback) instead of degrading one region:
    // they bound stages that had only the wall-clock timeout before.
    /// P-code to NIR: lowering-site visits plus varnode-lowering steps,
    /// counted across the whole function (every trial and retry).
    pub nir_build_work: u64,
    /// Normalization: statements visited, summed over every pass run.
    pub normalize_work: u64,
    /// Printing: bytes of rendered pseudocode.
    pub render_work: u64,
}

impl ResourceLimits {
    pub const DEFAULT: Self = Self {
        structuring_total_work: 200_000,
        condition_recovery_subcalls: 512,
        sese_region_proof_calls: 20_000,
        varnode_lowering_work: 20_000,
        nir_build_work: DEFAULT_NIR_BUILD_WORK,
        normalize_work: DEFAULT_NORMALIZE_WORK,
        render_work: DEFAULT_RENDER_WORK,
    };

    /// The stage budgets, in the form the work meter takes.
    pub fn stage_limits(&self) -> fission_core::work_budget::StageWorkLimits {
        fission_core::work_budget::StageWorkLimits {
            nir_build: self.nir_build_work,
            normalize: self.normalize_work,
            render: self.render_work,
        }
    }
}

// About ten times the largest use measured over the 13,276 functions of the
// FreshBench sample corpus (27 binaries, x86/x86-64/ARM/AArch64, O0-O3):
// nir_build 983,735, normalize 849,911, render 201,384. With these values no
// function there changes outcome; they stop only inputs far past that.
const DEFAULT_NIR_BUILD_WORK: u64 = 10_000_000;
const DEFAULT_NORMALIZE_WORK: u64 = 10_000_000;
const DEFAULT_RENDER_WORK: u64 = 2_000_000;

impl Default for ResourceLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl ResourceLimits {
    /// These limits with every override the user set applied; limits the
    /// overrides leave unset keep their current value.
    pub fn with_overrides(self, overrides: &fission_core::WorkLimitOverrides) -> Self {
        Self {
            structuring_total_work: overrides
                .structuring_total_work
                .unwrap_or(self.structuring_total_work),
            condition_recovery_subcalls: overrides
                .condition_recovery_subcalls
                .unwrap_or(self.condition_recovery_subcalls),
            sese_region_proof_calls: overrides
                .sese_region_proof_calls
                .unwrap_or(self.sese_region_proof_calls),
            varnode_lowering_work: overrides
                .varnode_lowering_work
                .unwrap_or(self.varnode_lowering_work),
            nir_build_work: overrides.nir_build_work.unwrap_or(self.nir_build_work),
            normalize_work: overrides.normalize_work.unwrap_or(self.normalize_work),
            render_work: overrides.render_work.unwrap_or(self.render_work),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
pub struct NirRenderOptions {
    pub pe_x64_only: bool,
    pub is_64bit: bool,
    #[serde(default)]
    pub is_big_endian: bool,
    pub pointer_size: u32,
    pub format: String,
    pub image_base: u64,
    pub sections: Vec<(u64, u64)>,
    pub region_linearize_structuring: bool,
    pub force_linear_structuring: bool,
    #[serde(default)]
    pub structuring_engine: StructuringEngineKind,
    /// Which objective alternative structurings are judged against.
    #[serde(default)]
    pub selection_axis: SelectionAxis,
    /// Syntax of the printed surface; see [`OutputLanguage`].
    #[serde(default)]
    pub output_language: OutputLanguage,
    /// The printed function will share a translation unit with others, which
    /// declares each name once (`decomp --project`). A name followed through
    /// typedefs is checked against one function only, so it is not followed.
    #[serde(default)]
    pub shared_translation_unit: bool,
    /// Deterministic work limits; see [`ResourceLimits`].
    #[serde(default)]
    pub resource_limits: ResourceLimits,
    #[serde(default)]
    pub conservative_irreducible_fallback: bool,
    #[serde(default)]
    pub is_data_ref_origin: bool,
    /// Address → symbol name for IAT slots and global data symbols.
    /// Used to replace `DAT_<addr>` with the actual symbol name in decompiled output.
    #[serde(default)]
    pub global_names: SharedMap<u64, String>,
    /// Indirect pointer slots referring to a data object defined in this image.
    /// An unresolved weak import can remain null at runtime.
    #[serde(default)]
    pub indirect_global_names: SharedMap<u64, String>,
    /// Address → global data object byte size when loader metadata provides it.
    #[serde(default)]
    pub global_sizes: SharedMap<u64, u64>,
    /// Relocation use-site address → referenced symbol name.
    #[serde(default)]
    pub relocation_names: SharedMap<u64, String>,
    /// Function name → the declaration somebody wrote for it, already
    /// rendered as C: `int list_sum(const Node *head)`.
    ///
    /// Explicit signatures are emitted verbatim and take precedence over
    /// prototypes inferred from call sites.
    #[serde(default)]
    pub declared_signatures: SharedMap<String, String>,
    /// Source-level callable signatures for named function-pointer aliases
    /// recovered from debug information. The renderer uses these to emit
    /// `typedef int (*alias)(int, int);` instead of reducing the alias to its
    /// machine-width pointer representation.
    #[serde(default)]
    pub function_type_aliases: SharedMap<String, NirFunctionType>,
    /// Calling convention used to identify parameter registers.
    /// Auto-detected from binary format in `from_loaded_binary`; can be overridden.
    #[serde(default)]
    pub calling_convention: CallingConvention,
    /// Selected SLEIGH language ID (`processor:endian:size:variant`), when known from the loader
    /// or `--language`.
    #[serde(default)]
    pub language_id: Option<String>,
    /// Selected Ghidra compiler spec ID (e.g. `"default"`, `"gcc"`, `"windows"`), when known.
    #[serde(default)]
    pub compiler_spec_id: Option<String>,
    /// User-defined p-code operations (<userop_head> index -> name)
    #[serde(default)]
    pub userops: SharedMap<u32, String>,
    /// The user operations of [`Self::userops`] that are not calls, by index
    /// (`fission_sleigh::runtime::userop_classes`). Every other one may do
    /// what a call does.
    #[serde(default)]
    pub userop_classes: SharedMap<u32, fission_pcode_ir::UseropClass>,
    /// Ghidra-style .cspec-resolved integer parameter register offsets (REGISTER-space).
    ///
    /// Set by `fission-decompiler` (or tests via `cspec::apply`) after resolving `.cspec`
    /// prototype register names against the SLA `ELEM_VARNODE_SYM` register map.
    /// Order matches the prototype `<input>` pentry order (float slots excluded).
    #[serde(default)]
    pub cspec_param_offsets: Option<Vec<u64>>,
    /// Ghidra-style .cspec-resolved *float* parameter register offsets
    /// (REGISTER-space) -- the `metatype="float"` pentries
    /// `cspec_param_offsets` excludes.
    ///
    /// Pairs with `cspec_float_shares_int_slots`, which says whether index i
    /// here names the same parameter slot as index i in `cspec_param_offsets`.
    #[serde(default)]
    pub cspec_float_param_offsets: Option<Vec<u64>>,
    /// `.cspec`/`.sla`-resolved register aliases and widths per float/vector
    /// parameter slot, parallel to `cspec_float_param_offsets`.
    #[serde(default)]
    pub cspec_float_param_regs: Option<Vec<Vec<crate::FloatParamReg>>>,
    /// True when the prototype's `<group>` elements pair each float parameter
    /// register with an integer one, making the two offset lists alternatives
    /// for one slot (Win64) rather than independent sequences (SysV).
    #[serde(default)]
    pub cspec_float_shares_int_slots: bool,
    /// Stack base offset where stack arguments begin (from .cspec `<addr space="stack" offset=...>`).
    #[serde(default)]
    pub cspec_stack_arg_base: Option<i64>,
    /// REGISTER-space offset of the architecture stack pointer resolved from `.cspec`.
    ///
    /// Heritage uses this identity to distinguish signed stack-relative memory
    /// locations from absolute RAM locations without encoding an ISA-specific
    /// register name in the SSA implementation.
    #[serde(default, skip)]
    pub cspec_stack_pointer_offset: Option<u64>,
    /// REGISTER-space offsets preserved by the callee according to the
    /// active `.cspec` prototype.  Stack-frame recovery uses this model fact
    /// to recognize register-save scaffolding without spelling ISA register
    /// names in the semantic pipeline.
    #[serde(default, skip)]
    pub cspec_unaffected_offsets: Vec<u64>,
    /// Return-address stack size from .cspec prototype (`extrapop` / `stackshift`).
    ///
    /// Converts pre-call RSP-relative displacements into Ghidra stack-space offsets:
    /// `ghidra_offset = rsp_displacement + cspec_extrapop`.
    #[serde(default)]
    pub cspec_extrapop: Option<i64>,
    /// Ghidra-style SLA register map: REGISTER-space `(offset, size)` → hardware register name.
    ///
    /// Inverted from the `ELEM_VARNODE_SYM` table in the compiled `.sla` file.
    /// When populated, used by [`RegisterNamer`] as the primary offset→name table.
    /// primary offset→name lookup — replacing hardcoded architecture-specific offset tables.
    /// Covers all architectures uniformly (x86, AARCH64, ARM, MIPS, PowerPC, RISC-V, etc.).
    #[serde(default, skip)]
    pub sla_register_map: Option<SharedMap<(u64, u32), String>>,

    /// Ghidra `.cspec` primary return register offset (REGISTER-space).
    #[serde(default, skip)]
    pub cspec_return_offset: Option<u64>,

    /// The second integer return register, for results twice the register
    /// width.
    #[serde(default, skip)]
    pub cspec_return_second_offset: Option<u64>,

    /// Ghidra `.cspec` float/double return register offset (REGISTER-space),
    /// e.g. x86's `ST0`. Distinct from `cspec_return_offset` -- a function
    /// returns through one or the other depending on its return type.
    #[serde(default, skip)]
    pub cspec_float_return_offset: Option<u64>,

    /// ABI register byte ranges live at return. Sent to the NIR worker for
    /// raw p-code optimization. An unresolved ABI uses conservative liveness.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cspec_return_live_outs: Option<Vec<(u64, u32)>>,

    /// Ghidra `.cspec`/`.pspec` return-target (link register) offset when resolved.
    #[serde(default, skip)]
    pub cspec_return_target: Option<(u64, u32)>,

    /// Target symbol names for the `.cspec` `<callfixup name="alloca_probe">`
    /// entry (`__chkstk`/`__alloca_probe`/... on x86win, leading underscores
    /// already stripped), when resolved. Empty when not loaded -- callers
    /// needing chkstk32-style detection fall back to a hardcoded default
    /// list in that case (see `entry_analysis.rs`), so synthetic-options
    /// unit tests that never populate this field keep working unmodified.
    #[serde(default)]
    pub cspec_alloca_probe_targets: Vec<String>,

    /// Names covered by the compiler's `x86_return_thunk` callfixup, whose
    /// body is a plain `return`: a jump to one of them returns.
    #[serde(default)]
    pub cspec_return_thunk_targets: Vec<String>,

    // ── .pspec-derived fields ─────────────────────────────────────────────────
    /// Authoritative program counter register name from `.pspec` `<programcounter register="..."/>`.
    ///
    /// Examples: `"RIP"` (x86-64), `"pc"` (ARM/MIPS/AArch64), `"PC"` (PowerPC).
    /// Used to recognize and rewrite PC-relative addressing patterns in NIR output.
    #[serde(default, skip)]
    pub pspec_programcounter: Option<String>,

    /// Tracked register constants from `.pspec` `<context_data><tracked_set>`.
    ///
    /// Ghidra propagates these as constants throughout all functions.  The canonical
    /// case is `("DF", 0)` on x86/x86-64, which collapses direction-flag-dependent
    /// string operations (e.g. `MOVSD`/`MOVSB` in REP form) to their single-direction
    /// form.  Set by `fission-decompiler` alongside the `.cspec` overrides.
    ///
    /// Format: `(register_name, constant_value)` pairs.
    #[serde(default, skip)]
    pub pspec_tracked_context: Vec<(String, u64)>,

    /// Hidden register names from `.pspec` `<register_data><register hidden="true"/>`.
    ///
    /// These are SLEIGH-internal context variables (e.g. `bit64`, `segover`,
    /// `repneprefx`, `rexWprefix`, `rexBprefix`, `xmmTmp1`) that should never
    /// appear in decompiled output.  The NIR builder uses this set to filter
    /// register-space varnodes that map to hidden registers.
    #[serde(default, skip)]
    pub pspec_hidden_registers: std::collections::HashSet<String>,

    /// Register names from `.pspec` `<incidentalcopy>`.
    ///
    /// A COPY into one of these registers is bookkeeping, not evidence that the
    /// register carries the function's output (Ghidra's semantics). On x86 these
    /// are the x87 stack registers `ST0`..`ST7`, which the physical-stack model
    /// rotates on every push, pop and `FNINIT`.
    #[serde(default, skip)]
    pub pspec_incidental_copy_registers: std::collections::HashSet<String>,

    /// Userop names whose `.cspec` `<callotherfixup>` has no modeled effect
    /// (empty/comment-only body, or only identity register copies).
    ///
    /// Ghidra's contract: the fixup body is what the decompiler sees in place
    /// of the CALLOTHER, so an empty body or `r0 = r0;` means the op has no
    /// effect the decompiler models. x86 declares `x87CheckPending`
    /// (delivery of a pending unmasked x87 exception) and ARM/MIPS declare
    /// `setISAMode` (decoder-only mode switch); the emulator still executes
    /// them.
    #[serde(default, skip)]
    pub cspec_callother_noops: std::collections::HashSet<String>,
    /// `.cspec` `<fission_register_state><entry>`: `(register, mask, value)`
    /// bits the calling convention fixes at function entry (x86: an empty x87
    /// stack with TOP = 0).
    #[serde(default, skip)]
    pub cspec_entry_register_bits: Vec<(String, u64, u64)>,
    /// `.cspec` `<fission_register_state><callreturn>`: the alternative states
    /// a call may return in, each a list of `(register, mask, value)` bits that
    /// hold together. Empty: nothing is known after a call.
    #[serde(default, skip)]
    pub cspec_call_return_register_bits: Vec<Vec<(String, u64, u64)>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum FormatFamily {
    Pe,
    Elf,
    MachO,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AdmissionClass {
    PreviewUnsupported,
    PeX86PreviewOnly,
    PeX64Auto,
    GenericPreviewOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StructuringBudgetClass {
    None,
    PeX86Conditional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
pub enum StructuringEngineKind {
    LegacyScored,
    #[default]
    GraphCollapseV1,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirAdmissionFacts {
    pub block_count: usize,
    pub op_count: usize,
    pub max_multiequal_fanin: usize,
}

impl NirAdmissionFacts {
    /// Build admission facts from precomputed p-code shape metrics.
    ///
    /// Callers that have a `PcodeFunction` should use the pcode-side adapter
    /// (`fission_pcode::midend::nir_admission_facts_from_pcode`) so this crate
    /// stays free of a reverse dependency on the lifter IR.
    pub fn from_counts(block_count: usize, op_count: usize, max_multiequal_fanin: usize) -> Self {
        Self {
            block_count,
            op_count,
            max_multiequal_fanin,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TargetProfile {
    pub format_family: FormatFamily,
    pub pointer_width: u32,
    pub admission_class: AdmissionClass,
    pub structuring_budget_class: StructuringBudgetClass,
    pub worker_eligible: bool,
    pub preview_eligible: bool,
}

impl TargetProfile {
    pub fn from_binary(binary: &LoadedBinary, pe_format_gate_enabled: bool) -> Self {
        let language = binary.sleigh_language_id().unwrap_or(&binary.arch_spec);
        Self::from_format(
            &binary.format,
            if binary.is_64bit { 64 } else { 32 },
            pe_format_gate_enabled,
            language.to_ascii_uppercase().starts_with("X86:"),
        )
    }

    pub fn from_options(options: &NirRenderOptions) -> Self {
        // The convention, not `language_id`: every options value carries one,
        // and options built in code (tests, workers) leave the language unset.
        Self::from_format(
            &options.format,
            options.pointer_size.saturating_mul(8),
            options.pe_x64_only,
            options.calling_convention.is_x86(),
        )
    }

    /// The PE classes (`PeX64Auto`, `PeX86PreviewOnly`, the PE x86
    /// structuring budget, the out-of-process worker) are x86 facts: a PE for
    /// another processor (ARM64, ARM) is previewed like any other target.
    pub fn from_format(
        format: &str,
        pointer_width: u32,
        pe_format_gate_enabled: bool,
        is_x86_language: bool,
    ) -> Self {
        let format_upper = format.to_ascii_uppercase();
        let format_family = if format_upper.starts_with("PE") {
            FormatFamily::Pe
        } else if format_upper.starts_with("ELF") {
            FormatFamily::Elf
        } else if format_upper.starts_with("MACHO") || format_upper.starts_with("MACH-O") {
            FormatFamily::MachO
        } else {
            FormatFamily::Other
        };

        let preview_eligible = !pe_format_gate_enabled || format_family == FormatFamily::Pe;
        let x86_pe = format_family == FormatFamily::Pe && is_x86_language;
        let worker_eligible = preview_eligible && x86_pe && pointer_width == 64;
        let structuring_budget_class = if preview_eligible && x86_pe && pointer_width == 32 {
            StructuringBudgetClass::PeX86Conditional
        } else {
            StructuringBudgetClass::None
        };
        let admission_class = match (preview_eligible, x86_pe, pointer_width) {
            (false, _, _) => AdmissionClass::PreviewUnsupported,
            (true, true, 64) => AdmissionClass::PeX64Auto,
            (true, true, 32) => AdmissionClass::PeX86PreviewOnly,
            (true, _, _) => AdmissionClass::GenericPreviewOnly,
        };

        Self {
            format_family,
            pointer_width,
            admission_class,
            structuring_budget_class,
            worker_eligible,
            preview_eligible,
        }
    }

    pub fn auto_admission_eligible(self, facts: NirAdmissionFacts) -> bool {
        self.worker_eligible
            && facts.block_count <= 12
            && facts.op_count <= 600
            && facts.max_multiequal_fanin <= 4
    }

    pub fn if_lowering_budget_enabled(self) -> bool {
        matches!(
            self.structuring_budget_class,
            StructuringBudgetClass::PeX86Conditional
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirTypeContext {
    pub call_targets: HashMap<u64, String>,
    pub call_target_refs: HashMap<u64, CallTargetRef>,
    #[serde(default)]
    pub iat_target_refs: HashMap<u64, CallTargetRef>,
    #[serde(default)]
    pub ambiguous_call_targets: HashSet<u64>,
    pub call_effect_summaries: HashMap<String, NirCallEffectSummary>,
    /// For direct callees with no symbol identity (a stripped local
    /// function), the integer argument-register slots the callee's own body
    /// may write, keyed by entry address. Present only when the bounded
    /// preview of the callee proved the complete set; a slot not listed is
    /// preserved across the call (GCC's interprocedural register allocation
    /// keeps a staged argument live across such a call).
    #[serde(default)]
    pub callee_argument_register_writes: HashMap<u64, Vec<usize>>,
    /// For direct callees, the stack facts their own bodies prove, keyed by
    /// entry address: what a call does to the stack pointer and how much of
    /// the caller's stack the callee can reach. Keyed by address because a
    /// stripped callee has no symbol, and a prototype summary for it would
    /// claim an arity no one proved.
    #[serde(default)]
    pub callee_stack_frames: HashMap<u64, NirCalleeStackFrame>,
    #[serde(default)]
    pub call_prototype_summaries: HashMap<String, NirCallPrototypeSummary>,
    /// Whether a callee's ABI result storage carries a source-language value.
    /// `false` is authoritative declared-void evidence: the ABI register is
    /// still clobbered by the call, but must not become a source `return`
    /// expression. Missing entries keep the conservative unknown behavior.
    #[serde(default)]
    pub call_result_is_source_value: HashMap<String, bool>,
    pub call_param_rules: Vec<NirCallParamRule>,
    pub function_hints: Option<NirFunctionHints>,
    /// Struct/union/class layouts known from debug info (DWARF/PDB),
    /// keyed by type name. Used to name-overlay heuristically-recovered
    /// aggregate fields; see `NirStructTypeHint`.
    #[serde(default)]
    pub struct_types: HashMap<String, NirStructTypeHint>,
    /// Named source-level callable typedefs recovered from the binary's
    /// debug metadata, keyed by typedef alias.
    #[serde(default)]
    pub function_type_aliases: SharedMap<String, NirFunctionType>,
    /// Named pointer typedefs recovered from the binary's debug metadata,
    /// keyed by typedef alias.
    #[serde(default)]
    pub pointer_type_aliases: HashMap<String, NirPointerTypeAlias>,
    /// Named source-level typedefs (scalar, struct alias, pointer, etc.)
    /// recovered from TypeDB/FKB, keyed by typedef name and mapped to the
    /// underlying C type spelling.
    #[serde(default)]
    pub typedef_aliases: HashMap<String, String>,
    /// The same kinds of names read from the type database, which describes
    /// libraries in general rather than the program. Nothing reads them here:
    /// they take effect only through [`Self::with_database_typedefs`].
    #[serde(default)]
    pub database_typedefs: NirDatabaseTypedefs,
    /// True when caller-side analysis observed at least one direct caller
    /// reading the current function's return register before overwriting it.
    /// Prevents stripping return values merely because some path leaves the
    /// return register unwritten.
    #[serde(default)]
    pub caller_observes_return: bool,
}

/// Typedef names read from the type database.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirDatabaseTypedefs {
    /// Name to the underlying C type spelling.
    #[serde(default)]
    pub definitions: HashMap<String, String>,
    #[serde(default)]
    pub pointer_aliases: HashMap<String, NirPointerTypeAlias>,
    #[serde(default)]
    pub function_aliases: HashMap<String, NirFunctionType>,
}

impl NirDatabaseTypedefs {
    pub fn is_empty(&self) -> bool {
        self.definitions.is_empty()
            && self.pointer_aliases.is_empty()
            && self.function_aliases.is_empty()
    }
}

impl NirTypeContext {
    /// This context with the type database's names in effect, except
    /// `withdrawn` ones. A name the program declares keeps its own meaning.
    pub fn with_database_typedefs(&self, withdrawn: &std::collections::BTreeSet<String>) -> Self {
        let mut context = self.clone();
        let database = std::mem::take(&mut context.database_typedefs);
        for (name, definition) in database.definitions {
            if !withdrawn.contains(&name)
                && !self.pointer_type_aliases.contains_key(&name)
                && !self.function_type_aliases.contains_key(&name)
            {
                context.typedef_aliases.entry(name).or_insert(definition);
            }
        }
        for (name, alias) in database.pointer_aliases {
            if !withdrawn.contains(&name) && !self.function_type_aliases.contains_key(&name) {
                context.pointer_type_aliases.entry(name).or_insert(alias);
            }
        }
        for (name, function_type) in database.function_aliases {
            if !withdrawn.contains(&name) && !self.pointer_type_aliases.contains_key(&name) {
                context
                    .function_type_aliases
                    .entry(name)
                    .or_insert(function_type);
            }
        }
        context
    }
}

/// The source-level signature behind a named function-pointer typedef.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirFunctionType {
    pub return_type: String,
    pub param_types: Vec<String>,
    #[serde(default)]
    pub variadic: bool,
}

/// A named source-level typedef whose target is one or more pointer layers.
///
/// The machine-level builder can only see the pointer-width carrier. Keeping
/// the debug type's pointee name and pointer depth alongside the surface alias
/// lets type recovery restore the pointer role without guessing from an alias
/// spelling such as `PIMAGE_SECTION_HEADER`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirPointerTypeAlias {
    pub pointee_name: String,
    pub pointer_depth: u8,
}

/// One source-attributed event emitted from the actual NIR/HIR hint
/// application point.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirKnowledgeApplication {
    /// Stable source knowledge id (for FKB, the layout entity id).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub knowledge_id: String,
    /// Application site: `param_name`, `param_type`, `return_type`,
    /// `struct_field`, or `struct_promotion`.
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_offset: Option<u32>,
}

/// Per-field source identities carried alongside merged function hints.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirHintSourceTags {
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub param_names: HashMap<usize, String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub param_type_names: HashMap<usize, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_type_name: Option<String>,
}

impl NirHintSourceTags {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.param_names.is_empty()
            && self.param_type_names.is_empty()
            && self.return_type_name.is_none()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirHintStats {
    pub explicit_param_name_hits: usize,
    pub explicit_local_name_hits: usize,
    pub explicit_param_type_hits: usize,
    pub explicit_local_type_hits: usize,
    pub explicit_return_type_hit: usize,
    pub pointer_alias_hits: usize,
    pub local_surface_hits: usize,
    pub derived_origin_type_hits: usize,
    /// Aggregate fields whose synthetic `field_{offset:x}` name was
    /// overlaid with the real name from a debug-info struct/union layout.
    pub debug_struct_field_hits: usize,
    /// Bindings promoted straight to `NirType::Ptr(Aggregate)` from a
    /// debug-info struct/union layout, bypassing `aggregate_fields.rs`'s
    /// own heuristic (which only promotes from `Ptr(Unknown | Int{8|16})`,
    /// not wider integer pointer types -- the common case for a struct
    /// whose first field is >= 32 bits).
    pub debug_struct_promotions: usize,
    /// Register-resident DWARF locals (`register_local_names`) renamed onto
    /// their matching Fission binding.
    pub explicit_register_local_name_hits: usize,
    /// Source-attributed hint applications recorded at the actual NIR/HIR
    /// application sites.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub knowledge_applications: Vec<NirKnowledgeApplication>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirCallParamRule {
    pub callee_address: Option<u64>,
    pub callee_name: String,
    pub arg_index: usize,
    pub pointer_alias: String,
    pub pointee_alias: String,
    pub pointer_size: u32,
    pub pointee_sizes: Vec<u32>,
}

/// Coordinate system used by debug-info stack locations before they are
/// matched to builder bindings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum NirStackOffsetBase {
    /// The canonical coordinate used by `NirBindingOrigin::StackOffset`.
    #[default]
    BuilderFrame,
    /// The offset is relative to DWARF's `DW_OP_call_frame_cfa`.
    CallFrameCfa,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirFunctionHints {
    pub param_names: Vec<String>,
    pub param_type_names: HashMap<usize, String>,
    /// Number of named parameters before a defined variadic tail, when an
    /// explicit declaration source supplies that contract.
    #[serde(default)]
    pub variadic_fixed_arity: Option<usize>,
    /// Stack names supplied by structural analysis. These offsets are already
    /// in the builder's canonical coordinate system.
    pub stack_local_names: HashMap<i64, String>,
    pub stack_local_type_names: HashMap<i64, String>,
    /// Stack names supplied by DWARF/PDB debug information. They remain
    /// separate from structural hints because the two sources can use
    /// different frame-base coordinates and must not be merged by offset.
    #[serde(default)]
    pub debug_stack_local_names: HashMap<i64, String>,
    #[serde(default)]
    pub debug_stack_local_type_names: HashMap<i64, String>,
    #[serde(default)]
    pub debug_stack_offset_base: NirStackOffsetBase,
    pub return_type_name: Option<String>,
    /// DWARF locals whose `DW_AT_location` is a single register for their
    /// whole visible scope (`DW_OP_reg*`, or a location list where every
    /// range agrees on the same register), keyed by the underlying SLEIGH
    /// register *offset* -- not by name, since most register-resident values
    /// get a generic `uVarN`/`iVarN` display name rather than their raw
    /// hardware register name, so name-matching alone misses most real cases
    /// (only caught the narrow call-result-register path). Keyed by offset
    /// only, not `(offset, size)`: DWARF's `DW_OP_reg*` doesn't carry a width
    /// (the register holds the value; the *variable's own type* says how wide
    /// it is), so a binding's access width can differ slightly from the
    /// declared type without meaning it's an unrelated value -- the separate
    /// "written at most once" safety gate is what actually guards against
    /// genuine reuse. The builder's materialization side channel
    /// (`register_origins` in `apply_preview_type_hints`) supplies each
    /// binding's actual originating register offset for the match. Unlike
    /// `stack_local_names`, a register has no stable per-function identity --
    /// it gets reused for unrelated values constantly -- so this is only safe
    /// to apply when the matching binding is written at most once in the
    /// function body (see `apply_function_name_hints`'s use of this field).
    pub register_local_names: HashMap<u64, String>,
    /// Declared DWARF/PDB types for register-resident locals, keyed by the
    /// same SLEIGH register offset as [`Self::register_local_names`]. Context
    /// assembly only admits an entry when every debug local mapped to that
    /// offset agrees on one nonempty type; conflicting register reuse stays
    /// untyped instead of leaking one scope's declaration into another.
    pub register_local_type_names: HashMap<u64, String>,
    /// Source identities for fields that came from a traceable provider.
    #[serde(default, skip_serializing_if = "NirHintSourceTags::is_empty")]
    pub knowledge_sources: NirHintSourceTags,
}

/// One field of a struct/union/class type known from debug info (DWARF or
/// PDB), keyed by byte offset from the aggregate's base.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirStructFieldHint {
    pub name: String,
    pub type_name: String,
    pub offset: u32,
    pub size: u32,
}

/// A struct/union/class layout known from debug info, used to give
/// heuristically-recovered `NirType::Aggregate` fields (see
/// `fission-midend-normalize::memory::aggregate_fields`) their real
/// declared names instead of synthetic `field_{offset:x}` ones.
///
/// Deliberately holds only `name`/`type_name` strings, not a resolved
/// `NirType`: the aggregate-field-recovery pass already derives each
/// field's `NirType` from the actual observed load/store access width,
/// which is grounded in real pcode and safer to trust for cast/size
/// correctness than a naively re-parsed debug-info type string.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NirStructTypeHint {
    pub name: String,
    pub size: u32,
    pub fields: Vec<NirStructFieldHint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub knowledge_id: Option<String>,
}

impl NirRenderOptions {
    /// The calling convention `binary`'s SLEIGH language, and then its format,
    /// name.
    pub fn calling_convention_of(binary: &LoadedBinary) -> CallingConvention {
        let fmt_upper = binary.format.to_ascii_uppercase();
        let sleigh_language = binary.sleigh_language_id().unwrap_or(&binary.arch_spec);
        let lang_upper = sleigh_language.to_ascii_uppercase();
        if lang_upper.starts_with("AARCH64:") {
            CallingConvention::AArch64
        } else if lang_upper.starts_with("ARM:") {
            CallingConvention::Arm32
        } else if lang_upper.starts_with("POWERPC:") {
            if binary.is_64bit {
                CallingConvention::PowerPc64
            } else {
                CallingConvention::PowerPc32
            }
        } else if lang_upper.starts_with("LOONGARCH:") {
            if binary.is_64bit {
                CallingConvention::LoongArch64
            } else {
                CallingConvention::LoongArch32
            }
        } else if lang_upper.starts_with("MIPS:") {
            if binary.is_64bit {
                CallingConvention::Mips64
            } else {
                CallingConvention::Mips32
            }
        } else if lang_upper.starts_with("RISCV:") {
            if binary.is_64bit {
                CallingConvention::RiscV64
            } else {
                CallingConvention::RiscV32
            }
        } else if lang_upper.starts_with("X86:") {
            if binary.is_64bit {
                if fmt_upper.starts_with("ELF") || fmt_upper.starts_with("MACHO") {
                    CallingConvention::SystemVAmd64
                } else {
                    CallingConvention::WindowsX64
                }
            } else {
                CallingConvention::X86_32
            }
        } else {
            // Non-x86 architectures without a dedicated CallingConvention arm
            // (SPARC, 68000, SuperH, PA-RISC, AVR, Z80, Hexagon, promoted
            // imported processors, ...) rely on their own `.cspec` and `.sla`
            // instead of silently inheriting an x86-64 ABI table.
            CallingConvention::Generic
        }
    }

    pub fn from_loaded_binary(binary: &LoadedBinary) -> Self {
        let inner = binary.inner();
        let sections = inner
            .sections
            .iter()
            .filter(|section| section.is_readable || section.is_executable)
            .map(|section| {
                let size = std::cmp::max(section.virtual_size as u64, section.file_size as u64);
                let end = section.virtual_address.saturating_add(size);
                (section.virtual_address, end)
            })
            .collect();

        // ELF symbol names are not C identifiers. Versioned ones carry dots
        // (`ZLIB_1.2.2`, `LIBBSD_0.11.0`) and imported ones carry `@`, and
        // printing either verbatim emits source no compiler will parse --
        // gcc reads `&ZLIB_1.2.2` as a malformed number. Only the symbol
        // entries are rewritten; the string-literal entries added below are
        // spelled with quotes on purpose.
        let mut global_names: HashMap<u64, String> = inner
            .iat_symbols
            .iter()
            .map(|(addr, name)| (*addr, sanitize_c_identifier(name)))
            .collect();
        // Match raw names before identifier sanitization. An import slot on
        // its own is no evidence of a defined object (e.g. weak callbacks).
        let data_names: std::collections::HashSet<_> = inner
            .global_symbols
            .values()
            .chain(
                inner
                    .loader_symbols
                    .iter()
                    .filter(|symbol| symbol.kind == LoaderSymbolKind::Data)
                    .map(|symbol| &symbol.name),
            )
            .collect();
        let indirect_global_names: HashMap<u64, String> = inner
            .iat_symbols
            .iter()
            .filter(|(_, name)| data_names.contains(*name))
            .map(|(addr, name)| (*addr, sanitize_c_identifier(name)))
            .collect();
        for (addr, name) in &inner.global_symbols {
            global_names
                .entry(*addr)
                .or_insert_with(|| sanitize_c_identifier(name));
        }
        // COFF/PE symbol tables also carry non-function data labels outside
        // the loader's ordinary global-symbol map.  Keep those typed facts in
        // the render options as well: a direct address use of a named DW2
        // object must become a declared global, not an unbound identifier in
        // the generated C.
        for symbol in &inner.loader_symbols {
            if symbol.kind == LoaderSymbolKind::Data {
                global_names
                    .entry(symbol.address)
                    .or_insert_with(|| sanitize_c_identifier(&symbol.name));
            }
        }
        // A constant that lands exactly on a function entry is a function
        // reference, not a magic number: coreutils `ls` passes `strcmp` to a
        // comparator and we printed `46050`. The compiler then emits
        // `mov edx, 0xb3e2` where the original had `lea rdx, [rip+strcmp]`.
        // Added after the symbol tables so a real symbol name still wins, and
        // skipping unnamed entries, which carry nothing worth printing.
        for func in &inner.functions {
            global_names.entry(func.address).or_insert_with(|| {
                if func.name.is_empty() {
                    // Same fallback the call-target lowering uses, so a
                    // function referenced as data and one that is called
                    // print under one name.
                    format!("sub_{:x}", func.address)
                } else {
                    sanitize_c_identifier(&func.name)
                }
            });
        }
        for (addr, value) in &inner.string_map {
            global_names
                .entry(*addr)
                .or_insert_with(|| format!("\"{}\"", value.escape_default()));
        }

        // Declarations for the signatures somebody chose, keyed the way a
        // call site names its target.
        let mut declared_signatures: HashMap<String, String> = HashMap::new();
        for (address, signature) in &inner.user_signatures {
            let Some(function) = inner.functions.iter().find(|f| f.address == *address) else {
                continue;
            };
            if function.name.is_empty() {
                continue;
            }
            let params = if signature.param_types.is_empty() {
                "void".to_string()
            } else {
                signature
                    .param_types
                    .iter()
                    .enumerate()
                    .map(|(index, type_name)| {
                        match signature.param_names.get(index).filter(|n| !n.is_empty()) {
                            Some(name) if type_name.ends_with('*') => {
                                format!("{type_name}{name}")
                            }
                            Some(name) => format!("{type_name} {name}"),
                            None => type_name.clone(),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let returns = signature.return_type.as_deref().unwrap_or("void");
            declared_signatures.insert(
                sanitize_c_identifier(&function.name),
                format!(
                    "{returns} {}({params})",
                    sanitize_c_identifier(&function.name)
                ),
            );
        }

        // Detect calling convention from the selected SLEIGH language first, then format.
        let load_spec = binary.load_spec();
        let language_id = load_spec
            .map(|spec| spec.pair.language_id.as_str().to_string())
            .or_else(|| binary.sleigh_language_id().map(str::to_string));
        let compiler_spec_id =
            load_spec.map(|spec| spec.pair.compiler_spec_id.as_str().to_string());

        let calling_convention = Self::calling_convention_of(binary);

        let pointer_size = if binary.is_64bit {
            8
        } else {
            match binary.architecture.as_ref().map(|a| a.bitness) {
                Some(16) => 2,
                _ => 4,
            }
        };

        let options = Self {
            pe_x64_only: true,
            is_64bit: binary.is_64bit,
            is_data_ref_origin: false,
            is_big_endian: !binary.is_little_endian(),
            pointer_size,
            format: binary.format.clone(),
            image_base: inner.image_base,
            sections,
            region_linearize_structuring: false,
            force_linear_structuring: false,
            structuring_engine: StructuringEngineKind::GraphCollapseV1,
            conservative_irreducible_fallback: false,
            global_names: global_names.into(),
            indirect_global_names: indirect_global_names.into(),
            global_sizes: inner.global_symbol_sizes.clone().into(),
            relocation_names: inner.relocation_symbols.clone().into(),
            declared_signatures: declared_signatures.into(),
            function_type_aliases: HashMap::new().into(),
            calling_convention,
            language_id,
            compiler_spec_id,
            userops: HashMap::new().into(),
            userop_classes: HashMap::new().into(),
            cspec_param_offsets: None,
            cspec_float_param_offsets: None,
            cspec_float_param_regs: None,
            cspec_float_shares_int_slots: false,
            cspec_stack_arg_base: None,
            cspec_stack_pointer_offset: None,
            cspec_unaffected_offsets: Vec::new(),
            cspec_extrapop: None,
            sla_register_map: None,
            cspec_return_offset: None,
            cspec_return_second_offset: None,
            cspec_float_return_offset: None,
            cspec_return_live_outs: None,
            cspec_return_target: None,
            cspec_alloca_probe_targets: Vec::new(),
            cspec_return_thunk_targets: Vec::new(),
            pspec_programcounter: None,
            pspec_tracked_context: Vec::new(),
            pspec_hidden_registers: std::collections::HashSet::new(),
            pspec_incidental_copy_registers: std::collections::HashSet::new(),
            cspec_callother_noops: std::collections::HashSet::new(),
            cspec_entry_register_bits: Vec::new(),
            cspec_call_return_register_bits: Vec::new(),
            // The scored objective by default; a caller wanting the
            // readable layer sets `SelectionAxis::Jumps` on the options it
            // passes, which is what makes the split per-layer rather than
            // per-process.
            selection_axis: SelectionAxis::from_env(),
            output_language: OutputLanguage::C,
            shared_translation_unit: false,
            resource_limits: ResourceLimits::default(),
        };
        // SLA register map seeding lives in `fission-pcode` (cspec / register model)
        // so this crate does not depend on SLEIGH language resources. Callers that
        // need a populated map should use `fission_pcode::midend::seed_nir_render_options`.
        options
    }

    pub fn target_profile(&self) -> TargetProfile {
        TargetProfile::from_options(self)
    }

    pub fn effective_structuring_engine(&self) -> StructuringEngineKind {
        self.effective_structuring_engine_with_override(
            std::env::var("FISSION_STRUCTURING_ENGINE").ok().as_deref(),
        )
    }

    fn effective_structuring_engine_with_override(
        &self,
        override_value: Option<&str>,
    ) -> StructuringEngineKind {
        match override_value
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("graph")
            | Some("graphcollapsev1")
            | Some("graph_collapse_v1")
            | Some("graph-collapse-v1") => StructuringEngineKind::GraphCollapseV1,
            Some("legacy")
            | Some("legacyscored")
            | Some("legacy_scored")
            | Some("legacy-scored") => StructuringEngineKind::LegacyScored,
            _ => self.structuring_engine,
        }
    }

    pub fn is_mapped_global(&self, address: u64) -> bool {
        self.sections
            .iter()
            .any(|(start, end)| address >= *start && address < *end)
    }

    /// Find the base address of the first mapped section that does not contain
    /// `image_base`.  In a relocatable object (.o) the code section (.text)
    /// starts at `image_base` and the read-only data section (.rodata) follows
    /// immediately after.  This heuristic returns the `.rodata` base when the
    /// jump table displacement has not been patched into instruction bytes.
    pub fn first_rodata_section_base(&self) -> Option<u64> {
        self.sections
            .iter()
            .filter(|(start, end)| {
                // Exclude the section that contains image_base (likely .text)
                // and skip zero-sized sections.
                *end > *start && !(self.image_base >= *start && self.image_base < *end)
            })
            .map(|(start, _)| *start)
            .next()
    }
}

pub type PreviewBuildStats = NirBuildStats;
pub type MlilPreviewOptions = NirRenderOptions;
pub type PreviewTypeContext = NirTypeContext;
pub type PreviewHintStats = NirHintStats;
pub type PreviewCallParamRule = NirCallParamRule;
pub type PreviewFunctionHints = NirFunctionHints;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuringFailureKind {
    RegionShape,
    PhiJoin,
    IndirectCallRegion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RecoveryMode {
    Structured,
    RegionLinearized,
    ForcedLinear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum StructuringReasonFamily {
    RegionLegality,
    FollowFailure,
    Irreducible,
    LoopExit,
    SwitchShape,
    Budget,
}

impl StructuringReasonFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            StructuringReasonFamily::RegionLegality => "region_legality",
            StructuringReasonFamily::FollowFailure => "follow_failure",
            StructuringReasonFamily::Irreducible => "irreducible",
            StructuringReasonFamily::LoopExit => "loop_exit",
            StructuringReasonFamily::SwitchShape => "switch_shape",
            StructuringReasonFamily::Budget => "budget",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StructuringOutcome {
    pub mode: RecoveryMode,
    pub reason_family: StructuringReasonFamily,
    pub retryable: bool,
    pub confidence: u8,
}

pub fn parse_call_target_address(target: &str) -> Option<u64> {
    for prefix in ["sub_", "FUN_0x", "FUN_", "DAT_0x", "DAT_"] {
        if let Some(rest) = target.strip_prefix(prefix) {
            return u64::from_str_radix(rest.trim_start_matches("0x"), 16).ok();
        }
    }
    None
}

pub fn structuring_outcome_for_signature(signature: &str) -> Option<StructuringOutcome> {
    let family = match signature {
        "unsupported_cfg_region_shape" | "unsupported_cfg_phi_join" => {
            StructuringReasonFamily::RegionLegality
        }
        "unsupported_cfg_indirect_call_region" => StructuringReasonFamily::FollowFailure,
        _ => return None,
    };
    Some(StructuringOutcome {
        mode: RecoveryMode::RegionLinearized,
        reason_family: family,
        retryable: true,
        confidence: 224,
    })
}

impl StructuringFailureKind {
    pub const fn preview_block_signature(self) -> &'static str {
        match self {
            StructuringFailureKind::RegionShape => "unsupported_cfg_region_shape",
            StructuringFailureKind::PhiJoin => "unsupported_cfg_phi_join",
            StructuringFailureKind::IndirectCallRegion => "unsupported_cfg_indirect_call_region",
        }
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum MlilPreviewError {
    #[error("mlil-preview currently supports PE x64 only")]
    UnsupportedArchitecture,
    #[error("unsupported architecture in mlil-preview")]
    UnsupportedArchitectureDetailed,
    #[error("unsupported control flow in mlil-preview")]
    UnsupportedControlFlow,
    #[error("unsupported branch target in mlil-preview")]
    UnsupportedCfgBranchTarget,
    #[error("unsupported region shape in mlil-preview")]
    UnsupportedCfgRegionShape,
    #[error("unsupported phi join in mlil-preview")]
    UnsupportedCfgPhiJoin,
    #[error("unsupported indirect call region in mlil-preview")]
    UnsupportedCfgIndirectCallRegion,
    #[error("unsupported pcode pattern: {0}")]
    UnsupportedPattern(&'static str),
    /// The requested output language cannot print this function (a CPython
    /// nesting limit, a type the language has no form for). The lift is
    /// fine, so nothing retries or re-lifts on it.
    #[error("{0}")]
    OutputLanguageRefused(&'static str),
    #[error("value lowering failed")]
    LoweringFailed,
    #[error("not a function (orphan block detected)")]
    NotAFunctionOrphanBlock,
    #[error("value lowering failed on multiequal")]
    UnsupportedExprMultiequal,
    #[error("value lowering failed on varnode")]
    UnsupportedExprVarnodeLowering,
    #[error("value lowering failed on varnode: unsupported address materialization")]
    UnsupportedExprAddressMaterialization,
    #[error("value lowering failed on varnode: unsupported indirect value source")]
    UnsupportedExprIndirectValueSource,
    #[error("value lowering failed on varnode: unsupported piece/subpiece shape")]
    UnsupportedExprPieceShape,
    #[error("value lowering failed on varnode: unsupported ptr arithmetic shape")]
    UnsupportedExprPtrArithmetic,
    #[error("value lowering failed on varnode: unsupported memory-backed varnode")]
    UnsupportedExprMemoryBackedVarnode,
    #[error("IR structural invariant violation")]
    IrInvariantViolation,
    /// A stage ran past its deterministic work budget; the function fails
    /// closed. The stage and limit are on the bound work meter.
    #[error("{0}")]
    BudgetExhausted(fission_core::work_budget::BudgetExhausted),
}

impl MlilPreviewError {
    /// `Err(BudgetExhausted)` once a stage budget of the bound work meter has
    /// run out: the abort point every stage boundary checks.
    pub fn work_budget_checkpoint() -> Result<(), Self> {
        match fission_core::work_budget::current_exhaustion() {
            Some(exhausted) => Err(Self::BudgetExhausted(exhausted)),
            None => Ok(()),
        }
    }

    pub const fn structuring_failure_kind(self) -> Option<StructuringFailureKind> {
        match self {
            MlilPreviewError::UnsupportedCfgRegionShape => {
                Some(StructuringFailureKind::RegionShape)
            }
            MlilPreviewError::UnsupportedCfgPhiJoin => Some(StructuringFailureKind::PhiJoin),
            MlilPreviewError::UnsupportedCfgIndirectCallRegion => {
                Some(StructuringFailureKind::IndirectCallRegion)
            }
            _ => None,
        }
    }
}

/// Rewrite a linker symbol to a valid C identifier without collapsing distinct
/// linker spellings into the same output name.
///
/// Ordinary non-keyword C identifiers outside the reserved `fission_symbol_`
/// namespace are kept unchanged. Every other spelling is placed in that
/// namespace and encoded byte-for-byte: ASCII letters and digits remain
/// readable, while every other UTF-8 byte (including `_`) becomes `_xHH_`.
/// Escaping the reserved namespace as well makes the mapping injective over
/// arbitrary linker names. Apply it once when constructing C-facing HIR; a
/// later renderer must preserve that mapped spelling rather than map it again.
pub fn sanitize_c_identifier(name: &str) -> String {
    const ENCODED_PREFIX: &str = "fission_symbol_";

    if is_plain_c_identifier(name) && !is_c_keyword(name) && !name.starts_with(ENCODED_PREFIX) {
        return name.to_string();
    }

    let mut out = String::with_capacity(ENCODED_PREFIX.len() + name.len() * 2);
    out.push_str(ENCODED_PREFIX);
    for byte in name.as_bytes() {
        if byte.is_ascii_alphanumeric() {
            out.push(char::from(*byte));
        } else {
            use std::fmt::Write as _;
            write!(&mut out, "_x{byte:02X}_").expect("writing to a String cannot fail");
        }
    }
    out
}

fn is_plain_c_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|character| character.is_ascii_alphanumeric() || character == '_')
}

fn is_c_keyword(name: &str) -> bool {
    matches!(
        name,
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
            | "_Alignas"
            | "_Alignof"
            | "_Atomic"
            | "_BitInt"
            | "_Bool"
            | "_Complex"
            | "_Generic"
            | "_Imaginary"
            | "_Noreturn"
            | "_Static_assert"
            | "_Thread_local"
            | "alignas"
            | "alignof"
            | "asm"
            | "bool"
            | "constexpr"
            | "false"
            | "__asm"
            | "__asm__"
            | "__attribute"
            | "__attribute__"
            | "__auto_type"
            | "__const"
            | "__const__"
            | "__complex"
            | "__complex__"
            | "__extension__"
            | "__imag__"
            | "__inline__"
            | "__int128"
            | "__label__"
            | "__inline"
            | "__real__"
            | "__restrict"
            | "__restrict__"
            | "__signed"
            | "__signed__"
            | "__thread"
            | "__typeof"
            | "__typeof__"
            | "__volatile"
            | "__volatile__"
            | "_Decimal32"
            | "_Decimal64"
            | "_Decimal128"
            | "_Float16"
            | "_Float32"
            | "_Float32x"
            | "_Float64"
            | "_Float64x"
            | "_Float128"
            | "_Float128x"
            | "nullptr"
            | "static_assert"
            | "thread_local"
            | "true"
            | "typeof"
            | "typeof_unqual"
    )
}

#[cfg(test)]
mod sanitize_identifier_tests {
    use super::{is_c_keyword, is_plain_c_identifier, sanitize_c_identifier};

    #[test]
    fn an_ordinary_name_is_returned_unchanged() {
        assert_eq!(sanitize_c_identifier("stderr"), "stderr");
        assert_eq!(sanitize_c_identifier("_edata"), "_edata");
    }

    #[test]
    fn a_versioned_symbol_loses_its_dots() {
        assert_eq!(
            sanitize_c_identifier("ZLIB_1.2.2"),
            "fission_symbol_ZLIB_x5F_1_x2E_2_x2E_2"
        );
        assert_eq!(
            sanitize_c_identifier("LIBBSD_0.11.0"),
            "fission_symbol_LIBBSD_x5F_0_x2E_11_x2E_0"
        );
    }

    #[test]
    fn an_imported_symbol_loses_its_at_sign() {
        assert_eq!(
            sanitize_c_identifier("memcpy@GLIBC_2.14"),
            "fission_symbol_memcpy_x40_GLIBC_x5F_2_x2E_14"
        );
    }

    #[test]
    fn a_leading_digit_gains_an_underscore() {
        assert_eq!(sanitize_c_identifier("3com"), "fission_symbol_3com");
    }

    #[test]
    fn an_empty_name_still_yields_an_identifier() {
        assert_eq!(sanitize_c_identifier(""), "fission_symbol_");
    }

    #[test]
    fn punctuation_encoding_does_not_collapse_to_underscore_replacement() {
        let dotted = sanitize_c_identifier("foo.bar");
        let underscored = sanitize_c_identifier("foo_bar");
        let marker_like = sanitize_c_identifier("foo_x2E_bar");
        assert_ne!(dotted, underscored);
        assert_ne!(dotted, marker_like);
        assert_ne!(underscored, marker_like);
    }

    #[test]
    fn reserved_namespace_is_escaped_to_keep_the_mapping_injective() {
        let dotted = sanitize_c_identifier("foo.bar");
        let raw_symbol_with_that_spelling = sanitize_c_identifier(&dotted);
        assert_ne!(dotted, raw_symbol_with_that_spelling);
        assert_ne!(dotted, sanitize_c_identifier("foo_bar"));
        assert_ne!(dotted, sanitize_c_identifier("foo_x2E_bar"));
        assert_ne!(
            sanitize_c_identifier("fission_symbol_foo"),
            "fission_symbol_foo"
        );
        assert_ne!(sanitize_c_identifier("int"), "int");
    }

    #[test]
    fn linker_symbol_mapping_is_a_valid_c_identifier() {
        for input in [
            "foo.bar",
            "3com",
            "int",
            "typeof",
            "_BitInt",
            "__int128",
            "__auto_type",
            "__typeof__",
            "memcpy@GLIBC_2.14",
            "λ",
            "",
        ] {
            let mapped = sanitize_c_identifier(input);
            assert!(is_plain_c_identifier(&mapped), "{input:?} -> {mapped:?}");
            assert!(!is_c_keyword(&mapped), "{input:?} -> C keyword {mapped:?}");
        }
    }
}

#[cfg(test)]
mod selection_axis_tests {
    use super::*;

    /// The two output modes exist because accuracy and readability are not
    /// proportional, so they must be able to disagree. Sharing one objective
    /// -- which is what a process-wide switch forces -- makes one of them a
    /// relabelling of the other.
    #[test]
    fn the_axis_travels_with_the_options() {
        let mut node = NirRenderOptions::default();
        let mut jumps = NirRenderOptions::default();
        node.selection_axis = SelectionAxis::NodeEstimate;
        jumps.selection_axis = SelectionAxis::Jumps;
        assert_ne!(node.selection_axis, jumps.selection_axis);
    }

    /// Accuracy is what ships unless something asks otherwise.
    #[test]
    fn the_default_objective_is_the_scored_one() {
        assert_eq!(SelectionAxis::default(), SelectionAxis::NodeEstimate);
    }
}

#[cfg(test)]
mod loader_symbol_option_tests {
    use super::{LoaderSymbolKind, NirRenderOptions};
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, types::LoaderSymbolInfo};

    #[test]
    fn only_slots_for_defined_objects_are_global_addresses() {
        let binary = LoadedBinaryBuilder::new("slots.so".into(), DataBuffer::Heap(vec![]))
            .format("ELF64")
            .is_64bit(true)
            .add_iat_symbols([(0x1000, "object".into()), (0x1008, "optional".into())].into())
            .add_global_symbols([(0x2000, "object".into())].into())
            .build()
            .expect("fixture");
        let options = NirRenderOptions::from_loaded_binary(&binary);
        assert_eq!(
            options
                .indirect_global_names
                .get(&0x1000)
                .map(String::as_str),
            Some("object")
        );
        assert!(!options.indirect_global_names.contains_key(&0x1008));
        assert!(options.global_names.contains_key(&0x1008));
    }

    #[test]
    fn data_loader_symbols_become_global_name_facts() {
        let binary = LoadedBinaryBuilder::new("symbols.exe".into(), DataBuffer::Heap(vec![]))
            .format("PE")
            .is_64bit(false)
            .add_loader_symbols([
                LoaderSymbolInfo {
                    address: 0x405104,
                    name: "___EH_FRAME_BEGIN__".into(),
                    kind: LoaderSymbolKind::Data,
                    origin: "pe-coff-symbol-table".into(),
                },
                LoaderSymbolInfo {
                    address: 0x401000,
                    name: "code_label".into(),
                    kind: LoaderSymbolKind::CodeLabel,
                    origin: "pe-coff-symbol-table".into(),
                },
            ])
            .build()
            .expect("fixture should build");

        let options = NirRenderOptions::from_loaded_binary(&binary);
        assert_eq!(
            options.global_names.get(&0x405104).map(String::as_str),
            Some("___EH_FRAME_BEGIN__")
        );
        assert!(!options.global_names.contains_key(&0x401000));
    }

    #[test]
    fn from_loaded_binary_uses_canonical_binary_endianness_for_big_endian_alias() {
        let binary = LoadedBinaryBuilder::new("ppc.elf".into(), DataBuffer::Heap(vec![]))
            .format("ELF")
            .architecture(fission_core::architecture::ArchitectureDescriptor {
                processor: "PowerPC".into(),
                endian: "big".into(),
                bitness: 64,
                variant: "default".into(),
                abi: None,
                raw_machine: "ppc64".into(),
            })
            .build()
            .expect("fixture should build");

        let options = NirRenderOptions::from_loaded_binary(&binary);
        assert!(options.is_big_endian);
    }

    #[test]
    fn zero_virtual_size_sections_use_file_size_for_section_intervals() {
        use fission_loader::loader::SectionInfo;

        let binary = LoadedBinaryBuilder::new("reloc.obj".into(), DataBuffer::Heap(vec![0u8; 512]))
            .format("COFF Object")
            .image_base(0x2000)
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x2000,
                virtual_size: 0,
                file_offset: 0,
                file_size: 0x100,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_section(SectionInfo {
                name: ".rdata".into(),
                virtual_address: 0x2100,
                virtual_size: 0,
                file_offset: 0x100,
                file_size: 0x80,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("fixture should build");

        let options = NirRenderOptions::from_loaded_binary(&binary);
        assert!(options.is_mapped_global(0x2010));
        assert!(options.is_mapped_global(0x2140));
        assert_eq!(options.first_rodata_section_base(), Some(0x2100));
    }

    #[test]
    fn effective_structuring_engine_respects_legacy_and_graph_overrides() {
        use super::StructuringEngineKind;
        let defaults = NirRenderOptions::default();
        for legacy in ["legacy", "legacyscored", "legacy_scored", "legacy-scored"] {
            assert_eq!(
                defaults.effective_structuring_engine_with_override(Some(legacy)),
                StructuringEngineKind::LegacyScored,
                "{legacy}"
            );
        }
        assert_eq!(
            defaults.effective_structuring_engine_with_override(Some("graph-collapse-v1")),
            StructuringEngineKind::GraphCollapseV1
        );
        assert_eq!(
            defaults.effective_structuring_engine_with_override(None),
            defaults.structuring_engine
        );
    }

    #[test]
    fn unterminated_section_end_bytes_do_not_become_quoted_global_hints() {
        use fission_loader::loader::SectionInfo;

        let binary = LoadedBinaryBuilder::new(
            "strings.bin".into(),
            DataBuffer::Heap(b"OKAY\0TAIL".to_vec()),
        )
        .format("ELF64")
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".rodata".into(),
            virtual_address: 0x2000,
            virtual_size: 9,
            file_offset: 0,
            file_size: 9,
            is_executable: false,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("fixture should build");

        let options = NirRenderOptions::from_loaded_binary(&binary);
        assert_eq!(
            options.global_names.get(&0x2000).map(String::as_str),
            Some("\"OKAY\"")
        );
        assert!(!options.global_names.contains_key(&0x2005));
    }
}

#[cfg(test)]
mod resource_limits_tests {
    use super::*;

    #[test]
    fn defaults_are_the_former_module_constants() {
        let limits = ResourceLimits::default();
        assert_eq!(limits.structuring_total_work, 200_000);
        assert_eq!(limits.condition_recovery_subcalls, 512);
        assert_eq!(limits.sese_region_proof_calls, 20_000);
        assert_eq!(limits.varnode_lowering_work, 20_000);
        assert_eq!(NirRenderOptions::default().resource_limits, limits);
    }

    #[test]
    fn overrides_replace_only_the_limits_they_name() {
        let overrides = fission_core::WorkLimitOverrides {
            structuring_total_work: Some(9),
            sese_region_proof_calls: Some(3),
            ..Default::default()
        };
        let limits = ResourceLimits::DEFAULT.with_overrides(&overrides);
        assert_eq!(limits.structuring_total_work, 9);
        assert_eq!(limits.sese_region_proof_calls, 3);
        assert_eq!(limits.condition_recovery_subcalls, 512);
        assert_eq!(limits.varnode_lowering_work, 20_000);
        assert_eq!(
            ResourceLimits::DEFAULT.with_overrides(&fission_core::WorkLimitOverrides::default()),
            ResourceLimits::DEFAULT
        );
    }

    #[test]
    fn stage_budgets_take_their_overrides_and_feed_the_work_meter() {
        let overrides = fission_core::WorkLimitOverrides {
            nir_build_work: Some(5),
            normalize_work: Some(6),
            render_work: Some(7),
            ..Default::default()
        };
        let limits = ResourceLimits::DEFAULT.with_overrides(&overrides);
        assert_eq!(
            limits.stage_limits(),
            fission_core::work_budget::StageWorkLimits {
                nir_build: 5,
                normalize: 6,
                render: 7,
            }
        );
        assert_eq!(
            limits.structuring_total_work,
            ResourceLimits::DEFAULT.structuring_total_work
        );
        let defaults = ResourceLimits::DEFAULT.stage_limits();
        assert_eq!(defaults.nir_build, ResourceLimits::DEFAULT.nir_build_work);
        assert_eq!(defaults.normalize, ResourceLimits::DEFAULT.normalize_work);
        assert_eq!(defaults.render, ResourceLimits::DEFAULT.render_work);
    }

    #[test]
    fn options_without_limits_deserialize_to_the_defaults() {
        let mut value = serde_json::to_value(NirRenderOptions::default()).unwrap();
        value.as_object_mut().unwrap().remove("resource_limits");
        let options: NirRenderOptions = serde_json::from_value(value).unwrap();
        assert_eq!(options.resource_limits, ResourceLimits::DEFAULT);
    }

    #[test]
    fn a_partial_limits_object_keeps_the_other_defaults() {
        let limits: ResourceLimits =
            serde_json::from_str(r#"{"sese_region_proof_calls": 7}"#).unwrap();
        assert_eq!(limits.sese_region_proof_calls, 7);
        assert_eq!(limits.structuring_total_work, 200_000);
        assert_eq!(limits.condition_recovery_subcalls, 512);
        assert_eq!(limits.varnode_lowering_work, 20_000);
    }

    #[test]
    fn limits_round_trip_through_the_options() {
        let mut options = NirRenderOptions::default();
        options.resource_limits.structuring_total_work = 11;
        let json = serde_json::to_string(&options).unwrap();
        let back: NirRenderOptions = serde_json::from_str(&json).unwrap();
        assert_eq!(back.resource_limits.structuring_total_work, 11);
    }

    #[test]
    fn from_loaded_binary_uses_generic_cc_for_cspec_driven_languages() {
        use fission_core::architecture::{ArchitectureDescriptor, BinaryLoadSpec};
        use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

        let options_for = |lang_id: &str, is_64bit: bool, is_be: bool| {
            let load_spec = BinaryLoadSpec::new("ELF", 0, lang_id, "default", "test");
            let mut parts = lang_id.split(':');
            let proc_name = parts.next().unwrap_or("");
            let endian_str = if is_be { "big" } else { "little" };
            let bits = if is_64bit { 64 } else { 32 };
            let variant = parts.nth(2).unwrap_or("default");
            let binary = LoadedBinaryBuilder::new("sample.elf".into(), DataBuffer::Heap(vec![]))
                .format("ELF")
                .is_64bit(is_64bit)
                .arch_spec(lang_id)
                .architecture(ArchitectureDescriptor {
                    processor: proc_name.into(),
                    endian: endian_str.into(),
                    bitness: bits,
                    variant: variant.into(),
                    abi: None,
                    raw_machine: lang_id.into(),
                })
                .load_spec(load_spec)
                .build()
                .expect("fixture should build");
            NirRenderOptions::from_loaded_binary(&binary)
        };

        for (lang_id, is_64bit, is_be) in [
            ("s390x:BE:64:default", true, true),
            ("21264:LE:64:unix", true, false),
            ("MicroBlaze:BE:32:default", false, true),
            ("nios2:LE:32:R1", false, false),
            ("RX:LE:32:RXv3", false, false),
            ("Allegrex:LE:32:default", false, false),
            ("sh3:LE:32:default", false, false),
            ("sh3:BE:32:default", false, true),
            ("r5900:LE:32:default", false, false),
            ("VAX:LE:32:default", false, false),
            ("lanai:BE:32:default", false, true),
            ("xCORE:LE:32:XS3", false, false),
            ("sBPF:LE:64:v2", true, false),
            ("Wasm:LE:32:default", false, false),
            ("EBC:LE:64:default", true, false),
            ("AMDGPU:LE:64:GFX10", true, false),
            ("CSKY:LE:32:v2", false, false),
            ("CSKY:BE:32:v1", false, true),
            ("Blackfin:LE:32:default", false, false),
            ("RL78:LE:16:default", false, false),
            ("PRU:LE:32:v4", false, false),
            ("M32R:BE:32:default", false, true),
            ("SPU:BE:32:default", false, true),
            ("ARC:LE:32:ARCv2", false, false),
            ("ARC:BE:32:ARCv2", false, true),
            ("ARC:LE:32:ARCompact", false, false),
            ("ARC:BE:32:ARCompact", false, true),
            ("nanoMIPS:LE:32:default", false, false),
            ("nanoMIPS:BE:32:default", false, true),
            ("PDP-11:LE:16:default", false, false),
            ("Hexagon:LE:32:default", false, false),
            // Promoted siblings, each listed in `executable-imported-entries.txt`.
            ("MMIX:BE:64:default", true, true),
            ("21264:LE:64:nt", true, false),
            ("MicroBlaze:BE:64:default", true, true),
            ("sBPF:LE:64:v1", true, false),
            ("xCORE:LE:32:XS1", false, false),
            ("EBC:LE:32:default", false, false),
            ("AMDGPU:LE:64:GFX9", true, false),
            ("CSKY:BE:32:v2", false, true),
            ("PRU:LE:32:v0", false, false),
            ("RL78:LE:16:S2", false, false),
            ("DSP56300:LE:24:modulo", false, false),
            ("F32:LE:64:default", true, false),
            ("SH5:LE:64:SHmedia", true, false),
            ("TMS320C2x:LE:16:default", false, false),
            ("TMS320C5x:BE:16:default", false, true),
            ("TMS320C5x:LE:16:default", false, false),
            ("TMS320c24x:BE:16:default", false, true),
            ("teak:LE:16:default", false, false),
            ("teak:LE:16:modulo", false, false),
            ("C7x:LE:64:C7120", false, false),
            ("C7x:LE:64:C7504", false, false),
            ("C7x:LE:64:C7524", false, false),
            ("DSP56000:BE:16:DSP56156", false, true),
            ("KVX:LE:64:kv3-2", true, false),
            ("NS32016:LE:32:NS32532", false, false),
            ("propeller2:LE:32:default", false, false),
            ("S1C33:LE:32:default", false, false),
            ("tms34020:LE:32:default", false, false),
        ] {
            let options = options_for(lang_id, is_64bit, is_be);
            assert_eq!(options.language_id.as_deref(), Some(lang_id));
            assert_eq!(options.compiler_spec_id.as_deref(), Some("default"));
            assert_eq!(options.calling_convention, CallingConvention::Generic);
            assert_eq!(options.is_64bit, is_64bit);
            assert_eq!(options.is_big_endian, is_be);
        }

        // Dedicated RISC-V calling conventions map directly from `RISCV:*`.
        assert_eq!(
            options_for("RISCV:LE:64:RV64GC", true, false).calling_convention,
            CallingConvention::RiscV64
        );
        assert_eq!(
            options_for("RISCV:LE:32:RV32GC", false, false).calling_convention,
            CallingConvention::RiscV32
        );

        // Languages without a dedicated ABI table above no longer fall back to
        // x86-64; they use `Generic` so their own `.cspec` and `.sla` govern.
        for (lang_id, is_64bit, is_be) in [
            ("sparc:BE:64:default", true, true),
            ("sh2:BE:32:default", false, true),
            ("68000:BE:32:default", false, true),
            ("pa-risc:BE:32:default", false, true),
        ] {
            let options = options_for(lang_id, is_64bit, is_be);
            assert_eq!(
                options.calling_convention,
                CallingConvention::Generic,
                "{lang_id}"
            );
        }
    }
}

#[cfg(test)]
mod target_profile_tests {
    use super::*;

    /// The PE admission and budget classes are x86 facts: an ARM64 PE is a
    /// 64-bit PE but not an x64 one, so it is previewed like any other target.
    #[test]
    fn arm64_pe_is_not_pe_x64_auto() {
        let profile = TargetProfile::from_format("PE64", 64, true, false);
        assert_eq!(profile.admission_class, AdmissionClass::GenericPreviewOnly);
        assert!(!profile.worker_eligible);
    }

    /// An ARM32 PE has no x86 structuring budget.
    #[test]
    fn arm32_pe_is_not_pe_x86_preview_only() {
        let profile = TargetProfile::from_format("PE", 32, true, false);
        assert_eq!(profile.admission_class, AdmissionClass::GenericPreviewOnly);
        assert_eq!(
            profile.structuring_budget_class,
            StructuringBudgetClass::None
        );
    }

    /// Control: x86 PEs keep their classes.
    #[test]
    fn x86_64_pe_is_still_pe_x64_auto() {
        let x64 = TargetProfile::from_format("PE64", 64, true, true);
        assert_eq!(x64.admission_class, AdmissionClass::PeX64Auto);
        assert!(x64.worker_eligible);
        let x86 = TargetProfile::from_format("PE", 32, true, true);
        assert_eq!(x86.admission_class, AdmissionClass::PeX86PreviewOnly);
        assert_eq!(
            x86.structuring_budget_class,
            StructuringBudgetClass::PeX86Conditional
        );
    }
}
