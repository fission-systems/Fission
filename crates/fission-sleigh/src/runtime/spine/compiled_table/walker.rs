use super::*;
use std::cell::{Cell, RefCell};

#[derive(Clone, Copy, Debug)]
struct OperandExtent {
    absolute_offset: usize,
    relative_length: usize,
}

/// One constructor walk's scratch buffers, reused by the walks at the same
/// nesting depth: a walk at depth `d` ends before the next one at `d` starts.
#[derive(Default)]
pub(super) struct FrameBuffers {
    handles: Vec<Option<RuntimeHandle>>,
    operand_extents: Vec<Option<OperandExtent>>,
}

/// Scratch for one root bind, taken from the thread's pool once per bind and
/// handed down to every nested walk instead of each walk reaching the pool.
#[derive(Default)]
pub(super) struct DecodePool {
    /// Buffers per constructor nesting depth.
    frames: Vec<FrameBuffers>,
    /// The parser path to the walk in progress, populated lazily during error unwinding.
    walk_stack: Vec<WalkFrame>,
    /// Set at the innermost failing `bind_instruction_with_inst_next` so enclosing
    /// frames preserve their unwinding entries instead of clearing them.
    error_unwinding: bool,
}

/// A [`DecodePool`] taken from the thread's pool, returned on drop.
struct PoolCheckout(Option<DecodePool>);

impl PoolCheckout {
    fn take() -> Self {
        Self(Some(
            DECODE_POOL
                .with(|pool| pool.borrow_mut().pop())
                .unwrap_or_default(),
        ))
    }

    fn pool(&mut self) -> &mut DecodePool {
        self.0
            .as_mut()
            .expect("a checkout holds its pool until dropped")
    }
}

impl Drop for PoolCheckout {
    fn drop(&mut self) {
        if let Some(mut pool) = self.0.take() {
            pool.walk_stack.clear();
            pool.error_unwinding = false;
            DECODE_POOL.with(|pools| pools.borrow_mut().push(pool));
        }
    }
}

/// Shared root-instruction fallthrough for `inst_next` (RIP-relative).
///
/// Nested exports may evaluate `inst_next` before trailing root immediates are
/// bound and before the cursor advances past in-constructor-minimum fields.
/// We track:
/// - progress through bound content / local construct end
/// - remaining SLA minimum lengths of not-yet-started root operands
#[derive(Debug)]
struct InstNextShared {
    /// Root instruction VA.
    inst_address: u64,
    /// Buffer offset of instruction start (`ctx.cursor` at root entry).
    inst_buf_start: usize,
    /// Max absolute buffer end of finished root content / cursor progress.
    bound_end: Cell<usize>,
    /// Sum of `handles[i].minimum_length` for root operands not yet started.
    unbound_min: Cell<usize>,
    /// Growing floor from root `minimum_length` (updated as root learns size).
    root_min_length: Cell<usize>,
    /// A second walk is necessary only if binding observed this estimate.
    /// Descendants share the flag with the root; emission is outside binding.
    observed: Cell<bool>,
}

impl InstNextShared {
    /// The estimate a root walk of `constructor` starts from.
    fn for_root(
        ctx: &CompiledInstructionContext<'_>,
        constructor: &CompiledExecutableConstructor,
    ) -> Self {
        Self {
            inst_address: ctx.address,
            inst_buf_start: ctx.cursor,
            bound_end: Cell::new(ctx.cursor),
            unbound_min: Cell::new(constructor.cached_unbound_min_length()),
            root_min_length: Cell::new(constructor.minimum_length as usize),
            observed: Cell::new(false),
        }
    }

    fn estimated_rel_len(&self, cursor: usize, local_construct_end: usize) -> usize {
        let end = self.bound_end.get().max(cursor).max(local_construct_end);
        let progress = end.saturating_sub(self.inst_buf_start);
        let with_trailing = progress.saturating_add(self.unbound_min.get());
        with_trailing.max(self.root_min_length.get())
    }

    fn inst_next_addr(&self, cursor: usize, local_construct_end: usize) -> u64 {
        super::binding_address_use::read_pc();
        self.observed.set(true);
        self.inst_address
            .saturating_add(self.estimated_rel_len(cursor, local_construct_end) as u64)
    }
}

/// One frame of the error-only "sleigh parser path" backtrace (see the
/// `Err(err) =>` arm in `bind_instruction_with_inst_next` below, the only
/// reader of `DecodePool::walk_stack`). Decode success is the overwhelmingly common
/// case and this stack is pushed/popped on *every* operand/subtable/
/// constructor step of *every* decode -- so frames are kept allocation-free
/// where possible (`Operand` needs none at all) and any unavoidable
/// formatting is deferred to `Display`, which only ever runs once a decode
/// has already failed.
#[derive(Clone)]
enum WalkFrame {
    Constructor(std::sync::Arc<CompiledExecutableConstructor>),
    Operand(usize),
    Subtable(std::sync::Arc<str>),
}

impl std::fmt::Display for WalkFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalkFrame::Constructor(constructor) => {
                write!(
                    f,
                    "constructor({}::{})",
                    constructor.source, constructor.mnemonic
                )
            }
            WalkFrame::Operand(index) => write!(f, "operand({index})"),
            WalkFrame::Subtable(name) => write!(f, "subtable({name})"),
        }
    }
}

/// The parser path attached to a failed bind, as `sleigh parser path: a -> b`.
///
/// Most failed binds are a rejected candidate whose error is dropped unread,
/// so the frames are formatted only when the error is displayed. The type also
/// marks an error that already carries a path: an enclosing bind leaves it.
struct SleighParserPath(Vec<WalkFrame>);

impl std::fmt::Display for SleighParserPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sleigh parser path: ")?;
        for (index, frame) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str(" -> ")?;
            }
            write!(f, "{frame}")?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for SleighParserPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

/// Deepest constructor nesting one instruction may resolve to, root at 0.
///
/// A table can refer to itself -- x86's `instruction` takes a prefix byte and
/// descends into `instruction` again -- so without a bound the nesting, and
/// this walker's recursion, grows with the input: a run of prefix bytes
/// overflowed the stack. The value is Ghidra's disassembler bound
/// (`ParserWalker.MAX_PARSE_DEPTH`, which raises `UnknownInstructionException`
/// at the same point). It bounds the parse, not any ISA: a legal x86
/// instruction has at most 14 prefix bytes, so a run long enough to reach it
/// is not one instruction, and a failed parse is a decode error like any other.
pub(super) const MAX_PARSE_DEPTH: usize = 64;

thread_local! {
    static DECODE_POOL: RefCell<Vec<DecodePool>> = const { RefCell::new(Vec::new()) };
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BindMode {
    Fast,
    Full,
}

pub(super) fn bind_instruction<'a>(
    compiled: &'a CompiledFrontend,
    strategy: RuntimeDecodeStrategy,
    ctx: &CompiledInstructionContext<'_>,
    selection: RuntimeSelection<'a>,
) -> Result<RuntimeConstructState> {
    bind_instruction_with_mode(compiled, strategy, ctx, selection, BindMode::Full)
}

pub(super) fn bind_instruction_fast<'a>(
    compiled: &'a CompiledFrontend,
    strategy: RuntimeDecodeStrategy,
    ctx: &CompiledInstructionContext<'_>,
    selection: RuntimeSelection<'a>,
) -> Result<RuntimeConstructState> {
    bind_instruction_with_mode(compiled, strategy, ctx, selection, BindMode::Fast)
}

fn bind_instruction_with_mode<'a>(
    compiled: &'a CompiledFrontend,
    strategy: RuntimeDecodeStrategy,
    ctx: &CompiledInstructionContext<'_>,
    selection: RuntimeSelection<'a>,
    bind_mode: BindMode,
) -> Result<RuntimeConstructState> {
    let mut checkout = PoolCheckout::take();
    let pool = checkout.pool();
    pool.walk_stack.clear();
    pool.error_unwinding = false;
    bind_instruction_with_inst_next(compiled, strategy, ctx, selection, None, 0, bind_mode, pool)
}

#[allow(clippy::too_many_arguments)]
fn bind_instruction_with_inst_next<'a>(
    compiled: &'a CompiledFrontend,
    strategy: RuntimeDecodeStrategy,
    ctx: &CompiledInstructionContext<'_>,
    selection: RuntimeSelection<'a>,
    parent_inst_next: Option<&InstNextShared>,
    depth: usize,
    bind_mode: BindMode,
    pool: &mut DecodePool,
) -> Result<RuntimeConstructState> {
    let result = (|| {
        constructor_matches(ctx, selection.constructor)?;
        // Root instruction: two-pass so `inst_next` sees the full length (Ghidra
        // resolveHandles-after-resolve). Nested walkers inherit the parent's shared
        // fallthrough from the second pass.
        if parent_inst_next.is_none() && selection.is_instruction_root {
            let estimate = InstNextShared::for_root(ctx, selection.constructor);
            let probe = CompiledParserWalker::new(
                compiled,
                strategy,
                ctx,
                selection.clone(),
                &estimate,
                true,
                depth,
                bind_mode,
                pool,
            )?
            .walk()?;
            // Only the estimate differs between the two walks. If no binding
            // read it, the complete first state is already independent of the
            // final fallthrough. Keep the full second walk otherwise: early
            // nested exports can observe inst_next before trailing immediates.
            if !estimate.observed.get() {
                return Ok(probe);
            }
            // Prefer absolute end-relative-to-start: length may be absolute buffer end.
            let full_len = probe
                .relative_length
                .max(probe.length.saturating_sub(ctx.cursor));
            let shared = InstNextShared {
                inst_address: ctx.address,
                inst_buf_start: ctx.cursor,
                bound_end: Cell::new(ctx.cursor),
                unbound_min: Cell::new(0),
                root_min_length: Cell::new(full_len),
                observed: Cell::new(false),
            };
            // owns=false: root_min_length already set to full probe length.
            return CompiledParserWalker::new(
                compiled, strategy, ctx, selection, &shared, false, depth, bind_mode, pool,
            )?
            .walk();
        }
        match parent_inst_next {
            Some(shared) => CompiledParserWalker::new(
                compiled, strategy, ctx, selection, shared, false, depth, bind_mode, pool,
            )?
            .walk(),
            None => {
                let own = InstNextShared::for_root(ctx, selection.constructor);
                CompiledParserWalker::new(
                    compiled, strategy, ctx, selection, &own, true, depth, bind_mode, pool,
                )?
                .walk()
            }
        }
    })();

    match result {
        Ok(state) => {
            if depth == 0 {
                pool.error_unwinding = false;
            }
            Ok(state)
        }
        Err(err) => {
            if err.downcast_ref::<SleighParserPath>().is_some() {
                if depth == 0 {
                    pool.error_unwinding = false;
                }
                return Err(err);
            }
            // Discard frames from the innermost failing bind itself so `walk_stack`
            // holds only the enclosing constructors/operands/subtables, matching the
            // eager `framed()` stack semantics with zero work on success.
            if !pool.error_unwinding {
                pool.walk_stack.clear();
                pool.error_unwinding = true;
            }
            if depth > 0 {
                return Err(err);
            }
            pool.error_unwinding = false;
            if pool.walk_stack.is_empty() {
                Err(err)
            } else {
                let mut frames = std::mem::take(&mut pool.walk_stack);
                frames.reverse();
                Err(err.context(SleighParserPath(frames)))
            }
        }
    }
}

pub(super) struct CompiledParserWalker<'a, 'b, 'p> {
    compiled: &'a CompiledFrontend,
    strategy: RuntimeDecodeStrategy,
    ctx: &'a CompiledInstructionContext<'b>,
    selection: RuntimeSelection<'a>,
    minimum_length: usize,
    context_register: ContextWords,
    context_known_mask: ContextWords,
    cursor: usize,
    /// The root bind's scratch; this walk's buffers are `frames[depth]`.
    pool: &'p mut DecodePool,
    /// Which operand handles the constructor's template references.
    handle_references: &'a [bool],
    walker: spine::RuntimeParserWalker,
    /// Root fallthrough estimate for `inst_next` (shared with nested walkers).
    inst_next_shared: &'p InstNextShared,
    /// True when this walker owns/updates the shared fallthrough (root only).
    owns_inst_next: bool,
    /// Constructor nesting depth of this walker; the root instruction is 0.
    depth: usize,
    bind_mode: BindMode,
}

impl std::ops::Deref for CompiledParserWalker<'_, '_, '_> {
    type Target = FrameBuffers;
    fn deref(&self) -> &Self::Target {
        &self.pool.frames[self.depth]
    }
}

impl std::ops::DerefMut for CompiledParserWalker<'_, '_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.pool.frames[self.depth]
    }
}

pub(super) struct OperandBinding {
    debug_value: Option<BoundOperand>,
    // The final handle already owns a Box. Allocate it when binding the
    // subtable so other operands do not carry space for an inline state.
    subtable_state: Option<Box<RuntimeConstructState>>,
    fixed: Option<RuntimeFixedHandle>,
    requires_fixed: bool,
}

impl OperandBinding {
    fn plain(value: BoundOperand) -> Self {
        Self {
            debug_value: Some(value),
            subtable_state: None,
            fixed: None,
            requires_fixed: true,
        }
    }

    fn with_fixed(value: BoundOperand, fixed: RuntimeFixedHandle) -> Self {
        Self {
            debug_value: Some(value),
            subtable_state: None,
            fixed: Some(fixed),
            requires_fixed: true,
        }
    }

    fn guard_only(subtable_state: RuntimeConstructState) -> Self {
        Self {
            debug_value: None,
            subtable_state: Some(Box::new(subtable_state)),
            fixed: None,
            requires_fixed: false,
        }
    }

    fn fixed_only(fixed: RuntimeFixedHandle) -> Self {
        Self {
            debug_value: None,
            subtable_state: None,
            fixed: Some(fixed),
            requires_fixed: true,
        }
    }
}

fn instruction_terminal_pattern_len(selection: &RuntimeSelection<'_>) -> Result<usize> {
    let pattern = selection
        .matched_leaf_pattern
        .ok_or_else(|| anyhow!("instruction selection missing terminal SLA pattern"))?;
    // Multi-phase context-only `:^instruction` wrappers (e.g., PA-RISC phase=0,
    // Hexagon phase=1) have 0 own instruction bytes while their child
    // `instruction` subtable consumes the actual instruction bytes. Non-zero
    // total length is enforced on the finished root construct state.
    disjoint_pattern_instruction_byte_len(pattern)
}

fn spec_derived_instruction_opcode_len(selection: &RuntimeSelection<'_>) -> Result<usize> {
    if let Some(len) = opcode_len_from_matcher(&selection.constructor.matcher)? {
        return Ok(len);
    }
    let len = usize::try_from(selection.constructor.minimum_length)
        .map_err(|_| anyhow!("constructor minimum length exceeds usize"))?;
    if len == 0 {
        bail!("instruction constructor has neither matcher opcode span nor minimum length");
    }
    Ok(len)
}

fn operand_spec_offsets(spec: &CompiledOperandSpec) -> Option<(i32, i32)> {
    match spec {
        CompiledOperandSpec::SlaTokenField {
            reloffset,
            offsetbase,
            ..
        }
        | CompiledOperandSpec::SlaVarnodeList {
            reloffset,
            offsetbase,
            ..
        }
        | CompiledOperandSpec::SlaVarnodeListExpression {
            reloffset,
            offsetbase,
            ..
        }
        | CompiledOperandSpec::SlaValueMap {
            reloffset,
            offsetbase,
            ..
        }
        | CompiledOperandSpec::SlaValueMapExpression {
            reloffset,
            offsetbase,
            ..
        }
        | CompiledOperandSpec::SlaPatternExpression {
            reloffset,
            offsetbase,
            ..
        }
        | CompiledOperandSpec::SubtableEvaluation {
            reloffset,
            offsetbase,
            ..
        } => Some((*reloffset, *offsetbase)),
        _ => None,
    }
}

fn required_const_tpl_u32(value: Option<u64>, role: &str) -> Result<u32> {
    let value = value.ok_or_else(|| anyhow!("{role} is missing"))?;
    u32::try_from(value).map_err(|_| anyhow!("{role} value {value} exceeds u32"))
}

#[cfg(test)]
mod construct_state_offset_tests {
    use super::{
        checked_pattern_add, checked_pattern_div, checked_pattern_left_shift,
        checked_pattern_negate, checked_pattern_right_shift, checked_pattern_sub,
        checked_relative_offset, checked_selector_display_index, checked_selector_index_i64,
        checked_selector_index_u64, checked_u32_to_usize, context_change_expr_word,
        context_change_mask_word, pattern_context_bits_i64, shifted_context_change_word,
        wrapping_pattern_mul,
    };
    use crate::compiler::{compile_x86_64_frontend, discovery};

    #[test]
    fn opcode_register_subtable_reads_from_sla_operand_offset() {
        let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");
        let decoded =
            crate::runtime::spine::compiled_table::decode_instruction(&compiled, &[0x57], 0x1000)
                .expect("decode push rdi");

        assert_eq!(decoded.length, 1);
        assert_eq!(decoded.mnemonic, "push");
        assert_eq!(decoded.operands_text, "RDI");
    }

    #[test]
    fn shared_token_operands_do_not_require_legacy_cursor_policy() {
        let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");
        for bytes in [&[0x57][..], &[0x48, 0x89, 0x5c, 0x24, 0x08][..]] {
            let (_ops, length, details) =
                crate::runtime::spine::compiled_table::decode_and_lift_with_details(
                    &compiled, bytes, 0x1000,
                )
                .expect("decode/lift shared-token sample");

            assert_eq!(length as usize, bytes.len());
            assert_eq!(
                details.template_source,
                Some(crate::compiler::CompiledTemplateSource::SpecDerived)
            );
        }
    }

    #[test]
    fn context_change_expr_word_fails_closed_on_out_of_range_values() {
        assert_eq!(context_change_expr_word(0xffff_ffff).unwrap(), u32::MAX);
        assert_eq!(context_change_expr_word(-1).unwrap(), u32::MAX);
        assert_eq!(context_change_expr_word(-2).unwrap(), 0xffff_fffe);
        assert!(context_change_expr_word(i64::from(i32::MIN) - 1).is_err());
        assert!(context_change_expr_word(i64::from(u32::MAX) + 1).is_err());
    }

    #[test]
    fn context_change_mask_word_fails_closed_above_u32() {
        assert_eq!(context_change_mask_word(0xffff_ffff).unwrap(), u32::MAX);
        assert!(context_change_mask_word(u64::from(u32::MAX) + 1).is_err());
    }

    #[test]
    fn context_change_shift_fails_closed_above_word_width() {
        assert_eq!(shifted_context_change_word(1, 31).unwrap(), 1u32 << 31);
        assert_eq!(shifted_context_change_word(0x8000_0000, -31).unwrap(), 1);
        assert!(shifted_context_change_word(1, 32).is_err());
        assert!(shifted_context_change_word(1, -32).is_err());
    }

    #[test]
    fn pattern_expression_checked_arithmetic_fails_closed_on_overflow() {
        assert_eq!(checked_pattern_add(40, 2).unwrap(), 42);
        assert_eq!(checked_pattern_sub(40, 2).unwrap(), 38);
        assert_eq!(checked_pattern_div(84, 2).unwrap(), 42);
        assert_eq!(checked_pattern_negate(42).unwrap(), -42);

        assert!(checked_pattern_add(i64::MAX, 1).is_err());
        assert!(checked_pattern_sub(i64::MIN, 1).is_err());
        assert!(checked_pattern_div(1, 0).is_err());
        assert!(checked_pattern_div(i64::MIN, -1).is_err());
        assert!(checked_pattern_negate(i64::MIN).is_err());
    }

    #[test]
    fn pattern_expression_multiplication_preserves_64_bit_bit_patterns() {
        let repeated_word = wrapping_pattern_mul(0xCCCC_CCCC, 0x1_0000_0001);
        assert_eq!(repeated_word as u64, 0xCCCC_CCCC_CCCC_CCCC);
        assert_eq!(wrapping_pattern_mul(i64::MAX, 2), -2);
    }

    #[test]
    fn pattern_expression_shifts_fail_closed_on_negative_amounts() {
        assert_eq!(checked_pattern_left_shift(1, 63).unwrap(), i64::MIN);
        assert_eq!(checked_pattern_right_shift(-1, 63).unwrap(), 1);

        assert!(checked_pattern_left_shift(1, -1).is_err());
        assert!(checked_pattern_right_shift(1, -1).is_err());
    }

    /// Ghidra's own `LeftShiftExpression`/`RightShiftExpression::getValue`
    /// evaluate shifts as a raw C++ `<<`/`>>` on a 64-bit `intb` -- on the
    /// x86-64/ARM64 hosts Ghidra actually runs on, the CPU's shift
    /// instruction only consults the low 6 bits of the count, so amounts
    /// >= 64 behave as `amount & 63`, not an error. AArch64's `ubfx`/
    /// `bfxil`-family decode legitimately computes a shift amount of
    /// exactly 64 for a full-width 64-bit bitfield immediate (confirmed
    /// via a real `aarch64-linux-gnu-gcc`-compiled bitfield-struct fixture
    /// that failed to *decode* entirely before this was masked instead of
    /// rejected).
    #[test]
    fn pattern_expression_shifts_wrap_amounts_past_64_like_ghidras_host_cpu() {
        assert_eq!(checked_pattern_left_shift(1, 64).unwrap(), 1); // amount & 63 == 0
        assert_eq!(checked_pattern_right_shift(1, 64).unwrap(), 1);
        assert_eq!(checked_pattern_left_shift(1, 65).unwrap(), 2); // amount & 63 == 1
        assert_eq!(checked_pattern_left_shift(1, 127).unwrap(), i64::MIN); // amount & 63 == 63
    }

    #[test]
    fn relative_offsets_fail_closed_outside_usize_window() {
        assert_eq!(checked_relative_offset(10, -3, "test").unwrap(), 7);
        assert_eq!(checked_relative_offset(10, 3, "test").unwrap(), 13);
        assert!(checked_relative_offset(0, -1, "test").is_err());
        assert!(checked_relative_offset(usize::MAX, 1, "test").is_err());
    }

    #[test]
    fn selector_indices_fail_closed_on_lossy_conversion() {
        assert_eq!(checked_selector_index_u64(3, "test").unwrap(), 3);
        assert_eq!(checked_selector_index_i64(3, "test").unwrap(), 3);
        assert_eq!(checked_selector_display_index(3, "test").unwrap(), 3);

        if usize::try_from(u64::MAX).is_err() {
            assert!(checked_selector_index_u64(u64::MAX, "test").is_err());
        }
        assert!(checked_selector_index_i64(-1, "test").is_err());
        if usize::BITS > u32::BITS {
            assert!(checked_selector_display_index(u32::MAX as usize + 1, "test").is_err());
        }
    }

    #[test]
    fn u32_to_usize_conversion_fails_closed_on_narrow_targets() {
        assert_eq!(checked_u32_to_usize(3, "test").unwrap(), 3);
        if usize::BITS < u32::BITS {
            assert!(checked_u32_to_usize(u32::MAX, "test").is_err());
        }
    }

    #[test]
    fn pattern_context_bits_preserve_or_sign_extend_bit_patterns() {
        assert_eq!(pattern_context_bits_i64(0xff, 8, false).unwrap(), 0xff);
        assert_eq!(pattern_context_bits_i64(0xff, 8, true).unwrap(), -1);
        assert_eq!(pattern_context_bits_i64(0x80, 8, true).unwrap(), -128);
        assert_eq!(
            pattern_context_bits_i64(0x8000_0000_0000_0000, 64, false).unwrap(),
            i64::MIN
        );
    }
}

impl<'a, 'b, 'p> CompiledParserWalker<'a, 'b, 'p> {
    /// A walk of `selection` at nesting `depth`. `owns_inst_next` is set for
    /// the walk that keeps `inst_next` up to date (the root's first walk).
    #[allow(clippy::too_many_arguments)]
    fn new(
        compiled: &'a CompiledFrontend,
        strategy: RuntimeDecodeStrategy,
        ctx: &'a CompiledInstructionContext<'b>,
        selection: RuntimeSelection<'a>,
        inst_next_shared: &'p InstNextShared,
        owns_inst_next: bool,
        depth: usize,
        bind_mode: BindMode,
        pool: &'p mut DecodePool,
    ) -> Result<Self> {
        let replace_current_wrapper = selection.constructor.is_replace_current_wrapper();
        let opcode_len = if replace_current_wrapper {
            0
        } else if selection.constructor.constructor_template.template_source
            == CompiledTemplateSource::SpecDerived
        {
            if selection.is_instruction_root
                && constructor_consumes_sequential_operand_bytes(compiled, selection.constructor)?
            {
                instruction_terminal_pattern_len(&selection)?
            } else if selection.is_instruction_root {
                // Some instruction-level constructors encode address bytes directly in the
                // terminal matcher instead of through a descendant operand subtable. If the
                // matcher is context-only, the SLA-derived constructor minimum length is the
                // typed cursor advance before binding displacement/address operands.
                spec_derived_instruction_opcode_len(&selection)?
            } else {
                0
            }
        } else {
            opcode_len_from_matcher(&selection.constructor.matcher)?.ok_or_else(|| {
                anyhow!("native matcher has no instruction byte span for opcode length")
            })?
        };
        let minimum_length = checked_u32_to_usize(
            selection.constructor.minimum_length,
            "constructor minimum length",
        )?;
        let cursor = ctx
            .cursor
            .checked_add(opcode_len)
            .ok_or_else(|| anyhow!("constructor cursor overflowed"))?;

        if pool.frames.len() <= depth {
            pool.frames.resize_with(depth + 1, FrameBuffers::default);
        }
        let target_len = selection.constructor.constructor_template.handles.len();
        let frame = &mut pool.frames[depth];

        frame.handles.clear();
        frame.handles.resize_with(target_len, || None);

        frame.operand_extents.clear();
        frame.operand_extents.resize(target_len, None);

        // Fixed per constructor, so computed on its first walk and kept. A
        // failure is not kept: it is computed again here to report it.
        let handle_references = match selection.constructor.handle_references.get_or_init(|| {
            let mut refs = Vec::new();
            constructor_template_handle_reference_bitmap(
                &selection.constructor.constructor_template,
                &mut refs,
            )
            .ok()
            .map(|()| refs.into())
        }) {
            Some(refs) => &refs[..],
            None => {
                constructor_template_handle_reference_bitmap(
                    &selection.constructor.constructor_template,
                    &mut Vec::new(),
                )?;
                bail!("handle reference bitmap failed once but not again")
            }
        };

        let walker = if bind_mode == BindMode::Full {
            spine::RuntimeParserWalker::new(ctx.cursor, opcode_len, target_len)
        } else {
            spine::RuntimeParserWalker::empty()
        };

        Ok(Self {
            compiled,
            strategy,
            ctx,
            selection,
            minimum_length,
            context_register: ctx.context_register,
            context_known_mask: ctx.context_known_mask,
            cursor,
            pool,
            handle_references,
            walker,
            inst_next_shared,
            owns_inst_next,
            depth,
            bind_mode,
        })
    }

    fn resolve_inst_next_addr(&self) -> Result<u64> {
        // Nested export often leaves `cursor` at the field base (fields inside
        // constructor minimum do not advance the cursor). Use construct end and
        // operand ends so InstNext is at least past the current field.
        let local_construct_end = self.constructor_minimum_end()?;
        let local_end = local_construct_end
            .max(self.cursor)
            .max(self.max_operand_end().unwrap_or(self.cursor));
        Ok(self
            .inst_next_shared
            .inst_next_addr(local_end, local_construct_end))
    }

    fn walk(mut self) -> Result<RuntimeConstructState> {
        // Record the constructor frame only if `walk_steps` or `finish` fails
        // without an attached `SleighParserPath`, keeping the success path zero-alloc.
        let constructor = self.selection.constructor;
        let replaced = match self.walk_steps() {
            Ok(replaced) => replaced,
            Err(err) => {
                if err.downcast_ref::<SleighParserPath>().is_none() {
                    self.pool
                        .walk_stack
                        .push(WalkFrame::Constructor(std::sync::Arc::clone(constructor)));
                }
                return Err(err);
            }
        };
        if let Some(replaced) = replaced {
            return Ok(replaced);
        }
        match self.finish() {
            Ok(state) => Ok(state),
            Err(err) => {
                if err.downcast_ref::<SleighParserPath>().is_none() {
                    self.pool
                        .walk_stack
                        .push(WalkFrame::Constructor(std::sync::Arc::clone(constructor)));
                }
                Err(err)
            }
        }
    }

    /// The constructor's context changes and decode steps, or the state that
    /// replaced it (a `replace_current` subtable).
    fn walk_steps(&mut self) -> Result<Option<RuntimeConstructState>> {
        // `constructor` copies out the `&'a CompiledExecutableConstructor`
        // reference itself (a `Copy` type, independent of `self`'s borrow),
        // so the two loops below can iterate `constructor`'s fields by
        // reference and still freely call `&mut self` methods inside them --
        // without it, borrowing straight off `self.selection.constructor`
        // for the loop's duration would conflict with those calls, which is
        // why this used to clone `context_changes`/`decode_steps` wholesale
        // on every constructor walk (the runtime decode hot path) just to
        // sidestep the borrow.
        let constructor = self.selection.constructor;
        for change in &constructor.context_changes {
            self.apply_context_change(change)?;
        }

        for step in &constructor.constructor_template.decode_steps {
            match step {
                CompiledOperandDecodeStep::DecodeOperand { operand_index } => {
                    self.decode_operand(*operand_index)?;
                }
                CompiledOperandDecodeStep::DescendSubtable {
                    table_name,
                    replace_current,
                } => {
                    // Mirror Ghidra's operand positioning from the handle template:
                    // ParserWalker uses getOffset(offsetbase) + reloffset before
                    // descending into a subtable.
                    let mut subtable_offset = (None, None, None);
                    for h in &constructor.constructor_template.handles {
                        if let CompiledOperandSpec::SubtableEvaluation {
                            table_name: ref tn,
                            reloffset,
                            offsetbase,
                        } = h.spec.as_ref()
                        {
                            if tn.as_str() == table_name.as_str() {
                                subtable_offset = (
                                    Some(*reloffset),
                                    Some(*offsetbase),
                                    Some(self.operand_absolute_offset(&h.spec)?),
                                );
                                break;
                            }
                        }
                    }
                    let (reloffset, offsetbase, operand_absolute_offset) = subtable_offset;
                    // Capture this wrapper's own instruction-relative pattern before
                    // `decode_subtable` potentially replaces it entirely -- e.g. an x86
                    // legacy prefix byte's constructor matches only that byte, then
                    // (replace_current) hands off completely to the constructor for the
                    // rest of the instruction. Ghidra's own InstructionPrototype still
                    // folds the wrapper's pattern into the final instruction mask (see
                    // `instruction_pattern_mask`'s doc comment), so it can't just be
                    // dropped here even though the wrapper's identity otherwise is.
                    let wrapper_absolute_offset = self.ctx.cursor;
                    let wrapper_pattern = (self.bind_mode == BindMode::Full && *replace_current)
                        .then(|| self.selection.matched_leaf_pattern.cloned())
                        .flatten();
                    let mut sub_state = self.decode_subtable(
                        table_name,
                        reloffset,
                        offsetbase,
                        operand_absolute_offset,
                    )?;
                    if *replace_current {
                        if let Some(pattern) = wrapper_pattern {
                            sub_state
                                .replaced_wrapper_patterns
                                .push((wrapper_absolute_offset, pattern));
                        }
                        return Ok(Some(sub_state));
                    }
                    self.context_register = sub_state.context_register;
                    self.context_known_mask = sub_state.context_known_mask;
                }
            }
        }

        Ok(None)
    }

    fn finish(&mut self) -> Result<RuntimeConstructState> {
        let mut handles = Vec::with_capacity(self.handles.len());
        for opt in &mut self.handles {
            let handle = opt
                .take()
                .ok_or_else(|| anyhow!("incomplete handle decode"))?;
            handles.push(handle);
        }
        if !handles
            .windows(2)
            .all(|pair| pair[0].operand_index <= pair[1].operand_index)
        {
            handles.sort_by_key(|handle| handle.operand_index);
        }
        let exported_handle = self.materialize_export_handle(&handles)?;
        let operands = if self.bind_mode == BindMode::Full {
            handles
                .iter()
                .filter_map(|handle| handle.debug_value.clone())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };

        let length = self
            .cursor
            .max(self.constructor_minimum_end()?)
            .max(self.max_operand_end()?);
        let absolute_offset = self.ctx.cursor;
        let relative_length = length
            .checked_sub(absolute_offset)
            .ok_or_else(|| anyhow!("constructor length resolved before instruction start"))?;
        if self.depth == 0 && relative_length == 0 {
            bail!("instruction constructor resolved to zero instruction byte length");
        }

        Ok(RuntimeConstructState {
            subtable_id: self.selection.subtable_id,
            constructor_id: self.selection.constructor_id,
            constructor_slot: self.selection.constructor_slot,
            constructor: std::sync::Arc::clone(self.selection.constructor),
            construct_nodes: std::mem::replace(
                &mut self.walker,
                spine::RuntimeParserWalker::empty(),
            )
            .into_nodes(),
            handles,
            exported_handle,
            operands,
            context_register: self.context_register,
            context_known_mask: self.context_known_mask,
            absolute_offset,
            relative_length,
            length,
            match_trace: self.selection.trace.take(),
            replaced_wrapper_patterns: Vec::new(),
        })
    }

    fn materialize_export_handle(
        &mut self,
        handles: &[RuntimeHandle],
    ) -> Result<Option<RuntimeHandle>> {
        let constructor: &'a CompiledExecutableConstructor = self.selection.constructor;
        let Some(export_tpl) = constructor.constructor_template.result.as_ref() else {
            return Ok(None);
        };
        let fixed = self.fixed_handle_from_handle_tpl(export_tpl, handles)?;
        let value = if self.bind_mode == BindMode::Full {
            self.display_operand_from_exported_display_template(handles)
                .transpose()?
        } else {
            None
        };
        let spec = constructor.export_handle_spec.get_or_init(|| {
            CompiledOperandSpec::SubtableEvaluation {
                table_name: constructor.source.clone(),
                reloffset: 0,
                offsetbase: -1,
            }
            .into()
        });
        Ok(Some(RuntimeHandle {
            operand_index: usize::MAX,
            spec: std::sync::Arc::clone(spec),
            fixed,
            debug_value: value,
            subtable_state: None,
        }))
    }

    fn display_operand_from_exported_display_template(
        &self,
        handles: &[RuntimeHandle],
    ) -> Option<Result<BoundOperand>> {
        // The value of the one distinct displayed operand that has one; none
        // when no operand or more than one distinct operand has a value.
        let template = &self.selection.constructor.display_template;
        let flowthru = template.flowthru_operand_index;
        let displayed = flowthru.into_iter().chain(
            template
                .pieces
                .iter()
                .filter(|_| flowthru.is_none())
                .filter_map(|piece| match piece {
                    crate::compiler::CompiledDisplayPiece::OperandRef(index) => Some(*index),
                    crate::compiler::CompiledDisplayPiece::Literal(_) => None,
                }),
        );
        let mut found: Option<(usize, &BoundOperand)> = None;
        for index in displayed {
            let Some(value) = handles
                .get(index)
                .and_then(|handle| handle.debug_value.as_ref())
            else {
                continue;
            };
            match found {
                None => found = Some((index, value)),
                Some((seen, _)) if seen == index => {}
                Some(_) => return None,
            }
        }
        found.map(|(_, value)| Ok(value.clone()))
    }

    fn fixed_handle_from_handle_tpl(
        &mut self,
        handle_tpl: &CompiledHandleTpl,
        handles: &[RuntimeHandle],
    ) -> Result<RuntimeFixedHandle> {
        let is_unstarred = matches!(
            handle_tpl.ptr_space.as_ref(),
            Some(CompiledSpaceTpl::Const(inner))
                if matches!(inner.as_ref(), CompiledConstTpl::Real { value: 0 })
        );
        if is_unstarred {
            // Ghidra `HandleTpl::fix` when `ptrspace.getType() == ConstTpl::real`:
            // `space` uses `fillinSpace` (`export_space` = `fixed.space`), and
            // `offset` uses `fillinOffset` (`export_offset` preserving dynamic handles).
            let space = handle_tpl
                .space
                .as_ref()
                .map(|space| self.resolve_export_fillin_space_tpl(space, handles))
                .transpose()?;
            let size = handle_tpl
                .size
                .as_ref()
                .map(|value| self.resolve_export_const_tpl(value, handles))
                .transpose()
                .and_then(|value| required_const_tpl_u32(value, "export HandleTpl size"))?;
            if let Some(CompiledConstTpl::Handle {
                handle_index,
                selector: CompiledHandleSelector::Offset,
                plus: None,
            }) = handle_tpl.ptr_offset.as_ref()
            {
                let handle_index = checked_handle_index(*handle_index, "export")?;
                let source = handles
                    .get(handle_index)
                    .ok_or_else(|| anyhow!("export handle {} is missing", handle_index))?;
                let fixed = &source.fixed;
                let fixable = space.is_some()
                    && (fixed.offset_space.is_none()
                        || (fixed.offset_size != 0 && fixed.temp_space.is_some()));
                return Ok(RuntimeFixedHandle {
                    space,
                    size,
                    offset_space: fixed.offset_space.clone(),
                    offset_offset: fixed.offset_offset,
                    offset_size: fixed.offset_size,
                    temp_space: fixed.temp_space.clone(),
                    temp_offset: fixed.temp_offset,
                    fixable,
                });
            }
            let offset_offset = handle_tpl
                .ptr_offset
                .as_ref()
                .map(|value| self.resolve_export_const_tpl(value, handles))
                .transpose()?
                .ok_or_else(|| anyhow!("export HandleTpl ptr_offset is missing"))?;
            return Ok(RuntimeFixedHandle {
                space: space.clone(),
                size,
                offset_space: None,
                offset_offset,
                offset_size: 0,
                temp_space: None,
                temp_offset: 0,
                fixable: space.is_some(),
            });
        }

        let space = handle_tpl
            .space
            .as_ref()
            .map(|space| self.resolve_export_space_tpl(space, handles))
            .transpose()?;
        let size = handle_tpl
            .size
            .as_ref()
            .map(|value| self.resolve_export_const_tpl(value, handles))
            .transpose()
            .and_then(|value| required_const_tpl_u32(value, "export HandleTpl size"))?;
        let offset_space = handle_tpl
            .ptr_space
            .as_ref()
            .map(|space| self.resolve_export_space_tpl(space, handles))
            .transpose()?;
        let offset_offset = handle_tpl
            .ptr_offset
            .as_ref()
            .map(|value| self.resolve_export_const_tpl(value, handles))
            .transpose()?
            .ok_or_else(|| anyhow!("export HandleTpl ptr_offset is missing"))?;
        let offset_size = handle_tpl
            .ptr_size
            .as_ref()
            .map(|value| self.resolve_export_const_tpl(value, handles))
            .transpose()
            .and_then(|value| required_const_tpl_u32(value, "export HandleTpl ptr_size"))?;
        let temp_space = handle_tpl
            .temp_space
            .as_ref()
            .map(|space| self.resolve_export_space_tpl(space, handles))
            .transpose()?;
        let temp_offset = handle_tpl
            .temp_offset
            .as_ref()
            .map(|value| self.resolve_export_const_tpl(value, handles))
            .transpose()?
            .ok_or_else(|| anyhow!("export HandleTpl temp_offset is missing"))?;
        // Ghidra: HandleTpl.fix() sets offset_space = null when the pointer space is
        // the constant address space (TYPE_CONSTANT). This distinguishes static handles
        // (register/RAM at a constant offset) from truly dynamic handles (pointer in unique).
        // Without this, register operands with const ptr_space incorrectly appear dynamic.
        let is_const_space = offset_space
            .as_ref()
            .is_some_and(|s| s.index == 0 || &*s.name == "const");
        let (offset_space, offset_offset, offset_size, temp_space, temp_offset) = if is_const_space
        {
            // Convert constant offset_space to static handle: multiply offset by addressable unit
            // size. For RAM (word_size=1) this is a no-op; for other spaces it scales correctly.
            let space_ref = space
                .as_ref()
                .ok_or_else(|| anyhow!("static HandleTpl missing target space"))?;
            let target_space = self
                .compiled
                .sla_space(space_ref.index)
                .ok_or_else(|| anyhow!("static HandleTpl target space missing SLA metadata"))?;
            let addr_unit = if target_space.index == 0
                || &*target_space.name == "const"
                || &*target_space.name == "unique"
            {
                1
            } else if target_space.word_size == 0 {
                bail!(
                    "static HandleTpl target space {} has word_size=0",
                    target_space.name
                );
            } else {
                u64::from(target_space.word_size)
            };
            (
                None,
                offset_offset
                    .checked_mul(addr_unit)
                    .ok_or_else(|| anyhow!("static HandleTpl address-unit scaling overflowed"))?,
                0u32,
                None,
                0u64,
            )
        } else {
            (
                offset_space,
                offset_offset,
                offset_size,
                temp_space,
                temp_offset,
            )
        };
        let fixable = space.is_some()
            && (offset_space.is_none() || (offset_size != 0 && temp_space.is_some()));
        Ok(RuntimeFixedHandle {
            space,
            size,
            offset_space,
            offset_offset,
            offset_size,
            temp_space,
            temp_offset,
            fixable,
        })
    }

    fn resolve_export_fillin_space_tpl(
        &mut self,
        space: &CompiledSpaceTpl,
        handles: &[RuntimeHandle],
    ) -> Result<RuntimeSpaceRef> {
        if let CompiledSpaceTpl::Const(inner) = space {
            if let CompiledConstTpl::Handle {
                handle_index,
                selector: CompiledHandleSelector::Space,
                plus,
            } = inner.as_ref()
            {
                reject_non_offset_handle_plus(*plus, "export")?;
                let handle_index = checked_handle_index(*handle_index, "export")?;
                let handle = handles
                    .get(handle_index)
                    .ok_or_else(|| anyhow!("export handle {} is missing", handle_index))?;
                return handle
                    .fixed
                    .space
                    .clone()
                    .ok_or_else(|| anyhow!("export fixed handle missing space"));
            }
        }
        self.resolve_export_space_tpl(space, handles)
    }

    fn resolve_export_space_tpl(
        &mut self,
        space: &CompiledSpaceTpl,
        handles: &[RuntimeHandle],
    ) -> Result<RuntimeSpaceRef> {
        match space {
            CompiledSpaceTpl::SpaceRef(space) => Ok(RuntimeSpaceRef::from_compiled(space)),
            CompiledSpaceTpl::Const(value) => {
                let index = self.resolve_export_const_tpl(value, handles)?;
                if let Some(space_ref) = self.compiled.sla_space(index) {
                    return Ok(RuntimeSpaceRef::from_compiled(space_ref));
                }
                bail!("export SpaceTpl references unknown SLA space id {index}")
            }
        }
    }

    fn resolve_export_const_tpl(
        &mut self,
        value: &CompiledConstTpl,
        handles: &[RuntimeHandle],
    ) -> Result<u64> {
        match value {
            CompiledConstTpl::Real { value } => Ok(*value),
            CompiledConstTpl::Integer { value, .. } if *value >= 0 => u64::try_from(*value)
                .map_err(|_| anyhow!("positive export integer ConstTpl exceeds u64")),
            CompiledConstTpl::Integer { value, .. } => Ok(i64_to_u64_bits(*value)),
            CompiledConstTpl::SpaceId(space) => Ok(space.index),
            CompiledConstTpl::CurSpace => self.compiled.sla_default_cur_space_index(),
            CompiledConstTpl::Handle {
                handle_index,
                selector,
                plus,
            } => {
                let handle_index = checked_handle_index(*handle_index, "export")?;
                let handle = handles
                    .get(handle_index)
                    .ok_or_else(|| anyhow!("export handle {} is missing", handle_index))?;
                if matches!(selector, CompiledHandleSelector::OffsetPlus) {
                    let plus =
                        plus.ok_or_else(|| anyhow!("export offset_plus handle is missing plus"))?;
                    return resolve_offset_plus_pub(handle, plus);
                }
                let value = match selector {
                    CompiledHandleSelector::Space => {
                        if handle.fixed.offset_space.is_some() {
                            handle
                                .fixed
                                .temp_space
                                .as_ref()
                                .map(|space| space.index)
                                .ok_or_else(|| {
                                    anyhow!("export dynamic handle missing temp_space")
                                })?
                        } else {
                            handle
                                .fixed
                                .space
                                .as_ref()
                                .map(|space| space.index)
                                .ok_or_else(|| anyhow!("export fixed handle missing space"))?
                        }
                    }
                    CompiledHandleSelector::Offset => {
                        if handle.fixed.offset_space.is_some() {
                            handle.fixed.temp_offset
                        } else {
                            handle.fixed.offset_offset
                        }
                    }
                    CompiledHandleSelector::Size => u64::from(handle.fixed.size),
                    CompiledHandleSelector::OffsetPlus => unreachable!(),
                };
                reject_non_offset_handle_plus(*plus, "export")?;
                Ok(value)
            }
            CompiledConstTpl::InstStart => {
                super::binding_address_use::read_pc();
                Ok(self.ctx.address)
            }
            CompiledConstTpl::InstNext => self.resolve_inst_next_addr(),
            other => bail!("export ConstTpl {:?} is unsupported", other),
        }
    }

    fn decode_operand(&mut self, operand_index: usize) -> Result<()> {
        if self
            .handles
            .get(operand_index)
            .is_some_and(|handle| handle.is_some())
        {
            return Ok(());
        }
        let template: &'a crate::compiler::CompiledHandleTemplate = self
            .selection
            .constructor
            .constructor_template
            .handles
            .get(operand_index)
            .ok_or_else(|| anyhow!("missing handle template {operand_index}"))?;
        if let Err(err) = self.decode_operand_framed(operand_index, template) {
            if err.downcast_ref::<SleighParserPath>().is_none() {
                self.pool.walk_stack.push(WalkFrame::Operand(operand_index));
            }
            return Err(err);
        }
        Ok(())
    }

    fn decode_operand_framed(
        &mut self,
        operand_index: usize,
        template: &'a crate::compiler::CompiledHandleTemplate,
    ) -> Result<()> {
        if self.owns_inst_next {
            // Active operand is counted via local construct/cursor progress; keep
            // only *later* operands in unbound_min.
            let op_min = template.minimum_length as usize;
            let u = self.inst_next_shared.unbound_min.get();
            self.inst_next_shared
                .unbound_min
                .set(u.saturating_sub(op_min));
            // Keep floor in sync if root minimum_length grew.
            let r = self.inst_next_shared.root_min_length.get();
            self.inst_next_shared
                .root_min_length
                .set(r.max(self.minimum_length));
        }
        let operand_absolute_offset = self.operand_absolute_offset(&template.spec)?;
        let binding = self.bind_operand(template, operand_absolute_offset)?;
        let handle_index = operand_index;
        let operand_relative_length = match binding.subtable_state.as_ref() {
            Some(state) => state.relative_length,
            None => usize::try_from(template.minimum_length)
                .map_err(|_| anyhow!("operand minimum length exceeds usize"))?,
        };
        if self.owns_inst_next {
            let end = operand_absolute_offset.saturating_add(operand_relative_length);
            let b = self.inst_next_shared.bound_end.get();
            self.inst_next_shared
                .bound_end
                .set(b.max(end).max(self.cursor));
        }
        if self.bind_mode == BindMode::Full {
            self.walker.record_operand_node(
                operand_index,
                0,
                operand_absolute_offset,
                operand_relative_length,
                handle_index,
            );
        }
        self.operand_extents[operand_index] = Some(OperandExtent {
            absolute_offset: operand_absolute_offset,
            relative_length: operand_relative_length,
        });
        let fixed = match binding.fixed {
            Some(fixed) => fixed,
            None if !binding.requires_fixed => RuntimeFixedHandle::default(),
            None => bail!(
                "missing_sla_exported_fixed_handle: operand {operand_index} did not produce a fixed handle"
            ),
        };
        self.handles[operand_index] = Some(RuntimeHandle {
            operand_index,
            spec: std::sync::Arc::clone(&template.spec),
            fixed,
            debug_value: binding.debug_value,
            subtable_state: binding.subtable_state,
        });
        Ok(())
    }

    fn operand_absolute_offset(&self, spec: &CompiledOperandSpec) -> Result<usize> {
        let Some((reloffset, offsetbase)) = operand_spec_offsets(spec) else {
            return self.offset_irrelevant_operand_start(spec);
        };
        let base = self.offset_for_operand_base(offsetbase, "operand offset")?;
        checked_relative_offset(base, reloffset, "operand offset")
    }

    fn offset_irrelevant_operand_start(&self, spec: &CompiledOperandSpec) -> Result<usize> {
        match spec {
            CompiledOperandSpec::SlaFixedVarnode { .. }
            | CompiledOperandSpec::ContextFieldExtraction { .. } => Ok(self.ctx.cursor),
            other => bail!("SLA operand spec is missing offset metadata: {other:?}"),
        }
    }

    fn offset_for_operand_base(&self, offsetbase: i32, role: &str) -> Result<usize> {
        if offsetbase < 0 {
            return Ok(self.ctx.cursor);
        }
        let index = usize::try_from(offsetbase)
            .map_err(|_| anyhow!("{role} base {offsetbase} does not fit usize"))?;
        let extent = self
            .operand_extents
            .get(index)
            .ok_or_else(|| anyhow!("{role} base {offsetbase} is out of range"))?
            .as_ref()
            .ok_or_else(|| anyhow!("{role} base {offsetbase} has unresolved offset"))?;
        extent
            .absolute_offset
            .checked_add(extent.relative_length)
            .ok_or_else(|| anyhow!("{role} base {offsetbase} end offset overflowed"))
    }

    fn max_operand_end(&self) -> Result<usize> {
        let mut max_end = self.ctx.cursor;
        for extent in self.operand_extents.iter().flatten() {
            let end = extent
                .absolute_offset
                .checked_add(extent.relative_length)
                .ok_or_else(|| anyhow!("operand end offset overflowed"))?;
            max_end = max_end.max(end);
        }
        Ok(max_end)
    }

    fn constructor_minimum_end(&self) -> Result<usize> {
        self.ctx
            .cursor
            .checked_add(self.minimum_length)
            .ok_or_else(|| anyhow!("constructor minimum length overflowed"))
    }

    fn subtable_offset_from_sla_operands(
        &self,
        reloffset: Option<i32>,
        offsetbase: Option<i32>,
    ) -> Result<Option<usize>> {
        let Some(rel) = reloffset else {
            return Ok(None);
        };
        let base_index = offsetbase
            .ok_or_else(|| anyhow!("subtable offset missing base for reloffset {rel}"))?;
        let base = self.offset_for_operand_base(base_index, "subtable offset")?;
        Ok(Some(checked_relative_offset(base, rel, "subtable offset")?))
    }

    fn bind_operand(
        &mut self,
        template: &CompiledHandleTemplate,
        operand_absolute_offset: usize,
    ) -> Result<OperandBinding> {
        match template.spec.as_ref() {
            CompiledOperandSpec::SlaTokenField {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                reloffset: _,
                offsetbase: _,
            } => {
                let token_base = self.token_base_for_sla_field(operand_absolute_offset);
                let value = read_sla_token_field_at(
                    self.ctx,
                    token_base,
                    *big_endian,
                    *sign_bit,
                    *bit_start,
                    *bit_end,
                    *byte_start,
                    *byte_end,
                    *shift,
                )?;
                let encoded_size =
                    checked_sla_field_encoded_size(*byte_start, *byte_end, "token field")?;
                self.advance_cursor_past_sla_field(token_base, encoded_size)?;
                let fixed = fixed_handle_for_const_value(value, encoded_size);
                if self.bind_mode == BindMode::Fast {
                    return Ok(OperandBinding::fixed_only(fixed));
                }
                Ok(OperandBinding::with_fixed(
                    BoundOperand::Immediate {
                        value,
                        encoded_size,
                        signed: *sign_bit,
                    },
                    fixed,
                ))
            }
            CompiledOperandSpec::SlaVarnodeList {
                big_endian,
                sign_bit: _,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                entries,
                reloffset: _,
                offsetbase: _,
            } => {
                let token_base = self.token_base_for_sla_field(operand_absolute_offset);
                let selector = read_sla_token_field_at(
                    self.ctx,
                    token_base,
                    *big_endian,
                    false,
                    *bit_start,
                    *bit_end,
                    *byte_start,
                    *byte_end,
                    *shift,
                )?;
                let encoded_size =
                    checked_sla_field_encoded_size(*byte_start, *byte_end, "varnode list")?;
                self.advance_cursor_past_sla_field(token_base, encoded_size)?;
                let selector_index = checked_selector_index_u64(selector, "varnode list")?;
                let display_index = checked_selector_display_index(selector_index, "varnode list")?;
                let entry = varnode_list_entry(
                    entries,
                    selector_index,
                    selector,
                    &self.compiled.entry_id,
                    &self.ctx,
                )?;
                let fixed = fixed_handle_from_resolved_varnode(entry);
                if self.bind_mode == BindMode::Fast {
                    return Ok(OperandBinding::fixed_only(fixed));
                }
                Ok(OperandBinding::with_fixed(
                    BoundOperand::NamedVarnode {
                        name: entry.name.clone(),
                        display_index: Some(display_index),
                        size: entry.size,
                    },
                    fixed,
                ))
            }
            CompiledOperandSpec::SlaVarnodeListExpression {
                expr,
                entries,
                reloffset: _,
                offsetbase: _,
            } => {
                let (selector, _) = self.eval_operand_pattern_expression(
                    expr,
                    operand_absolute_offset,
                    "varnode list",
                )?;
                let selector_index = checked_selector_index_i64(selector, "varnode list")?;
                let display_index = checked_selector_display_index(selector_index, "varnode list")?;
                let entry = varnode_list_entry(
                    entries,
                    selector_index,
                    selector,
                    &self.compiled.entry_id,
                    &self.ctx,
                )?;
                let fixed = fixed_handle_from_resolved_varnode(entry);
                if self.bind_mode == BindMode::Fast {
                    return Ok(OperandBinding::fixed_only(fixed));
                }
                Ok(OperandBinding::with_fixed(
                    BoundOperand::NamedVarnode {
                        name: entry.name.clone(),
                        display_index: Some(display_index),
                        size: entry.size,
                    },
                    fixed,
                ))
            }
            CompiledOperandSpec::SlaValueMap {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                values,
                reloffset: _,
                offsetbase: _,
            } => {
                let token_base = self.token_base_for_sla_field(operand_absolute_offset);
                let selector = read_sla_token_field_at(
                    self.ctx,
                    token_base,
                    *big_endian,
                    false,
                    *bit_start,
                    *bit_end,
                    *byte_start,
                    *byte_end,
                    *shift,
                )?;
                let selector_index = checked_selector_index_u64(selector, "value map")?;
                let value = values.get(selector_index).copied().ok_or_else(|| {
                    anyhow!(
                        "value map selector {} out of range for {} entries",
                        selector,
                        values.len()
                    )
                })?;
                let encoded_size =
                    checked_sla_field_encoded_size(*byte_start, *byte_end, "value map")?;
                self.advance_cursor_past_sla_field(token_base, encoded_size)?;
                let value_bits = i64_to_u64_bits(value);
                let fixed = fixed_handle_for_const_value(value_bits, encoded_size);
                if self.bind_mode == BindMode::Fast {
                    return Ok(OperandBinding::fixed_only(fixed));
                }
                Ok(OperandBinding::with_fixed(
                    BoundOperand::Immediate {
                        value: value_bits,
                        encoded_size,
                        signed: *sign_bit || value < 0,
                    },
                    fixed,
                ))
            }
            CompiledOperandSpec::SlaValueMapExpression {
                expr,
                values,
                reloffset: _,
                offsetbase: _,
            } => {
                let (selector, encoded_size) = self.eval_operand_pattern_expression(
                    expr,
                    operand_absolute_offset,
                    "value map",
                )?;
                let selector_index = checked_selector_index_i64(selector, "value map")?;
                let value = values.get(selector_index).copied().ok_or_else(|| {
                    anyhow!(
                        "value map selector {} out of range for {} entries",
                        selector,
                        values.len()
                    )
                })?;
                let value_bits = i64_to_u64_bits(value);
                let fixed = fixed_handle_for_const_value(value_bits, encoded_size);
                if self.bind_mode == BindMode::Fast {
                    return Ok(OperandBinding::fixed_only(fixed));
                }
                Ok(OperandBinding::with_fixed(
                    BoundOperand::Immediate {
                        value: value_bits,
                        encoded_size,
                        signed: value < 0,
                    },
                    fixed,
                ))
            }
            CompiledOperandSpec::SlaFixedVarnode { varnode } => {
                let fixed = fixed_handle_from_resolved_varnode(varnode);
                if self.bind_mode == BindMode::Fast {
                    return Ok(OperandBinding::fixed_only(fixed));
                }
                Ok(OperandBinding::with_fixed(
                    BoundOperand::NamedVarnode {
                        name: varnode.name.clone(),
                        display_index: None,
                        size: varnode.size,
                    },
                    fixed,
                ))
            }
            CompiledOperandSpec::SlaPatternExpression {
                expr,
                reloffset: _,
                offsetbase: _,
            } => {
                let (value, encoded_size) = self.eval_operand_pattern_expression(
                    expr,
                    operand_absolute_offset,
                    "pattern token",
                )?;
                let value_bits = i64_to_u64_bits(value);
                let fixed = fixed_handle_for_const_value(value_bits, encoded_size);
                if self.bind_mode == BindMode::Fast {
                    return Ok(OperandBinding::fixed_only(fixed));
                }
                Ok(OperandBinding::with_fixed(
                    BoundOperand::Immediate {
                        value: value_bits,
                        encoded_size,
                        signed: value < 0,
                    },
                    fixed,
                ))
            }
            CompiledOperandSpec::ContextFieldExtraction {
                bit_offset,
                bit_width,
                sign_extend,
            } => {
                let val = u64::from(packed_context_bits(
                    self.context_register,
                    *bit_offset,
                    *bit_width,
                )?);
                let value = if *sign_extend {
                    sign_extend_bits(val, *bit_width)
                } else {
                    val
                };
                let encoded_size = (*bit_width / 8).max(1);
                let fixed = fixed_handle_for_const_value(value, encoded_size);
                if self.bind_mode == BindMode::Fast {
                    return Ok(OperandBinding::fixed_only(fixed));
                }
                Ok(OperandBinding::with_fixed(
                    BoundOperand::Immediate {
                        value,
                        encoded_size,
                        signed: *sign_extend,
                    },
                    fixed,
                ))
            }
            CompiledOperandSpec::SubtableEvaluation {
                table_name,
                reloffset,
                offsetbase,
            } => {
                let cursor_start = self.cursor;
                let sub_state = self.decode_subtable(
                    table_name,
                    Some(*reloffset),
                    Some(*offsetbase),
                    Some(operand_absolute_offset),
                )?;
                self.context_register = sub_state.context_register;
                self.context_known_mask = sub_state.context_known_mask;
                let spec_derived_sla_operand = self
                    .selection
                    .constructor
                    .constructor_template
                    .template_source
                    == CompiledTemplateSource::SpecDerived
                    && operand_spec_offsets(&template.spec).is_some();
                let sub_relative_length = sub_state
                    .length
                    .checked_sub(self.ctx.cursor)
                    .ok_or_else(|| anyhow!("subtable length resolved before instruction start"))?;
                if spec_derived_sla_operand {
                    self.minimum_length = self.minimum_length.max(sub_relative_length);
                    self.cursor = cursor_start;
                } else if !subtable_consumes_sequential_bytes(self.compiled, table_name, 0)? {
                    self.minimum_length = self.minimum_length.max(sub_relative_length);
                    self.cursor = cursor_start;
                } else {
                    self.cursor = self.cursor.max(sub_state.length);
                }
                if self.owns_inst_next {
                    let r = self.inst_next_shared.root_min_length.get();
                    self.inst_next_shared
                        .root_min_length
                        .set(r.max(self.minimum_length));
                }
                // Return the exported handle from the sub-constructor. If no
                // handle is exported, only pure guard subtables may continue:
                // the parent ConstructTpl must not reference this operand
                // handle. This keeps no-export subtables out of raw P-code
                // handle resolution instead of inventing dummy handles.
                let exported = match sub_state.exported_handle.as_ref() {
                    Some(exported) => exported,
                    None => {
                        if constructor_template_references_handle(
                            self.handle_references,
                            template.operand_index,
                        )? {
                            bail!(
                                "missing_sla_exported_fixed_handle: subtable {table_name} did not export handle for referenced operand {}",
                                template.operand_index
                            );
                        }
                        return Ok(OperandBinding::guard_only(sub_state));
                    }
                };
                let value = if exported.debug_value.is_some() {
                    Some(display_value_for_exported_handle(exported, &sub_state)?)
                } else {
                    None
                };
                Ok(OperandBinding {
                    debug_value: value,
                    fixed: Some(exported.fixed.clone()),
                    subtable_state: Some(Box::new(sub_state)),
                    requires_fixed: true,
                })
            }
        }
    }

    fn apply_context_change(&mut self, change: &crate::compiler::CompiledContextOp) -> Result<()> {
        if let Some(expr) = &change.expr {
            let saved_cursor = self.cursor;
            let raw = context_change_expr_word(self.eval_pattern_expression(expr)?)?;
            self.cursor = saved_cursor;
            let value = shifted_context_change_word(raw, change.shift)?;
            set_packed_context_word(
                &mut self.context_register,
                change.word_index,
                value,
                context_change_mask_word(change.mask)?,
            )?;
            set_packed_context_word(
                &mut self.context_known_mask,
                change.word_index,
                context_change_mask_word(change.mask)?,
                context_change_mask_word(change.mask)?,
            )?;
            if crate::runtime::diagnostics::terminal_reselect_trace_enabled() {
                eprintln!(
                    "[context-change expr] word={} mask=0x{:08x} value=0x{:08x} ctx=0x{:016x} known=0x{:016x}",
                    change.word_index,
                    context_change_mask_word(change.mask)?,
                    value,
                    self.context_register,
                    self.context_known_mask,
                );
            }
            Ok(())
        } else {
            if change.bit_offset >= 64 {
                let value = u32::try_from(change.value)
                    .map_err(|_| anyhow!("context word value exceeds u32"))?;
                let mask = context_change_mask_word(change.mask)?;
                set_packed_context_word(
                    &mut self.context_register,
                    change.word_index,
                    value,
                    mask,
                )?;
                set_packed_context_word(
                    &mut self.context_known_mask,
                    change.word_index,
                    mask,
                    mask,
                )?;
                return Ok(());
            }
            let field_mask = if change.bit_width >= 64 {
                u64::MAX
            } else {
                (1u64 << change.bit_width) - 1
            };
            let masked_value = change.value & field_mask;
            set_packed_context_bits(
                &mut self.context_register,
                change.bit_offset,
                change.bit_width,
                masked_value,
            )?;
            set_packed_context_bits(
                &mut self.context_known_mask,
                change.bit_offset,
                change.bit_width,
                field_mask,
            )?;
            if crate::runtime::diagnostics::terminal_reselect_trace_enabled() {
                eprintln!(
                    "[context-change bits] start={} width={} value=0x{:x} ctx=0x{:016x} known=0x{:016x}",
                    change.bit_offset,
                    change.bit_width,
                    masked_value,
                    self.context_register,
                    self.context_known_mask,
                );
            }
            Ok(())
        }
    }

    fn token_base_for_sla_field(&mut self, operand_absolute_offset: usize) -> usize {
        operand_absolute_offset
    }

    fn advance_cursor_past_sla_field(
        &mut self,
        token_base: usize,
        encoded_size: u32,
    ) -> Result<()> {
        if self.sla_field_is_within_constructor_minimum(token_base, encoded_size)? {
            return Ok(());
        }
        let field_end = token_base
            .checked_add(checked_u32_to_usize(
                encoded_size,
                "SLA token field encoded size",
            )?)
            .ok_or_else(|| anyhow!("SLA token field end offset overflowed"))?;
        self.cursor = self.cursor.max(field_end);
        Ok(())
    }

    fn sla_field_is_within_constructor_minimum(
        &self,
        token_base: usize,
        encoded_size: u32,
    ) -> Result<bool> {
        let constructor_end = self
            .ctx
            .cursor
            .checked_add(checked_u32_to_usize(
                self.selection.constructor.minimum_length,
                "constructor minimum length",
            )?)
            .ok_or_else(|| anyhow!("constructor minimum token range overflowed"))?;
        let token_end = token_base
            .checked_add(checked_u32_to_usize(
                encoded_size,
                "SLA token field encoded size",
            )?)
            .ok_or_else(|| anyhow!("SLA token field end offset overflowed"))?;
        Ok(token_base == self.ctx.cursor && token_end <= constructor_end)
    }

    fn eval_operand_pattern_expression(
        &mut self,
        expr: &CompiledPatternExpression,
        operand_absolute_offset: usize,
        _role: &str,
    ) -> Result<(i64, u32)> {
        let token_base = self.token_base_for_sla_field(operand_absolute_offset);
        let value = self.eval_pattern_expression_at(expr, token_base)?;
        let encoded_size = if let Some(span) = pattern_expression_primary_sla_token_span(0, expr)? {
            let encoded_size = span.byte_width()?;
            let span_end = span.relative_end()?;
            self.advance_cursor_past_sla_field(token_base, span_end)?;
            encoded_size
        } else {
            0
        };
        Ok((value, encoded_size))
    }

    fn eval_pattern_expression(&mut self, expr: &CompiledPatternExpression) -> Result<i64> {
        self.eval_pattern_expression_at(expr, self.ctx.cursor)
    }

    fn eval_pattern_expression_at(
        &mut self,
        expr: &CompiledPatternExpression,
        token_base: usize,
    ) -> Result<i64> {
        match expr {
            CompiledPatternExpression::Constant(value) => Ok(*value),
            CompiledPatternExpression::InstStart => {
                super::binding_address_use::read_pc();
                let word_size = self.compiled.sla_default_space_word_size();
                Ok(u64_to_i64_bits(self.ctx.address / word_size))
            }
            CompiledPatternExpression::InstNext => {
                // Prefer shared root fallthrough so trailing immediates are included.
                let word_size = self.compiled.sla_default_space_word_size();
                Ok(u64_to_i64_bits(self.resolve_inst_next_addr()? / word_size))
            }
            CompiledPatternExpression::InstNext2 => {
                bail!("pattern expression inst_next2 requires delayed instruction context")
            }
            CompiledPatternExpression::TokenField {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
            } => Ok(u64_to_i64_bits(read_sla_token_field_at(
                self.ctx,
                token_base,
                *big_endian,
                *sign_bit,
                *bit_start,
                *bit_end,
                *byte_start,
                *byte_end,
                *shift,
            )?)),
            CompiledPatternExpression::ContextField {
                sign_bit,
                bit_start,
                bit_end,
                byte_start: _,
                byte_end: _,
                shift: _,
            } => {
                let bit_width = bit_end
                    .checked_sub(*bit_start)
                    .and_then(|value| value.checked_add(1))
                    .ok_or_else(|| anyhow!("invalid context field {}..{}", bit_start, bit_end))?;
                let raw = u64::from(packed_context_bits(
                    self.context_register,
                    *bit_start,
                    bit_width,
                )?);
                pattern_context_bits_i64(raw, bit_width, *sign_bit)
            }
            CompiledPatternExpression::OperandValue { index } => {
                self.eval_operand_value_expression(*index)
            }
            CompiledPatternExpression::Add(lhs, rhs) => checked_pattern_add(
                self.eval_pattern_expression_at(lhs, token_base)?,
                self.eval_pattern_expression_at(rhs, token_base)?,
            ),
            CompiledPatternExpression::Sub(lhs, rhs) => checked_pattern_sub(
                self.eval_pattern_expression_at(lhs, token_base)?,
                self.eval_pattern_expression_at(rhs, token_base)?,
            ),
            CompiledPatternExpression::Mul(lhs, rhs) => Ok(wrapping_pattern_mul(
                self.eval_pattern_expression_at(lhs, token_base)?,
                self.eval_pattern_expression_at(rhs, token_base)?,
            )),
            CompiledPatternExpression::Div(lhs, rhs) => {
                let rhs = self.eval_pattern_expression_at(rhs, token_base)?;
                checked_pattern_div(self.eval_pattern_expression_at(lhs, token_base)?, rhs)
            }
            CompiledPatternExpression::LeftShift(lhs, rhs) => checked_pattern_left_shift(
                self.eval_pattern_expression_at(lhs, token_base)?,
                self.eval_pattern_expression_at(rhs, token_base)?,
            ),
            CompiledPatternExpression::RightShift(lhs, rhs) => checked_pattern_right_shift(
                self.eval_pattern_expression_at(lhs, token_base)?,
                self.eval_pattern_expression_at(rhs, token_base)?,
            ),
            CompiledPatternExpression::And(lhs, rhs) => Ok(self
                .eval_pattern_expression_at(lhs, token_base)?
                & self.eval_pattern_expression_at(rhs, token_base)?),
            CompiledPatternExpression::Or(lhs, rhs) => Ok(self
                .eval_pattern_expression_at(lhs, token_base)?
                | self.eval_pattern_expression_at(rhs, token_base)?),
            CompiledPatternExpression::Xor(lhs, rhs) => Ok(self
                .eval_pattern_expression_at(lhs, token_base)?
                ^ self.eval_pattern_expression_at(rhs, token_base)?),
            CompiledPatternExpression::Negate(inner) => {
                checked_pattern_negate(self.eval_pattern_expression_at(inner, token_base)?)
            }
            CompiledPatternExpression::Not(inner) => {
                Ok(!self.eval_pattern_expression_at(inner, token_base)?)
            }
        }
    }

    // The selection borrows immutable frontend metadata. Keep that lifetime
    // rather than adding a temporary Arc owner across mutable walker calls.
    fn operand_spec_for_expression(&self, operand_index: usize) -> Result<&'a CompiledOperandSpec> {
        let constructor = self.selection.constructor;
        constructor
            .constructor_template
            .handles
            .get(operand_index)
            .map(|handle| handle.spec.as_ref())
            .ok_or_else(|| anyhow!("missing operand {operand_index} for pattern expression"))
    }

    fn eval_operand_value_expression(&mut self, operand_index: usize) -> Result<i64> {
        let spec = self.operand_spec_for_expression(operand_index)?;
        let operand_absolute_offset = self.operand_absolute_offset(spec)?;
        match spec {
            CompiledOperandSpec::SlaTokenField {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                ..
            }
            | CompiledOperandSpec::SlaVarnodeList {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                ..
            }
            | CompiledOperandSpec::SlaValueMap {
                big_endian,
                sign_bit,
                bit_start,
                bit_end,
                byte_start,
                byte_end,
                shift,
                ..
            } => Ok(u64_to_i64_bits(read_sla_token_field_at(
                self.ctx,
                operand_absolute_offset,
                *big_endian,
                *sign_bit,
                *bit_start,
                *bit_end,
                *byte_start,
                *byte_end,
                *shift,
            )?)),
            CompiledOperandSpec::SlaVarnodeListExpression { expr, .. }
            | CompiledOperandSpec::SlaValueMapExpression { expr, .. }
            | CompiledOperandSpec::SlaPatternExpression { expr, .. } => {
                let token_base = self.token_base_for_sla_field(operand_absolute_offset);
                self.eval_pattern_expression_at(expr, token_base)
            }
            CompiledOperandSpec::ContextFieldExtraction {
                bit_offset,
                bit_width,
                sign_extend,
            } => {
                let raw = u64::from(packed_context_bits(
                    self.context_register,
                    *bit_offset,
                    *bit_width,
                )?);
                pattern_context_bits_i64(raw, *bit_width, *sign_extend)
            }
            CompiledOperandSpec::SlaFixedVarnode { .. }
            | CompiledOperandSpec::SubtableEvaluation { .. } => {
                self.decode_operand(operand_index)?;
                let handle = self
                    .handles
                    .get(operand_index)
                    .and_then(|value| value.as_ref())
                    .ok_or_else(|| {
                        anyhow!("operand {operand_index} was not decoded for pattern expression")
                    })?;
                let fixed = &handle.fixed;
                if fixed.offset_space.is_none()
                    && fixed
                        .space
                        .as_ref()
                        .is_some_and(|space| &*space.name == "const" || space.index == 0)
                {
                    return Ok(u64_to_i64_bits(fixed.offset_offset));
                }
                bail!(
                    "operand {operand_index} has no evaluable defining expression for pattern expression"
                )
            }
        }
    }

    fn decode_subtable(
        &mut self,
        table_name: &str,
        reloffset: Option<i32>,
        offsetbase: Option<i32>,
        operand_absolute_offset: Option<usize>,
    ) -> Result<RuntimeConstructState> {
        let subtable = self.compiled.subtables.get(table_name);
        self.decode_subtable_framed(
            subtable,
            table_name,
            reloffset,
            offsetbase,
            operand_absolute_offset,
        )
        .map_err(|err| {
            if err.downcast_ref::<SleighParserPath>().is_none() {
                let frame = WalkFrame::Subtable(match subtable {
                    Some(subtable) => subtable_shared_name(subtable, table_name),
                    None => table_name.into(),
                });
                self.pool.walk_stack.push(frame);
            }
            err
        })
    }

    fn decode_subtable_framed(
        &mut self,
        subtable: Option<&'a CompiledSubtableDefinition>,
        table_name: &str,
        reloffset: Option<i32>,
        offsetbase: Option<i32>,
        operand_absolute_offset: Option<usize>,
    ) -> Result<RuntimeConstructState> {
        let depth = self.depth + 1;
        if depth > MAX_PARSE_DEPTH {
            bail!(
                "SLEIGH exceeded maximum parse depth ({MAX_PARSE_DEPTH}) descending into subtable {table_name}"
            );
        }
        let mut sub_ctx = (*self.ctx).clone();
        sub_ctx.cursor = if let Some(offset) = operand_absolute_offset {
            offset
        } else if let Some(offset) =
            self.subtable_offset_from_sla_operands(reloffset, offsetbase)?
        {
            offset
        } else if self.selection.constructor.context_changes.is_empty() {
            self.cursor
        } else {
            let pattern = self.selection.matched_leaf_pattern.ok_or_else(|| {
                anyhow!("context-dependent subtable {table_name} missing terminal SLA pattern")
            })?;
            let consumed_instruction_bytes = disjoint_pattern_instruction_byte_len(pattern)?;
            if consumed_instruction_bytes == 0 {
                self.cursor
            } else {
                let cursor_delta = self
                    .cursor
                    .checked_sub(self.ctx.cursor)
                    .ok_or_else(|| anyhow!("subtable cursor resolved before instruction start"))?;
                let advance = consumed_instruction_bytes.max(cursor_delta);
                self.ctx
                    .cursor
                    .checked_add(advance)
                    .ok_or_else(|| anyhow!("subtable cursor overflowed"))?
            }
        };
        sub_ctx.context_register = self.context_register;
        sub_ctx.context_known_mask = self.context_known_mask;
        if crate::runtime::diagnostics::terminal_reselect_trace_enabled() {
            eprintln!(
                "[decode-subtable] table={} cursor=0x{:x} ctx=0x{:016x} known=0x{:016x}",
                table_name, sub_ctx.cursor, sub_ctx.context_register, sub_ctx.context_known_mask,
            );
        }

        let decode_no_match_address = subtable_decode_address(&sub_ctx)?;
        let selection = select_constructor_in_with_mode(
            subtable,
            table_name,
            &sub_ctx,
            self.bind_mode == BindMode::Full,
        )?
        .ok_or_else(|| {
            anyhow!("DecodeNoMatch in subtable {table_name} at 0x{decode_no_match_address:x}")
        })?;
        if crate::runtime::diagnostics::terminal_reselect_trace_enabled() {
            eprintln!(
                "[decode-subtable selection] table={} ctor={} mnemonic={} source={}",
                table_name,
                selection.constructor_index,
                selection.constructor.mnemonic,
                selection.constructor.source,
            );
        }

        bind_instruction_with_inst_next(
            self.compiled,
            self.strategy,
            &sub_ctx,
            selection,
            Some(self.inst_next_shared),
            depth,
            self.bind_mode,
            self.pool,
        )
    }
}

fn subtable_decode_address(ctx: &CompiledInstructionContext<'_>) -> Result<u64> {
    let cursor = checked_usize_to_u64(ctx.cursor, "subtable cursor")?;
    super::binding_address_use::checked_offset(cursor);
    ctx.address
        .checked_add(cursor)
        .ok_or_else(|| anyhow!("subtable decode address overflowed"))
}

fn checked_usize_to_u64(value: usize, role: &str) -> Result<u64> {
    u64::try_from(value).map_err(|_| anyhow!("{role} {value} exceeds u64"))
}

fn checked_u32_to_usize(value: u32, role: &str) -> Result<usize> {
    usize::try_from(value).map_err(|_| anyhow!("{role} {value} exceeds usize"))
}

/// The register a varnode-list selector names. A `_` hole makes the
/// instruction invalid, reported as `DecodeNoMatch` (Ghidra
/// `VarnodeListSymbol.resolve` raises `UnknownInstructionException`); a
/// selector past the table is a template error.
fn varnode_list_entry<'a>(
    entries: &'a [Option<crate::compiler::CompiledResolvedVarnode>],
    selector_index: usize,
    selector: impl std::fmt::Display,
    language: &str,
    ctx: &CompiledInstructionContext<'_>,
) -> Result<&'a crate::compiler::CompiledResolvedVarnode> {
    match entries.get(selector_index) {
        Some(Some(entry)) => Ok(entry),
        Some(None) => Err(crate::runtime::RuntimeSleighError::DecodeNoMatch {
            language: language.to_string(),
            address: ctx.address,
        }
        .into()),
        None => bail!(
            "varnode list selector {selector} out of range for {} entries",
            entries.len()
        ),
    }
}

fn checked_selector_index_u64(value: u64, role: &str) -> Result<usize> {
    usize::try_from(value).map_err(|_| anyhow!("{role} selector {value} exceeds usize"))
}

fn checked_selector_index_i64(value: i64, role: &str) -> Result<usize> {
    if value < 0 {
        bail!("{role} selector {value} is negative");
    }
    usize::try_from(value).map_err(|_| anyhow!("{role} selector {value} exceeds usize"))
}

fn checked_selector_display_index(value: usize, role: &str) -> Result<u32> {
    u32::try_from(value).map_err(|_| anyhow!("{role} selector {value} exceeds u32 display index"))
}

fn checked_sla_field_encoded_size(byte_start: u32, byte_end: u32, role: &str) -> Result<u32> {
    byte_end
        .checked_sub(byte_start)
        .and_then(|width| width.checked_add(1))
        .ok_or_else(|| {
            anyhow!("{role} byte range {byte_start}..={byte_end} is invalid or overflows")
        })
}

fn checked_relative_offset(base: usize, rel: i32, role: &str) -> Result<usize> {
    let rel = isize::try_from(rel)
        .map_err(|_| anyhow!("{role} relative offset {rel} does not fit isize"))?;
    base.checked_add_signed(rel)
        .ok_or_else(|| anyhow!("{role} resolved outside addressable decode window"))
}

fn context_change_expr_word(value: i64) -> Result<u32> {
    if value < i64::from(i32::MIN) || value > i64::from(u32::MAX) {
        return Err(anyhow!("context expression value {value} exceeds u32 word"));
    }
    if value < 0 {
        let signed = i32::try_from(value)
            .map_err(|_| anyhow!("context expression value {value} exceeds i32 word"))?;
        Ok(u32::from_ne_bytes(signed.to_ne_bytes()))
    } else {
        u32::try_from(value)
            .map_err(|_| anyhow!("context expression value {value} exceeds u32 word"))
    }
}

fn context_change_mask_word(mask: u64) -> Result<u32> {
    u32::try_from(mask).map_err(|_| anyhow!("context change mask 0x{mask:x} exceeds u32"))
}

fn shifted_context_change_word(value: u32, shift: i32) -> Result<u32> {
    if shift >= 0 {
        let shift =
            u32::try_from(shift).map_err(|_| anyhow!("context expression shift exceeds u32"))?;
        value
            .checked_shl(shift)
            .ok_or_else(|| anyhow!("context expression left shift {shift} exceeds u32 width"))
    } else {
        let amount = shift
            .checked_neg()
            .ok_or_else(|| anyhow!("context expression shift underflow"))?;
        let amount =
            u32::try_from(amount).map_err(|_| anyhow!("context expression shift exceeds u32"))?;
        value
            .checked_shr(amount)
            .ok_or_else(|| anyhow!("context expression right shift {amount} exceeds u32 width"))
    }
}

fn checked_pattern_add(lhs: i64, rhs: i64) -> Result<i64> {
    lhs.checked_add(rhs)
        .ok_or_else(|| anyhow!("pattern expression add overflowed: {lhs} + {rhs}"))
}

fn checked_pattern_sub(lhs: i64, rhs: i64) -> Result<i64> {
    lhs.checked_sub(rhs)
        .ok_or_else(|| anyhow!("pattern expression subtract overflowed: {lhs} - {rhs}"))
}

fn wrapping_pattern_mul(lhs: i64, rhs: i64) -> i64 {
    // SLEIGH uses multiplication to assemble some 64-bit masks by repeating
    // a 32-bit word. Treat pattern values as 64-bit bit patterns here, so the
    // intended high-bit result is preserved instead of rejected as signed
    // integer overflow.
    lhs.wrapping_mul(rhs)
}

fn checked_pattern_div(lhs: i64, rhs: i64) -> Result<i64> {
    lhs.checked_div(rhs)
        .ok_or_else(|| anyhow!("pattern expression divide overflowed: {lhs} / {rhs}"))
}

fn checked_pattern_negate(value: i64) -> Result<i64> {
    value
        .checked_neg()
        .ok_or_else(|| anyhow!("pattern expression negate overflowed: -{value}"))
}

fn checked_pattern_left_shift(lhs: i64, rhs: i64) -> Result<i64> {
    let amount = pattern_shift_amount(rhs)?;
    lhs.checked_shl(amount)
        .ok_or_else(|| anyhow!("pattern expression left shift {amount} exceeds i64 width"))
}

fn checked_pattern_right_shift(lhs: i64, rhs: i64) -> Result<i64> {
    let amount = pattern_shift_amount(rhs)?;
    let shifted = i64_to_u64_bits(lhs)
        .checked_shr(amount)
        .ok_or_else(|| anyhow!("pattern expression right shift {amount} exceeds i64 width"))?;
    Ok(u64_to_i64_bits(shifted))
}

fn pattern_context_bits_i64(raw: u64, bit_width: u32, sign_extend: bool) -> Result<i64> {
    if bit_width > 64 {
        bail!("pattern context bit width {bit_width} exceeds i64 width");
    }
    if sign_extend {
        let shift = 64u32
            .checked_sub(bit_width)
            .ok_or_else(|| anyhow!("pattern context sign-extension shift underflow"))?;
        let shifted = raw
            .checked_shl(shift)
            .ok_or_else(|| anyhow!("pattern context left shift {shift} exceeds i64 width"))?;
        Ok(u64_to_i64_bits(shifted) >> shift)
    } else {
        Ok(u64_to_i64_bits(raw))
    }
}

/// Ghidra's own `LeftShiftExpression`/`RightShiftExpression::getValue` (in
/// `slghpatexpress.cc`) evaluate pattern-expression shifts as a raw C++
/// `leftval << rightval` / `leftval >> rightval` on `intb` (a plain 64-bit
/// `int8`) -- a shift amount >= 64 is undefined behavior per the C++
/// standard, but on the x86-64/ARM64 hosts Ghidra actually runs on, the
/// CPU's SHL/SAR instruction only consults the low 6 bits of the shift
/// count, so in practice this behaves as `amount & 63`, not an error.
/// AArch64's own `ubfx`/`bfxil`-family decode (`ImmR_bitfield64_imm` ->
/// `DecodeWMask64` in `AARCH64instructions.sinc`) legitimately computes a
/// shift amount of exactly 64 for a full-width 64-bit bitfield immediate
/// -- confirmed via a real `aarch64-linux-gnu-gcc`-compiled bitfield-struct
/// fixture, where this previously hard-failed *decoding* the instruction
/// entirely (not just lowering it) with "shift amount 64 exceeds i64
/// width". Masking to match Ghidra's de facto behavior fixes it.
fn pattern_shift_amount(value: i64) -> Result<u32> {
    let amount = u32::try_from(value)
        .map_err(|_| anyhow!("pattern expression shift amount {value} is negative or too large"))?;
    Ok(amount & 63)
}

#[cfg(test)]
impl<'a, 'b> CompiledParserWalker<'a, 'b, 'static> {
    /// A root walk with its own scratch and `inst_next` estimate, for tests
    /// that drive a walker directly. Both are leaked: tests only.
    fn standalone(
        compiled: &'a CompiledFrontend,
        strategy: RuntimeDecodeStrategy,
        ctx: &'a CompiledInstructionContext<'b>,
        selection: RuntimeSelection<'a>,
    ) -> Result<Self> {
        let pool = Box::leak(Box::default());
        let estimate = Box::leak(Box::new(InstNextShared::for_root(
            ctx,
            selection.constructor,
        )));
        Self::new(
            compiled,
            strategy,
            ctx,
            selection,
            estimate,
            true,
            0,
            BindMode::Full,
            pool,
        )
    }
}

#[cfg(test)]
mod sleigh_parity_gaps_tests {
    use super::*;
    use crate::compiler::{compile_x86_64_frontend, discovery};
    use std::rc::Rc;

    #[test]
    fn instruction_probe_observation_is_shared_only_with_its_descendants() {
        let make_estimate = || {
            Rc::new(InstNextShared {
                inst_address: 0x1000,
                inst_buf_start: 0,
                bound_end: Cell::new(2),
                unbound_min: Cell::new(1),
                root_min_length: Cell::new(4),
                observed: Cell::new(false),
            })
        };
        let root = make_estimate();
        let descendant = Rc::clone(&root);
        let other_instruction = make_estimate();
        assert_eq!(root.estimated_rel_len(2, 2), 4);
        assert!(!root.observed.get());
        assert_eq!(descendant.inst_next_addr(2, 2), 0x1004);
        assert!(root.observed.get());
        assert!(!other_instruction.observed.get());
    }

    /// Independent execution of the original unconditional two-walk algorithm.
    /// Compare Debug recursively because the parser state has no PartialEq;
    /// this includes handles, context, exports, templates, offsets and traces.
    fn assert_probe_reuse_matches_two_walks(
        compiled: &CompiledFrontend,
        bytes: &[u8],
        context_override: Option<crate::runtime::PackedContextOverride>,
    ) -> bool {
        let mut ctx = CompiledInstructionContext::parse(bytes, 0x1000).unwrap();
        ctx.context_register = compiled.default_context;
        ctx.context_known_mask = compiled.default_context_known_mask;
        if let Some(bits) = context_override {
            bits.apply_to(&mut ctx.context_register, &mut ctx.context_known_mask);
        }
        let selection = select_constructor(compiled, "instruction", &ctx)
            .unwrap()
            .expect("selected instruction");
        let strategy = RuntimeDecodeStrategy::for_table();
        let mut pool = DecodePool::default();
        let estimate = InstNextShared::for_root(&ctx, selection.constructor);
        let probe = CompiledParserWalker::new(
            compiled,
            strategy,
            &ctx,
            selection.clone(),
            &estimate,
            true,
            0,
            BindMode::Full,
            &mut pool,
        )
        .unwrap()
        .walk()
        .expect("original probe");
        let observed = estimate.observed.get();
        let full_len = probe
            .relative_length
            .max(probe.length.saturating_sub(ctx.cursor));
        let shared = InstNextShared {
            inst_address: ctx.address,
            inst_buf_start: ctx.cursor,
            bound_end: Cell::new(ctx.cursor),
            unbound_min: Cell::new(0),
            root_min_length: Cell::new(full_len),
            observed: Cell::new(false),
        };
        let expected = CompiledParserWalker::new(
            compiled,
            strategy,
            &ctx,
            selection.clone(),
            &shared,
            false,
            0,
            BindMode::Full,
            &mut pool,
        )
        .unwrap()
        .walk()
        .expect("original second walk");
        let actual = bind_instruction(compiled, strategy, &ctx, selection).expect("optimized bind");
        assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
        if !observed {
            assert_eq!(format!("{probe:?}"), format!("{expected:?}"));
        }
        observed
    }

    #[test]
    fn instruction_probe_reuse_preserves_x86_states_and_relative_fallback() {
        let compiled = compile_x86_64_frontend().unwrap();
        for bytes in [
            &[0x57][..],                                     // register operand
            &[0x48, 0x89, 0x5c, 0x24, 0x08][..],             // prefix + SIB memory
            &[0x48, 0xb8, 0x34, 0x12, 0, 0, 0, 0, 0, 0][..], // wide immediate
        ] {
            assert!(!assert_probe_reuse_matches_two_walks(
                &compiled, bytes, None
            ));
        }
        for bytes in [
            &[0xe8, 0x10, 0, 0, 0][..],
            &[0x48, 0x8b, 0x05, 0x10, 0, 0, 0][..],
            &[0xc7, 0x05, 0x10, 0, 0, 0, 0x34, 0x12, 0, 0][..],
            &[0x83, 0x3d, 0x10, 0, 0, 0, 1][..],
        ] {
            assert!(assert_probe_reuse_matches_two_walks(&compiled, bytes, None));
        }
    }

    #[test]
    fn instruction_probe_reuse_preserves_aarch64_and_thumb_states() {
        let aarch64 = crate::compiler::compile_frontend_for_entry_spec(
            &crate::compiler::spec_root_for_arch("AARCH64").join("AARCH64.slaspec"),
        )
        .unwrap();
        for bytes in [
            &[0xc0, 0x03, 0x5f, 0xd6][..], // ret
            &[0x00, 0x04, 0x00, 0x91][..], // add x0,x0,#1
            &[0xfd, 0x7b, 0xbf, 0xa9][..], // stp pre-index
            &[0x04, 0, 0, 0x94][..],       // bl
        ] {
            assert_probe_reuse_matches_two_walks(&aarch64, bytes, None);
        }
        let thumb = crate::compiler::compile_frontend_for_entry_spec(
            &crate::compiler::spec_root_for_arch("ARM").join("ARM8m_le.slaspec"),
        )
        .unwrap();
        for bytes in [&[0xff, 0xf7, 0xf4, 0xfe][..], &[0x70, 0x47][..]] {
            assert_probe_reuse_matches_two_walks(&thumb, bytes, None);
        }
        // The bind state contains deferred context commits as well as handles.
        assert_probe_reuse_matches_two_walks(
            &thumb,
            &[0x88, 0xbf],
            Some(crate::runtime::PackedContextOverride::from_words(
                thumb.default_context,
                thumb.default_context_known_mask,
            )),
        );
    }

    #[test]
    fn test_decode_pool_reuses_allocations() {
        let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");

        let initial_pool_len = DECODE_POOL.with(|p| p.borrow().len());

        let _decoded =
            crate::runtime::spine::compiled_table::decode_instruction(&compiled, &[0x57], 0x1000)
                .expect("decode push rdi");

        let post_pool_len = DECODE_POOL.with(|p| p.borrow().len());
        assert!(
            post_pool_len > initial_pool_len,
            "Pool should have received the dropped walker vectors"
        );

        let pool_item = DECODE_POOL.with(|p| p.borrow_mut().pop()).unwrap();
        assert!(pool_item.walk_stack.is_empty());
        assert!(
            pool_item.frames[0].handles.capacity() > 0,
            "Capacity of handles vector should be preserved"
        );
    }

    /// One bind takes one scratch pool from the thread and hands it down to
    /// every nested walk, each depth reusing its own buffers. Taking and
    /// returning a pool per walk was thread-local traffic on every
    /// constructor of every decode.
    #[test]
    fn a_bind_takes_one_pool_for_all_its_nested_walks() {
        let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");
        DECODE_POOL.with(|pool| pool.borrow_mut().clear());
        // mov rax, [rbx + rcx*4 + 0x10]: instruction -> operand tables -> address tables
        crate::runtime::spine::compiled_table::decode_instruction(
            &compiled,
            &[0x48, 0x8b, 0x44, 0x8b, 0x10],
            0x1000,
        )
        .expect("decode mov");
        let pools = DECODE_POOL.with(|pool| std::mem::take(&mut *pool.borrow_mut()));
        assert_eq!(pools.len(), 1, "one pool per bind");
        assert!(
            pools[0].frames.len() > 2,
            "nested walks reuse per-depth buffers"
        );
        assert!(pools[0].walk_stack.is_empty());
    }

    /// A bind that fails below the root names the path to the failure: the
    /// enclosing constructors, operands and tables, outermost first.
    #[test]
    fn a_nested_bind_failure_names_its_parser_path() {
        let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");
        let bytes = [
            0xff, 0xff, 0xff, 0xff, 0x25, 0xc2, 0x8f, 0x06, 0x00, 0x68, 0x01, 0x00,
        ];
        let error =
            crate::runtime::spine::compiled_table::decode_instruction(&compiled, &bytes, 0x40103d)
                .expect_err("addr64 has no match for these bytes");
        let text = format!("{error:#}");
        assert!(
            text.starts_with("sleigh parser path: constructor(sla:instruction:"),
            "{text}"
        );
        assert!(
            text.contains("::inc) -> operand(2) -> subtable(m32) -> constructor(sla:m32:"),
            "{text}"
        );
        assert!(
            text.ends_with("::dword ptr) -> operand(0) -> subtable(Mem): DecodeNoMatch in subtable addr64 at 0x40103e"),
            "{text}"
        );
    }

    #[test]
    fn test_walk_stack_backtrace_on_failure() {
        let compiled = compile_x86_64_frontend().expect("compile x86-64 frontend");

        let result = crate::runtime::spine::compiled_table::decode_instruction(
            &compiled,
            &[0x48, 0x89],
            0x1000,
        );

        if let Err(err) = result {
            let err_str = format!("{err:?}");
            assert!(
                err_str.contains("sleigh parser path:") || err_str.contains("constructor("),
                "Error should contain sleigh parser path backtrace: {err_str}"
            );
        }
    }
}

#[cfg(test)]
mod binding_address_witness_tests {
    use super::*;
    #[test]
    fn fid_binding_discarded_checked_overflow_prevents_retention() {
        let compiled = crate::compiler::compile_x86_64_frontend().unwrap();
        let mut discarded = CompiledInstructionContext::parse(&[0x57], u64::MAX).unwrap();
        discarded.cursor = 1;
        let (winner, witness) = super::super::binding_address_use::capture(|| {
            assert!(subtable_decode_address(&discarded).is_err());
            super::super::decode_instruction_raw_state(&compiled, &[0x57], u64::MAX)
        });
        assert!(winner.is_ok());
        assert!(!witness.pc_value_read);
        assert_eq!(witness.max_checked_offset, 1);
        assert!(!witness.allows_reuse_at(u64::MAX));
        assert!(witness.allows_reuse_at(0x1000));
    }
    #[test]
    fn fid_binding_inst_start_export_and_expression_are_observed() {
        let compiled = crate::compiler::compile_x86_64_frontend().unwrap();
        let ctx = CompiledInstructionContext::parse(&[0x57], 0x1000).unwrap();
        let selection = candidate_selections(&compiled, &ctx, ctx.address)
            .unwrap()
            .remove(0);
        let mut walker = CompiledParserWalker::standalone(
            &compiled,
            RuntimeDecodeStrategy::for_table(),
            &ctx,
            selection,
        )
        .unwrap();
        let (value, witness) = super::super::binding_address_use::capture(|| {
            walker.eval_pattern_expression(&CompiledPatternExpression::InstStart)
        });
        assert_eq!(value.unwrap(), 0x1000);
        assert!(witness.pc_value_read);
        let (value, witness) = super::super::binding_address_use::capture(|| {
            walker.resolve_export_const_tpl(&CompiledConstTpl::InstStart, &[])
        });
        assert_eq!(value.unwrap(), 0x1000);
        assert!(witness.pc_value_read);
    }
}

#[cfg(test)]
mod operand_expression_borrow_tests {
    use super::*;

    impl<'a, 'b, 'p> CompiledParserWalker<'a, 'b, 'p> {
        fn eval_operand_value_expression_legacy_owned(
            &mut self,
            operand_index: usize,
        ) -> Result<i64> {
            let spec = self
                .selection
                .constructor
                .constructor_template
                .handles
                .get(operand_index)
                .ok_or_else(|| anyhow!("missing operand {operand_index} for pattern expression"))?
                .spec
                .clone();
            let operand_absolute_offset = self.operand_absolute_offset(&spec)?;
            match spec.as_ref() {
                CompiledOperandSpec::SlaTokenField {
                    big_endian,
                    sign_bit,
                    bit_start,
                    bit_end,
                    byte_start,
                    byte_end,
                    shift,
                    ..
                }
                | CompiledOperandSpec::SlaVarnodeList {
                    big_endian,
                    sign_bit,
                    bit_start,
                    bit_end,
                    byte_start,
                    byte_end,
                    shift,
                    ..
                }
                | CompiledOperandSpec::SlaValueMap {
                    big_endian,
                    sign_bit,
                    bit_start,
                    bit_end,
                    byte_start,
                    byte_end,
                    shift,
                    ..
                } => Ok(u64_to_i64_bits(read_sla_token_field_at(
                    self.ctx,
                    operand_absolute_offset,
                    *big_endian,
                    *sign_bit,
                    *bit_start,
                    *bit_end,
                    *byte_start,
                    *byte_end,
                    *shift,
                )?)),
                CompiledOperandSpec::SlaVarnodeListExpression { expr, .. }
                | CompiledOperandSpec::SlaValueMapExpression { expr, .. }
                | CompiledOperandSpec::SlaPatternExpression { expr, .. } => {
                    if let CompiledPatternExpression::TokenField {
                        big_endian,
                        sign_bit,
                        bit_start,
                        bit_end,
                        byte_start,
                        byte_end,
                        shift,
                    } = expr
                    {
                        Ok(u64_to_i64_bits(read_sla_token_field_at(
                            self.ctx,
                            operand_absolute_offset,
                            *big_endian,
                            *sign_bit,
                            *bit_start,
                            *bit_end,
                            *byte_start,
                            *byte_end,
                            *shift,
                        )?))
                    } else {
                        self.eval_pattern_expression(expr)
                    }
                }
                CompiledOperandSpec::ContextFieldExtraction {
                    bit_offset,
                    bit_width,
                    sign_extend,
                } => {
                    let raw = u64::from(packed_context_bits(
                        self.context_register,
                        *bit_offset,
                        *bit_width,
                    )?);
                    pattern_context_bits_i64(raw, *bit_width, *sign_extend)
                }
                CompiledOperandSpec::SlaFixedVarnode { .. }
                | CompiledOperandSpec::SubtableEvaluation { .. } => {
                    self.decode_operand(operand_index)?;
                    let handle = self
                        .handles
                        .get(operand_index)
                        .and_then(|value| value.as_ref())
                        .ok_or_else(|| {
                            anyhow!(
                                "operand {operand_index} was not decoded for pattern expression"
                            )
                        })?;
                    let fixed = &handle.fixed;
                    if fixed.offset_space.is_none()
                        && fixed
                            .space
                            .as_ref()
                            .is_some_and(|space| &*space.name == "const" || space.index == 0)
                    {
                        return Ok(u64_to_i64_bits(fixed.offset_offset));
                    }
                    bail!(
                        "operand {operand_index} has no evaluable defining expression for pattern expression"
                    )
                }
            }
        }
    }

    fn snapshot(walker: &CompiledParserWalker<'_, '_, '_>) -> String {
        format!(
            "{:?} {:?} {} {:x} {:x} {:?}",
            walker.handles,
            walker.operand_extents,
            walker.cursor,
            walker.context_register,
            walker.context_known_mask,
            walker.inst_next_shared,
        )
    }

    fn compare_with_owned_reference(compiled: &CompiledFrontend, bytes: &[u8]) {
        let mut ctx = CompiledInstructionContext::parse(bytes, 0x1000).unwrap();
        ctx.context_register = compiled.default_context;
        ctx.context_known_mask = compiled.default_context_known_mask;
        let selection = select_constructor(compiled, "instruction", &ctx)
            .unwrap()
            .expect("selected instruction");
        let count = selection.constructor.constructor_template.handles.len();
        let mut borrowed = CompiledParserWalker::standalone(
            compiled,
            RuntimeDecodeStrategy::for_table(),
            &ctx,
            selection.clone(),
        )
        .unwrap();
        let mut owned = CompiledParserWalker::standalone(
            compiled,
            RuntimeDecodeStrategy::for_table(),
            &ctx,
            selection,
        )
        .unwrap();
        for index in 0..=count {
            let actual = borrowed.eval_operand_value_expression(index);
            let expected = owned.eval_operand_value_expression_legacy_owned(index);
            // Backtraces name these two deliberately different evaluator
            // functions. Compare the complete logical error chain instead.
            let logical_result = |result: Result<i64>| {
                result.map_err(|error| error.chain().map(ToString::to_string).collect::<Vec<_>>())
            };
            assert_eq!(
                logical_result(actual),
                logical_result(expected),
                "operand {index}"
            );
            assert_eq!(snapshot(&borrowed), snapshot(&owned), "operand {index}");
        }
    }

    #[test]
    fn operand_expression_metadata_borrow_has_frontend_lifetime() {
        let compiled = crate::compiler::compile_x86_64_frontend().unwrap();
        let mut ctx = CompiledInstructionContext::parse(&[0x57], 0x1000).unwrap();
        ctx.context_register = compiled.default_context;
        ctx.context_known_mask = compiled.default_context_known_mask;
        let selection = select_constructor(&compiled, "instruction", &ctx)
            .unwrap()
            .unwrap();
        let owner = &selection.constructor.constructor_template.handles[0].spec;
        let owners = std::sync::Arc::strong_count(owner);
        let mut walker = CompiledParserWalker::standalone(
            &compiled,
            RuntimeDecodeStrategy::for_table(),
            &ctx,
            selection,
        )
        .unwrap();
        let spec = walker.operand_spec_for_expression(0).unwrap();
        assert!(std::ptr::eq(spec, owner.as_ref()));
        assert_eq!(std::sync::Arc::strong_count(owner), owners);
        // Holding this reference must not borrow the mutable walker: the
        // constructor remains owned by the frontend across recursive binding.
        let _ = walker.eval_operand_value_expression(0);
        assert!(std::ptr::eq(spec, owner.as_ref()));
        let error = walker.operand_spec_for_expression(usize::MAX).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("missing operand {} for pattern expression", usize::MAX)
        );
    }

    #[test]
    fn compound_sla_pattern_expression_reads_at_operand_offset_sets_size_and_advances_cursor() {
        use crate::compiler::{
            CompiledConstructTplKind, CompiledConstructorTemplate, CompiledDisplayTemplate,
            CompiledHandleTemplate, CompiledOperandDecodeStep, CompiledSlaDecodeStatus,
            CompiledTemplateSource,
        };
        use crate::runtime::spine::RuntimeMatchTrace;

        let compiled = crate::compiler::compile_x86_64_frontend().expect("compile x86-64");
        let compound_expr = CompiledPatternExpression::Add(
            Box::new(CompiledPatternExpression::Constant(0x10)),
            Box::new(CompiledPatternExpression::LeftShift(
                Box::new(CompiledPatternExpression::TokenField {
                    big_endian: false,
                    sign_bit: false,
                    bit_start: 0,
                    bit_end: 7,
                    byte_start: 0,
                    byte_end: 0,
                    shift: 0,
                }),
                Box::new(CompiledPatternExpression::Constant(2)),
            )),
        );
        let value_map_expr = CompiledPatternExpression::Add(
            Box::new(CompiledPatternExpression::TokenField {
                big_endian: false,
                sign_bit: false,
                bit_start: 0,
                bit_end: 7,
                byte_start: 0,
                byte_end: 0,
                shift: 0,
            }),
            Box::new(CompiledPatternExpression::Constant(1)),
        );
        let constructor = std::sync::Arc::new(CompiledExecutableConstructor {
            consumes_sequential_operand_bytes: Default::default(),
            handle_references: Default::default(),
            export_handle_spec: Default::default(),
            replace_current_wrapper: Default::default(),
            unbound_min_length: Default::default(),
            constructor_id: 9999,
            sla_identity: None,
            sla_decode_status: CompiledSlaDecodeStatus::Decoded,
            mnemonic: "test_compound".to_string(),
            source: "instruction".to_string(),
            display: String::new(),
            display_template: std::sync::Arc::new(CompiledDisplayTemplate {
                constructor_hash: 0,
                pieces: Vec::new(),
                first_whitespace: None,
                flowthru_operand_index: None,
                display: String::new(),
            }),
            signature_hash: 0,
            minimum_length: 1,
            context_changes: Vec::new(),
            context_commits: Vec::new(),
            matcher: CompiledPatternMatcher::ExactBytes(vec![0xaa]),
            opsize_variants: Vec::new(),
            operand_specs: Vec::new(),
            display_operands: std::sync::Arc::new(Vec::new()),
            construct_tpl_kind: CompiledConstructTplKind::Generic,
            constructor_template: std::sync::Arc::new(CompiledConstructorTemplate {
                handles: vec![
                    CompiledHandleTemplate {
                        operand_index: 0,
                        spec: std::sync::Arc::new(CompiledOperandSpec::SlaPatternExpression {
                            expr: compound_expr.clone(),
                            reloffset: 2,
                            offsetbase: -1,
                        }),
                        minimum_length: 0,
                    },
                    CompiledHandleTemplate {
                        operand_index: 1,
                        spec: std::sync::Arc::new(CompiledOperandSpec::SlaValueMapExpression {
                            expr: value_map_expr,
                            values: vec![100, 200, 300, 400],
                            reloffset: 3,
                            offsetbase: -1,
                        }),
                        minimum_length: 0,
                    },
                ],
                decode_steps: vec![
                    CompiledOperandDecodeStep::DecodeOperand { operand_index: 0 },
                    CompiledOperandDecodeStep::DecodeOperand { operand_index: 1 },
                ],
                num_labels: 0,
                result: None,
                ops: Vec::new(),
                template_source: CompiledTemplateSource::SpecDerived,
            }),
            named_templates: Vec::new(),
            runtime_ready: true,
            unsupported_template_kind: None,
        });
        let leaf_pattern =
            std::sync::Arc::new(crate::compiler::CompiledDisjointPattern::Instruction(
                crate::compiler::CompiledPatternBlock {
                    offset: 0,
                    nonzero_size: 1,
                    mask_words: vec![0xff],
                    value_words: vec![0xaa],
                },
            ));
        let selection = RuntimeSelection {
            constructor: &constructor,
            constructor_index: 0,
            subtable_id: 0,
            constructor_id: 9999,
            constructor_slot: 0,
            is_instruction_root: true,
            matched_leaf_pattern: Some(&leaf_pattern),
            trace: Some(RuntimeMatchTrace {
                root_bucket: "instruction".into(),
                probes: crate::runtime::spine::RuntimeMatchProbes::default(),
                leaf_constructor_indexes: vec![0].into(),
                matched_leaf_pattern: Some(leaf_pattern.clone()),
            }),
        };
        // Byte 0 is opcode 0xaa (at ctx.cursor=0); byte 2 is 0x07; byte 3 is 0x02 (selector = 2 + 1 = 3).
        let bytes = [0xaa, 0x11, 0x07, 0x02];
        let ctx = CompiledInstructionContext::parse(&bytes, 0x1000).unwrap();

        let mut walker = CompiledParserWalker::standalone(
            &compiled,
            RuntimeDecodeStrategy::for_table(),
            &ctx,
            selection.clone(),
        )
        .unwrap();
        // OperandValue evaluation must also read operand 0 at reloffset=2 (0x07), not ctx.cursor=0 (0xaa).
        let via_operand_value = walker
            .eval_pattern_expression(&CompiledPatternExpression::OperandValue { index: 0 })
            .unwrap();
        assert_eq!(via_operand_value, 0x10 + (0x07 << 2));

        let state = bind_instruction(
            &compiled,
            RuntimeDecodeStrategy::for_table(),
            &ctx,
            selection,
        )
        .expect("bind compound expression operands");
        assert_eq!(state.length, 4, "cursor must advance past reloffset 3 + 1");
        assert!(matches!(
            state.operands[0],
            BoundOperand::Immediate {
                value: 0x2c,
                encoded_size: 1,
                signed: false,
            }
        ));
        assert_eq!(state.handles[0].fixed.size, 1);
        assert_eq!(state.handles[0].fixed.offset_size, 1);
        assert!(matches!(
            state.operands[1],
            BoundOperand::Immediate {
                value: 400,
                encoded_size: 1,
                signed: false,
            }
        ));
    }

    #[test]
    fn operand_expression_borrow_matches_owned_x86_and_aarch64_state() {
        let x86 = crate::compiler::compile_x86_64_frontend().unwrap();
        for bytes in [
            &[0x57][..],
            &[0x48, 0x89, 0x5c, 0x24, 8][..],
            &[0x48, 0xb8, 0x34, 0x12, 0, 0, 0, 0, 0, 0][..],
            &[0xe8, 0x10, 0, 0, 0][..],
            &[0x48, 0x8b, 0x05, 0x10, 0, 0, 0][..],
        ] {
            compare_with_owned_reference(&x86, bytes);
        }
        let aarch64 = crate::compiler::compile_frontend_for_entry_spec(
            &crate::compiler::spec_root_for_arch("AARCH64").join("AARCH64.slaspec"),
        )
        .unwrap();
        for bytes in [
            &[0xc0, 0x03, 0x5f, 0xd6][..],
            &[0x00, 0x04, 0x00, 0x91][..],
            &[0xfd, 0x7b, 0xbf, 0xa9][..],
            &[0x04, 0, 0, 0x94][..],
        ] {
            compare_with_owned_reference(&aarch64, bytes);
        }
    }

    #[test]
    fn operand_expression_borrow_matches_owned_thumb_state() {
        let thumb = crate::compiler::compile_frontend_for_entry_spec(
            &crate::compiler::spec_root_for_arch("ARM").join("ARM8m_le.slaspec"),
        )
        .unwrap();
        for bytes in [
            &[0xff, 0xf7, 0xf4, 0xfe][..],
            &[0x70, 0x47][..],
            &[0x88, 0xbf][..],
        ] {
            compare_with_owned_reference(&thumb, bytes);
        }
    }
}

#[cfg(test)]
mod parser_path_tests {
    use super::*;

    #[test]
    fn the_parser_path_reads_as_before_and_is_found_under_later_context() {
        let path = SleighParserPath(vec![
            WalkFrame::Subtable("instruction".into()),
            WalkFrame::Operand(1),
            WalkFrame::Subtable("rm32".into()),
        ]);
        let err = anyhow::anyhow!("DecodeNoMatch in subtable rm32 at 0x1000")
            .context(path)
            .context("lifting 0x1000");
        assert!(
            err.downcast_ref::<SleighParserPath>().is_some(),
            "an enclosing bind must see the path a nested bind attached"
        );
        let debug = format!("{err:?}");
        assert!(
            debug.contains(
                "sleigh parser path: subtable(instruction) -> operand(1) -> subtable(rm32)"
            ),
            "{debug}"
        );
        assert_eq!(debug.matches("sleigh parser path:").count(), 1);
    }

    #[test]
    fn bind_instruction_fast_matches_full_fixed_handles_without_debug_values() {
        let compiled = crate::compiler::compile_x86_64_frontend().expect("compile x86-64");
        let bytes = [0x48, 0x89, 0x5c, 0x24, 0x08];
        let mut ctx = CompiledInstructionContext::parse(&bytes, 0x1000).expect("parse ctx");
        ctx.context_register = compiled.default_context;
        ctx.context_known_mask = compiled.default_context_known_mask;
        let selection = select_constructor(&compiled, "instruction", &ctx)
            .expect("select")
            .expect("constructor");
        let full = bind_instruction(
            &compiled,
            RuntimeDecodeStrategy::for_table(),
            &ctx,
            selection.clone(),
        )
        .expect("full bind");
        let fast = bind_instruction_fast(
            &compiled,
            RuntimeDecodeStrategy::for_table(),
            &ctx,
            selection,
        )
        .expect("fast bind");

        assert_eq!(fast.length, full.length);
        assert_eq!(fast.relative_length, full.relative_length);
        assert!(fast.operands.is_empty());
        assert_eq!(fast.handles.len(), full.handles.len());
        for (fast_h, full_h) in fast.handles.iter().zip(full.handles.iter()) {
            assert_eq!(fast_h.fixed, full_h.fixed);
            assert!(fast_h.debug_value.is_none());
        }
        assert_eq!(
            fast.exported_handle.as_ref().map(|h| &h.fixed),
            full.exported_handle.as_ref().map(|h| &h.fixed)
        );
    }
}
