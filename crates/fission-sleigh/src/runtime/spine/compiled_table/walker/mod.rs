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
    context_commit_values: Vec<u32>,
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

pub(in crate::runtime::spine::compiled_table) fn operand_spec_offsets(
    spec: &CompiledOperandSpec,
) -> Option<(i32, i32)> {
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

pub(super) mod checks;
mod context_pattern;
mod drive;
mod export_handle;
mod operands;
mod subtable;

use checks::*;

#[cfg(test)]
mod construct_state_offset_tests;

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
mod sleigh_parity_gaps_tests;

#[cfg(test)]
mod binding_address_witness_tests;

#[cfg(test)]
mod operand_expression_borrow_tests;

#[cfg(test)]
mod parser_path_tests;
