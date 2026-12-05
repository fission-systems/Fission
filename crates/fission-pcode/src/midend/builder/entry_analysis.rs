use super::*;
use crate::midend::cspec::RegisterNamer;
use std::collections::VecDeque;

pub(super) fn collect_entry_register_param_aliases(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
) -> HashMap<u64, usize> {
    let mut aliases = HashMap::default();
    let Some(entry) = pcode.blocks.first() else {
        return aliases;
    };

    for op in &entry.ops {
        match op.opcode {
            PcodeOpcode::Call
            | PcodeOpcode::CallInd
            | PcodeOpcode::CallOther
            | PcodeOpcode::Branch
            | PcodeOpcode::CBranch
            | PcodeOpcode::BranchInd
            | PcodeOpcode::Return => break,
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt => {
                let Some(output) = &op.output else {
                    continue;
                };
                if !is_register_varnode(output) {
                    continue;
                }
                let Some((_, output_param_index)) =
                    namer.register_name_with_param_owned(output.offset, output.size)
                else {
                    continue;
                };
                if output_param_index.is_some() {
                    continue;
                }
                let Some(input) = op.inputs.first() else {
                    continue;
                };
                if !is_register_varnode(input) {
                    continue;
                }
                let alias_param_index = namer
                    .register_name_with_param_owned(input.offset, input.size)
                    .and_then(|(_, input_param_index)| input_param_index)
                    .or_else(|| aliases.get(&input.offset).copied());
                if let Some(param_index) = alias_param_index {
                    aliases.entry(output.offset).or_insert(param_index);
                }
            }
            _ => {}
        }
    }

    aliases
}

pub(super) fn infer_entry_stack_layout(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> (i64, bool, i64, HashMap<LoweringSite, i64>) {
    let Some(entry) = pcode.blocks.first() else {
        return (0, false, 0, HashMap::default());
    };

    let probe_calls = alloca_probe_call_addresses(pcode, options, type_context);

    let mut frame_pointer_established = false;
    let mut frame_pointer_bias = 0_i64;
    let register_namer = RegisterNamer::from_options(options);
    let pointer_size = i64::from(options.pointer_size);

    // Pure pcode-level tracking (independent of the asm-text-based
    // `frame_size`/`PUSH `/`SUB RSP,` scan below), used only to compute
    // `frame_pointer_bias`: `rsp_delta` is the cumulative byte offset of
    // `rsp` from its value on entry (negative once anything has pushed or
    // subtracted); `known_consts` remembers each register's last
    // compile-time-constant value (`mov eax, IMM`), needed so `sub rsp,
    // rax` immediately after `mov eax, IMM; call __chkstk`-or-
    // `___chkstk_ms` (the Windows/mingw large-frame stack-probe idiom --
    // the probe itself doesn't touch `rsp` on x64, see stack_slots.rs's
    // `resolve_constant_operand` doc comment for the same idiom, and
    // confirmed here too: a raw `Call` op has no output, so it doesn't
    // shadow `eax`'s def) still resolves to a concrete delta.
    let mut rsp_delta = 0_i64;
    let mut known_consts: HashMap<VarnodeKey, i64> = HashMap::default();

    // `lea rbp, [rsp+K]` for a nonzero compile-time-constant K: MSVC/mingw
    // sometimes position the frame pointer partway into a large frame
    // (rather than at its base, `mov rbp, rsp`'s implicit K=0) so both
    // locals and incoming-argument home slots stay within
    // signed-displacement reach. It lifts as two ops -- `IntAdd`/`PtrAdd`
    // into a unique-space temp, then a `Copy` of that temp into `rbp` --
    // not a direct register-to-register `Copy` the way `mov rbp, rsp`
    // does, so it needs its own two-step tracking below rather than fitting
    // the existing bare-`Copy` check.
    //
    // Without tracking this, every rbp-relative access resolves as if
    // rbp sat exactly at the boundary between locals and the caller's
    // stack (`resolve_stack_address_inner`'s bare-register shortcut always
    // treats `rbp` as "canonical frame base, offset 0") -- so on a frame
    // where rbp is instead established deep inside a large allocation,
    // locals sitting at a *positive* rbp-relative offset (still well
    // short of the true boundary) get misclassified as incoming
    // parameters by `classify_stack_slot_origin`'s positive-offset
    // heuristic. The bias needed is `rsp_delta + K + pointer_size` (not
    // just `K`): it has to account for everything already subtracted
    // from `rsp` *before* the `lea` runs too, not only the `lea`'s own
    // displacement -- the `+ pointer_size` term keeps this consistent
    // with the pre-existing hardcoded `bias = 0` for the textbook
    // `push rbp; mov rbp, rsp` case (`rsp_delta == -pointer_size` right
    // then, from that one push, so `bias` comes out to `0` either way).
    // Confirmed against a real `x86_64-w64-mingw32-gcc`-compiled 8KB-
    // local-array fixture using this exact idiom: without this, an access
    // deep in the buffer (`buf[8191]`) misclassified as an incoming
    // parameter; with it, only the real home-slot access past the true
    // boundary does.
    let mut pending_rsp_add: Option<(VarnodeKey, i64)> = None;
    for op in &entry.ops {
        if matches!(op.opcode, PcodeOpcode::Copy)
            && let (Some(output), Some(input)) = (op.output.as_ref(), op.inputs.first())
        {
            let output_key = VarnodeKey::from(output);
            if let Some(v) = const_offset(input) {
                known_consts.insert(output_key, v);
            } else {
                known_consts.remove(&output_key);
            }
        } else if let Some(output) = op.output.as_ref() {
            known_consts.remove(&VarnodeKey::from(output));
        }

        if matches!(op.opcode, PcodeOpcode::IntSub)
            && let Some(output) = op.output.as_ref()
            && op.inputs.len() == 2
        {
            let output_name = register_namer.hw_name_at(output.offset, output.size);
            let base_name = register_namer.hw_name_at(op.inputs[0].offset, op.inputs[0].size);
            if matches!(output_name.as_deref(), Some("esp") | Some("rsp"))
                && matches!(base_name.as_deref(), Some("esp") | Some("rsp"))
            {
                let delta = const_offset(&op.inputs[1])
                    .or_else(|| known_consts.get(&VarnodeKey::from(&op.inputs[1])).copied());
                if let Some(delta) = delta {
                    rsp_delta -= delta;
                }
            }
        }

        if matches!(op.opcode, PcodeOpcode::Call)
            && probe_calls.contains(&op.address)
            && let Some(probe_size) =
                known_consts.get(&VarnodeKey::from(&alloca_probe_size_register()))
        {
            rsp_delta += pointer_size - probe_size;
        }

        if matches!(op.opcode, PcodeOpcode::Copy)
            && let (Some(output), Some(input)) = (op.output.as_ref(), op.inputs.first())
            && is_register_varnode(output)
        {
            let output_name = register_namer.hw_name_at(output.offset, output.size);
            if matches!(output_name.as_deref(), Some("ebp") | Some("rbp")) {
                if is_register_varnode(input) {
                    let input_name = register_namer.hw_name_at(input.offset, input.size);
                    if matches!(
                        (output_name.as_deref(), input_name.as_deref()),
                        (Some("ebp"), Some("esp")) | (Some("rbp"), Some("rsp"))
                    ) {
                        // Zero-displacement `lea rbp, [rsp+0]` lifts as this
                        // same direct-register `Copy` (confirmed empirically
                        // -- SLEIGH collapses the +0 case, it doesn't go
                        // through an `IntAdd`-into-temp step the way a
                        // nonzero-displacement `lea` does), so this branch
                        // needs the identical `rsp_delta`-aware bias the
                        // `lea` branch below uses, not a hardcoded `0` --
                        // otherwise a large frame that zero-displacement-
                        // `lea`s (or plain `mov rbp,rsp`s) into rbp *after*
                        // substantial prior `push`/`sub rsp` still gets the
                        // same misclassification this whole fix targets.
                        frame_pointer_established = true;
                        frame_pointer_bias = rsp_delta + pointer_size;
                    }
                } else if let Some((temp_key, k)) = &pending_rsp_add
                    && *temp_key == VarnodeKey::from(input)
                {
                    frame_pointer_established = true;
                    frame_pointer_bias = rsp_delta + *k + pointer_size;
                }
            }
        }
        pending_rsp_add = None;
        if matches!(op.opcode, PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd)
            && let Some(output) = op.output.as_ref()
            && op.inputs.len() == 2
        {
            let (reg_input, const_input) = if is_register_varnode(&op.inputs[0]) {
                (&op.inputs[0], &op.inputs[1])
            } else {
                (&op.inputs[1], &op.inputs[0])
            };
            let reg_name = register_namer.hw_name_at(reg_input.offset, reg_input.size);
            if matches!(reg_name.as_deref(), Some("esp") | Some("rsp"))
                && let Some(k) = const_offset(const_input)
            {
                pending_rsp_add = Some((VarnodeKey::from(output), k));
            }
        }
    }
    let (frame_size, pcode_frame_pointer) =
        scan_prologue_from_pcode(&entry.ops, &register_namer, pointer_size);
    frame_pointer_established |= pcode_frame_pointer;

    // The stack pointer each entry-block op reads, from entry-rsp: what the
    // bare stack-pointer varnode holds there, since p-code does not rename
    // registers. Without it a `push r14; push r13; push r12` chain's stores
    // all resolved to one slot, and `ensure_stack_slot_binding` (keyed by
    // offset) kept one local for all of them.
    //
    // This walked the block on its own and counted only subtractions, so
    // every call left its return-address push behind and every `add esp` or
    // `pop` went unseen: past the first call, `[esp+k]` named a slot four
    // bytes per call too low, and a load after `push ebx; ...; pop ebx` read
    // a slot nothing had stored to. It now takes the same walk as every
    // other block, from entry-rsp, with the post-prologue depth the
    // successors are named under as the depth the block hands on.
    let mut rsp_prologue_delta_table = HashMap::default();
    if let Some(walker) = BlockStackWalker::new(
        options,
        &probe_calls,
        frame_size,
        frame_pointer_established.then_some(frame_pointer_bias),
    ) {
        for (op_idx, coordinate) in walker
            .block_coordinates(entry, frame_size)
            .into_iter()
            .enumerate()
        {
            if let Some(delta) =
                coordinate.and_then(|coordinate| coordinate.checked_sub(frame_size))
            {
                rsp_prologue_delta_table.insert(
                    LoweringSite {
                        block_idx: 0,
                        op_idx,
                    },
                    delta,
                );
            }
        }
    }
    (
        frame_size,
        frame_pointer_established,
        frame_pointer_bias,
        rsp_prologue_delta_table,
    )
}

/// Classic MSVC 32-bit `__chkstk`/`__alloca_probe`/`__alloca_probe_8`/
/// `__alloca_probe_16`: unlike the Windows/mingw x64 (and mingw x86)
/// `___chkstk_ms` idiom (probe-only, the caller does an explicit `sub esp,
/// eax` the stack-pointer walk already sees), this *classic* 32-bit
/// convention has the callee itself adjust `esp` -- there is no visible
/// `sub esp, eax` in the caller's own code at all, so without this the
/// call is invisible to the walk entirely.
/// Ghidra's own `x86win.cspec` `<callfixup name="alloca_probe">`
/// (targets `__alloca_probe`/`__alloca_probe_8`/`__alloca_probe_16`/
/// `__chkstk`) gives the net effect as `ESP = ESP + 4 - EAX` (the `+4`
/// accounts for this convention's own internal return-address
/// juggling, not a typo -- taken directly from that definition).
/// NOT independently verified against real MSVC-produced bytes: no
/// MSVC toolchain is available to this session, and mingw (both x86
/// and x86_64) always uses the already-handled `___chkstk_ms`
/// convention instead, never this one -- ported directly from Ghidra's
/// own cspec rather than a fixture-verified derivation like every
/// other rule in this file. Gated to 32-bit only, matching that this
/// callfixup exists solely in `x86win.cspec`, not `x86-64-win.cspec`.
fn alloca_probe_call_addresses(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> HashSet<u64> {
    if options.is_64bit {
        return HashSet::default();
    }
    let resolve_call_target_name = |op: &PcodeOp| -> Option<String> {
        if let Some(name) = options
            .relocation_names
            .get(&op.address)
            .filter(|name| !name.is_empty())
        {
            return Some(name.clone());
        }
        let target = op.inputs.first()?;
        if !target.is_constant {
            return None;
        }
        let addr = if target.offset != 0 {
            target.offset
        } else if target.constant_val >= 0 {
            target.constant_val as u64
        } else {
            return None;
        };
        type_context?
            .call_target_refs
            .get(&addr)
            .map(|r| r.symbol.clone())
    };
    // Exact core names only (leading underscores stripped) -- deliberately
    // *not* a substring match: mingw's `___chkstk_ms` contains `__chkstk`
    // as a literal substring, which would otherwise also match here and
    // double-count its effect on top of the `IntSub`-based tracking above
    // that already handles it correctly (confirmed the hard way: this
    // exact collision hung a real `i686-w64-mingw32-gcc`-compiled 8KB-
    // local-array fixture using `___chkstk_ms` until this was tightened
    // to exact-name matching).
    //
    // Sourced from `options.cspec_alloca_probe_targets` -- the real
    // x86win.cspec `<callfixup name="alloca_probe">` target list, parsed by
    // `fission-pcode`'s cspec loader -- rather than a hand-transcribed copy
    // of it, so this automatically tracks whatever that file actually lists.
    // `FALLBACK_CHKSTK32_TARGETS` only matters when cspec wasn't resolved
    // (e.g. a synthetic `MlilPreviewOptions`/`NirRenderOptions` built
    // directly in a unit test, never routed through `apply_spec_overrides`)
    // -- keeps those tests behavior-identical without needing cspec loading.
    const FALLBACK_CHKSTK32_TARGETS: &[&str] = &[
        "chkstk",
        "alloca_probe",
        "alloca_probe_8",
        "alloca_probe_16",
    ];
    let chkstk32_targets: Vec<&str> = if options.cspec_alloca_probe_targets.is_empty() {
        FALLBACK_CHKSTK32_TARGETS.to_vec()
    } else {
        options
            .cspec_alloca_probe_targets
            .iter()
            .map(String::as_str)
            .collect()
    };
    pcode
        .blocks
        .iter()
        .flat_map(|block| &block.ops)
        .filter(|op| matches!(op.opcode, PcodeOpcode::Call))
        .filter(|op| {
            resolve_call_target_name(op)
                .is_some_and(|name| chkstk32_targets.contains(&name.trim_start_matches('_')))
        })
        .map(|op| op.address)
        .collect()
}

/// The register an alloca probe takes its size in.
fn alloca_probe_size_register() -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    }
}

fn register_name(namer: &RegisterNamer, vn: &Varnode) -> Option<String> {
    is_register_varnode(vn)
        .then(|| namer.hw_name_at(vn.offset, vn.size))
        .flatten()
}

fn is_stack_pointer(name: Option<&str>) -> bool {
    matches!(name, Some("esp") | Some("rsp") | Some("sp"))
}

/// What one source instruction does to the stack pointer as a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallStackEffect {
    /// The instruction does not change the stack pointer.
    None,
    /// A call whose only stack write is its own return-address push, which
    /// the callee's return takes back. `callee_may_pop` says the ABI lets the
    /// callee also release its stack arguments (`ret n`), so the pointer
    /// after the call is the incoming one plus up to the bytes pushed for it.
    ReturnAddress { callee_may_pop: bool },
}

/// Classify the stack effect encoded for one source CALL instruction, or
/// `None` when the p-code shows a stack-changing call whose effect is not
/// recognised here.
fn call_instruction_stack_effect(
    instruction_ops: &[PcodeOp],
    namer: &RegisterNamer,
    options: &MlilPreviewOptions,
) -> Option<CallStackEffect> {
    let call_count = instruction_ops
        .iter()
        .filter(|op| matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd))
        .count();
    let has_other_call = instruction_ops
        .iter()
        .any(|op| matches!(op.opcode, PcodeOpcode::CallOther));
    let stack_pointer_writes = instruction_ops
        .iter()
        .filter(|op| {
            op.output.as_ref().is_some_and(|output| {
                register_name(namer, output)
                    .as_deref()
                    .is_some_and(|name| is_stack_pointer(Some(name)))
            })
        })
        .count();
    if call_count == 0 && !has_other_call || stack_pointer_writes == 0 {
        return Some(CallStackEffect::None);
    }
    if call_count != 1 || has_other_call || stack_pointer_writes != 1 {
        return None;
    }

    let pointer_size = i64::from(options.pointer_size);
    let return_address_pushes = instruction_ops
        .iter()
        .filter(|op| {
            matches!(op.opcode, PcodeOpcode::IntSub)
                && op.output.as_ref().is_some_and(|output| {
                    output.size == options.pointer_size
                        && register_name(namer, output)
                            .as_deref()
                            .is_some_and(|name| is_stack_pointer(Some(name)))
                })
                && op.inputs.first().is_some_and(|input| {
                    input.size == options.pointer_size
                        && register_name(namer, input)
                            .as_deref()
                            .is_some_and(|name| is_stack_pointer(Some(name)))
                })
                && op
                    .inputs
                    .get(1)
                    .and_then(const_offset)
                    .is_some_and(|amount| amount == pointer_size)
        })
        .count();
    let return_address_stores = instruction_ops
        .iter()
        .filter(|op| {
            if !matches!(op.opcode, PcodeOpcode::Store) || op.inputs.len() < 3 {
                return false;
            }
            let pointer = &op.inputs[1];
            let value = &op.inputs[2];
            pointer.size == options.pointer_size
                && register_name(namer, pointer)
                    .as_deref()
                    .is_some_and(|name| is_stack_pointer(Some(name)))
                && value.is_constant
                && {
                    let return_address = value.offset;
                    return_address > op.address
                        && op
                            .address
                            .checked_add(15)
                            .is_some_and(|limit| return_address <= limit)
                }
        })
        .count();

    if return_address_pushes != 1 || return_address_stores != 1 {
        return None;
    }

    // X64 Windows and System V both return with the caller's stack
    // pointer restored. For 32-bit or other ABIs, the callee may clean
    // arguments as part of RET; without a typed call-site cleanup fact,
    // that part of the post-call coordinate is not known here.
    let caller_clean = options.is_64bit
        && options.pointer_size == 8
        && matches!(
            options.calling_convention,
            crate::midend::support::CallingConvention::WindowsX64
                | crate::midend::support::CallingConvention::SystemVAmd64
        );
    Some(CallStackEffect::ReturnAddress {
        callee_may_pop: !caller_clean,
    })
}

/// Propagate the run-time stack pointer's byte coordinate from the entry of a
/// fixed frame through the function CFG. The coordinate is relative to the
/// final post-prologue RSP: zero is the bottom of the proven frame and
/// `stack_frame_size` is the entry RSP. A missing result means at least one
/// reachable stack adjustment or join could not be represented exactly.
///
/// This is deliberately narrower than general pointer analysis. It only
/// tracks stack-pointer copies from the same pointer-sized register, copies
/// from an established frame pointer, and constant add/sub operations. That
/// covers balanced pushes, pops, and call-alignment adjustments while
/// declining dynamic allocations and conflicting stack depths. On known
/// caller-clean ABIs, it also treats a same-instruction return-address push
/// and `Call` as one call effect: the push is visible while lowering the
/// call's stack store, but the caller resumes with its pre-call stack pointer.
pub(super) fn infer_frame_relative_rsp_offsets(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    successors: &[Vec<usize>],
    stack_frame_size: i64,
    frame_pointer_established: bool,
    frame_pointer_bias: i64,
) -> Option<HashMap<LoweringSite, i64>> {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum OffsetState {
        Unreachable,
        Known(i64),
        Unknown,
    }

    fn join(left: OffsetState, right: OffsetState) -> OffsetState {
        match (left, right) {
            (OffsetState::Unreachable, value) | (value, OffsetState::Unreachable) => value,
            (OffsetState::Known(left), OffsetState::Known(right)) if left == right => {
                OffsetState::Known(left)
            }
            (OffsetState::Unknown, _) | (_, OffsetState::Unknown) => OffsetState::Unknown,
            _ => OffsetState::Unknown,
        }
    }

    fn is_frame_pointer(name: Option<&str>) -> bool {
        matches!(name, Some("ebp") | Some("rbp") | Some("fp"))
    }

    fn transfer_stack_pointer(
        op: &PcodeOp,
        current: i64,
        namer: &RegisterNamer,
        frame_pointer_coordinate: Option<i64>,
    ) -> Option<i64> {
        let output = op.output.as_ref()?;
        let output_name = register_name(namer, output);
        if !is_stack_pointer(output_name.as_deref()) {
            return Some(current);
        }
        if output.size != namer.pointer_size {
            return None;
        }

        let input_name = |index: usize| {
            op.inputs
                .get(index)
                .and_then(|input| register_name(namer, input))
        };
        match op.opcode {
            PcodeOpcode::Copy => {
                let input = op.inputs.first()?;
                if input.size != output.size {
                    return None;
                }
                let name = input_name(0);
                if is_stack_pointer(name.as_deref()) {
                    Some(current)
                } else if is_frame_pointer(name.as_deref()) {
                    frame_pointer_coordinate
                } else {
                    None
                }
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub => {
                let base_index = (0..op.inputs.len()).find(|&index| {
                    is_stack_pointer(input_name(index).as_deref())
                        && op.inputs[index].size == output.size
                })?;
                let mut delta = if op.opcode == PcodeOpcode::PtrAdd && op.inputs.len() >= 3 {
                    const_offset(op.inputs.get(1)?)?
                        .checked_mul(const_offset(op.inputs.get(2)?)?)?
                } else {
                    let offset_index = (0..op.inputs.len()).find(|&index| index != base_index)?;
                    const_offset(op.inputs.get(offset_index)?)?
                };
                if matches!(op.opcode, PcodeOpcode::IntSub | PcodeOpcode::PtrSub) {
                    if base_index != 0 {
                        return None;
                    }
                    delta = delta.checked_neg()?;
                }
                current.checked_add(delta)
            }
            _ => None,
        }
    }

    /// `Some(true)` when RSP returns to the instruction's incoming
    /// coordinate after it (a caller-clean call), `Some(false)` when the
    /// instruction does not change RSP, `None` when its post-call effect is
    /// not proven here.
    fn caller_clean_call_stack_effect(
        instruction_ops: &[PcodeOp],
        namer: &RegisterNamer,
        options: &MlilPreviewOptions,
    ) -> Option<bool> {
        match call_instruction_stack_effect(instruction_ops, namer, options)? {
            CallStackEffect::None => Some(false),
            CallStackEffect::ReturnAddress { callee_may_pop } => (!callee_may_pop).then_some(true),
        }
    }

    if pcode.blocks.is_empty()
        || successors.len() != pcode.blocks.len()
        || stack_frame_size <= 0
        || options.pointer_size == 0
    {
        return None;
    }

    let namer = RegisterNamer::from_options(options);
    let frame_pointer_coordinate = frame_pointer_established
        .then(|| stack_frame_size + frame_pointer_bias - i64::from(options.pointer_size));
    let mut incoming = vec![OffsetState::Unreachable; pcode.blocks.len()];
    incoming[0] = OffsetState::Known(stack_frame_size);
    let mut worklist = VecDeque::from([0usize]);

    while let Some(block_index) = worklist.pop_front() {
        let block = pcode.blocks.get(block_index)?;
        let mut state = incoming[block_index];
        let mut op_index = 0;
        while op_index < block.ops.len() {
            let instruction_start = op_index;
            let address = block.ops[op_index].address;
            let instruction_entry_state = state;
            while op_index < block.ops.len() && block.ops[op_index].address == address {
                if let OffsetState::Known(offset) = state
                    && let Some(output) = block.ops[op_index].output.as_ref()
                    && register_name(&namer, output)
                        .as_deref()
                        .is_some_and(|name| is_stack_pointer(Some(name)))
                {
                    state = transfer_stack_pointer(
                        &block.ops[op_index],
                        offset,
                        &namer,
                        frame_pointer_coordinate,
                    )
                    .map_or(OffsetState::Unknown, OffsetState::Known);
                }
                op_index += 1;
            }

            let instruction_ops = &block.ops[instruction_start..op_index];
            match caller_clean_call_stack_effect(instruction_ops, &namer, options)? {
                true => state = instruction_entry_state,
                false => {}
            }
        }

        for &successor in &successors[block_index] {
            let Some(successor_state) = incoming.get_mut(successor) else {
                return None;
            };
            let joined = join(*successor_state, state);
            if joined != *successor_state {
                *successor_state = joined;
                worklist.push_back(successor);
            }
        }
    }

    if incoming
        .iter()
        .any(|state| matches!(state, OffsetState::Unknown))
    {
        return None;
    }

    let mut offsets = HashMap::default();
    for (block_index, block) in pcode.blocks.iter().enumerate() {
        let OffsetState::Known(mut offset) = incoming[block_index] else {
            continue;
        };
        let mut op_index = 0;
        while op_index < block.ops.len() {
            let instruction_start = op_index;
            let address = block.ops[op_index].address;
            let instruction_entry_offset = offset;
            let mut instruction_end = instruction_start + 1;
            while instruction_end < block.ops.len() && block.ops[instruction_end].address == address
            {
                instruction_end += 1;
            }

            let instruction_ops = &block.ops[instruction_start..instruction_end];
            let caller_clean_return =
                caller_clean_call_stack_effect(instruction_ops, &namer, options)?;
            for site_op_index in instruction_start..instruction_end {
                let op = &block.ops[site_op_index];
                // The return-address Store executes with the transient pushed
                // RSP, but the CALL's operands belong to the caller's frame
                // coordinate. Keep the push visible only for its p-code Store.
                let site_offset = if caller_clean_return
                    && matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                {
                    instruction_entry_offset
                } else {
                    offset
                };
                offsets.insert(
                    LoweringSite {
                        block_idx: block_index,
                        op_idx: site_op_index,
                    },
                    site_offset,
                );
                if let Some(output) = op.output.as_ref()
                    && register_name(&namer, output)
                        .as_deref()
                        .is_some_and(|name| is_stack_pointer(Some(name)))
                {
                    offset = transfer_stack_pointer(op, offset, &namer, frame_pointer_coordinate)?;
                }
            }
            op_index = instruction_end;

            if caller_clean_return {
                offset = instruction_entry_offset;
            }
        }
    }
    Some(offsets)
}

/// The stack pointer's displacement from where its own block began, at each
/// op of every block past the entry block where that is proven; the
/// displacement an op reads, as for the prologue table.
///
/// Past the entry block, stack accesses are named as if the stack pointer
/// stood at its post-prologue depth when the block began -- the assumption
/// [`infer_frame_relative_rsp_offsets`] proves where it can, and which the
/// other naming paths have always made. Within the block it does not stand
/// still: a `push` moves it, so after one push `[esp+8]` is the slot that
/// was `[esp+4]` before it. A site missing from the table has an unproven
/// displacement and keeps the old reading.
///
/// A call's return-address push comes back at the callee's return. Whether
/// the callee also releases its stack arguments is the cspec's `extrapop`
/// ([`BlockStackWalker::callee_may_pop`]). Where it may, how much it
/// released is read off the block: a block hands its successors the
/// post-prologue depth (the assumption they are named under) and its `ret`
/// reads entry-rsp, so a single such call has popped what the block is
/// otherwise short by. When that does not settle it -- several such calls, a
/// shortfall larger than the call's pushes -- the sites after the call stay
/// unproven.
pub(super) fn infer_block_stack_pointer_deltas(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    stack_frame_size: i64,
    frame_pointer_bias: Option<i64>,
) -> HashMap<LoweringSite, i64> {
    let mut deltas = HashMap::default();
    let probe_calls = alloca_probe_call_addresses(pcode, options, type_context);
    let Some(walker) =
        BlockStackWalker::new(options, &probe_calls, stack_frame_size, frame_pointer_bias)
    else {
        return deltas;
    };
    for (block_idx, block) in pcode.blocks.iter().enumerate().skip(1) {
        for (op_idx, delta) in walker.block_coordinates(block, 0).into_iter().enumerate() {
            if let Some(delta) = delta {
                deltas.insert(LoweringSite { block_idx, op_idx }, delta);
            }
        }
    }
    deltas
}

/// Walks one block's stack-pointer moves; see
/// [`infer_block_stack_pointer_deltas`].
struct BlockStackWalker<'a> {
    namer: RegisterNamer,
    options: &'a MlilPreviewOptions,
    stack_pointer: u64,
    /// Calls to an alloca probe, which moves the stack pointer down by the
    /// size it is handed ([`alloca_probe_call_addresses`]).
    probe_calls: &'a HashSet<u64>,
    /// Entry-rsp's coordinate: where the stack pointer stands at a `ret`.
    frame_size: i64,
    /// The frame pointer's coordinate, when the prologue established one,
    /// for `mov esp, ebp`.
    frame_pointer: Option<i64>,
    /// Whether a callee may release its own stack arguments. The cspec says
    /// so per prototype: `extrapop` is what a call takes off the stack, and
    /// when the default prototype's is the return address alone
    /// (`x86gcc.cspec`'s `__cdecl`, `extrapop="4"`) no callee pops. When it
    /// is `unknown` (`x86win.cspec`'s `__stdcall`) or the cspec is not
    /// loaded, it may.
    callee_may_pop: bool,
}

struct BlockStackWalk {
    /// The displacement each op reads, `None` once it is unproven.
    at_op: Vec<Option<i64>>,
    /// The coordinate the block ends with.
    exit: Option<i64>,
    /// The coordinate its `ret` instruction reads, if it has one.
    at_return: Option<Option<i64>>,
    /// Calls whose callee may have popped stack arguments, taken as popping
    /// none: (first op, op after the instruction, bytes below the
    /// post-prologue depth at the call -- the most it can have popped).
    ambiguous_calls: Vec<(usize, usize, i64)>,
}

impl<'a> BlockStackWalker<'a> {
    fn new(
        options: &'a MlilPreviewOptions,
        probe_calls: &'a HashSet<u64>,
        frame_size: i64,
        frame_pointer_bias: Option<i64>,
    ) -> Option<Self> {
        let stack_pointer = options.cspec_stack_pointer_offset.or_else(|| {
            options
                .calling_convention
                .native_stack_pointer_register_offset(options.is_64bit)
        })?;
        let pointer_size = i64::from(options.pointer_size);
        (pointer_size > 0).then(|| Self {
            namer: RegisterNamer::from_options(options),
            options,
            stack_pointer,
            probe_calls,
            frame_size,
            frame_pointer: frame_pointer_bias
                .and_then(|bias| frame_size.checked_add(bias)?.checked_sub(pointer_size)),
            callee_may_pop: options.cspec_extrapop != Some(pointer_size),
        })
    }

    /// The coordinate -- bytes above the post-prologue depth -- each op of
    /// `block` reads, where proven, for a block that begins at `start`: the
    /// frame size for the entry block, which begins at entry-rsp, and zero
    /// for any other, taken to begin at the post-prologue depth.
    fn block_coordinates(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        start: i64,
    ) -> Vec<Option<i64>> {
        let pointer_size = i64::from(self.options.pointer_size);
        let caller_clean = self.walk(block, start, None);
        let [(call_start, call_end, outstanding), rest @ ..] =
            caller_clean.ambiguous_calls.as_slice()
        else {
            return caller_clean.at_op;
        };
        // Where the block has to leave the stack pointer: at entry-rsp for
        // its `ret`, or at the post-prologue depth its successors are named
        // under.
        let shortfall = match caller_clean.at_return {
            Some(at_return) => at_return.and_then(|at| self.frame_size.checked_sub(at)),
            None if !block.successors.is_empty() => caller_clean.exit.map(|exit| -exit),
            None => None,
        };
        match shortfall {
            // Pops are never negative: a block that already balances with
            // every call caller-clean had none.
            Some(0) => caller_clean.at_op,
            Some(popped)
                if rest.is_empty()
                    && popped > 0
                    && popped <= *outstanding
                    && popped % pointer_size == 0 =>
            {
                self.walk(block, start, Some((*call_start, popped))).at_op
            }
            _ => {
                let mut at_op = caller_clean.at_op;
                at_op[*call_end..].fill(None);
                at_op
            }
        }
    }

    /// Walk `block` from coordinate `start`. `callee_pop` gives the bytes the
    /// call whose instruction starts at that op releases; every other call
    /// releases none.
    fn walk(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        start: i64,
        callee_pop: Option<(usize, i64)>,
    ) -> BlockStackWalk {
        let mut at_op = Vec::with_capacity(block.ops.len());
        let mut ambiguous_calls = Vec::new();
        let mut at_return = None;
        // Registers holding a constant (`mov eax, 0x2000`), for a `sub esp,
        // eax` or an alloca probe's size.
        let mut known_consts: HashMap<VarnodeKey, i64> = HashMap::default();
        let mut state = Some(start);
        let mut first = 0;
        while first < block.ops.len() {
            let address = block.ops[first].address;
            let end = first
                + block.ops[first..]
                    .iter()
                    .take_while(|op| op.address == address)
                    .count();
            let instruction = &block.ops[first..end];
            let entry = state;
            if at_return.is_none()
                && instruction
                    .iter()
                    .any(|op| op.opcode == PcodeOpcode::Return)
            {
                at_return = Some(entry);
            }
            let effect = call_instruction_stack_effect(instruction, &self.namer, self.options);
            let probe_size = self
                .probe_calls
                .contains(&address)
                .then(|| {
                    known_consts
                        .get(&VarnodeKey::from(&alloca_probe_size_register()))
                        .copied()
                })
                .flatten();
            for op in instruction {
                // A call's operands belong to the caller's frame, not to the
                // transient return-address push before it.
                let reads = if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                    entry
                } else {
                    state
                };
                at_op.push(reads);
                state = state.and_then(|delta| self.transfer(op, delta, &known_consts));
                if let Some(output) = op.output.as_ref() {
                    let key = VarnodeKey::from(output);
                    match (op.opcode, op.inputs.first().and_then(const_offset)) {
                        (PcodeOpcode::Copy, Some(value)) => {
                            known_consts.insert(key, value);
                        }
                        _ => {
                            known_consts.remove(&key);
                        }
                    }
                }
            }
            state = match effect {
                Some(CallStackEffect::None) => state,
                Some(CallStackEffect::ReturnAddress { .. })
                    if self.probe_calls.contains(&address) =>
                {
                    // The probe itself moves the stack pointer down by the
                    // size it was handed (x86win.cspec's `alloca_probe`
                    // callfixup).
                    match (entry, probe_size) {
                        (Some(delta), Some(size)) => delta.checked_sub(size),
                        _ => None,
                    }
                }
                Some(CallStackEffect::ReturnAddress { callee_may_pop }) => {
                    let callee_may_pop = callee_may_pop && self.callee_may_pop;
                    let popped = match callee_pop {
                        Some((call_start, popped)) if call_start == first => popped,
                        _ => 0,
                    };
                    if callee_may_pop
                        && callee_pop.is_none()
                        && let Some(coordinate) = entry.filter(|&coordinate| coordinate < 0)
                    {
                        ambiguous_calls.push((first, end, -coordinate));
                    }
                    entry.and_then(|coordinate| coordinate.checked_add(popped))
                }
                None => None,
            };
            first = end;
        }
        BlockStackWalk {
            at_op,
            exit: state,
            at_return,
            ambiguous_calls,
        }
    }

    /// The displacement after `op`, given the one before it.
    fn transfer(
        &self,
        op: &PcodeOp,
        delta: i64,
        known_consts: &HashMap<VarnodeKey, i64>,
    ) -> Option<i64> {
        let pointer_size = self.options.pointer_size;
        let is_stack_pointer = |vn: &Varnode| {
            is_register_varnode(vn) && vn.offset == self.stack_pointer && vn.size == pointer_size
        };
        let constant = |vn: &Varnode| {
            const_offset(vn).or_else(|| known_consts.get(&VarnodeKey::from(vn)).copied())
        };
        let Some(output) = op.output.as_ref() else {
            return Some(delta);
        };
        let overlaps = is_register_varnode(output)
            && output.offset < self.stack_pointer + u64::from(pointer_size)
            && self.stack_pointer < output.offset + u64::from(output.size);
        if !overlaps {
            return Some(delta);
        }
        if !is_stack_pointer(output) {
            return None;
        }
        let is_frame_pointer = |vn: &Varnode| {
            is_register_varnode(vn)
                && vn.size == pointer_size
                && register_name(&self.namer, vn)
                    .is_some_and(|name| matches!(name.as_str(), "ebp" | "rbp"))
        };
        match (op.opcode, op.inputs.as_slice()) {
            (PcodeOpcode::Copy, [input]) if is_stack_pointer(input) => Some(delta),
            // `mov esp, ebp` (`leave`): back to where the prologue set the
            // frame pointer.
            (PcodeOpcode::Copy, [input]) if is_frame_pointer(input) => self.frame_pointer,
            (PcodeOpcode::IntAdd, [left, right]) if is_stack_pointer(left) => {
                delta.checked_add(constant(right)?)
            }
            (PcodeOpcode::IntAdd, [left, right]) if is_stack_pointer(right) => {
                delta.checked_add(constant(left)?)
            }
            (PcodeOpcode::IntSub, [left, right]) if is_stack_pointer(left) => {
                delta.checked_sub(constant(right)?)
            }
            _ => None,
        }
    }
}

/// The frame the entry prologue establishes, read from p-code.
///
/// This used to read `asm_mnemonic` and look for `"PUSH "`, `"SUB RSP,"` and
/// `"MOV RBP,RSP"`. That field does not carry disassembly: it falls back to
/// the raw p-code opcode name, so it held `"COPY"` and `"INT_SUB"`, no
/// prologue form could ever match, and `frame_size` stayed at zero for every
/// function measured -- 0 of 49 across 40 sample-set binaries carried
/// operand-bearing text. The consequences ran a long way downstream: with no
/// frame, `rsp_local_display_offset` falls back to `offset.unsigned_abs()`,
/// which names `rsp+16` and `rsp-16` alike, and 63 of 63 stack-slot name
/// collisions on the corpus occurred at `stack_frame_size == 0`.
///
/// Two reasons this reads p-code rather than repairing the text. Semantics
/// should not be inferred from a presentation artifact -- disassembly text is
/// rendered *for* a reader. And the text forms are x86 spellings: `"PUSH "`
/// and `"SUB RSP,"` can never match on ARM however the field is populated,
/// while `IntSub` on the stack pointer is what every architecture's push
/// lowers to.
///
/// The prologue is the leading run of frame-setup instructions, which is the
/// same boundary the text scan drew: accumulate while each instruction sets up
/// the frame, stop at the first that does not. Instructions that lower to no
/// p-code at all -- `endbr64` -- are invisible here and so do not end the run,
/// which is what the text scan's skip-until-started did for them.
fn scan_prologue_from_pcode(
    ops: &[PcodeOp],
    register_namer: &RegisterNamer,
    pointer_size: i64,
) -> (i64, bool) {
    fn is_stack_pointer(namer: &RegisterNamer, vn: &Varnode) -> bool {
        matches!(
            namer.hw_name_at(vn.offset, vn.size).as_deref(),
            Some("esp") | Some("rsp") | Some("sp")
        )
    }
    fn is_frame_pointer(namer: &RegisterNamer, vn: &Varnode) -> bool {
        matches!(
            namer.hw_name_at(vn.offset, vn.size).as_deref(),
            Some("ebp") | Some("rbp") | Some("fp")
        )
    }

    let mut frame_size = 0_i64;
    let mut frame_pointer = false;
    let mut started = false;
    let mut current: Option<u64> = None;
    let mut this_instruction_sets_up = false;

    // One extra iteration with `None` flushes the final instruction.
    let flush = |started: &mut bool, sets_up: bool, frame_size: &mut i64, pending: i64| -> bool {
        if sets_up {
            *started = true;
            *frame_size += pending;
            false
        } else {
            *started
        }
    };

    let mut pending_delta = 0_i64;
    for op in ops {
        if current != Some(op.address) {
            if current.is_some()
                && flush(
                    &mut started,
                    this_instruction_sets_up,
                    &mut frame_size,
                    pending_delta,
                )
            {
                return (frame_size, frame_pointer);
            }
            current = Some(op.address);
            this_instruction_sets_up = false;
            pending_delta = 0;
        }

        // `push reg` and `sub rsp, N` are the same p-code shape: the stack
        // pointer decremented by a constant.
        if matches!(op.opcode, PcodeOpcode::IntSub)
            && op.inputs.len() == 2
            && let Some(output) = op.output.as_ref()
            && is_stack_pointer(register_namer, output)
            && is_stack_pointer(register_namer, &op.inputs[0])
            && let Some(delta) = const_offset(&op.inputs[1])
        {
            this_instruction_sets_up = true;
            pending_delta += delta;
        }

        // `mov rbp, rsp`.
        if matches!(op.opcode, PcodeOpcode::Copy)
            && let (Some(output), Some(input)) = (op.output.as_ref(), op.inputs.first())
            && is_frame_pointer(register_namer, output)
            && is_stack_pointer(register_namer, input)
        {
            this_instruction_sets_up = true;
            frame_pointer = true;
        }
    }
    if current.is_some() {
        flush(
            &mut started,
            this_instruction_sets_up,
            &mut frame_size,
            pending_delta,
        );
    }
    let _ = pointer_size;
    (frame_size, frame_pointer)
}

fn parse_signed_asm_immediate(text: &str) -> Option<i64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0X") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use crate::midend::support::CallingConvention;

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn tmp(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn imm(value: i64, size: u32) -> Varnode {
        Varnode::constant(value, size)
    }

    fn op(
        seq_num: u32,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address: 0x1000 + u64::from(seq_num),
            output,
            inputs,
            // Never actually `None` from the real pipeline (confirmed:
            // falls back to the raw p-code opcode name, e.g. "COPY",
            // "INT_SUB", when there's no real disassembly text) --
            // `infer_entry_stack_layout` treats a `None` as "stop
            // scanning, out of information" and `break`s, which would
            // truncate these hand-built op sequences after the first op.
            asm_mnemonic: Some(format!("{opcode:?}").to_ascii_uppercase()),
        }
    }

    fn x64_options() -> MlilPreviewOptions {
        let mut options = MlilPreviewOptions {
            pe_x64_only: true,
            is_64bit: true,
            is_big_endian: false,
            pointer_size: 8,
            format: "PE".to_string(),
            image_base: 0x1400_0000,
            sections: vec![(0x1400_1000, 0x1400_2000)],
            region_linearize_structuring: false,
            calling_convention: CallingConvention::WindowsX64,
            ..Default::default()
        };
        apply_preview_cspec(&mut options);
        options
    }

    fn pcode(ops: Vec<PcodeOp>) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops,
            }],
        }
    }

    fn block(index: u32, ops: Vec<PcodeOp>, successors: Vec<u32>) -> crate::pcode::PcodeBasicBlock {
        crate::pcode::PcodeBasicBlock {
            index,
            start_address: 0x1000 + u64::from(index) * 0x100,
            successors,
            ops,
        }
    }

    #[test]
    fn fixed_frame_rsp_coordinates_follow_balanced_adjustments_across_cfg() {
        let rsp = reg(0x20, 8);
        let rax = reg(0x00, 8);
        let pcode = PcodeFunction {
            blocks: vec![
                block(
                    0,
                    vec![op(
                        0,
                        PcodeOpcode::IntSub,
                        Some(rsp.clone()),
                        vec![rsp.clone(), imm(0x100, 8)],
                    )],
                    vec![1, 2],
                ),
                block(
                    1,
                    vec![
                        op(
                            1,
                            PcodeOpcode::IntSub,
                            Some(rsp.clone()),
                            vec![rsp.clone(), imm(8, 8)],
                        ),
                        op(
                            2,
                            PcodeOpcode::IntAdd,
                            Some(rsp.clone()),
                            vec![rsp.clone(), imm(8, 8)],
                        ),
                    ],
                    vec![3],
                ),
                block(2, Vec::new(), vec![3]),
                block(
                    3,
                    vec![op(3, PcodeOpcode::Copy, Some(rax), vec![imm(1, 8)])],
                    Vec::new(),
                ),
            ],
        };
        let successors = vec![vec![1, 2], vec![3], vec![3], Vec::new()];

        let offsets =
            infer_frame_relative_rsp_offsets(&pcode, &x64_options(), &successors, 0x100, false, 0)
                .expect("balanced stack adjustments keep a fixed coordinate");

        assert_eq!(
            offsets[&LoweringSite {
                block_idx: 0,
                op_idx: 0
            }],
            0x100
        );
        assert_eq!(
            offsets[&LoweringSite {
                block_idx: 1,
                op_idx: 0
            }],
            0
        );
        assert_eq!(
            offsets[&LoweringSite {
                block_idx: 1,
                op_idx: 1
            }],
            -8
        );
        assert_eq!(
            offsets[&LoweringSite {
                block_idx: 3,
                op_idx: 0
            }],
            0
        );
    }

    #[test]
    fn fixed_frame_rsp_coordinates_reject_conflicting_join_depths() {
        let rsp = reg(0x20, 8);
        let pcode = PcodeFunction {
            blocks: vec![
                block(
                    0,
                    vec![op(
                        0,
                        PcodeOpcode::IntSub,
                        Some(rsp.clone()),
                        vec![rsp.clone(), imm(0x100, 8)],
                    )],
                    vec![1, 2],
                ),
                block(
                    1,
                    vec![op(
                        1,
                        PcodeOpcode::IntSub,
                        Some(rsp.clone()),
                        vec![rsp.clone(), imm(8, 8)],
                    )],
                    vec![3],
                ),
                block(2, Vec::new(), vec![3]),
                block(3, Vec::new(), Vec::new()),
            ],
        };
        let successors = vec![vec![1, 2], vec![3], vec![3], Vec::new()];

        assert!(
            infer_frame_relative_rsp_offsets(&pcode, &x64_options(), &successors, 0x100, false, 0,)
                .is_none()
        );
    }

    #[test]
    fn fixed_frame_rsp_coordinates_reject_unknown_stack_adjustments() {
        let rsp = reg(0x20, 8);
        let rax = reg(0x00, 8);
        let pcode = pcode(vec![op(
            0,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp, rax],
        )]);

        assert!(
            infer_frame_relative_rsp_offsets(
                &pcode,
                &x64_options(),
                &[Vec::new()],
                0x100,
                false,
                0,
            )
            .is_none()
        );
    }

    #[test]
    fn fixed_frame_rsp_coordinates_restore_caller_clean_call_return_push() {
        let rsp = reg(0x20, 8);
        let rax = reg(0x00, 8);
        let call_address = 0x1010_u64;
        let mut frame_sub = op(
            0,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), imm(0x100, 8)],
        );
        frame_sub.address = 0x1000;
        let mut call_sub = op(
            1,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), imm(8, 8)],
        );
        call_sub.address = call_address;
        let mut return_address_store = op(
            2,
            PcodeOpcode::Store,
            None,
            vec![imm(3, 8), rsp.clone(), imm((call_address + 5) as i64, 8)],
        );
        return_address_store.address = call_address;
        let mut call = op(
            3,
            PcodeOpcode::Call,
            None,
            vec![Varnode::constant(0x2000, 8)],
        );
        call.address = call_address;
        let mut after_call = op(4, PcodeOpcode::Copy, Some(rax), vec![imm(1, 8)]);
        after_call.address = call_address + 5;
        let pcode = pcode(vec![
            frame_sub,
            call_sub,
            return_address_store,
            call,
            after_call,
        ]);

        let offsets = infer_frame_relative_rsp_offsets(
            &pcode,
            &x64_options(),
            &[Vec::new()],
            0x100,
            false,
            0,
        )
        .expect("caller-clean CALL restores the caller's stack coordinate");

        assert_eq!(
            offsets[&LoweringSite {
                block_idx: 0,
                op_idx: 1
            }],
            0
        );
        assert_eq!(
            offsets[&LoweringSite {
                block_idx: 0,
                op_idx: 2
            }],
            -8
        );
        assert_eq!(
            offsets[&LoweringSite {
                block_idx: 0,
                op_idx: 3
            }],
            0,
            "CALL operands use the caller's frame coordinate"
        );
        assert_eq!(
            offsets[&LoweringSite {
                block_idx: 0,
                op_idx: 4
            }],
            0
        );
    }

    #[test]
    fn fixed_frame_rsp_coordinates_reject_calls_with_unknown_cleanup_abi() {
        let rsp = reg(0x10, 4);
        let eax = reg(0x00, 4);
        let call_address = 0x1010_u64;
        let mut frame_sub = op(
            0,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), imm(0x100, 4)],
        );
        frame_sub.address = 0x1000;
        let mut call_sub = op(
            1,
            PcodeOpcode::IntSub,
            Some(rsp.clone()),
            vec![rsp.clone(), imm(4, 4)],
        );
        call_sub.address = call_address;
        let mut return_address_store = op(
            2,
            PcodeOpcode::Store,
            None,
            vec![imm(3, 4), rsp.clone(), imm((call_address + 5) as i64, 4)],
        );
        return_address_store.address = call_address;
        let mut call = op(
            3,
            PcodeOpcode::Call,
            None,
            vec![Varnode::constant(0x0040_2000, 4)],
        );
        call.address = call_address;
        let mut after_call = op(4, PcodeOpcode::Copy, Some(eax), vec![imm(1, 4)]);
        after_call.address = call_address + 5;
        let pcode = pcode(vec![
            frame_sub,
            call_sub,
            return_address_store,
            call,
            after_call,
        ]);

        assert!(
            infer_frame_relative_rsp_offsets(
                &pcode,
                &x86_32_options(),
                &[Vec::new()],
                0x100,
                false,
                0,
            )
            .is_none()
        );
    }

    /// The exact shape a large (>1 page) Windows/mingw stack frame lifts
    /// as: `push rbp` (`IntSub rsp,rsp,8`), `mov eax, SIZE` (probe size,
    /// `Copy rax,const`), `call __chkstk`-or-`___chkstk_ms` (no output --
    /// the probe doesn't touch rsp on x64), `sub rsp, rax` (`IntSub
    /// rsp,rsp,rax` -- non-constant second operand), then
    /// `lea rbp, [rsp+K]` (`IntAdd`-into-temp, then `Copy rbp,temp`).
    /// Confirmed against a real `x86_64-w64-mingw32-gcc`-compiled 8KB-
    /// local-array fixture (`big_frame`/`x64_seh_guarded_test`-adjacent,
    /// not checked in) that this exact op sequence, and this exact
    /// expected bias, correctly reclassifies a local sitting at a small
    /// *positive* rbp-relative offset (previously misread as an incoming
    /// parameter) back to a local.
    #[test]
    fn lea_rbp_after_push_and_chkstk_style_sub_computes_correct_bias() {
        let rsp = reg(0x20, 8);
        let rbp = reg(0x28, 8);
        let rax = reg(0x0, 8);
        let probe_size = 0x1000_i64; // 4KB probe, scaled down from the real 8KB fixture
        let k = 0x40_i64; // lea rbp, [rsp+0x40]
        let lea_temp = tmp(0x9000, 8);

        let ops = vec![
            // push rbp
            op(
                0,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), imm(8, 8)],
            ),
            // mov eax, probe_size
            op(
                1,
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![imm(probe_size, 8)],
            ),
            // call ___chkstk_ms -- no output, doesn't touch rax or rsp
            op(
                2,
                PcodeOpcode::Call,
                None,
                vec![Varnode {
                    space_id: 3,
                    offset: 0x1400025a0,
                    size: 8,
                    is_constant: true,
                    constant_val: 0x1400025a0,
                }],
            ),
            // sub rsp, rax
            op(
                3,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), rax.clone()],
            ),
            // lea rbp, [rsp+K]
            op(
                4,
                PcodeOpcode::IntAdd,
                Some(lea_temp.clone()),
                vec![rsp.clone(), imm(k, 8)],
            ),
            op(5, PcodeOpcode::Copy, Some(rbp), vec![lea_temp]),
        ];

        let (_, established, bias, _) = infer_entry_stack_layout(&pcode(ops), &x64_options(), None);
        assert!(established);
        let rsp_delta = -(8 + probe_size);
        assert_eq!(bias, rsp_delta + k + 8);
    }

    /// The textbook `push rbp; mov rbp, rsp` prologue -- confirms the bias
    /// still comes out to `0` (matching every already-validated fixture
    /// using this shape throughout the rest of the test suite), even
    /// though `rsp_delta` is `-8` (nonzero) at the point of the `mov`.
    #[test]
    fn plain_mov_rbp_rsp_after_one_push_computes_zero_bias() {
        let rsp = reg(0x20, 8);
        let rbp = reg(0x28, 8);
        let ops = vec![
            op(
                0,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), imm(8, 8)],
            ),
            op(1, PcodeOpcode::Copy, Some(rbp), vec![rsp]),
        ];
        let (_, established, bias, _) = infer_entry_stack_layout(&pcode(ops), &x64_options(), None);
        assert!(established);
        assert_eq!(bias, 0);
    }

    /// `mov rbp, rsp` with *no* preceding push (an unusual but legal
    /// prologue shape): `rsp_delta` is `0` at that point, so bias should
    /// be `pointer_size`, not `0` -- this is what
    /// `x86_32_callind_staged_args_prefer_stack_param_not_live_eax` (in
    /// `expr/lower_expr_tests.rs`) exercises indirectly via a *realistic*
    /// (push-then-mov) synthetic prologue; this test covers the
    /// degenerate no-push case directly instead.
    #[test]
    fn mov_rbp_rsp_without_preceding_push_computes_pointer_size_bias() {
        let rsp = reg(0x20, 8);
        let rbp = reg(0x28, 8);
        let ops = vec![op(0, PcodeOpcode::Copy, Some(rbp), vec![rsp])];
        let (_, established, bias, _) = infer_entry_stack_layout(&pcode(ops), &x64_options(), None);
        assert!(established);
        assert_eq!(bias, 8);
    }

    fn x86_32_options() -> MlilPreviewOptions {
        let mut options = MlilPreviewOptions {
            pe_x64_only: false,
            is_64bit: false,
            is_big_endian: false,
            pointer_size: 4,
            format: "PE32".to_string(),
            image_base: 0x0040_0000,
            sections: vec![(0x0040_1000, 0x0040_2000)],
            region_linearize_structuring: false,
            calling_convention: CallingConvention::X86_32,
            ..Default::default()
        };
        apply_preview_cspec(&mut options);
        options
    }

    /// Classic MSVC 32-bit `__chkstk`, resolved via `type_context.
    /// call_target_refs` (matching how a statically-linked internal
    /// symbol -- never imported from a DLL -- is actually looked up in
    /// the real pipeline, per `resolve_call_target_by_address` in
    /// `expr/lower_expr.rs`). Exercises the mechanism this file's own
    /// `CHKSTK32_TARGETS` doc comment marks as *unvalidated against real
    /// MSVC bytes* -- this test proves the formula's arithmetic is wired
    /// correctly given a matching call target, not that the formula
    /// itself is correct against a real MSVC binary (no such fixture is
    /// available to this session).
    #[test]
    fn classic_msvc_chkstk32_contributes_to_rsp_delta() {
        let esp = reg(0x10, 4);
        let ebp = reg(0x14, 4);
        let eax = reg(0x0, 4);
        let probe_size = 0x2000_i64;
        let chkstk_addr = 0x0040_5000_u64;

        let ops = vec![
            // push ebp
            op(
                0,
                PcodeOpcode::IntSub,
                Some(esp.clone()),
                vec![esp.clone(), imm(4, 4)],
            ),
            // mov eax, probe_size
            op(1, PcodeOpcode::Copy, Some(eax), vec![imm(probe_size, 4)]),
            // call __chkstk (classic convention -- no explicit `sub esp,
            // eax` follows; the callee itself adjusts esp)
            op(
                2,
                PcodeOpcode::Call,
                None,
                vec![Varnode {
                    space_id: 3,
                    offset: chkstk_addr,
                    size: 4,
                    is_constant: true,
                    constant_val: chkstk_addr as i64,
                }],
            ),
            // mov ebp, esp
            op(3, PcodeOpcode::Copy, Some(ebp), vec![esp]),
        ];

        let mut type_context = NirTypeContext::default();
        type_context.call_target_refs.insert(
            chkstk_addr,
            CallTargetRef {
                address: Some(chkstk_addr),
                symbol: "__chkstk".to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        );

        let (_, established, bias, _) =
            infer_entry_stack_layout(&pcode(ops), &x86_32_options(), Some(&type_context));
        assert!(established);
        // rsp_delta = -4 (push ebp) + (pointer_size(4) - probe_size) =
        // -probe_size; bias = rsp_delta + pointer_size (direct-copy `mov
        // ebp, esp` branch).
        assert_eq!(bias, -probe_size + 4);
    }
}
