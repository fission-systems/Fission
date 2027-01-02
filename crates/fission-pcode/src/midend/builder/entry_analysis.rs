use super::calls::call_recovery::is_callee_saved_register;
use super::calls::callee_return_stack_delta;
use super::*;
use crate::midend::cspec::RegisterNamer;
use fission_pcode_ir::block_cfg::signed_const_displacement;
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

/// The address a constant varnode names: a code target keeps it in `offset`,
/// a plain constant in `constant_val`.
fn const_address(vn: &Varnode) -> u64 {
    if vn.offset != 0 {
        vn.offset
    } else {
        vn.constant_val as u64
    }
}

///
/// With `stack_pointer_walk_gated` ([`unproven_call_pop_reaches_stack_pointer`])
/// the entry block's table is the old reading, which counts only the stack
/// pointer's moves down and has every callee pop nothing beyond its return
/// address; otherwise it is the walk's ([`BlockStackWalker`]).
#[cfg(test)]
pub(super) fn infer_entry_stack_layout(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    stack_pointer_walk_gated: bool,
) -> (i64, bool, i64, HashMap<LoweringSite, i64>) {
    let namer = RegisterNamer::from_options(options);
    infer_entry_stack_layout_with_namer(
        pcode,
        options,
        type_context,
        stack_pointer_walk_gated,
        &namer,
    )
}

/// [`infer_entry_stack_layout`] with the caller's namer, which is built from
/// `options` and costs a content comparison of the whole register map each
/// time it is rebuilt.
pub(super) fn infer_entry_stack_layout_with_namer(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    stack_pointer_walk_gated: bool,
    register_namer: &RegisterNamer,
) -> (i64, bool, i64, HashMap<LoweringSite, i64>) {
    let Some(entry) = pcode.blocks.first() else {
        return (0, false, 0, HashMap::default());
    };

    let probe_calls = alloca_probe_call_addresses(pcode, options, type_context);

    let mut frame_pointer_established = false;
    let mut frame_pointer_bias = 0_i64;
    let pointer_size = i64::from(options.pointer_size);
    // The walk below reads whole pointer-width registers only: a 16-bit
    // `sp`/`bp` write is not a frame move.
    let is_full_width_stack_pointer =
        |vn: &Varnode| vn.size == options.pointer_size && is_stack_pointer(register_namer, vn);
    let is_full_width_frame_pointer =
        |vn: &Varnode| vn.size == options.pointer_size && is_frame_pointer(register_namer, vn);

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
    // The constant the previous op stored, and its width: for a call that
    // pushes its return address, the address and size of the pushed word.
    let mut pushed_return_address: Option<(u64, i64)> = None;
    // The old reading of the stack pointer at each op, `rsp_delta` before it.
    let mut unwalked_deltas: HashMap<LoweringSite, i64> = HashMap::default();
    for (op_idx, op) in entry.ops.iter().enumerate() {
        unwalked_deltas.insert(
            LoweringSite {
                block_idx: 0,
                op_idx,
            },
            rsp_delta,
        );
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

        // `sp = sp - k` (x86 `push`/`sub`) and `sp = sp + k` (AArch64's
        // pre-indexed `stp ..., [sp, #-k]!`, MIPS `addiu sp, sp, -k`) move
        // the stack pointer alike. Counting only the subtraction put GCC's
        // AArch64 `mov x29, sp` at entry instead of `k` below it.
        if matches!(op.opcode, PcodeOpcode::IntSub | PcodeOpcode::IntAdd)
            && let Some(output) = op.output.as_ref()
            && op.inputs.len() == 2
        {
            if is_full_width_stack_pointer(output) && is_full_width_stack_pointer(&op.inputs[0]) {
                let delta = signed_const_displacement(&op.inputs[1]).or_else(|| {
                    known_consts
                        .get(&VarnodeKey::from(&op.inputs[1]))
                        .and_then(|&value| {
                            signed_const_displacement(&Varnode::constant(value, op.inputs[1].size))
                        })
                });
                if let Some(delta) = delta {
                    if op.opcode == PcodeOpcode::IntSub {
                        rsp_delta -= delta;
                    } else {
                        rsp_delta += delta;
                    }
                }
            }
        }

        // `call next` (the get-pc idiom) targets the very address it pushed,
        // so nothing `ret`s to pop that word: it stays on the stack.
        let pushed_here = pushed_return_address.take();
        let target_is_return_address = matches!(op.opcode, PcodeOpcode::Call)
            && op
                .inputs
                .first()
                .map(const_address)
                .zip(pushed_here)
                .is_some_and(|(target, (pushed, _))| pushed == target);
        if matches!(op.opcode, PcodeOpcode::Store)
            && let Some(value) = op.inputs.last().filter(|vn| vn.is_constant)
        {
            pushed_return_address = Some((const_address(value), i64::from(value.size)));
        }
        if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
            && let Some((_, pushed_size)) = pushed_here
            && !target_is_return_address
        {
            // A call that pushes its return address lifts as `RSP = RSP -
            // size; *RSP = next; call`, and the `IntSub` above already took
            // the push into `rsp_delta`. The callee's `ret` pops that word
            // before control reaches the next instruction, so the stack
            // pointer the code after the call reads is the one from before
            // the call. The pushed word is read off the p-code itself: a
            // call that stores no return address (a link-register ISA)
            // leaves the stack pointer alone, and the callee's own
            // prototype (`cspec_extrapop`) says what *this* function's
            // `ret` pops, not what the callee's does. Without this every
            // later site of the block resolved a step below the slot the
            // instruction names.
            let probe_size = (options.calling_convention == CallingConvention::X86_32
                && matches!(op.opcode, PcodeOpcode::Call)
                && probe_calls.contains(&op.address))
            .then(|| {
                let eax = Varnode {
                    space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                    offset: 0,
                    size: 4,
                    is_constant: false,
                    constant_val: 0,
                };
                known_consts.get(&VarnodeKey::from(&eax)).copied()
            });
            match probe_size {
                // `__alloca_probe` also moves the stack pointer itself (the
                // `ESP + 4 - EAX` of its callfixup), and that net effect
                // already includes the popped return address.
                Some(Some(probe_size)) => rsp_delta += pointer_size - probe_size,
                // A probe whose size is unknown: the stack pointer is lost
                // either way, so leave it as it was.
                Some(None) => {}
                None => rsp_delta += pushed_size,
            }
        }

        if matches!(op.opcode, PcodeOpcode::Copy)
            && let (Some(output), Some(input)) = (op.output.as_ref(), op.inputs.first())
            && is_register_varnode(output)
        {
            if is_full_width_frame_pointer(output) {
                if is_register_varnode(input) {
                    if is_full_width_stack_pointer(input) {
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
            if is_full_width_stack_pointer(reg_input)
                && let Some(k) = signed_const_displacement(const_input)
            {
                pending_rsp_add = Some((VarnodeKey::from(output), k));
            }
        }
    }
    let (frame_size, prologue_frame_pointer) = scan_prologue_from_pcode(&entry.ops, register_namer);
    // The scan follows every form that moves the stack pointer (`stp ...,
    // [sp, #-16]!`, `addiu`, `stwu`); the walk above follows x86's. Where
    // only the scan saw the frame pointer set, its place is the one there
    // is, measured the way the walk measures it: from entry SP, plus the
    // word `push ebp; mov ebp, esp` puts the bias at 0 for.
    if !frame_pointer_established && let Some(address) = prologue_frame_pointer {
        frame_pointer_established = true;
        frame_pointer_bias = address + pointer_size;
    }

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
    // other block, from entry-rsp ([`infer_block_stack_pointer_table`]
    // starts the rest where this block ends), except in a function where a
    // call whose pop is not proven reaches a stack-pointer read: there it
    // keeps the old reading, as every other block does.
    if stack_pointer_walk_gated {
        return (
            frame_size,
            frame_pointer_established,
            frame_pointer_bias,
            unwalked_deltas,
        );
    }
    let mut rsp_prologue_delta_table = HashMap::default();
    if let Some(walker) = BlockStackWalker::new(
        pcode,
        options,
        register_namer,
        type_context,
        &probe_calls,
        frame_size,
        frame_pointer_established.then_some(frame_pointer_bias),
    ) {
        for (op_idx, coordinate) in walker.walk(entry, frame_size).at_op.into_iter().enumerate() {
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
/// other rule in this file. Gated to the i386 convention, matching that
/// this callfixup exists solely in `x86win.cspec`, not `x86-64-win.cspec`
/// nor any other processor's cspec.
fn alloca_probe_call_addresses(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> HashSet<u64> {
    if options.calling_convention != CallingConvention::X86_32 {
        return HashSet::default();
    }
    alloca_probe_fixup_call_addresses(pcode, options, type_context)
}

/// The calls to a target the cspec's `<callfixup name="alloca_probe">`
/// names, at either width: `x86win.cspec`'s moving probes, and
/// `x86-64-win.cspec`'s `__chkstk` and `___chkstk_ms`, which only take their
/// return address back (`RSP = RSP + 8`). The fixup's body is the call's
/// whole effect, and no body writes a register other than the stack
/// pointer: the size in `eax` survives the call, for the `sub rsp, rax`
/// after it.
fn alloca_probe_fixup_call_addresses(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
) -> HashSet<u64> {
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
    // It names x86 Windows routines, so it stands in for an x86 cspec only:
    // another processor's empty list means it has no probe.
    const FALLBACK_CHKSTK32_TARGETS: &[&str] = &[
        "chkstk",
        "alloca_probe",
        "alloca_probe_8",
        "alloca_probe_16",
    ];
    let chkstk32_targets: Vec<&str> = if options.cspec_alloca_probe_targets.is_empty() {
        if !options.calling_convention.is_x86() {
            return HashSet::default();
        }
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

/// The stack pointer, as the register namer knows it for this ABI.
fn is_stack_pointer(namer: &RegisterNamer, vn: &Varnode) -> bool {
    is_register_varnode(vn) && namer.is_stack_pointer_varnode(vn)
}

/// The frame pointer, as the register namer knows it for this ABI.
fn is_frame_pointer(namer: &RegisterNamer, vn: &Varnode) -> bool {
    is_register_varnode(vn) && namer.is_frame_pointer_varnode(vn)
}

/// Whether the register that can serve as a frame pointer serves as one:
/// some write copies the stack pointer into it, and every other write is a
/// reload of the saved value. A callee-saved register (PowerPC `r31`) holds
/// any value in a function that does not set it up this way.
///
/// The copy stands for the stack pointer only while the stack pointer stays.
/// `alloca` moves it down past the copy, the two then name different
/// addresses, and one frame cannot describe both.
///
/// The frame's slots become separate variables, so they must be what the
/// function reads and writes, when it reads and writes them: see
/// [`frame_accesses_overlap`] and [`branch_tests_a_rewritten_slot`].
fn frame_pointer_is_stack_pointer_copy(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    namer: &RegisterNamer,
) -> bool {
    let mut copies = Vec::new();
    for (block_idx, block) in pcode.blocks.iter().enumerate() {
        for (op_idx, op) in block.ops.iter().enumerate() {
            if !op
                .output
                .as_ref()
                .is_some_and(|out| is_frame_pointer(namer, out))
            {
                continue;
            }
            if op
                .identity_copy_input()
                .is_some_and(|input| is_stack_pointer(namer, &op.inputs[input]))
            {
                copies.push((block_idx, op_idx));
            } else if op.opcode != PcodeOpcode::Load {
                return false;
            }
        }
    }
    !copies.is_empty()
        && !copies
            .into_iter()
            .any(|copy| stack_grows_after(pcode, namer, copy))
        && !frame_accesses_overlap(pcode, namer)
        && !pcode
            .blocks
            .iter()
            .any(|block| branch_tests_a_rewritten_slot(block, options, namer))
}

/// Whether two accesses at constant offsets from the frame pointer share some
/// of their bytes and not all. `stw r9,32(r31); stw r10,36(r31);
/// ld r3,32(r31)` returns a structure of two words: with a variable for each
/// slot the load reads the first word alone, while loads and stores through
/// the pointer say what happens.
fn frame_accesses_overlap(pcode: &PcodeFunction, namer: &RegisterNamer) -> bool {
    let ranges: std::collections::BTreeSet<_> = pcode
        .blocks
        .iter()
        .flat_map(|block| (1..=block.ops.len()).map(|end| &block.ops[..end]))
        .filter_map(|ops| frame_access(ops, namer))
        .collect();
    let starts = ranges.iter().skip(1).map(|&(start, _)| start);
    let ends = ranges.iter().map(|&(_, end)| end);
    ends.zip(starts).any(|(end, next)| next < end)
}

/// Whether the branch of `block` tests what a frame slot held before the block
/// wrote the slot. `lwz r9,8(r31); addi r10,r9,-1; stw r10,8(r31); cmpwi r9,0`
/// is `while (n--)`: the condition is printed at the branch, after the store,
/// where the slot's variable already has its new value. A load through the
/// pointer keeps a statement of its own, ahead of the store.
fn branch_tests_a_rewritten_slot(
    block: &crate::pcode::PcodeBasicBlock,
    options: &MlilPreviewOptions,
    namer: &RegisterNamer,
) -> bool {
    let is_branch =
        |op: &PcodeOp| matches!(op.opcode, PcodeOpcode::CBranch | PcodeOpcode::BranchInd);
    let Some(branch) = block.ops.iter().rposition(is_branch) else {
        return false;
    };
    let tested = usize::from(block.ops[branch].opcode == PcodeOpcode::CBranch);
    let mut wanted: Vec<&Varnode> = block.ops[branch].inputs.get(tested).into_iter().collect();
    // The slots written between the operation the walk is at and the branch.
    let mut written: Vec<(i64, i64)> = Vec::new();
    for (at, op) in block.ops[..branch].iter().enumerate().rev() {
        let accessed = frame_access(&block.ops[..=at], namer);
        match op.opcode {
            PcodeOpcode::Store => written.extend(accessed),
            // It may write any slot whose address it can reach.
            PcodeOpcode::Call | PcodeOpcode::CallInd => {
                wanted.retain(|read| is_callee_saved_register(options, namer, read));
                written.push((i64::MIN, i64::MAX));
            }
            _ => {}
        }
        let Some(output) = op
            .output
            .as_ref()
            .filter(|output| wanted.iter().any(|read| shares_bytes(output, read)))
        else {
            continue;
        };
        if let Some((start, end)) = accessed
            && written.iter().any(|&(from, to)| from < end && start < to)
        {
            return true;
        }
        wanted.retain(|read| !shares_bytes(output, read) || read.size > output.size);
        wanted.extend(op.inputs.iter().filter(|input| !input.is_constant));
    }
    false
}

/// Whether two varnodes name some of the same bytes.
fn shares_bytes(a: &Varnode, b: &Varnode) -> bool {
    a.space_id == b.space_id
        && PreviewBuilder::varnode_ranges_overlap(a.offset, a.size, b.offset, b.size)
}

/// The bytes the last of `ops` loads or stores, as a range of offsets from the
/// frame pointer, when its address is a constant away from it.
fn frame_access(ops: &[PcodeOp], namer: &RegisterNamer) -> Option<(i64, i64)> {
    let op = ops.last()?;
    let accessed = match op.opcode {
        PcodeOpcode::Load => op.output.as_ref(),
        PcodeOpcode::Store => op.inputs.get(2),
        _ => None,
    }?;
    let start = frame_pointer_offset(ops, op.inputs.get(1)?, namer)?;
    Some((start, start.saturating_add(i64::from(accessed.size))))
}

/// The constant `pointer`, which the last of `ops` accesses, lies from the
/// frame pointer: it is that register, or the same instruction adds a
/// constant to it.
fn frame_pointer_offset(ops: &[PcodeOp], pointer: &Varnode, namer: &RegisterNamer) -> Option<i64> {
    if is_frame_pointer(namer, pointer) {
        return Some(0);
    }
    let (access, before) = ops.split_last()?;
    let sum = before
        .iter()
        .rev()
        .take_while(|op| op.address == access.address)
        .find(|op| {
            op.output
                .as_ref()
                .is_some_and(|output| VarnodeKey::from(output) == VarnodeKey::from(pointer))
        })?;
    match (sum.opcode, sum.inputs.as_slice()) {
        (PcodeOpcode::IntAdd, [base, offset] | [offset, base])
            if is_frame_pointer(namer, base) && offset.is_constant =>
        {
            signed_const_displacement(offset)
        }
        _ => None,
    }
}

/// Whether some path from the operation at `(block, op)` moves the stack
/// pointer down.
fn stack_grows_after(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
    (block_idx, op_idx): (usize, usize),
) -> bool {
    let grows_from = |block: &crate::pcode::PcodeBasicBlock, start: usize| {
        (start..block.ops.len()).any(|at| {
            block.ops[at]
                .output
                .as_ref()
                .is_some_and(|out| is_stack_pointer(namer, out))
                && may_grow_stack(&block.ops[..=at], namer)
        })
    };
    let start = &pcode.blocks[block_idx];
    if grows_from(start, op_idx + 1) {
        return true;
    }
    let mut seen = vec![false; pcode.blocks.len()];
    let mut work: Vec<usize> = start.successors.iter().map(|&next| next as usize).collect();
    while let Some(next) = work.pop() {
        let Some(block) = pcode.blocks.get(next) else {
            continue;
        };
        if std::mem::replace(&mut seen[next], true) {
            continue;
        }
        if grows_from(block, 0) {
            return true;
        }
        work.extend(block.successors.iter().map(|&next| next as usize));
    }
    false
}

/// Whether the last of `ops`, which writes the stack pointer, may move it
/// down. An epilogue does not: it adds a constant to the stack or frame
/// pointer, copies the frame pointer back or loads the caller's value. Any
/// other value counts as growth.
fn may_grow_stack(ops: &[PcodeOp], namer: &RegisterNamer) -> bool {
    let is_frame = |vn: &Varnode| is_stack_pointer(namer, vn) || is_frame_pointer(namer, vn);
    let mut end = ops.len();
    while let Some((op, before)) = ops[..end].split_last() {
        if op.opcode == PcodeOpcode::Load {
            return false;
        }
        if let (PcodeOpcode::IntAdd, [base, amount]) = (op.opcode, op.inputs.as_slice()) {
            let raises = signed_const_displacement(amount).is_some_and(|amount| amount >= 0);
            return !(is_frame(base) && raises);
        }
        let Some(source) = op.identity_copy_input().map(|input| &op.inputs[input]) else {
            return true;
        };
        if is_frame_pointer(namer, source) {
            return false;
        }
        let definition = before.iter().rposition(|earlier| {
            earlier
                .output
                .as_ref()
                .is_some_and(|output| VarnodeKey::from(output) == VarnodeKey::from(source))
        });
        let Some(definition) = definition else {
            return true;
        };
        end = definition + 1;
    }
    true
}

/// Whether the x86 frame pointer holds this function's frame wherever it is
/// read: every write to it sets it from the stack pointer (`mov ebp, esp`,
/// `lea ebp, [esp+k]`) or restores the saved one from the stack top (`pop
/// ebp`, `leave`). Any other write (`mov ebp, [esp+8]`, `mov ebp, esi`, `add
/// ebp, 4`) makes it an ordinary register, and `[ebp]` a load through
/// whatever pointer it holds, not a frame slot. A function that never writes
/// it keeps reading it as the frame (a split-off cold part reads its
/// parent's).
///
/// Judged per instruction over the def-use inside it, since a `pop` lowers
/// to a load into a temporary and a copy of that into the register. Only the
/// conventions whose call pushes a return address (x86) are judged: their
/// `pop` reads the bare stack top. Elsewhere the answer is `true`, the old
/// reading.
///
/// The fact is whole-function and blind to paths, by choice: one non-frame
/// write anywhere makes every `[ebp+k]` a load through `ebp`, even in a
/// frame-pointer function whose other reads see the frame. That output is
/// raw but never wrong; a slot name on a read that sees another value is.
/// The precise answer is per read (every write reaching it is a frame
/// write) and is not attempted here. `enter n, k` with a nesting level `k`
/// of 2 or more steps `ebp` down past the copied frame pointers before it
/// sets it, and so reads as a non-frame write; compilers do not emit it.
#[cfg(test)]
pub(super) fn frame_pointer_holds_frame(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
) -> bool {
    let namer = RegisterNamer::from_options(options);
    frame_pointer_holds_frame_with_namer(pcode, options, &namer)
}

/// [`frame_pointer_holds_frame`] with the caller's namer.
pub(super) fn frame_pointer_holds_frame_with_namer(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    namer: &RegisterNamer,
) -> bool {
    if matches!(
        options.calling_convention,
        CallingConvention::PowerPc32 | CallingConvention::PowerPc64
    ) {
        return frame_pointer_is_stack_pointer_copy(pcode, options, namer);
    }
    let loongarch = matches!(
        options.calling_convention,
        CallingConvention::LoongArch32 | CallingConvention::LoongArch64
    );
    if !options.calling_convention.call_pushes_return_address() && !loongarch {
        return true;
    }
    let is_frame_pointer = |vn: &Varnode| is_frame_pointer(namer, vn);
    let is_bare_stack_pointer = |vn: &Varnode| is_stack_pointer(namer, vn);
    // A value the stack pointer gives the frame pointer: the pointer itself,
    // the pointer moved by a constant, or the word a `pop` takes off the
    // stack top. A load from the stack top that leaves the stack pointer
    // where it was (`mov ebp, [esp]`) reads a word the function may have
    // put there itself, and is a write like any other.
    let from_stack_pointer = |block: &crate::pcode::PcodeBasicBlock, op_idx: usize| {
        let op = &block.ops[op_idx];
        match op.opcode {
            PcodeOpcode::Copy => op.inputs.first().is_some_and(is_bare_stack_pointer),
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub => {
                op.inputs.first().is_some_and(is_bare_stack_pointer)
                    && op.inputs.get(1).is_some_and(|amount| amount.is_constant)
            }
            PcodeOpcode::Load => {
                let stack_derived_pointer = |ptr: &Varnode| {
                    if is_bare_stack_pointer(ptr) {
                        return loongarch;
                    }
                    if is_register_varnode(ptr) {
                        return false;
                    }
                    (0..op_idx)
                        .rev()
                        .take_while(|&earlier| block.ops[earlier].address == op.address)
                        .find(|&earlier| {
                            block.ops[earlier].output.as_ref().is_some_and(|output| {
                                output.space_id == ptr.space_id
                                    && output.offset == ptr.offset
                                    && output.size == ptr.size
                            })
                        })
                        .is_some_and(|definition| {
                            let def = &block.ops[definition];
                            matches!(
                                def.opcode,
                                PcodeOpcode::IntAdd
                                    | PcodeOpcode::IntSub
                                    | PcodeOpcode::PtrAdd
                                    | PcodeOpcode::PtrSub
                            ) && def.inputs.first().is_some_and(is_bare_stack_pointer)
                                && def.inputs.get(1).is_some_and(|amount| amount.is_constant)
                        })
                };
                let pointer = op.inputs.get(1);
                let loongarch_restore = loongarch && pointer.is_some_and(stack_derived_pointer);
                let x86_pop = pointer.is_some_and(is_bare_stack_pointer)
                    && block.ops.iter().any(|other| {
                        other.address == op.address
                            && other.opcode == PcodeOpcode::IntAdd
                            && other.output.as_ref().is_some_and(is_bare_stack_pointer)
                            && other.inputs.first().is_some_and(is_bare_stack_pointer)
                            && other
                                .inputs
                                .get(1)
                                .is_some_and(|amount| amount.is_constant && amount.constant_val > 0)
                    });
                loongarch_restore || x86_pop
            }
            _ => false,
        }
    };
    pcode.blocks.iter().all(|block| {
        block.ops.iter().enumerate().all(|(op_idx, op)| {
            if !op.output.as_ref().is_some_and(is_frame_pointer) {
                return true;
            }
            if from_stack_pointer(block, op_idx) {
                return true;
            }
            // `pop ebp`: the load lands in a temporary this instruction
            // computed just before, and a copy moves it into the register.
            let (PcodeOpcode::Copy, Some(source)) = (op.opcode, op.inputs.first()) else {
                return false;
            };
            (0..op_idx)
                .rev()
                .take_while(|&earlier| block.ops[earlier].address == op.address)
                .find(|&earlier| {
                    block.ops[earlier].output.as_ref().is_some_and(|output| {
                        output.space_id == source.space_id
                            && output.offset == source.offset
                            && output.size == source.size
                    })
                })
                .is_some_and(|definition| {
                    !is_register_varnode(source) && from_stack_pointer(block, definition)
                })
        })
    })
}

/// What one source instruction does to the stack pointer as a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallStackEffect {
    /// Nothing beyond the instruction's own ops: they already moved the
    /// stack pointer as far as it goes. A plain instruction, or `call next`
    /// (the get-pc idiom), whose pushed word nothing returns to pop.
    None,
    /// A call whose only stack write is its own return-address push, which
    /// the callee's return takes back. The callee may release additional
    /// argument bytes (`ret n`). None means that amount is unknown.
    ReturnAddress { released: Option<i64> },
}

/// Classify the stack effect encoded for one source CALL instruction, or
/// `None` when the p-code shows a stack-changing call whose effect is not
/// recognised here.
fn call_instruction_stack_effect(
    instruction_ops: &[PcodeOp],
    namer: &RegisterNamer,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    numbering: fission_pcode_ir::space::PcodeSpaceNumbering,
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
            op.output
                .as_ref()
                .is_some_and(|output| is_stack_pointer(namer, output))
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
                    output.size == options.pointer_size && is_stack_pointer(namer, output)
                })
                && op.inputs.first().is_some_and(|input| {
                    input.size == options.pointer_size && is_stack_pointer(namer, input)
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
                && is_stack_pointer(namer, pointer)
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

    // `call next` (the get-pc idiom) targets the very address it pushed, so
    // nothing `ret`s to pop that word: it stays on the stack.
    let pushed_return_address = instruction_ops
        .iter()
        .find(|op| {
            op.opcode == PcodeOpcode::Store && op.inputs.last().is_some_and(|v| v.is_constant)
        })
        .and_then(|op| op.inputs.last().map(const_address));
    let call_target = instruction_ops
        .iter()
        .find(|op| matches!(op.opcode, PcodeOpcode::Call))
        .and_then(|op| op.inputs.first())
        .map(const_address);
    if pushed_return_address.is_some() && pushed_return_address == call_target {
        return Some(CallStackEffect::None);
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
    let released = if caller_clean {
        Some(0)
    } else {
        // The body-proven return delta includes the return address.
        instruction_ops
            .iter()
            .find(|op| matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd))
            .and_then(|call| callee_return_stack_delta(type_context, call, numbering))
            .and_then(|delta| delta.checked_sub(i64::from(options.pointer_size)))
            .filter(|&bytes| bytes >= 0)
    };
    Some(CallStackEffect::ReturnAddress { released })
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
/// declining dynamic allocations and conflicting stack depths. A proven
/// call effect keeps the transient return-address push visible to its
/// store. On return only the argument bytes the callee released advance
/// the caller's pre-call stack pointer.
#[cfg(test)]
pub(super) fn infer_frame_relative_rsp_offsets(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    successors: &[Vec<usize>],
    stack_frame_size: i64,
    frame_pointer_established: bool,
    frame_pointer_bias: i64,
) -> Option<HashMap<LoweringSite, i64>> {
    let namer = RegisterNamer::from_options(options);
    infer_frame_relative_rsp_offsets_with_namer(
        pcode,
        options,
        &namer,
        None,
        successors,
        stack_frame_size,
        frame_pointer_established.then_some(frame_pointer_bias),
    )
}

/// [`infer_frame_relative_rsp_offsets`] with the caller's namer.
pub(super) fn infer_frame_relative_rsp_offsets_with_namer(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    namer: &RegisterNamer,
    type_context: Option<&PreviewTypeContext>,
    successors: &[Vec<usize>],
    stack_frame_size: i64,
    frame_pointer_bias: Option<i64>,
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

    fn transfer_stack_pointer(
        op: &PcodeOp,
        current: i64,
        namer: &RegisterNamer,
        frame_pointer_coordinate: Option<i64>,
    ) -> Option<i64> {
        let output = op.output.as_ref()?;
        if !is_stack_pointer(namer, output) {
            return Some(current);
        }
        if output.size != namer.pointer_size {
            return None;
        }

        match op.opcode {
            PcodeOpcode::Copy => {
                let input = op.inputs.first()?;
                if input.size != output.size {
                    return None;
                }
                if is_stack_pointer(namer, input) {
                    Some(current)
                } else if is_frame_pointer(namer, input) {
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
                    is_stack_pointer(namer, &op.inputs[index])
                        && op.inputs[index].size == output.size
                })?;
                let mut delta = if op.opcode == PcodeOpcode::PtrAdd && op.inputs.len() >= 3 {
                    signed_const_displacement(op.inputs.get(1)?)?
                        .checked_mul(const_offset(op.inputs.get(2)?)?)?
                } else {
                    let offset_index = (0..op.inputs.len()).find(|&index| index != base_index)?;
                    signed_const_displacement(op.inputs.get(offset_index)?)?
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

    if pcode.blocks.is_empty()
        || successors.len() != pcode.blocks.len()
        || stack_frame_size <= 0
        || options.pointer_size == 0
    {
        return None;
    }

    let numbering = fission_pcode_ir::space::PcodeSpaceNumbering::detect(pcode);
    let effect_at = |ops: &[PcodeOp]| {
        call_instruction_stack_effect(ops, namer, options, type_context, numbering)
    };
    // Moving stack probes also allocate a run-time amount. A return
    // delta by itself cannot establish their post-call coordinate.
    if !alloca_probe_call_addresses(pcode, options, type_context).is_empty() {
        return None;
    }
    let frame_pointer_coordinate = frame_pointer_bias.and_then(|bias| {
        stack_frame_size
            .checked_add(bias)?
            .checked_sub(i64::from(options.pointer_size))
    });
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
                    && is_stack_pointer(namer, output)
                {
                    state = transfer_stack_pointer(
                        &block.ops[op_index],
                        offset,
                        namer,
                        frame_pointer_coordinate,
                    )
                    .map_or(OffsetState::Unknown, OffsetState::Known);
                }
                op_index += 1;
            }

            let instruction_ops = &block.ops[instruction_start..op_index];
            if let CallStackEffect::ReturnAddress { released } = effect_at(instruction_ops)? {
                let released = released?;
                if let OffsetState::Known(entry) = instruction_entry_state {
                    state = OffsetState::Known(entry.checked_add(released)?);
                }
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
            let effect = effect_at(instruction_ops)?;
            for site_op_index in instruction_start..instruction_end {
                let op = &block.ops[site_op_index];
                // The return-address Store executes with the transient pushed
                // RSP, but the CALL's operands belong to the caller's frame
                // coordinate. Keep the push visible only for its p-code Store.
                let site_offset = if matches!(effect, CallStackEffect::ReturnAddress { .. })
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
                    && is_stack_pointer(namer, output)
                {
                    offset = transfer_stack_pointer(op, offset, namer, frame_pointer_coordinate)?;
                }
            }
            op_index = instruction_end;

            if let CallStackEffect::ReturnAddress { released } = effect {
                offset = instruction_entry_offset.checked_add(released?)?;
            }
        }
    }
    Some(offsets)
}

/// [`infer_block_stack_pointer_table`]'s coordinates alone.
#[cfg(test)]
pub(super) fn infer_block_stack_pointer_deltas(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    successors: &[Vec<usize>],
    stack_frame_size: i64,
    frame_pointer_bias: Option<i64>,
) -> HashMap<LoweringSite, i64> {
    infer_block_stack_pointer_table(
        pcode,
        options,
        type_context,
        successors,
        stack_frame_size,
        frame_pointer_bias,
        unproven_call_pop_reaches_stack_pointer(pcode, options, type_context, successors),
    )
    .deltas
}

/// The block stack-pointer walk's result: the coordinates, and the blocks
/// that have no one coordinate because two of their predecessors disagree.
#[derive(Default)]
pub(super) struct BlockStackPointerTable {
    /// See [`infer_block_stack_pointer_table`]: every coordinate the walk
    /// proves past the entry block (the prologue table holds the entry
    /// block's).
    pub(super) deltas: HashMap<LoweringSite, i64>,
    /// Blocks two predecessors reach with the stack pointer proven at
    /// different depths, and every block one of those reaches before the
    /// stack pointer is known again: a site there has no one coordinate,
    /// and the block's start is not one of them. A block unproven for
    /// another reason (an `esp` write the walk does not read) is not here.
    pub(super) join_conflicts: HashSet<usize>,
    /// Whether the walk lost the stack pointer at an op it does not read
    /// (`sub esp, edx`, `mov esp, [ebp-k]`) in any block, the entry block
    /// included, and an op after it reads the stack pointer. The table is then empty, and the
    /// function keeps the old reading everywhere, as a gated one does.
    pub(super) lost_before_a_read: bool,
}

/// Whether a call whose pop is not proven reaches a read of the stack
/// pointer: some op past the call reads it, in the call's block or in a
/// block the call's block reaches. A function where one does keeps the old
/// reading of the stack pointer everywhere
/// ([`infer_block_stack_pointer_table`]).
///
/// A call's pop -- the bytes its callee releases beyond the return address
/// -- is proven only by the callee's own analysed body
/// (`callee_return_stack_delta`), or by a convention whose callee releases
/// nothing (x86-64). An import, an indirect target or a body not decoded
/// pops what the cspec's default prototype says only by default: under
/// `x86gcc.cspec` the return address alone, yet an i386 SysV callee
/// returning an aggregate in memory pops its hidden pointer too (`div`
/// through the PLT ends in `ret 4`). Nothing in the caller's own code proves
/// it either way: a release after the call can be the arguments', a pad's,
/// or a later call's, and GCC keeps the stack pointer where the callee left
/// it across a branch. Read wrong, every slot past the call moves, and the
/// walk names a slot written before the call and read after it two ways.
/// So past such a call the walk stops, and a site after it would take the
/// old reading while one before it took the walk's: the same slot two names.
/// The whole function keeps the old reading instead. A call whose effect on
/// the stack pointer is not recognised at all counts the same; an alloca
/// probe moves it by the cspec's own call fixup and does not count.
#[cfg(test)]
pub(super) fn unproven_call_pop_reaches_stack_pointer(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    successors: &[Vec<usize>],
) -> bool {
    let namer = RegisterNamer::from_options(options);
    unproven_call_pop_reaches_stack_pointer_with_namer(
        pcode,
        options,
        &namer,
        type_context,
        successors,
    )
}

/// [`unproven_call_pop_reaches_stack_pointer`] with the caller's namer.
pub(super) fn unproven_call_pop_reaches_stack_pointer_with_namer(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    namer: &RegisterNamer,
    type_context: Option<&PreviewTypeContext>,
    successors: &[Vec<usize>],
) -> bool {
    if !options.calling_convention.call_pushes_return_address()
        || successors.len() != pcode.blocks.len()
    {
        return false;
    }
    let probe_calls = alloca_probe_call_addresses(pcode, options, type_context);
    let Some(walker) =
        BlockStackWalker::new(pcode, options, namer, type_context, &probe_calls, 0, None)
    else {
        return false;
    };
    // The blocks from which a read of the stack pointer is reachable,
    // themselves included.
    let mut reaches_read: Vec<bool> = pcode
        .blocks
        .iter()
        .map(|block| block.ops.iter().any(|op| walker.reads_stack_pointer(op)))
        .collect();
    let mut changed = true;
    while changed {
        changed = false;
        for block_idx in 0..pcode.blocks.len() {
            if !reaches_read[block_idx]
                && successors[block_idx]
                    .iter()
                    .any(|&successor| reaches_read.get(successor).copied().unwrap_or(false))
            {
                reaches_read[block_idx] = true;
                changed = true;
            }
        }
    }
    pcode.blocks.iter().enumerate().any(|(block_idx, block)| {
        let mut first = 0;
        while first < block.ops.len() {
            let address = block.ops[first].address;
            let end = first
                + block.ops[first..]
                    .iter()
                    .take_while(|op| op.address == address)
                    .count();
            let instruction = &block.ops[first..end];
            first = end;
            if !instruction
                .iter()
                .any(|op| matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd))
                || probe_calls.contains(&address)
            {
                continue;
            }
            let proven = matches!(
                walker.call_effect(instruction),
                Some(CallStackEffect::None | CallStackEffect::ReturnAddress { released: Some(_) })
            );
            if proven {
                continue;
            }
            if block.ops[end..]
                .iter()
                .any(|op| walker.reads_stack_pointer(op))
                || successors[block_idx]
                    .iter()
                    .any(|&successor| reaches_read.get(successor).copied().unwrap_or(false))
            {
                return true;
            }
        }
        false
    })
}

/// The stack pointer's coordinate -- bytes above the post-prologue depth --
/// at each op of every block past the entry block where it is proven; the
/// coordinate an op reads, as for the prologue table.
///
/// Stack accesses past the entry block used to be named as if the stack
/// pointer stood at its post-prologue depth when the block began, and held
/// still inside it. Neither holds: a `push` moves it, so after one push
/// `[esp+8]` is the slot that was `[esp+4]` before it, and an optimizing
/// compiler lets arguments accumulate across a branch.
///
/// The block's starting coordinate is the one its predecessors hand on:
/// every block is walked ([`BlockStackWalker`]) from where the entry block
/// ends, over the CFG, and a block whose predecessors disagree or lose the
/// stack pointer starts unproven. A site missing from the table has an
/// unproven coordinate and keeps the old reading.
///
/// A call's return-address push comes back at the callee's return; what the
/// callee releases beyond it is read only where proven
/// ([`unproven_call_pop_reaches_stack_pointer`]). In a function where a call
/// whose pop is not proven reaches a stack-pointer read
/// (`stack_pointer_walk_gated`, computed once by the caller) the table is
/// empty, and every site keeps the old reading; so it is where the walk loses
/// the stack pointer before a read in any block
/// ([`BlockStackPointerTable::lost_before_a_read`]).
///
/// The joins whose predecessors disagree, and the blocks past them, are
/// returned beside the coordinates
/// ([`BlockStackPointerTable::join_conflicts`]).
#[cfg(test)]
pub(super) fn infer_block_stack_pointer_table(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&PreviewTypeContext>,
    successors: &[Vec<usize>],
    stack_frame_size: i64,
    frame_pointer_bias: Option<i64>,
    stack_pointer_walk_gated: bool,
) -> BlockStackPointerTable {
    let namer = RegisterNamer::from_options(options);
    infer_block_stack_pointer_table_with_namer(
        pcode,
        options,
        &namer,
        type_context,
        successors,
        stack_frame_size,
        frame_pointer_bias,
        stack_pointer_walk_gated,
    )
}

/// [`infer_block_stack_pointer_table`] with the caller's namer.
#[allow(clippy::too_many_arguments)]
pub(super) fn infer_block_stack_pointer_table_with_namer(
    pcode: &PcodeFunction,
    options: &MlilPreviewOptions,
    namer: &RegisterNamer,
    type_context: Option<&PreviewTypeContext>,
    successors: &[Vec<usize>],
    stack_frame_size: i64,
    frame_pointer_bias: Option<i64>,
    stack_pointer_walk_gated: bool,
) -> BlockStackPointerTable {
    let mut table = BlockStackPointerTable::default();
    // The walk models the x86 call (a return-address push the callee's
    // `ret` takes back) and the x86 entry table beside it. Where that table
    // is not built the entry block keeps the old reading, and a table for
    // the blocks after it would name one slot two ways: measured on an
    // AArch64 binary, where the same `[sp+0x48]` was `local_48` in the entry
    // block and `local_18` after it.
    //
    // A function of one block is walked too: the table past the entry is
    // empty, but the entry block can lose the stack pointer before a read
    // (`lost_before_a_read`).
    if !options.calling_convention.call_pushes_return_address()
        || pcode.blocks.is_empty()
        || successors.len() != pcode.blocks.len()
        || stack_pointer_walk_gated
    {
        return table;
    }
    let probe_calls = alloca_probe_call_addresses(pcode, options, type_context);
    let Some(walker) = BlockStackWalker::new(
        pcode,
        options,
        namer,
        type_context,
        &probe_calls,
        stack_frame_size,
        frame_pointer_bias,
    ) else {
        return table;
    };
    // Each block's start only moves up this order, so the walk ends:
    // unreached, at one coordinate, unproven, and in conflict.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Start {
        Unreached,
        At(i64),
        Unproven,
        Conflict,
    }
    let mut start = vec![Start::Unreached; pcode.blocks.len()];
    start[0] = Start::At(stack_frame_size);
    let mut worklist = VecDeque::from([0usize]);
    while let Some(block_idx) = worklist.pop_front() {
        let Some(block) = pcode.blocks.get(block_idx) else {
            continue;
        };
        // What the block hands on: a block in conflict hands on the
        // conflict, so its pushes past the join do not take one guessed
        // coordinate either, unless the block sets the stack pointer again
        // whatever it began at (`mov esp, ebp`).
        let exit = match start[block_idx] {
            Start::At(at) => walker
                .walk(block, at)
                .exit
                .map_or(Start::Unproven, Start::At),
            Start::Conflict => walker
                .walk_from_anywhere(block)
                .exit
                .map_or(Start::Conflict, Start::At),
            _ => Start::Unproven,
        };
        for &successor in &successors[block_idx] {
            // The entry block begins at entry-rsp; an edge back to it does
            // not move that.
            let Some(slot) = start.get_mut(successor).filter(|_| successor != 0) else {
                continue;
            };
            let joined = match (*slot, exit) {
                (Start::Conflict, _) | (_, Start::Conflict) => Start::Conflict,
                (Start::Unreached, flow) => flow,
                (Start::At(seen), Start::At(at)) if seen == at => Start::At(seen),
                // Two proven depths: no one coordinate.
                (Start::At(_), Start::At(_)) => Start::Conflict,
                _ => Start::Unproven,
            };
            if joined != *slot {
                *slot = joined;
                worklist.push_back(successor);
            }
        }
    }
    // A site past a lost stack pointer has no walked coordinate, beside
    // walked sites before it: `push eax; mov [esp+8], ecx; ...; sub esp,
    // edx; ...; mov esp, [ebp-0x1c]; mov ecx, [esp+8]` wrote one slot by one
    // name and read it back by another. Past the entry block the read took
    // the block's start; in the entry block, whose walked table holds only
    // proven sites, it took no move at all. A function with such a read, the
    // entry block included, keeps the old reading everywhere, as one with an
    // unproven pop does. Filling only the lost sites from the old table
    // would not do: that table counts only moves down, so a site past a
    // `pop` or `add esp` would still name its slot apart from the walked
    // sites before it.
    let reads_without_coordinate = |block: &crate::pcode::PcodeBasicBlock,
                                    at_op: &[Option<i64>]| {
        block.ops.iter().enumerate().any(|(op_idx, op)| {
            at_op.get(op_idx).copied().flatten().is_none() && walker.reads_stack_pointer(op)
        })
    };
    let lost_before_a_read = pcode
        .blocks
        .iter()
        .enumerate()
        .any(|(block_idx, block)| match start[block_idx] {
            Start::At(at) => reads_without_coordinate(block, &walker.walk(block, at).at_op),
            Start::Unproven => reads_without_coordinate(block, &[]),
            Start::Unreached | Start::Conflict => false,
        });
    if lost_before_a_read {
        return BlockStackPointerTable {
            lost_before_a_read,
            ..BlockStackPointerTable::default()
        };
    }
    for (block_idx, block) in pcode.blocks.iter().enumerate().skip(1) {
        let walk = match start[block_idx] {
            Start::At(at) => walker.walk(block, at),
            Start::Conflict => {
                table.join_conflicts.insert(block_idx);
                walker.walk_from_anywhere(block)
            }
            _ => continue,
        };
        for (op_idx, coordinate) in walk.at_op.into_iter().enumerate() {
            if let Some(coordinate) = coordinate {
                table
                    .deltas
                    .insert(LoweringSite { block_idx, op_idx }, coordinate);
            }
        }
    }
    table
}

/// Walks one block's stack-pointer moves; see
/// [`infer_block_stack_pointer_table`].
struct BlockStackWalker<'a> {
    space_numbering: fission_pcode_ir::space::PcodeSpaceNumbering,
    namer: &'a RegisterNamer,
    options: &'a MlilPreviewOptions,
    type_context: Option<&'a PreviewTypeContext>,
    stack_pointer: u64,
    /// Calls to an alloca probe, which moves the stack pointer down by the
    /// size it is handed ([`alloca_probe_call_addresses`]).
    probe_calls: &'a HashSet<u64>,
    /// Calls to any stack probe the cspec names, which write no register
    /// but the stack pointer ([`alloca_probe_fixup_call_addresses`]).
    register_preserving_calls: HashSet<u64>,
    /// The frame pointer's coordinate, when the prologue established one and
    /// nothing past the prologue rewrites it, for `mov esp, ebp`.
    frame_pointer: Option<i64>,
}

struct BlockStackWalk {
    /// The coordinate each op reads, `None` once it is unproven.
    at_op: Vec<Option<i64>>,
    /// The coordinate the block ends with, the same way.
    exit: Option<i64>,
}

impl<'a> BlockStackWalker<'a> {
    fn new(
        pcode: &PcodeFunction,
        options: &'a MlilPreviewOptions,
        namer: &'a RegisterNamer,
        type_context: Option<&'a PreviewTypeContext>,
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
        if pointer_size <= 0 {
            return None;
        }
        // `mov esp, ebp` returns to where the prologue set `ebp` only while
        // `ebp` still holds it: the same fact that makes `[ebp+k]` a frame
        // slot ([`frame_pointer_holds_frame`]). Inside one block, a restore
        // (`pop ebp`, `leave`) ends it for the rest of the block
        // ([`Self::walk`]).
        let frame_pointer_rewritten = !frame_pointer_holds_frame_with_namer(pcode, options, namer);
        Some(Self {
            space_numbering: fission_pcode_ir::space::PcodeSpaceNumbering::detect(pcode),
            namer,
            options,
            type_context,
            stack_pointer,
            probe_calls,
            register_preserving_calls: alloca_probe_fixup_call_addresses(
                pcode,
                options,
                type_context,
            ),
            frame_pointer: frame_pointer_bias
                .filter(|_| !frame_pointer_rewritten)
                .and_then(|bias| frame_size.checked_add(bias)?.checked_sub(pointer_size)),
        })
    }

    /// The coordinates of `block` that do not depend on where it begins:
    /// those past a move that sets the stack pointer from something the walk
    /// knows (`mov esp, ebp`), for a block whose start has no one
    /// coordinate. Read as the ones two walks from different starts agree on.
    fn walk_from_anywhere(&self, block: &crate::pcode::PcodeBasicBlock) -> BlockStackWalk {
        // Starts far below any frame, and apart.
        let low = self.walk(block, -(1 << 40));
        let high = self.walk(block, -(1 << 41));
        let agree = |a: Option<i64>, b: Option<i64>| a.filter(|&a| Some(a) == b);
        BlockStackWalk {
            at_op: low
                .at_op
                .iter()
                .zip(&high.at_op)
                .map(|(&a, &b)| agree(a, b))
                .collect(),
            exit: agree(low.exit, high.exit),
        }
    }

    /// Whether `vn` is any byte of the stack pointer register.
    fn overlaps_stack_pointer(&self, vn: &Varnode) -> bool {
        let pointer_size = u64::from(self.options.pointer_size);
        is_register_varnode(vn)
            && vn.offset < self.stack_pointer + pointer_size
            && self.stack_pointer < vn.offset + u64::from(vn.size)
    }

    /// Whether `op` reads any byte of the stack pointer register.
    fn reads_stack_pointer(&self, op: &PcodeOp) -> bool {
        op.inputs
            .iter()
            .any(|input| self.overlaps_stack_pointer(input))
    }

    fn call_effect(&self, instruction: &[PcodeOp]) -> Option<CallStackEffect> {
        call_instruction_stack_effect(
            instruction,
            self.namer,
            self.options,
            self.type_context,
            self.space_numbering,
        )
    }

    /// Walk `block` from coordinate `start`. Past a call whose pop is not
    /// proven the coordinate is lost ([`unproven_call_pop_reaches_stack_pointer`]).
    fn walk(&self, block: &crate::pcode::PcodeBasicBlock, start: i64) -> BlockStackWalk {
        let mut at_op = Vec::with_capacity(block.ops.len());
        // Registers holding a constant (`mov eax, 0x2000`), for a `sub esp,
        // eax` or an alloca probe's size.
        let mut known_consts: HashMap<VarnodeKey, i64> = HashMap::default();
        let mut state = Some(start);
        // Where `ebp` stands: the function-wide reading at the block's start,
        // then whatever this block sets it to.
        let mut frame_pointer = self.frame_pointer;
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
            let effect = self.call_effect(instruction);
            let probe_size = self
                .probe_calls
                .contains(&address)
                .then(|| {
                    known_consts
                        .get(&VarnodeKey::from(&alloca_probe_size_register()))
                        .copied()
                })
                .flatten();
            // Temporaries this instruction computed from the stack pointer
            // (`lea ebp, [esp+8]` adds into one, then copies it).
            let mut stack_addresses: HashMap<VarnodeKey, i64> = HashMap::default();
            for op in instruction {
                // The call op itself reads the stack pointer the callee is
                // entered with: its return address already pushed.
                at_op.push(state);
                let before = state;
                state = state.and_then(|delta| {
                    self.transfer(op, delta, frame_pointer, &known_consts, &stack_addresses)
                });
                if let Some(output) = op.output.as_ref() {
                    let set_to = before
                        .and_then(|delta| self.stack_address_set_by(op, delta, &stack_addresses));
                    if self.overlaps_frame_pointer(output) {
                        frame_pointer = set_to.filter(|_| output.size == self.options.pointer_size);
                    } else if !is_register_varnode(output) {
                        match set_to {
                            Some(at) => {
                                stack_addresses.insert(VarnodeKey::from(output), at);
                            }
                            None => {
                                stack_addresses.remove(&VarnodeKey::from(output));
                            }
                        }
                    }
                }
                if let Some(output) = op.output.as_ref() {
                    let key = VarnodeKey::from(output);
                    match (
                        op.opcode,
                        op.inputs.first().and_then(signed_const_displacement),
                    ) {
                        (PcodeOpcode::Copy, Some(value)) => {
                            known_consts.insert(key, value);
                        }
                        _ => {
                            known_consts.remove(&key);
                        }
                    }
                }
            }
            // A call writes the registers it clobbers without saying so in
            // p-code: its op has no output. `mov eax, 0x10; call f; sub esp,
            // eax` subtracts what `f` returned, not 0x10. Only the registers
            // the convention leaves unaffected keep their constant. A stack
            // probe the cspec names writes none: the size it is handed stays
            // in `eax` for the `sub rsp, rax` after `__chkstk`.
            if !self.register_preserving_calls.contains(&address)
                && instruction
                    .iter()
                    .any(|op| matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd))
            {
                known_consts.retain(|key, _| {
                    let register = Varnode {
                        space_id: key.space_id,
                        offset: key.offset,
                        size: key.size,
                        is_constant: key.is_constant,
                        constant_val: key.constant_val,
                    };
                    is_callee_saved_register(self.options, &self.namer, &register)
                });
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
                // The callee's `ret` takes back the return address, and
                // releases what its pop proves beyond it.
                Some(CallStackEffect::ReturnAddress { released }) => entry
                    .zip(released)
                    .and_then(|(coordinate, released)| coordinate.checked_add(released)),
                None => None,
            };
            first = end;
        }
        BlockStackWalk { at_op, exit: state }
    }

    /// Whether `vn` is any part of the frame pointer register.
    fn overlaps_frame_pointer(&self, vn: &Varnode) -> bool {
        is_frame_pointer(self.namer, vn)
    }

    /// The stack address `op` computes, given the stack pointer's coordinate
    /// `delta` before it: the stack pointer itself, or it moved by a
    /// constant, directly or through a temporary `stack_addresses` holds.
    /// `None` for anything else (`pop ebp`, `leave`'s reload, `mov ebp,
    /// eax`).
    ///
    /// A constant is read at its own width: the lifter stores `lea esp,
    /// [esp-0x42c]`'s displacement as the four-byte `0xfffffbd4`, and read as
    /// unsigned it put the stack pointer four gigabytes above the entry.
    fn stack_address_set_by(
        &self,
        op: &PcodeOp,
        delta: i64,
        stack_addresses: &HashMap<VarnodeKey, i64>,
    ) -> Option<i64> {
        let pointer_size = self.options.pointer_size;
        let address_of = |vn: &Varnode| {
            if is_register_varnode(vn) {
                (vn.offset == self.stack_pointer && vn.size == pointer_size).then_some(delta)
            } else {
                stack_addresses.get(&VarnodeKey::from(vn)).copied()
            }
        };
        match (op.opcode, op.inputs.as_slice()) {
            (PcodeOpcode::Copy, [input]) => address_of(input),
            (PcodeOpcode::PtrAdd, [base, amount]) => {
                address_of(base)?.checked_add(signed_const_displacement(amount)?)
            }
            // SLEIGH's x86 effective address puts the displacement first:
            // `lea esp, [esp-0x5c]` and `[esp+0x4c]` lift as `tmp = 0x..a4 +
            // ESP`. Addition commutes; `PtrAdd`'s operands do not.
            (PcodeOpcode::IntAdd, [left, right]) => address_of(left)
                .zip(signed_const_displacement(right))
                .or_else(|| address_of(right).zip(signed_const_displacement(left)))
                .and_then(|(address, amount)| address.checked_add(amount)),
            (PcodeOpcode::IntSub | PcodeOpcode::PtrSub, [base, amount]) => {
                address_of(base)?.checked_sub(signed_const_displacement(amount)?)
            }
            _ => None,
        }
    }

    /// The displacement after `op`, given the one before it and where the
    /// frame pointer stands.
    fn transfer(
        &self,
        op: &PcodeOp,
        delta: i64,
        frame_pointer: Option<i64>,
        known_consts: &HashMap<VarnodeKey, i64>,
        stack_addresses: &HashMap<VarnodeKey, i64>,
    ) -> Option<i64> {
        let pointer_size = self.options.pointer_size;
        let is_stack_pointer = |vn: &Varnode| {
            is_register_varnode(vn) && vn.offset == self.stack_pointer && vn.size == pointer_size
        };
        let constant = |vn: &Varnode| {
            signed_const_displacement(vn)
                .or_else(|| known_consts.get(&VarnodeKey::from(vn)).copied())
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
        let is_frame_pointer =
            |vn: &Varnode| vn.size == pointer_size && is_frame_pointer(self.namer, vn);
        match (op.opcode, op.inputs.as_slice()) {
            (PcodeOpcode::Copy, [input]) if is_stack_pointer(input) => Some(delta),
            // `mov esp, ebp` (`leave`): back to where the prologue set the
            // frame pointer.
            (PcodeOpcode::Copy, [input]) if is_frame_pointer(input) => frame_pointer,
            // `lea esp, [esp-0x5c]`: the stack pointer set from a temporary
            // this instruction computed from it (GCC's frame allocation at
            // `-O1` and up). Unread, every later site of the function was
            // unproven.
            (PcodeOpcode::Copy, [input]) if !is_register_varnode(input) => {
                stack_addresses.get(&VarnodeKey::from(input)).copied()
            }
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
fn scan_prologue_from_pcode(ops: &[PcodeOp], register_namer: &RegisterNamer) -> (i64, Option<i64>) {
    let mut frame_size = 0_i64;
    let mut frame_pointer = false;
    // Where the prologue set the frame pointer, from entry SP.
    let mut frame_pointer_address: Option<i64> = None;
    let mut started = false;
    let mut current: Option<u64> = None;
    let mut instruction_sets_up = false;

    // Absolute offsets (relative to entry SP) carried by stack-pointer-derived
    // temporaries within the current instruction, and constants materialized
    // through Copy/Cast/extension ops (e.g. Hexagon allocframe's `zext(8)`).
    let mut stack_addresses: HashMap<VarnodeKey, i64> = HashMap::default();
    let mut known_consts: HashMap<VarnodeKey, i64> = HashMap::default();
    let mut sp_offset: i64 = 0;

    let const_value = |vn: &Varnode, known: &HashMap<VarnodeKey, i64>| -> Option<i64> {
        signed_const_displacement(vn).or_else(|| known.get(&VarnodeKey::from(vn)).copied())
    };
    let stack_address_of =
        |vn: &Varnode, sp: i64, addresses: &HashMap<VarnodeKey, i64>| -> Option<i64> {
            if is_stack_pointer(register_namer, vn) {
                Some(sp)
            } else if !is_register_varnode(vn) {
                addresses.get(&VarnodeKey::from(vn)).copied()
            } else {
                None
            }
        };

    let flush_instruction = |started: &mut bool,
                             sets_up: bool,
                             frame_size: &mut i64,
                             frame_pointer: &mut bool,
                             sp_offset: i64,
                             frame_pointer_set: bool|
     -> bool {
        if frame_pointer_set {
            *frame_pointer = true;
        }
        if sets_up {
            *started = true;
            *frame_size = sp_offset.checked_neg().unwrap_or(*frame_size);
            false
        } else {
            *started
        }
    };

    for op in ops {
        if current != Some(op.address) {
            if current.is_some()
                && flush_instruction(
                    &mut started,
                    instruction_sets_up,
                    &mut frame_size,
                    &mut frame_pointer,
                    sp_offset,
                    false,
                )
            {
                return (
                    frame_size,
                    frame_pointer.then_some(frame_pointer_address).flatten(),
                );
            }
            current = Some(op.address);
            instruction_sets_up = false;
            stack_addresses.clear();
            known_consts.clear();
        }

        let mut instruction_frame_pointer = false;
        if let Some(output) = op.output.as_ref() {
            // Constant materialization through projections of a constant.
            match (op.opcode, op.inputs.as_slice()) {
                (
                    PcodeOpcode::Copy
                    | PcodeOpcode::Cast
                    | PcodeOpcode::IntZExt
                    | PcodeOpcode::IntSExt,
                    [input],
                ) => {
                    let value = if op.opcode == PcodeOpcode::IntZExt {
                        input.is_constant.then(|| {
                            let bits = u32::from(input.size).saturating_mul(8);
                            let raw = input.constant_val as u64;
                            if bits > 0 && bits < 64 {
                                (raw & ((1u64 << bits) - 1)) as i64
                            } else {
                                raw as i64
                            }
                        })
                    } else {
                        const_value(input, &known_consts)
                    };
                    if let Some(value) = value {
                        known_consts.insert(VarnodeKey::from(output), value);
                    } else {
                        known_consts.remove(&VarnodeKey::from(output));
                    }
                }
                _ => {
                    known_consts.remove(&VarnodeKey::from(output));
                }
            }

            let computed_address = match (op.opcode, op.inputs.as_slice()) {
                // `mov`, and `move fp, sp` (`fp = sp | 0`) on MIPS.
                (PcodeOpcode::Copy | PcodeOpcode::IntOr, _) => {
                    op.identity_copy_input().and_then(|input| {
                        stack_address_of(&op.inputs[input], sp_offset, &stack_addresses)
                    })
                }
                (PcodeOpcode::PtrAdd, [base, amount]) => {
                    stack_address_of(base, sp_offset, &stack_addresses)
                        .zip(const_value(amount, &known_consts))
                        .and_then(|(address, amount)| address.checked_add(amount))
                }
                (PcodeOpcode::IntAdd, [left, right]) => {
                    stack_address_of(left, sp_offset, &stack_addresses)
                        .zip(const_value(right, &known_consts))
                        .or_else(|| {
                            stack_address_of(right, sp_offset, &stack_addresses)
                                .zip(const_value(left, &known_consts))
                        })
                        .and_then(|(address, amount)| address.checked_add(amount))
                }
                (PcodeOpcode::IntSub, [base, amount]) => {
                    stack_address_of(base, sp_offset, &stack_addresses)
                        .zip(const_value(amount, &known_consts))
                        .filter(|(_, amount)| *amount > 0)
                        .and_then(|(address, amount)| address.checked_sub(amount))
                }
                _ => None,
            };

            if is_stack_pointer(register_namer, output) {
                if let Some(address) = computed_address {
                    if address != sp_offset {
                        instruction_sets_up = true;
                    }
                    sp_offset = address;
                }
            } else if is_frame_pointer(register_namer, output) {
                if let Some(address) = computed_address {
                    instruction_frame_pointer = true;
                    instruction_sets_up = true;
                    frame_pointer_address.get_or_insert(address);
                }
            } else if !is_register_varnode(output)
                && let Some(address) = computed_address
            {
                stack_addresses.insert(VarnodeKey::from(output), address);
            }
        }
        if instruction_frame_pointer {
            frame_pointer = true;
        }
    }
    if current.is_some() {
        flush_instruction(
            &mut started,
            instruction_sets_up,
            &mut frame_size,
            &mut frame_pointer,
            sp_offset,
            false,
        );
    }
    (
        frame_size,
        frame_pointer.then_some(frame_pointer_address).flatten(),
    )
}

fn parse_signed_asm_immediate(text: &str) -> Option<i64> {
    let text = text.trim();
    if let Some(hex) = text.strip_prefix("0X") {
        i64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

/// `sp = sp ± c`: the signed change `op` makes to the stack pointer, if it
/// is one (`is_stack_pointer` names the register). SLEIGH's x86 effective
/// address puts the displacement first (`[esp+0x4c]` lifts as `tmp = 0x4c
/// + ESP`); addition commutes.
pub(super) fn stack_pointer_constant_adjustment(
    op: &PcodeOp,
    is_stack_pointer: impl Fn(&Varnode) -> bool,
) -> Option<i64> {
    if op.inputs.len() != 2 {
        return None;
    }
    let constant = if is_stack_pointer(&op.inputs[0]) {
        &op.inputs[1]
    } else if op.opcode == PcodeOpcode::IntAdd && is_stack_pointer(&op.inputs[1]) {
        &op.inputs[0]
    } else {
        return None;
    };
    if !constant.is_constant {
        return None;
    }
    let bits = u32::from(constant.size).saturating_mul(8);
    let raw = constant.constant_val;
    let value = if (1..64).contains(&bits) {
        let shift = 64 - bits;
        (raw << shift) >> shift
    } else {
        raw
    };
    match op.opcode {
        PcodeOpcode::IntAdd => Some(value),
        PcodeOpcode::IntSub => value.checked_neg(),
        _ => None,
    }
}

/// The bytes the caller releases for the call at `call_idx`, read off its
/// own code, and the op that releases them.
///
/// `k` when the first stack-pointer write past that call instruction,
/// before any call or other control flow, is `add esp, k` with `k > 0`, the
/// caller cleaning up the arguments it pushed. A `pop` also raises the stack
/// pointer, but it restores a register as often as it discards an argument,
/// so it is not counted; a push or `sub esp` is no release. A user-defined
/// op (`CallOther`) ends the scan: what it does to the stack is not known.
pub(super) fn x86_caller_cleanup_after(
    block: &crate::pcode::PcodeBasicBlock,
    call_idx: usize,
    is_stack_pointer: impl Fn(&Varnode) -> bool,
) -> Option<(i64, usize)> {
    let call = block.ops.get(call_idx)?;
    let mut first = call_idx + 1;
    while block
        .ops
        .get(first)
        .is_some_and(|op| op.address == call.address)
    {
        first += 1;
    }
    while first < block.ops.len() {
        let address = block.ops[first].address;
        let end = first
            + block.ops[first..]
                .iter()
                .take_while(|op| op.address == address)
                .count();
        let instruction = &block.ops[first..end];
        first = end;
        if instruction.iter().any(|op| {
            op.opcode == PcodeOpcode::CallOther
                || op.opcode.is_call()
                || op.opcode.is_control_flow()
        }) {
            return None;
        }
        let Some(write) = instruction
            .iter()
            .position(|op| op.output.as_ref().is_some_and(&is_stack_pointer))
        else {
            continue;
        };
        let index = end - instruction.len() + write;
        let adjustment = stack_pointer_constant_adjustment(&block.ops[index], &is_stack_pointer)?;
        let is_pop = instruction.iter().any(|op| op.opcode == PcodeOpcode::Load);
        if adjustment <= 0 || is_pop {
            return None;
        }
        return Some((adjustment, index));
    }
    None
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
            // call ___chkstk_ms: the instruction pushes its return address
            // (`IntSub rsp,rsp,8`; the callee's `ret` pops it again), and the
            // probe itself leaves rax and rsp alone.
            op(
                2,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), imm(8, 8)],
            ),
            op(
                2,
                PcodeOpcode::Store,
                None,
                vec![imm(3, 8), rsp.clone(), imm(0x1010, 8)],
            ),
            op(
                3,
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
                4,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), rax.clone()],
            ),
            // lea rbp, [rsp+K]
            op(
                5,
                PcodeOpcode::IntAdd,
                Some(lea_temp.clone()),
                vec![rsp.clone(), imm(k, 8)],
            ),
            op(6, PcodeOpcode::Copy, Some(rbp), vec![lea_temp]),
        ];

        let (_, established, bias, _) =
            infer_entry_stack_layout(&pcode(ops), &x64_options(), None, false);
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
        let (_, established, bias, _) =
            infer_entry_stack_layout(&pcode(ops), &x64_options(), None, false);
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
        let (_, established, bias, _) =
            infer_entry_stack_layout(&pcode(ops), &x64_options(), None, false);
        assert!(established);
        assert_eq!(bias, 8);
    }

    /// `new_with_binary` builds one namer and stores it as the builder's
    /// cache, so `register_namer()` must hand back what `from_options` of the
    /// same options builds, and the `*_with_namer` entry points must read a
    /// shared namer exactly as the wrappers that build their own do.
    #[test]
    fn shared_register_namer_matches_one_built_from_the_options() {
        let options = x64_options();
        let func = pcode(vec![op(
            0,
            PcodeOpcode::Copy,
            Some(reg(0x0, 8)),
            vec![reg(0x8, 8)],
        )]);
        let builder = crate::midend::builder::PreviewBuilder::new(&func, &options, None);
        let shared = builder.register_namer();
        let fresh = RegisterNamer::from_options(&options);

        assert_eq!(shared.abi, fresh.abi);
        assert_eq!(shared.int_param_offsets, fresh.int_param_offsets);
        assert_eq!(shared.float_param_offsets, fresh.float_param_offsets);
        assert_eq!(shared.return_offset, fresh.return_offset);
        assert_eq!(shared.stack_pointer_offset, fresh.stack_pointer_offset);
        assert_eq!(shared.pointer_size, fresh.pointer_size);
        assert_eq!(shared.sla_map, fresh.sla_map);
        for offset in [0x0, 0x8, 0x20, 0x28] {
            assert_eq!(
                shared.hw_name_at(offset, 8),
                fresh.hw_name_at(offset, 8),
                "register at offset {offset:#x}"
            );
        }

        // The entry points that take a namer give what the wrappers give.
        assert_eq!(
            infer_entry_stack_layout_with_namer(&func, &options, None, false, &fresh),
            infer_entry_stack_layout(&func, &options, None, false),
        );
        assert_eq!(
            frame_pointer_holds_frame_with_namer(&func, &options, &fresh),
            frame_pointer_holds_frame(&func, &options),
        );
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

    #[test]
    fn negative_width_four_lea_bias_is_signed() {
        let esp = reg(0x10, 4);
        let ebp = reg(0x14, 4);
        let temp = tmp(0x8000, 4);
        let pcode = pcode(vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(temp.clone()),
                vec![esp, imm(0xffff_fbd4, 4)],
            ),
            op(1, PcodeOpcode::Copy, Some(ebp), vec![temp]),
        ]);
        let (_, established, bias, _) =
            infer_entry_stack_layout(&pcode, &x86_32_options(), None, false);
        assert!(established);
        assert_eq!(bias, -0x42c + 4);
    }

    #[test]
    fn copied_negative_width_four_stack_delta_stays_signed() {
        let esp = reg(0x10, 4);
        let ebp = reg(0x14, 4);
        let eax = reg(0x00, 4);
        let pcode = pcode(vec![
            op(
                0,
                PcodeOpcode::Copy,
                Some(eax.clone()),
                vec![imm(0xffff_fbd4, 4)],
            ),
            op(
                1,
                PcodeOpcode::IntSub,
                Some(esp.clone()),
                vec![esp.clone(), eax],
            ),
            op(2, PcodeOpcode::Copy, Some(ebp), vec![esp]),
        ]);

        let (_, established, bias, _) =
            infer_entry_stack_layout(&pcode, &x86_32_options(), None, false);

        assert!(established);
        assert_eq!(bias, 0x42c + 4);
    }

    #[test]
    fn negative_stack_sub_immediate_is_not_a_positive_frame_allocation() {
        let esp = reg(0x10, 4);
        let namer = RegisterNamer::from_options(&x86_32_options());
        let ops = vec![op(
            0,
            PcodeOpcode::IntSub,
            Some(esp.clone()),
            vec![esp, imm(0xffff_fbd4, 4)],
        )];

        assert_eq!(scan_prologue_from_pcode(&ops, &namer), (0, None));
    }

    #[test]
    fn fixed_frame_stack_coordinate_reads_negative_width_four_displacement() {
        let esp = reg(0x10, 4);
        let eax = reg(0, 4);
        let pcode = pcode(vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                Some(esp.clone()),
                vec![esp, imm(0xffff_fbd4, 4)],
            ),
            op(1, PcodeOpcode::Copy, Some(eax), vec![imm(1, 4)]),
        ]);
        let offsets = infer_frame_relative_rsp_offsets(
            &pcode,
            &x86_32_options(),
            &[Vec::new()],
            0x42c,
            false,
            0,
        )
        .expect("fixed stack coordinate");
        assert_eq!(
            offsets[&LoweringSite {
                block_idx: 0,
                op_idx: 1
            }],
            0
        );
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
            // eax` follows; the callee itself adjusts esp): the instruction
            // pushes its return address first, as every x86 call lifts.
            op(
                2,
                PcodeOpcode::IntSub,
                Some(esp.clone()),
                vec![esp.clone(), imm(4, 4)],
            ),
            op(
                3,
                PcodeOpcode::Store,
                None,
                vec![imm(3, 4), esp.clone(), imm(0x0040_1020, 4)],
            ),
            op(
                4,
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
            op(5, PcodeOpcode::Copy, Some(ebp), vec![esp]),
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
            infer_entry_stack_layout(&pcode(ops), &x86_32_options(), Some(&type_context), false);
        assert!(established);
        // rsp_delta = -4 (push ebp) - 4 (the call's push) + (pointer_size(4)
        // - probe_size) = -4 - probe_size; bias = rsp_delta + pointer_size
        // (direct-copy `mov ebp, esp` branch).
        assert_eq!(bias, -probe_size);
    }

    /// `push rax; mov [rsp+4], edi; call f; mov eax, [rsp+4]`: the call
    /// pushes its return address (`IntSub rsp,rsp,8`) and the callee's `ret`
    /// pops it, so the load after the call reads the same slot the store
    /// before it wrote. The site table must hold the stack pointer's value
    /// after the callee has returned, not the one inside it.
    #[test]
    fn stack_pointer_after_a_call_is_the_one_before_it() {
        let rsp = reg(0x20, 8);
        let target = Varnode {
            space_id: 3,
            offset: 0x2000,
            size: 8,
            is_constant: true,
            constant_val: 0x2000,
        };
        let ops = vec![
            // push rax
            op(
                0,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), imm(8, 8)],
            ),
            // call f: push the return address ...
            op(
                1,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), imm(8, 8)],
            ),
            op(
                2,
                PcodeOpcode::Store,
                None,
                vec![imm(3, 8), rsp.clone(), imm(0x1010, 8)],
            ),
            op(3, PcodeOpcode::Call, None, vec![target]),
            // ... and the first op after it.
            op(
                4,
                PcodeOpcode::IntAdd,
                Some(tmp(0x9000, 8)),
                vec![imm(4, 8), rsp.clone()],
            ),
            op(
                5,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), imm(8, 8)],
            ),
            op(
                6,
                PcodeOpcode::Store,
                None,
                vec![imm(3, 8), rsp.clone(), imm(0x100a, 8)],
            ),
            op(7, PcodeOpcode::CallInd, None, vec![tmp(0x9000, 8)]),
            op(
                8,
                PcodeOpcode::IntAdd,
                Some(tmp(0x9008, 8)),
                vec![imm(4, 8), rsp],
            ),
        ];
        // A call is one instruction: its push, the return-address store and
        // the call share an address, as the lifter emits them.
        let mut ops = ops;
        for call in [[1, 2, 3], [5, 6, 7]] {
            let address = ops[call[0]].address;
            for index in call {
                ops[index].address = address;
            }
        }
        let (_, _, _, table) = infer_entry_stack_layout(&pcode(ops), &x64_options(), None, false);
        let at = |op_idx| {
            table[&LoweringSite {
                block_idx: 0,
                op_idx,
            }]
        };
        assert_eq!(
            at(3),
            -16,
            "inside the call instruction the return address is pushed"
        );
        assert_eq!(
            at(4),
            -8,
            "after the callee returned only the `push rax` is left"
        );
        assert_eq!(at(8), -8, "an indirect call pops its return address too");
    }

    /// A call that stores no return address (a link-register ISA's `bl`)
    /// leaves the stack pointer where it was, whatever else the function
    /// stored before it.
    #[test]
    fn a_call_that_pushes_nothing_pops_nothing() {
        let rsp = reg(0x20, 8);
        let ops = vec![
            op(
                0,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), imm(16, 8)],
            ),
            // A constant stored into the frame is not a pushed return address.
            op(
                1,
                PcodeOpcode::Store,
                None,
                vec![imm(3, 8), rsp.clone(), imm(7, 8)],
            ),
            op(2, PcodeOpcode::Copy, Some(tmp(0x9000, 8)), vec![imm(1, 8)]),
            op(
                3,
                PcodeOpcode::Call,
                None,
                vec![Varnode {
                    space_id: 3,
                    offset: 0x2000,
                    size: 8,
                    is_constant: true,
                    constant_val: 0x2000,
                }],
            ),
            op(
                4,
                PcodeOpcode::IntAdd,
                Some(tmp(0x9008, 8)),
                vec![imm(4, 8), rsp],
            ),
        ];
        let (_, _, _, table) = infer_entry_stack_layout(&pcode(ops), &x64_options(), None, false);
        assert_eq!(
            table[&LoweringSite {
                block_idx: 0,
                op_idx: 4
            }],
            -16
        );
    }

    /// `call next` pushes the address of the instruction it falls into and
    /// jumps there, so no `ret` pops it: the word stays below the stack
    /// pointer, as the machine leaves it.
    #[test]
    fn a_call_to_the_next_instruction_leaves_its_return_address_pushed() {
        let rsp = reg(0x20, 8);
        let target = |address: u64| Varnode {
            space_id: 3,
            offset: address,
            size: 8,
            is_constant: true,
            constant_val: address as i64,
        };
        let ops = vec![
            op(
                0,
                PcodeOpcode::IntSub,
                Some(rsp.clone()),
                vec![rsp.clone(), imm(8, 8)],
            ),
            op(
                1,
                PcodeOpcode::Store,
                None,
                vec![imm(3, 8), rsp.clone(), imm(0x1843, 8)],
            ),
            op(2, PcodeOpcode::Call, None, vec![target(0x1843)]),
            op(
                3,
                PcodeOpcode::IntAdd,
                Some(tmp(0x9000, 8)),
                vec![imm(4, 8), rsp],
            ),
        ];
        let (_, _, _, table) = infer_entry_stack_layout(&pcode(ops), &x64_options(), None, false);
        assert_eq!(
            table[&LoweringSite {
                block_idx: 0,
                op_idx: 3
            }],
            -8
        );
    }

    /// One x86-32 instruction: every op at `address`.
    fn at_address(address: u64, mut ops: Vec<PcodeOp>) -> Vec<PcodeOp> {
        for op in &mut ops {
            op.address = address;
        }
        ops
    }

    fn esp_move(address: u64, sub: bool, bytes: i64) -> Vec<PcodeOp> {
        let esp = reg(0x10, 4);
        at_address(
            address,
            vec![op(
                0,
                if sub {
                    PcodeOpcode::IntSub
                } else {
                    PcodeOpcode::IntAdd
                },
                Some(esp.clone()),
                vec![esp, imm(bytes, 4)],
            )],
        )
    }

    fn push_eax(address: u64) -> Vec<PcodeOp> {
        let esp = reg(0x10, 4);
        at_address(
            address,
            vec![
                op(
                    0,
                    PcodeOpcode::IntSub,
                    Some(esp.clone()),
                    vec![esp.clone(), imm(4, 4)],
                ),
                op(
                    1,
                    PcodeOpcode::Store,
                    None,
                    vec![imm(3, 4), esp, reg(0x0, 4)],
                ),
            ],
        )
    }

    /// `call target`: push of the return address, its store, the call.
    fn call_to(address: u64, target: u64) -> Vec<PcodeOp> {
        call_pushing(address, target, address + 5)
    }

    fn call_pushing(address: u64, target: u64, return_address: u64) -> Vec<PcodeOp> {
        let esp = reg(0x10, 4);
        at_address(
            address,
            vec![
                op(
                    0,
                    PcodeOpcode::IntSub,
                    Some(esp.clone()),
                    vec![esp.clone(), imm(4, 4)],
                ),
                op(
                    1,
                    PcodeOpcode::Store,
                    None,
                    vec![imm(3, 4), esp, imm(return_address as i64, 4)],
                ),
                op(
                    2,
                    PcodeOpcode::Call,
                    None,
                    vec![Varnode {
                        space_id: 3,
                        offset: target,
                        size: 4,
                        is_constant: true,
                        constant_val: target as i64,
                    }],
                ),
            ],
        )
    }

    /// A read of the bare stack pointer, to see the coordinate it has there.
    fn probe(address: u64) -> Vec<PcodeOp> {
        let esp = reg(0x10, 4);
        at_address(
            address,
            vec![op(
                0,
                PcodeOpcode::IntAdd,
                Some(tmp(0x9000, 4)),
                vec![esp, imm(0, 4)],
            )],
        )
    }

    fn function(blocks: Vec<Vec<PcodeOp>>, successors: &[Vec<usize>]) -> PcodeFunction {
        PcodeFunction {
            blocks: blocks
                .into_iter()
                .enumerate()
                .map(|(index, ops)| {
                    block(
                        index as u32,
                        ops,
                        successors[index].iter().map(|&s| s as u32).collect(),
                    )
                })
                .collect(),
        }
    }

    fn coordinate(
        table: &HashMap<LoweringSite, i64>,
        block_idx: usize,
        probe_idx: usize,
    ) -> Option<i64> {
        table
            .get(&LoweringSite {
                block_idx,
                op_idx: probe_idx,
            })
            .copied()
    }

    /// An optimizing compiler lets arguments accumulate across a branch: a
    /// block can begin below the post-prologue depth. `push eax` in block 1
    /// leaves the stack pointer four down, and block 2 begins there.
    #[test]
    fn a_block_starts_where_its_predecessor_left_the_stack_pointer() {
        let mut block1 = push_eax(0x1100);
        block1.extend(esp_move(0x1101, true, 0));
        let func = function(
            vec![esp_move(0x1000, true, 0x10), block1, probe(0x1200)],
            &[vec![1], vec![2], vec![]],
        );
        let table = infer_block_stack_pointer_deltas(
            &func,
            &x86_32_options(),
            None,
            &[vec![1], vec![2], vec![]],
            0x10,
            None,
        );
        assert_eq!(coordinate(&table, 1, 0), Some(0));
        assert_eq!(coordinate(&table, 2, 0), Some(-4));
    }

    /// The walk is the x86 one: where the entry table is not built for the
    /// ISA, a table for the blocks after it would name one slot two ways
    /// (`[sp+0x48]` as `local_48` in the entry block and `local_18` after it,
    /// on an AArch64 binary). The same fixture under another convention
    /// proves nothing.
    #[test]
    fn a_non_x86_function_gets_no_block_table() {
        let mut block1 = push_eax(0x1100);
        block1.extend(esp_move(0x1101, true, 0));
        let successors = vec![vec![1], vec![2], vec![]];
        let func = function(
            vec![esp_move(0x1000, true, 0x10), block1, probe(0x1200)],
            &successors,
        );
        let mut options = x86_32_options();
        assert!(
            !infer_block_stack_pointer_deltas(&func, &options, None, &successors, 0x10, None)
                .is_empty(),
            "the x86 fixture proves coordinates"
        );
        options.calling_convention = CallingConvention::AArch64;
        assert!(
            infer_block_stack_pointer_deltas(&func, &options, None, &successors, 0x10, None)
                .is_empty()
        );
    }

    /// Two paths that reach a block with the stack pointer at different
    /// depths leave it unproven there, not at either.
    #[test]
    fn a_join_whose_predecessors_disagree_is_unproven() {
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let func = function(
            vec![
                esp_move(0x1000, true, 0x10),
                push_eax(0x1100),
                probe(0x1180),
                probe(0x1200),
            ],
            &successors,
        );
        let table = infer_block_stack_pointer_deltas(
            &func,
            &x86_32_options(),
            None,
            &successors,
            0x10,
            None,
        );
        assert_eq!(coordinate(&table, 2, 0), Some(0));
        assert_eq!(coordinate(&table, 3, 0), None);
    }

    /// `lea esp, [esp-0x5c]` as the lifter hands it over: the displacement
    /// first, and stored as the four-byte unsigned `0xffffffa4`. Read without
    /// its width, the stack pointer stood four gigabytes above the entry, and
    /// every slot named from there was sized to match.
    #[test]
    fn a_lea_frame_displacement_is_read_at_its_own_width() {
        let esp = reg(0x10, 4);
        let mut lea = at_address(
            0x1100,
            vec![
                op(
                    0,
                    PcodeOpcode::IntAdd,
                    Some(tmp(0x7600, 4)),
                    vec![imm(0xffff_ffa4, 4), esp.clone()],
                ),
                op(1, PcodeOpcode::Copy, Some(esp), vec![tmp(0x7600, 4)]),
            ],
        );
        lea.extend(probe(0x1108));
        let successors = vec![vec![1], vec![]];
        let func = function(vec![esp_move(0x1000, true, 0x10), lea], &successors);
        let table = infer_block_stack_pointer_deltas(
            &func,
            &x86_32_options(),
            None,
            &successors,
            0x10,
            None,
        );
        assert_eq!(coordinate(&table, 1, 2), Some(-0x5c));
    }

    /// A join whose predecessors disagree hands its conflict on: the block
    /// after it begins at no one coordinate either. Until `mov esp, ebp`:
    /// from there the stack pointer is where the frame pointer is, whatever
    /// the join began at, and so is the next block.
    #[test]
    fn a_join_conflict_reaches_on_until_the_stack_pointer_is_set_again() {
        let esp = reg(0x10, 4);
        let ebp = reg(0x14, 4);
        let mut join = probe(0x1300);
        join.extend(at_address(
            0x1301,
            vec![op(0, PcodeOpcode::Copy, Some(esp), vec![ebp])],
        ));
        join.extend(probe(0x1303));
        let successors = vec![vec![1, 2], vec![3], vec![3], vec![4], vec![5], vec![]];
        let func = function(
            vec![
                esp_move(0x1000, true, 0x10),
                push_eax(0x1100),
                probe(0x1200),
                probe(0x1280),
                join,
                probe(0x1400),
            ],
            &successors,
        );
        let table = infer_block_stack_pointer_table(
            &func,
            &x86_32_options(),
            None,
            &successors,
            0x10,
            Some(0),
            false,
        );
        let site = |block_idx, op_idx| {
            table
                .deltas
                .get(&LoweringSite { block_idx, op_idx })
                .copied()
        };
        assert!(table.join_conflicts.contains(&3));
        assert!(table.join_conflicts.contains(&4), "the conflict reaches on");
        assert_eq!(site(4, 0), None);
        // The frame pointer stands at `frame_size + bias - pointer_size`.
        assert_eq!(site(4, 2), Some(0xc));
        assert!(!table.join_conflicts.contains(&5));
        assert_eq!(site(5, 0), Some(0xc));
    }

    #[test]
    fn fixed_frame_tracks_proven_cleanup_in_the_block_and_its_successor() {
        let successors = vec![vec![1], vec![]];
        let mut body = esp_move(0x1000, true, 0x10);
        body.extend(push_eax(0x1010));
        body.extend(call_to(0x1020, 0x2000));
        body.extend(probe(0x1030));
        let pcode = function(vec![body, probe(0x1040)], &successors);
        let options = x86_32_options();
        let namer = RegisterNamer::from_options(&options);
        let table = |delta| {
            let mut context = NirTypeContext::default();
            context.callee_stack_frames.insert(
                0x2000,
                fission_midend_core::ir::NirCalleeStackFrame {
                    return_stack_delta: delta,
                    incoming_stack_extent: Some(8),
                },
            );
            infer_frame_relative_rsp_offsets_with_namer(
                &pcode,
                &options,
                &namer,
                Some(&context),
                &successors,
                0x10,
                None,
            )
        };
        for (delta, after) in [(4, -4), (8, 0)] {
            let slots = table(Some(delta)).unwrap();
            let at = |block_idx, op_idx| slots[&LoweringSite { block_idx, op_idx }];
            assert_eq!(at(0, 4), -8, "return-address store");
            assert_eq!(at(0, 5), -4, "call operands precede the push");
            assert_eq!(at(0, 6), after);
            assert_eq!(at(1, 0), after);
        }
        assert!(table(None).is_none());
        assert!(
            table(Some(2)).is_none(),
            "delta smaller than return address"
        );
    }

    /// What a call takes off the stack beyond its return address is proven
    /// by the callee's own body alone. The cspec's default prototype is no
    /// proof: under it the walk has no coordinate anywhere in a function
    /// where such a call reaches a stack-pointer read, the blocks before the
    /// call included.
    #[test]
    fn a_calls_release_comes_from_the_callee_body_alone() {
        let successors = vec![vec![1], vec![]];
        let build = || {
            let mut body = probe(0x10f0);
            body.extend(push_eax(0x1100));
            body.extend(push_eax(0x1101));
            body.extend(call_to(0x1102, 0x2000));
            body.extend(probe(0x1110));
            function(vec![esp_move(0x1000, true, 0x10), body], &successors)
        };
        let probe_idx = 8;
        let table_for = |options: &MlilPreviewOptions, frame: Option<(i64, u64)>| {
            let mut context = NirTypeContext::default();
            if let Some((delta, extent)) = frame {
                context.callee_stack_frames.insert(
                    0x2000,
                    fission_midend_core::ir::NirCalleeStackFrame {
                        return_stack_delta: Some(delta),
                        incoming_stack_extent: Some(extent),
                    },
                );
            }
            infer_block_stack_pointer_deltas(
                &build(),
                options,
                Some(&context),
                &successors,
                0x10,
                None,
            )
        };
        // Two pushes, then the call: -8 at the call, the return address
        // back and the callee's `ret 8` too.
        let windows = x86_32_options();
        assert_eq!(
            coordinate(&table_for(&windows, Some((12, 12))), 1, probe_idx),
            Some(0),
            "the body proves a `ret 8`"
        );
        assert_eq!(
            coordinate(&table_for(&windows, Some((4, 8))), 1, probe_idx),
            Some(-8),
            "the body proves a plain `ret`"
        );
        let mut cdecl = x86_32_options();
        cdecl.cspec_extrapop = Some(4);
        assert_eq!(
            coordinate(&table_for(&cdecl, Some((12, 12))), 1, probe_idx),
            Some(0),
            "a body that proves a `ret 8` outranks the default"
        );
        for options in [&windows, &cdecl] {
            let table = table_for(options, None);
            assert_eq!(
                coordinate(&table, 1, probe_idx),
                None,
                "no body: nothing is proven past the call"
            );
            assert_eq!(
                coordinate(&table, 1, 0),
                None,
                "nor before it, in a function the call's pop reaches a read in"
            );
        }
    }

    /// A call whose pop is not proven and past which nothing reads the stack
    /// pointer (`call abort` ending the function) leaves the rest of the
    /// function's coordinates: no slot is named on its far side.
    #[test]
    fn an_unproven_pop_nothing_reads_past_keeps_the_walk() {
        let successors = vec![vec![1, 2], vec![], vec![]];
        let mut tail = push_eax(0x1200);
        tail.extend(call_to(0x1201, 0x2000));
        let func = function(
            vec![
                esp_move(0x1000, true, 0x10),
                [push_eax(0x1100), probe(0x1101)].concat(),
                tail,
            ],
            &successors,
        );
        let options = x86_32_options();
        assert!(!unproven_call_pop_reaches_stack_pointer(
            &func,
            &options,
            None,
            &successors
        ));
        let table =
            infer_block_stack_pointer_deltas(&func, &options, None, &successors, 0x10, None);
        assert_eq!(coordinate(&table, 1, 2), Some(-4));
        // The same call with a read past it, in the block it falls into.
        let successors = vec![vec![1, 2], vec![], vec![3], vec![]];
        let mut tail = push_eax(0x1200);
        tail.extend(call_to(0x1201, 0x2000));
        let func = function(
            vec![
                esp_move(0x1000, true, 0x10),
                [push_eax(0x1100), probe(0x1101)].concat(),
                tail,
                probe(0x1300),
            ],
            &successors,
        );
        assert!(unproven_call_pop_reaches_stack_pointer(
            &func,
            &options,
            None,
            &successors
        ));
        let table =
            infer_block_stack_pointer_deltas(&func, &options, None, &successors, 0x10, None);
        assert_eq!(coordinate(&table, 1, 2), None);
    }

    /// `call next` targets the address it pushes, so nothing returns to pop
    /// the word.
    #[test]
    fn a_call_to_its_own_return_address_keeps_its_pushed_word() {
        let successors = vec![vec![1], vec![]];
        let mut body = call_pushing(0x1100, 0x1105, 0x1105);
        body.extend(probe(0x1105));
        let func = function(vec![esp_move(0x1000, true, 0x10), body], &successors);
        let table = infer_block_stack_pointer_deltas(
            &func,
            &x86_32_options(),
            None,
            &successors,
            0x10,
            None,
        );
        assert_eq!(coordinate(&table, 1, 3), Some(-4));
    }

    /// `mov esp, ebp` returns to where the prologue set `ebp`, while `ebp`
    /// still holds it.
    #[test]
    fn mov_esp_ebp_needs_a_frame_pointer_nothing_rewrote() {
        let esp = reg(0x10, 4);
        let ebp = reg(0x14, 4);
        let build = |rewrite: bool| {
            let mut leave = at_address(
                0x1100,
                vec![op(
                    0,
                    PcodeOpcode::Copy,
                    Some(esp.clone()),
                    vec![ebp.clone()],
                )],
            );
            leave.extend(probe(0x1102));
            let mut other = at_address(
                0x1200,
                vec![op(
                    0,
                    PcodeOpcode::Copy,
                    Some(if rewrite { ebp.clone() } else { reg(0x0, 4) }),
                    vec![imm(1, 4)],
                )],
            );
            other.extend(probe(0x1202));
            function(
                vec![esp_move(0x1000, true, 0x10), leave, other],
                &[vec![1, 2], vec![], vec![]],
            )
        };
        let run = |rewrite| {
            infer_block_stack_pointer_deltas(
                &build(rewrite),
                &x86_32_options(),
                None,
                &[vec![1, 2], vec![], vec![]],
                0x10,
                Some(0),
            )
        };
        // The frame pointer stands at `frame_size + bias - pointer_size`.
        assert_eq!(coordinate(&run(false), 1, 1), Some(0xc));
        assert_eq!(coordinate(&run(true), 1, 1), None);
    }

    /// `pop ebp` restores the caller's frame pointer, a frame write: a
    /// function whose epilogue pops it in its own block still returns to the
    /// frame through `mov esp, ebp` in another. Inside one block the walk
    /// follows `ebp` itself: after a `pop ebp` there, `mov esp, ebp` reads the
    /// caller's frame, which has no coordinate here, and after `mov ebp, esp`
    /// there it returns to where that set it.
    ///
    /// The probe past the lost stack pointer reads it, so a function with
    /// that block keeps the old reading everywhere
    /// ([`BlockStackPointerTable::lost_before_a_read`]); the walk's own
    /// coordinates are read from a function without it.
    #[test]
    fn mov_esp_ebp_follows_the_frame_pointer_through_its_block() {
        let esp = reg(0x10, 4);
        let ebp = reg(0x14, 4);
        let leave_at = |address: u64| {
            at_address(
                address,
                vec![op(
                    0,
                    PcodeOpcode::Copy,
                    Some(esp.clone()),
                    vec![ebp.clone()],
                )],
            )
        };
        let pop_ebp = |address: u64| {
            at_address(
                address,
                vec![
                    op(
                        0,
                        PcodeOpcode::Load,
                        Some(tmp(0x300, 4)),
                        vec![imm(3, 4), esp.clone()],
                    ),
                    op(
                        1,
                        PcodeOpcode::IntAdd,
                        Some(esp.clone()),
                        vec![esp.clone(), imm(4, 4)],
                    ),
                    op(2, PcodeOpcode::Copy, Some(ebp.clone()), vec![tmp(0x300, 4)]),
                ],
            )
        };
        // Block 1: `mov esp, ebp`, probe. Block 2: `pop ebp`, `mov esp,
        // ebp`, probe. Block 3: `lea ebp, [esp+8]`, `sub esp, 0x20`, `mov
        // esp, ebp`, probe.
        let mut block1 = leave_at(0x1100);
        block1.extend(probe(0x1102));
        let mut block2 = pop_ebp(0x1200);
        block2.extend(leave_at(0x1201));
        block2.extend(probe(0x1203));
        let mut block3 = at_address(
            0x1300,
            vec![
                op(
                    0,
                    PcodeOpcode::IntAdd,
                    Some(tmp(0x400, 4)),
                    vec![esp.clone(), imm(8, 4)],
                ),
                op(1, PcodeOpcode::Copy, Some(ebp.clone()), vec![tmp(0x400, 4)]),
            ],
        );
        block3.extend(esp_move(0x1304, true, 0x20));
        block3.extend(leave_at(0x1307));
        block3.extend(probe(0x1309));
        // The entry block, then `blocks`, each a successor of the entry.
        let walk = |blocks: Vec<Vec<PcodeOp>>| {
            let mut successors = vec![(1..=blocks.len()).collect::<Vec<_>>()];
            successors.extend(blocks.iter().map(|_| Vec::new()));
            let mut all = vec![esp_move(0x1000, true, 0x10)];
            all.extend(blocks);
            infer_block_stack_pointer_table(
                &function(all, &successors),
                &x86_32_options(),
                None,
                &successors,
                0x10,
                Some(0),
                false,
            )
        };
        let kept = walk(vec![block1, block3]);
        assert!(!kept.lost_before_a_read);
        // The frame pointer stands at `frame_size + bias - pointer_size`.
        assert_eq!(coordinate(&kept.deltas, 1, 1), Some(0xc));
        // Block 3 begins at 0 (the entry block's `sub esp, 0x10` from 0x10).
        assert_eq!(coordinate(&kept.deltas, 2, 4), Some(8));
        let lost = walk(vec![block2]);
        assert!(
            lost.lost_before_a_read && lost.deltas.is_empty(),
            "a probe past `pop ebp; mov esp, ebp` keeps the walk"
        );
    }

    /// `mov eax, 0x1000; call target; sub rsp, rax; probe` past an x86-64
    /// entry block that reserves 0x28. A call writes every register the
    /// convention does not leave unaffected, and its op says so by no
    /// output: past a call to `f`, `rax` holds `f`'s result, `sub rsp, rax`
    /// moves the stack pointer by it, and the walk loses the stack pointer
    /// before the probe reads it. A stack probe the cspec names (`__chkstk`)
    /// writes nothing but the stack pointer: the size stays in `rax`, and
    /// the probe stands 0x1000 below the block's start.
    #[test]
    fn a_register_constant_survives_a_stack_probe_but_not_another_call() {
        let rsp = reg(0x20, 8);
        let rax = reg(0x0, 8);
        let callee = 0x1400_5000_u64;
        let walk = |symbol: &str| {
            let mut block1 = at_address(
                0x1100,
                vec![op(
                    0,
                    PcodeOpcode::Copy,
                    Some(rax.clone()),
                    vec![imm(0x1000, 8)],
                )],
            );
            block1.extend(at_address(
                0x1105,
                vec![
                    op(
                        0,
                        PcodeOpcode::IntSub,
                        Some(rsp.clone()),
                        vec![rsp.clone(), imm(8, 8)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Store,
                        None,
                        vec![imm(3, 8), rsp.clone(), imm(0x110a, 8)],
                    ),
                    op(
                        2,
                        PcodeOpcode::Call,
                        None,
                        vec![Varnode {
                            space_id: 3,
                            offset: callee,
                            size: 8,
                            is_constant: true,
                            constant_val: callee as i64,
                        }],
                    ),
                ],
            ));
            block1.extend(at_address(
                0x110a,
                vec![op(
                    0,
                    PcodeOpcode::IntSub,
                    Some(rsp.clone()),
                    vec![rsp.clone(), rax.clone()],
                )],
            ));
            block1.extend(at_address(
                0x110d,
                vec![op(
                    0,
                    PcodeOpcode::IntAdd,
                    Some(tmp(0x9000, 8)),
                    vec![rsp.clone(), imm(0, 8)],
                )],
            ));
            let entry = at_address(
                0x1000,
                vec![op(
                    0,
                    PcodeOpcode::IntSub,
                    Some(rsp.clone()),
                    vec![rsp.clone(), imm(0x28, 8)],
                )],
            );
            let successors = vec![vec![1], vec![]];
            let mut type_context = NirTypeContext::default();
            type_context.call_target_refs.insert(
                callee,
                CallTargetRef {
                    address: Some(callee),
                    symbol: symbol.to_string(),
                    provenance: CallTargetProvenance::Direct,
                    edge_kind: CallEdgeKind::Direct,
                    confidence: 100,
                },
            );
            infer_block_stack_pointer_table(
                &function(vec![entry, block1], &successors),
                &x64_options(),
                Some(&type_context),
                &successors,
                0x28,
                None,
                false,
            )
        };
        let probed = walk("__chkstk");
        assert!(
            !probed.lost_before_a_read,
            "the size did not survive `__chkstk`"
        );
        assert_eq!(coordinate(&probed.deltas, 1, 5), Some(-0x1000));
        let called = walk("f");
        assert!(
            called.lost_before_a_read && called.deltas.is_empty(),
            "`sub rsp, rax` past a call to `f` read the constant from before it"
        );
    }

    /// `ebp` holds the frame only while every write to it is a frame write:
    /// set from `esp` or restored from the stack top. The shapes of a
    /// frame-pointer function hold it; an optimized function that loads a
    /// pointer into `ebp` (`mov ebp, [esp+8]`), copies one in, or steps it
    /// does not, and `[ebp]` there is no frame slot.
    ///
    /// Each non-frame write below is added to a function that has all the
    /// frame writes: a frame-pointer function with one stray write. It loses
    /// the frame everywhere, the decision [`frame_pointer_holds_frame`]
    /// documents.
    /// PowerPC `r31` is a callee-saved register until `mr r31,r1` (`or
    /// r31,r1,r1`) makes it the frame pointer.
    #[test]
    fn powerpc_r31_holds_the_frame_only_as_a_copy_of_the_stack_pointer() {
        let r1 = reg(0x8, 8);
        let r31 = reg(0xf8, 8);
        let set_up = op(
            0,
            PcodeOpcode::IntOr,
            Some(r31.clone()),
            vec![r1.clone(), r1.clone()],
        );
        let restore = op(1, PcodeOpcode::Load, Some(r31.clone()), vec![imm(3, 8), r1]);
        let pointer = op(2, PcodeOpcode::Copy, Some(r31.clone()), vec![reg(0x18, 8)]);
        let mut options = MlilPreviewOptions {
            calling_convention: CallingConvention::PowerPc64,
            is_64bit: true,
            is_big_endian: true,
            pointer_size: 8,
            ..Default::default()
        };
        crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
        let holds = |ops: Vec<PcodeOp>| {
            frame_pointer_holds_frame(&function(vec![ops], &[vec![]]), &options)
        };
        assert!(holds(vec![set_up.clone(), restore.clone()]));
        assert!(!holds(vec![pointer.clone(), restore.clone()]));
        assert!(!holds(vec![set_up, pointer, restore]));
    }

    /// `stdux r9,r1,r10` after `mr r31,r1` is an `alloca`: `r31` keeps the
    /// frame from before it. The frame the prologue makes before the copy and
    /// the one an epilogue drops leave the two registers one address.
    #[test]
    fn powerpc_r31_does_not_describe_a_stack_that_grows_after_the_copy() {
        let r1 = reg(0x8, 8);
        let r31 = reg(0xf8, 8);
        let r10 = reg(0x50, 8);
        let r11 = reg(0x58, 8);
        // The updating forms compute the address first and copy it last.
        let step = |address: u64, base: &Varnode, amount: Varnode| {
            at_address(
                address,
                vec![
                    op(
                        0,
                        PcodeOpcode::IntAdd,
                        Some(tmp(0x100, 8)),
                        vec![base.clone(), amount],
                    ),
                    op(1, PcodeOpcode::Copy, Some(r1.clone()), vec![tmp(0x100, 8)]),
                ],
            )
        };
        let copy = |address: u64, to: &Varnode, from: &Varnode| {
            at_address(
                address,
                vec![op(
                    0,
                    PcodeOpcode::Copy,
                    Some(to.clone()),
                    vec![from.clone()],
                )],
            )
        };
        let load = |address: u64, to: &Varnode| {
            at_address(
                address,
                vec![op(
                    0,
                    PcodeOpcode::Load,
                    Some(to.clone()),
                    vec![imm(3, 8), r1.clone()],
                )],
            )
        };
        let mut options = MlilPreviewOptions {
            calling_convention: CallingConvention::PowerPc64,
            is_64bit: true,
            is_big_endian: true,
            pointer_size: 8,
            ..Default::default()
        };
        crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
        // The prologue probes a large frame page by page before it copies.
        let holds = |body: Vec<Vec<PcodeOp>>, epilogue: Vec<Vec<PcodeOp>>| {
            let prologue = vec![
                step(0x1000, &r1, imm(-4096, 8)),
                step(0x1004, &r1, imm(-64, 8)),
                copy(0x1008, &r31, &r1),
            ]
            .concat();
            frame_pointer_holds_frame(
                &function(
                    vec![prologue, body.concat(), epilogue.concat()],
                    &[vec![1], vec![1, 2], vec![]],
                ),
                &options,
            )
        };
        let epilogues = [
            vec![step(0x1200, &r31, imm(64, 8))],
            vec![step(0x1200, &r1, imm(64, 8))],
            vec![copy(0x1200, &r1, &r31), step(0x1204, &r1, imm(64, 8))],
            vec![load(0x1200, &r1)],
            vec![load(0x1200, &r11), copy(0x1204, &r1, &r11)],
        ];
        for epilogue in epilogues {
            assert!(holds(vec![], epilogue.clone()), "{epilogue:?}");
            for growth in [
                step(0x1100, &r1, r10.clone()),
                step(0x1100, &r1, imm(-4096, 8)),
                copy(0x1100, &r1, &r10),
            ] {
                assert!(
                    !holds(vec![growth.clone()], epilogue.clone()),
                    "{growth:?} {epilogue:?}"
                );
            }
        }
    }

    /// `stw r9,32(r31); stw r10,36(r31); ld r3,32(r31)`: no variable per slot
    /// can tell what the load reads. Slots read as they were written can be.
    #[test]
    fn powerpc_r31_does_not_describe_slots_that_overlap() {
        let r1 = reg(0x8, 8);
        let r31 = reg(0xf8, 8);
        let mut options = MlilPreviewOptions {
            calling_convention: CallingConvention::PowerPc64,
            is_64bit: true,
            pointer_size: 8,
            ..Default::default()
        };
        crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
        let access = |address: u64, offset: i64, op_at: &dyn Fn(Varnode) -> PcodeOp| {
            // The specs add the offset on either side.
            let sum = if offset % 8 == 0 {
                vec![r31.clone(), imm(offset, 8)]
            } else {
                vec![imm(offset, 8), r31.clone()]
            };
            let pointer = tmp(0x100, 8);
            let add = op(0, PcodeOpcode::IntAdd, Some(pointer.clone()), sum);
            at_address(address, vec![add, op_at(pointer)])
        };
        let store = |address: u64, offset: i64, size: u32| {
            access(address, offset, &|pointer| {
                let value = reg(0x48, size);
                op(1, PcodeOpcode::Store, None, vec![imm(3, 8), pointer, value])
            })
        };
        let load = |address: u64, offset: i64, size: u32| {
            access(address, offset, &|pointer| {
                let value = Some(reg(0x18, size));
                op(1, PcodeOpcode::Load, value, vec![imm(3, 8), pointer])
            })
        };
        let holds = |body: Vec<Vec<PcodeOp>>| {
            let copy = op(0, PcodeOpcode::Copy, Some(r31.clone()), vec![r1.clone()]);
            let blocks = vec![at_address(0x1000, vec![copy]), body.concat()];
            frame_pointer_holds_frame(&function(blocks, &[vec![1], vec![]]), &options)
        };
        let words = || vec![store(0x1100, 32, 4), store(0x1104, 36, 4)];
        let then = |mut body: Vec<Vec<PcodeOp>>, last: Vec<PcodeOp>| {
            body.push(last);
            body
        };
        assert!(holds(then(words(), load(0x1108, 36, 4))));
        assert!(holds(then(words(), load(0x1108, 40, 8))));
        assert!(!holds(then(words(), load(0x1108, 32, 8))));
        // One half of what was stored whole.
        assert!(!holds(vec![store(0x1100, 32, 8), load(0x1104, 36, 4)]));
    }

    /// `while (n--)` tests what `n` was before the store: `lwz r9,32(r31);
    /// addi r10,r9,-1; stw r10,32(r31); cmpwi r9,0; bne`. Printed at the
    /// branch, a variable for the slot is the new value. `while (--n)` loads
    /// the slot again, and a store elsewhere leaves it alone.
    #[test]
    fn powerpc_r31_does_not_describe_a_slot_tested_after_it_is_rewritten() {
        let r1 = reg(0x8, 8);
        let r31 = reg(0xf8, 8);
        let r9 = reg(0x48, 8);
        // The compare reads the low half of the register the load extends into.
        let r9_low = reg(0x48, 4);
        let r10_low = reg(0x50, 4);
        let cr0 = reg(0x900, 1);
        let mut options = MlilPreviewOptions {
            calling_convention: CallingConvention::PowerPc64,
            is_64bit: true,
            pointer_size: 8,
            ..Default::default()
        };
        crate::midend::cspec::test_maps::sync_preview_cspec(&mut options);
        let address_of = |offset: i64| {
            let sum = vec![r31.clone(), imm(offset, 8)];
            op(0, PcodeOpcode::IntAdd, Some(tmp(0x100, 8)), sum)
        };
        let load = |address: u64, offset: i64| {
            let value = Some(tmp(0x200, 4));
            let pointer = vec![imm(3, 8), tmp(0x100, 8)];
            at_address(
                address,
                vec![
                    address_of(offset),
                    op(1, PcodeOpcode::Load, value, pointer),
                    op(
                        2,
                        PcodeOpcode::IntZExt,
                        Some(r9.clone()),
                        vec![tmp(0x200, 4)],
                    ),
                ],
            )
        };
        let step = |address: u64| {
            let sum = vec![r9_low.clone(), imm(-1, 4)];
            let add = op(0, PcodeOpcode::IntAdd, Some(r10_low.clone()), sum);
            at_address(address, vec![add])
        };
        let store = |address: u64, offset: i64| {
            let value = vec![imm(3, 8), tmp(0x100, 8), r10_low.clone()];
            let store = op(1, PcodeOpcode::Store, None, value);
            at_address(address, vec![address_of(offset), store])
        };
        let test_and_branch = |address: u64| {
            let zero = vec![r9_low.clone(), imm(0, 4)];
            let target = vec![imm(0x1100, 8), cr0.clone()];
            at_address(
                address,
                vec![
                    op(0, PcodeOpcode::IntNotEqual, Some(cr0.clone()), zero),
                    op(1, PcodeOpcode::CBranch, None, target),
                ],
            )
        };
        let holds = |body: Vec<Vec<PcodeOp>>| {
            let copy = op(0, PcodeOpcode::Copy, Some(r31.clone()), vec![r1.clone()]);
            let blocks = vec![at_address(0x1000, vec![copy]), body.concat(), vec![]];
            let edges = [vec![1], vec![1, 2], vec![]];
            frame_pointer_holds_frame(&function(blocks, &edges), &options)
        };
        let post_decrement =
            |stored: i64| vec![load(0x1100, 32), step(0x1104), store(0x1108, stored)];
        let then = |mut body: Vec<Vec<PcodeOp>>, last: Vec<Vec<PcodeOp>>| {
            body.extend(last);
            body
        };
        assert!(!holds(then(
            post_decrement(32),
            vec![test_and_branch(0x110c)]
        )));
        assert!(holds(then(
            post_decrement(40),
            vec![test_and_branch(0x110c)]
        )));
        assert!(holds(then(
            post_decrement(32),
            vec![load(0x110c, 32), test_and_branch(0x1110)]
        )));
        // The callee may write the slot, and r9 is not the value from before it.
        let call = at_address(
            0x110c,
            vec![op(0, PcodeOpcode::Call, None, vec![imm(0x9000, 8)])],
        );
        assert!(holds(then(
            post_decrement(32),
            vec![call, test_and_branch(0x1110)]
        )));
    }

    #[test]
    fn the_frame_pointer_holds_the_frame_only_without_a_non_frame_write() {
        let esp = reg(0x10, 4);
        let ebp = reg(0x14, 4);
        let esi = reg(0x18, 4);
        let one = |address: u64, ops: Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>| {
            at_address(
                address,
                ops.into_iter()
                    .map(|(opcode, output, inputs)| op(0, opcode, output, inputs))
                    .collect(),
            )
        };
        // push ebp; mov ebp, esp; lea ebp, [esp+8]; leave; pop ebp
        let frame_writes = vec![
            one(
                0x1000,
                vec![
                    (PcodeOpcode::Copy, Some(tmp(0x100, 4)), vec![ebp.clone()]),
                    (
                        PcodeOpcode::IntSub,
                        Some(esp.clone()),
                        vec![esp.clone(), imm(4, 4)],
                    ),
                    (
                        PcodeOpcode::Store,
                        None,
                        vec![imm(3, 4), esp.clone(), tmp(0x100, 4)],
                    ),
                ],
            ),
            one(
                0x1001,
                vec![(PcodeOpcode::Copy, Some(ebp.clone()), vec![esp.clone()])],
            ),
            one(
                0x1003,
                vec![
                    (
                        PcodeOpcode::IntAdd,
                        Some(tmp(0x200, 4)),
                        vec![esp.clone(), imm(8, 4)],
                    ),
                    (PcodeOpcode::Copy, Some(ebp.clone()), vec![tmp(0x200, 4)]),
                ],
            ),
            one(
                0x1007,
                vec![
                    (PcodeOpcode::Copy, Some(esp.clone()), vec![ebp.clone()]),
                    (
                        PcodeOpcode::Load,
                        Some(ebp.clone()),
                        vec![imm(3, 4), esp.clone()],
                    ),
                    (
                        PcodeOpcode::IntAdd,
                        Some(esp.clone()),
                        vec![esp.clone(), imm(4, 4)],
                    ),
                ],
            ),
            one(
                0x1008,
                vec![
                    (PcodeOpcode::Copy, Some(tmp(0x300, 4)), vec![imm(0, 4)]),
                    (
                        PcodeOpcode::Load,
                        Some(tmp(0x300, 4)),
                        vec![imm(3, 4), esp.clone()],
                    ),
                    (
                        PcodeOpcode::IntAdd,
                        Some(esp.clone()),
                        vec![esp.clone(), imm(4, 4)],
                    ),
                    (PcodeOpcode::Copy, Some(ebp.clone()), vec![tmp(0x300, 4)]),
                ],
            ),
        ];
        let with = |extra: Option<Vec<PcodeOp>>| {
            let mut ops: Vec<PcodeOp> = frame_writes.iter().flatten().cloned().collect();
            ops.extend(extra.into_iter().flatten());
            function(vec![ops], &[vec![]])
        };
        let options = x86_32_options();
        assert!(frame_pointer_holds_frame(&with(None), &options));

        let non_frame_writes = [
            (
                "mov ebp, [esp+8]",
                one(
                    0x1100,
                    vec![
                        (
                            PcodeOpcode::IntAdd,
                            Some(tmp(0x400, 4)),
                            vec![esp.clone(), imm(8, 4)],
                        ),
                        (
                            PcodeOpcode::Load,
                            Some(tmp(0x500, 4)),
                            vec![imm(3, 4), tmp(0x400, 4)],
                        ),
                        (PcodeOpcode::Copy, Some(ebp.clone()), vec![tmp(0x500, 4)]),
                    ],
                ),
            ),
            // A stack-top load with no pop: the word stays where it is, and
            // may be one the function stored there.
            (
                "mov ebp, [esp]",
                one(
                    0x1100,
                    vec![(
                        PcodeOpcode::Load,
                        Some(ebp.clone()),
                        vec![imm(3, 4), esp.clone()],
                    )],
                ),
            ),
            (
                "mov ebp, esi",
                one(
                    0x1100,
                    vec![(PcodeOpcode::Copy, Some(ebp.clone()), vec![esi.clone()])],
                ),
            ),
            (
                "add ebp, 4",
                one(
                    0x1100,
                    vec![(
                        PcodeOpcode::IntAdd,
                        Some(ebp.clone()),
                        vec![ebp.clone(), imm(4, 4)],
                    )],
                ),
            ),
            // The stack-top load belongs to the instruction before: this
            // copy moves whatever the temporary holds, not a restore.
            (
                "pop's temporary copied by a later instruction",
                one(
                    0x1100,
                    vec![(PcodeOpcode::Copy, Some(ebp.clone()), vec![tmp(0x300, 4)])],
                ),
            ),
        ];
        for (shape, write) in non_frame_writes {
            let func = with(Some(write));
            assert!(!frame_pointer_holds_frame(&func, &options), "{shape}");
            // The judgment is the x86 one: elsewhere the old reading stands.
            let mut other = options.clone();
            other.calling_convention = CallingConvention::AArch64;
            assert!(frame_pointer_holds_frame(&func, &other), "{shape}");
        }
    }

    #[test]
    fn loongarch_fp_overwritten_from_a_register_is_not_a_frame_base() {
        let mut options = MlilPreviewOptions {
            pe_x64_only: false,
            is_64bit: false,
            is_big_endian: false,
            pointer_size: 4,
            format: "ELF32".to_string(),
            calling_convention: CallingConvention::LoongArch32,
            ..Default::default()
        };
        apply_preview_cspec(&mut options);
        let fp = reg(0x158, 4);
        let a0 = reg(0x110, 4);
        let sp = reg(0x10c, 4);
        let func = function(
            vec![vec![op(0, PcodeOpcode::Copy, Some(fp.clone()), vec![a0])]],
            &[vec![]],
        );
        assert!(
            !frame_pointer_holds_frame(&func, &options),
            "LoongArch fp overwritten with a non-stack value must not be a frame base"
        );
        let frame_func = function(
            vec![vec![
                op(0, PcodeOpcode::Copy, Some(fp.clone()), vec![sp.clone()]),
                op(1, PcodeOpcode::Load, Some(fp.clone()), vec![imm(3, 4), sp]),
            ]],
            &[vec![]],
        );
        assert!(frame_pointer_holds_frame(&frame_func, &options));
    }

    fn elf32_options(
        calling_convention: CallingConvention,
        is_big_endian: bool,
    ) -> MlilPreviewOptions {
        let mut options = MlilPreviewOptions {
            pe_x64_only: false,
            is_64bit: false,
            is_big_endian,
            pointer_size: 4,
            format: "ELF32".to_string(),
            calling_convention,
            ..Default::default()
        };
        apply_preview_cspec(&mut options);
        options
    }

    /// One instruction per op, as `op` numbers them; the ops of
    /// `instruction` share one address.
    fn at(address: u64, mut instruction: Vec<PcodeOp>) -> Vec<PcodeOp> {
        for op in &mut instruction {
            op.address = address;
        }
        instruction
    }

    #[test]
    fn powerpc_stwu_prologue_sets_the_frame_size() {
        // `stwu r1, -32(r1)`: the stack pointer is `r1`, which no name
        // list of x86 spellings knows.
        let options = elf32_options(CallingConvention::PowerPc32, true);
        let r1 = reg(0x04, 4);
        let r3 = reg(0x0c, 4);
        let chain = tmp(0x1a300, 4);
        let mut ops = at(
            0x1000,
            vec![
                op(
                    0,
                    PcodeOpcode::IntAdd,
                    Some(chain.clone()),
                    vec![r1.clone(), imm(-32, 4)],
                ),
                op(
                    1,
                    PcodeOpcode::Store,
                    None,
                    vec![imm(0x110, 4), chain.clone(), r1.clone()],
                ),
                op(2, PcodeOpcode::Copy, Some(r1.clone()), vec![chain]),
            ],
        );
        ops.extend(at(
            0x1004,
            vec![op(3, PcodeOpcode::Copy, Some(r3), vec![imm(7, 4)])],
        ));
        let (frame_size, _, _, _) = infer_entry_stack_layout(&pcode(ops), &options, None, false);
        assert_eq!(frame_size, 32);
    }

    #[test]
    fn mips_move_from_the_stack_pointer_establishes_the_frame_pointer() {
        // `addiu sp, sp, -8; move s8, sp`: SLEIGH lowers the move as
        // `s8 = sp | 0`, and `s8` is MIPS's frame pointer.
        let options = elf32_options(CallingConvention::Mips32, true);
        let sp = reg(0x74, 4);
        let s8 = reg(0x78, 4);
        let v0 = reg(0x08, 4);
        let mut ops = at(
            0x1000,
            vec![op(
                0,
                PcodeOpcode::IntAdd,
                Some(sp.clone()),
                vec![sp.clone(), imm(-8, 4)],
            )],
        );
        ops.extend(at(
            0x1004,
            vec![op(1, PcodeOpcode::IntOr, Some(s8), vec![sp, imm(0, 4)])],
        ));
        ops.extend(at(
            0x1008,
            vec![op(2, PcodeOpcode::Copy, Some(v0), vec![imm(7, 4)])],
        ));
        let (frame_size, established, bias, _) =
            infer_entry_stack_layout(&pcode(ops), &options, None, false);
        assert_eq!(frame_size, 8);
        assert!(established, "`move s8, sp` sets the frame pointer");
        // The bias is the frame pointer's place below entry plus one word,
        // the same measure `push ebp; mov ebp, esp` gives 0 for.
        assert_eq!(bias, -8 + 4);
    }

    #[test]
    fn aarch64_pre_indexed_stp_then_mov_sets_the_frame_pointer_below_entry() {
        // GCC's `stp x29, x30, [sp, #-32]!; mov x29, sp`: the write-back
        // lifts as `sp = sp + -32` (an add, not x86's `sub`), and the move as
        // a plain copy. The frame pointer sits 32 bytes below entry.
        let mut options = MlilPreviewOptions {
            pe_x64_only: false,
            is_64bit: true,
            pointer_size: 8,
            format: "ELF64".to_string(),
            calling_convention: CallingConvention::AArch64,
            ..Default::default()
        };
        apply_preview_cspec(&mut options);
        let sp = reg(0x08, 8);
        let x29 = reg(0x40e8, 8);
        let x30 = reg(0x40f0, 8);
        let x0 = reg(0x4000, 8);
        let slot = tmp(0xf000, 8);
        let mut ops = at(
            0x1000,
            vec![
                op(
                    0,
                    PcodeOpcode::IntAdd,
                    Some(sp.clone()),
                    vec![sp.clone(), imm(-32, 8)],
                ),
                op(
                    1,
                    PcodeOpcode::Store,
                    None,
                    vec![imm(3, 8), sp.clone(), x29.clone()],
                ),
                op(
                    2,
                    PcodeOpcode::IntAdd,
                    Some(slot.clone()),
                    vec![sp.clone(), imm(8, 8)],
                ),
                op(3, PcodeOpcode::Store, None, vec![imm(3, 8), slot, x30]),
            ],
        );
        ops.extend(at(
            0x1004,
            vec![op(4, PcodeOpcode::Copy, Some(x29), vec![sp])],
        ));
        ops.extend(at(
            0x1008,
            vec![op(5, PcodeOpcode::Copy, Some(x0), vec![imm(7, 8)])],
        ));
        let (frame_size, established, bias, _) =
            infer_entry_stack_layout(&pcode(ops), &options, None, false);
        assert_eq!(frame_size, 32);
        assert!(established, "`mov x29, sp` sets the frame pointer");
        assert_eq!(bias, -32 + 8, "the frame pointer is 32 bytes below entry");
    }

    #[test]
    fn x86_ebp_frame_is_established_with_the_canonical_bias() {
        let mut options = elf32_options(CallingConvention::X86_32, false);
        options.format = "PE".to_string();
        let esp = reg(0x10, 4);
        let ebp = reg(0x14, 4);
        let eax = reg(0x00, 4);
        let mut ops = at(
            0x1000,
            vec![
                op(
                    0,
                    PcodeOpcode::IntSub,
                    Some(esp.clone()),
                    vec![esp.clone(), imm(4, 4)],
                ),
                op(
                    1,
                    PcodeOpcode::Store,
                    None,
                    vec![imm(0x1b1, 4), esp.clone(), ebp.clone()],
                ),
            ],
        );
        ops.extend(at(
            0x1001,
            vec![op(2, PcodeOpcode::Copy, Some(ebp), vec![esp])],
        ));
        ops.extend(at(
            0x1003,
            vec![op(3, PcodeOpcode::Copy, Some(eax), vec![imm(7, 4)])],
        ));
        let (frame_size, established, bias, _) =
            infer_entry_stack_layout(&pcode(ops), &options, None, false);
        assert_eq!(frame_size, 4);
        assert!(established);
        assert_eq!(bias, 0);
    }

    /// `__chkstk` and `__alloca_probe` are the x86 Windows probes (the
    /// `x86win.cspec` callfixup): their size in `eax` and their net effect on
    /// the stack pointer are x86 facts. An ARM32 call to a routine of that
    /// name is an ordinary call, and the ARM cspec lists no probe.
    #[test]
    fn alloca_probe_is_not_assumed_on_arm32() {
        let mut options = MlilPreviewOptions {
            is_64bit: false,
            pointer_size: 4,
            format: "ELF".to_string(),
            calling_convention: CallingConvention::Arm32,
            ..Default::default()
        };
        apply_preview_cspec(&mut options);
        options
            .relocation_names
            .insert(0x1001, "__chkstk".to_string());
        let function = pcode(vec![
            op(0, PcodeOpcode::Copy, Some(reg(0, 4)), vec![imm(0x2000, 4)]),
            op(1, PcodeOpcode::Call, None, vec![imm(0x2000, 4)]),
            op(2, PcodeOpcode::Return, None, vec![reg(0x58, 4)]),
        ]);
        assert!(alloca_probe_call_addresses(&function, &options, None).is_empty());
        assert!(alloca_probe_fixup_call_addresses(&function, &options, None).is_empty());
    }

    /// Control: the same call under the i386 convention is the probe.
    #[test]
    fn alloca_probe_is_found_on_x86_32() {
        let mut options = MlilPreviewOptions {
            is_64bit: false,
            pointer_size: 4,
            format: "PE".to_string(),
            calling_convention: CallingConvention::X86_32,
            ..Default::default()
        };
        apply_preview_cspec(&mut options);
        options
            .relocation_names
            .insert(0x1001, "__chkstk".to_string());
        let function = pcode(vec![
            op(0, PcodeOpcode::Copy, Some(reg(0, 4)), vec![imm(0x2000, 4)]),
            op(1, PcodeOpcode::Call, None, vec![imm(0x2000, 4)]),
            op(2, PcodeOpcode::Return, None, vec![reg(0x58, 4)]),
        ]);
        assert!(alloca_probe_call_addresses(&function, &options, None).contains(&0x1001));
    }
}
