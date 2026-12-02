//! Host callouts emitted by the Cranelift JIT.
//!
//! These are the only bridge from compiled guest blocks into `Emulator` state.
//! The interpreter (`crate::interp`) shares `jit_call_other` with them.
//!
//! # Callback contract
//!
//! Every callback that takes a raw pointer is an `unsafe extern "C" fn`: a
//! non-null check cannot tell a live `Emulator` or a stack slot of the right
//! size from any other address, so the caller has to promise it. A caller
//! (compiled code, the interpreter, or a test) must guarantee that:
//!
//! - `emu_ptr` is null or points to a live `Emulator` that nothing else
//!   borrows for the duration of the call;
//! - a buffer pointer (`dst_ptr`, `src_ptr`, `args_ptr`) is null or valid for
//!   the `size` bytes / `argc` `u64`s the call names, which the JIT bounds by
//!   [`MAX_JIT_BULK_BYTES`] and [`MAX_JIT_CALLOTHER_ARGS`] at compile time
//!   (the callbacks re-check both bounds, but cannot check provenance).
//!
//! Safe code cannot hand a callback an arbitrary destination:
//!
//! ```compile_fail,E0133
//! use fission_emulator::jit::callbacks::jit_read_bytes;
//! jit_read_bytes(std::ptr::null_mut(), 0, 0, 0x10 as *mut u8, 16);
//! ```

use crate::core::Emulator;
use crate::jit::float_ops::{float_binop_with_policy, float_unop};
use crate::os::env::HleResult;
use crate::pcode::page_map::page_align_down;

/// Max direct TB chain depth (soft chaining, QEMU-inspired).
pub const MAX_CHAIN_DEPTH: u32 = 32;

/// Maximum host stack/slice buffer accepted by bulk byte JIT callbacks.
pub const MAX_JIT_BULK_BYTES: usize = crate::jit::compiler::MAX_JIT_STACK_BUFFER_BYTES as usize;

/// Maximum operand count accepted by `jit_call_other`.
pub const MAX_JIT_CALLOTHER_ARGS: usize = crate::jit::compiler::MAX_JIT_CALLOTHER_ARGS;

/// Maximum per-byte shadow propagation span tracked across a single varnode.
/// Widths above this cap record an explicit truncation in [`EmulatorMetrics`].
pub(crate) const MAX_SHADOW_BYTES: usize = 64;

/// Execute a JIT FFI callback body inside `catch_unwind` so a Rust panic can
/// never unwind across `extern "C"` JIT frames. On panic, marks `emu` halted
/// when `emu_ptr` is non-null and returns `default`.
#[inline]
fn guard_callback_unwind<R>(emu_ptr: *mut Emulator, default: R, f: impl FnOnce() -> R) -> R {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(value) => value,
        Err(_) => {
            if !emu_ptr.is_null() {
                // SAFETY: `emu_ptr` was non-null on entry to this synchronous callout.
                let emu = unsafe { &mut *emu_ptr };
                emu.halt_requested = true;
                emu.metrics
                    .exit_reason
                    .get_or_insert_with(|| "jit_callback_panic".to_string());
            }
            tracing::error!(
                "JIT callback panicked; halting guest execution cleanly instead of unwinding across FFI"
            );
            default
        }
    }
}

/// Enter a compiled host block pointer while holding NO live `&mut Emulator`
/// alias across the callee's execution.
#[inline]
fn call_chained_host_block(emu_ptr: *mut Emulator, host_ptr: *const u8) -> u64 {
    if emu_ptr.is_null() || host_ptr.is_null() {
        return 0;
    }
    {
        // SAFETY: `emu_ptr` is valid for synchronous JIT callouts and no other
        // `&Emulator`/`&mut Emulator` reference exists in this scope.
        let emu = unsafe { &mut *emu_ptr };
        emu.chain_depth = emu.chain_depth.saturating_add(1);
    }
    // SAFETY: `host_ptr` comes from `JitCache` (finalized `JITModule` function
    // with C signature `extern "C" fn(*mut Emulator) -> u64`) and is non-null.
    let func: extern "C" fn(*mut Emulator) -> u64 = unsafe { std::mem::transmute(host_ptr) };
    let result = func(emu_ptr);
    {
        // SAFETY: Callee finished and released its temporary `&mut Emulator`.
        let emu = unsafe { &mut *emu_ptr };
        emu.chain_depth = emu.chain_depth.saturating_sub(1);
    }
    result
}

// ── Generic address-space I/O (≤8 bytes as u64) ─────────────────────────────

/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_read_space(
    emu_ptr: *mut Emulator,
    space_id: u64,
    offset: u64,
    size: u64,
) -> u64 {
    if emu_ptr.is_null() {
        return 0;
    }
    guard_callback_unwind(emu_ptr, 0, || {
        // SAFETY: Non-null `emu_ptr` points to the active `Emulator` during TB execution.
        let emu = unsafe { &mut *emu_ptr };
        let size = (size as usize).min(8);
        if size == 0 {
            return 0;
        }
        // A fixed buffer, not a `Vec`: this runs on every guest memory access and
        // the allocator was the top of the profile because of it.
        let mut bytes = [0u8; 8];
        match emu.state.read_into(space_id, offset, &mut bytes[..size]) {
            Ok(()) => {
                let mut val = 0u64;
                for (i, &b) in bytes[..size].iter().enumerate() {
                    val |= (b as u64) << (i * 8);
                }
                if emu.observe.mem && emu.state.spaces_layout.is_ram(space_id) {
                    emu.notify_mem(offset, size as u32, false, val);
                }
                val
            }
            Err(error) => {
                emu.record_memory_fault("read", space_id, offset, size, error);
                0
            }
        }
    })
}

fn jit_write_space_inner(
    emu_ptr: *mut Emulator,
    space_id: u64,
    offset: u64,
    size: u64,
    val: u64,
    clear_shadow: bool,
) {
    if emu_ptr.is_null() {
        return;
    }
    guard_callback_unwind(emu_ptr, (), || {
        // SAFETY: Non-null `emu_ptr` points to the active `Emulator` during TB execution.
        let emu = unsafe { &mut *emu_ptr };
        let size = (size as usize).min(8);
        if size == 0 {
            return;
        }
        let bytes = val.to_le_bytes();
        let data = &bytes[..size];

        let smc_pages = if emu.state.spaces_layout.is_ram(space_id) {
            emu.state.page_map.exec_pages_in_range(offset, size)
        } else {
            Vec::new()
        };

        let write_result = if clear_shadow {
            emu.state.write_space(space_id, offset, data)
        } else {
            emu.state.write_space_concrete_only(space_id, offset, data)
        };
        if let Err(error) = write_result {
            emu.record_memory_fault("write", space_id, offset, size, error);
            return;
        }
        if clear_shadow && emu.observe.mem && emu.state.spaces_layout.is_ram(space_id) {
            emu.notify_mem(offset, size as u32, true, val);
        }

        for page in smc_pages {
            emu.jit_cache.invalidate_page(page_align_down(page));
        }
    });
}

/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_write_space(
    emu_ptr: *mut Emulator,
    space_id: u64,
    offset: u64,
    size: u64,
    val: u64,
) {
    jit_write_space_inner(emu_ptr, space_id, offset, size, val, true);
}

/// Flush cached unique-space SSA bytes into `MachineState` without clearing
/// shadow metadata previously propagated onto those unique varnodes.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_flush_unique_space(
    emu_ptr: *mut Emulator,
    space_id: u64,
    offset: u64,
    size: u64,
    val: u64,
) {
    jit_write_space_inner(emu_ptr, space_id, offset, size, val, false);
}

// ── Wide (>8B) bulk I/O via host buffer ──────────────────────────────────────
//
// Signature: jit_read_bytes(emu, space, offset, dst_ptr, size)
//            jit_write_bytes(emu, space, offset, src_ptr, size)
// Used for XMM/YMM and multi-chunk stores when size > 8.

/// Execute one p-code op from `emu.wide_ops` through the evaluator, or recover
/// its taint shadow after the compiled operation has produced a concrete value.
///
/// The 128-bit integer ops are not lowered by the compiler at all. They could
/// be -- Cranelift has an `I128` -- but the reason not to is agreement: these
/// are the ops both engines used to truncate to eight bytes, and having the
/// compiled path call the interpreting one makes a disagreement between them
/// impossible rather than merely tested for.
///
/// Returns 1 if the op could not be executed, which stops the block.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_wide_op(emu_ptr: *mut Emulator, index: u64) -> u64 {
    if emu_ptr.is_null() {
        return 1;
    }
    guard_callback_unwind(emu_ptr, 1, || {
        // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
        let emu = unsafe { &mut *emu_ptr };
        let Some(op) = emu.wide_ops.get(index as usize).cloned() else {
            tracing::error!("jit_wide_op: no op at index {index}");
            return 1;
        };

        // A vector userop is answered against whole varnodes rather than the
        // `&[u64]` the ordinary userop interface passes.
        if op.opcode == fission_pcode_ir::ir::PcodeOpcode::CallOther {
            if !crate::arch::vector::answer_vector_userop(emu, &op) {
                let name = op
                    .inputs
                    .first()
                    .and_then(|vn| emu.userop_map.get(&(vn.constant_val as u32)))
                    .cloned()
                    .unwrap_or_else(|| "<unknown>".into());
                emu.metrics.note_unhandled_userop(&name);
            }
            if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Symbolic)
                && let Some(out) = op.output.as_ref().filter(|o| !o.is_constant)
            {
                let n = (out.size as usize).min(MAX_SHADOW_BYTES) as u64;
                for i in 0..n {
                    emu.state.clear_shadow_memory(out.space_id, out.offset + i);
                }
            }
            emu.apply_taint_to_op(&op, None);
            return 0;
        }

        let sym_snap = matches!(emu.shadow_mode(), crate::observe::ShadowMode::Symbolic)
            .then(|| emu.snapshot_symbolic_op(&op));
        let mut evaluator =
            crate::pcode::eval::Evaluator::concrete(&mut emu.state, &mut emu.solver)
                .with_nan_policy(emu.arch.nan_policy);
        let handled = match evaluator.try_step_wide(&op) {
            Ok(handled) => handled,
            Err(e) => {
                tracing::warn!("jit_wide_op: {:?} failed: {e:#}", op.opcode);
                return 1;
            }
        };
        let unimplemented = evaluator.unimplemented;
        if let Some(opcode) = unimplemented {
            emu.metrics.note_unimplemented(opcode);
        }
        if let Some(ref snap) = sym_snap {
            emu.apply_symbolic_shadow_to_op(&op, snap);
        }
        emu.apply_taint_to_op(&op, None);
        if !handled {
            tracing::warn!("jit_wide_op: {:?} was not handled", op.opcode);
        }
        0
    })
}

/// Execute a `COPY` or `CAST` op atomically with pre-write shadow snapshotting.
///
/// Snapshots source shadow before concrete writeback (which clears destination
/// shadow bytes), performs bounded bulk read/write with SMC invalidation, and
/// applies per-byte symbolic or set-based taint provenance onto the destination.
///
/// Returns `1` on invalid buffer size or memory fault (stopping the TB).
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_wide_copy_with_shadow(emu_ptr: *mut Emulator, index: u64) -> u64 {
    if emu_ptr.is_null() {
        return 1;
    }
    guard_callback_unwind(emu_ptr, 1, || {
        // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
        let emu = unsafe { &mut *emu_ptr };
        let Some(op) = emu.wide_ops.get(index as usize).cloned() else {
            tracing::error!("jit_wide_copy_with_shadow: no op at index {index}");
            return 1;
        };
        let Some(out) = op.output.as_ref().filter(|o| !o.is_constant) else {
            return 0;
        };
        let Some(src) = op.inputs.first() else {
            return 0;
        };

        let out_len = out.size as usize;
        let src_len = src.size as usize;
        let copy_len = out_len.max(src_len);
        if copy_len > MAX_JIT_BULK_BYTES {
            emu.record_memory_fault(
                "wide copy",
                out.space_id,
                out.offset,
                copy_len,
                anyhow::anyhow!(
                    "wide copy size {copy_len} exceeds bounded JIT buffer ({MAX_JIT_BULK_BYTES})"
                ),
            );
            return 1;
        }
        if out_len == 0 {
            return 0;
        }

        // Snapshot source shadow before the concrete write clears overlapping destination bytes.
        let shadow_mode = emu.shadow_mode();
        let taint_snap = match shadow_mode {
            crate::observe::ShadowMode::Taint => {
                if out_len > MAX_SHADOW_BYTES || (!src.is_constant && src_len > MAX_SHADOW_BYTES) {
                    emu.metrics.note_shadow_width_truncation();
                }
                emu.snapshot_taint_op(&op, None)
            }
            crate::observe::ShadowMode::Symbolic | crate::observe::ShadowMode::Off => None,
        };
        let sym_snap: Option<Vec<Option<u32>>> = match shadow_mode {
            crate::observe::ShadowMode::Symbolic if !src.is_constant => {
                let n = src_len.min(MAX_SHADOW_BYTES);
                Some(
                    (0..n)
                        .map(|i| {
                            emu.state
                                .get_shadow_memory(src.space_id, src.offset + i as u64)
                        })
                        .collect(),
                )
            }
            _ => None,
        };

        let mut buf = vec![0u8; copy_len];
        if src.is_constant {
            let val_bytes = (src.constant_val as u64).to_le_bytes();
            let const_len = if src_len == 0 { 8 } else { src_len.min(8) }.min(out_len);
            buf[..const_len].copy_from_slice(&val_bytes[..const_len]);
        } else if src_len > 0 {
            match emu.state.read_space(src.space_id, src.offset, src_len) {
                Ok(bytes) => buf[..bytes.len()].copy_from_slice(&bytes),
                Err(error) => {
                    emu.record_memory_fault("wide read", src.space_id, src.offset, src_len, error);
                    return 1;
                }
            }
        }

        let smc_pages = if emu.state.spaces_layout.is_ram(out.space_id) {
            emu.state.page_map.exec_pages_in_range(out.offset, out_len)
        } else {
            Vec::new()
        };

        if let Err(error) = emu
            .state
            .write_space(out.space_id, out.offset, &buf[..out_len])
        {
            emu.record_memory_fault("wide write", out.space_id, out.offset, out_len, error);
            return 1;
        }
        if emu.observe.mem && emu.state.spaces_layout.is_ram(out.space_id) && out_len <= 8 {
            let mut le = [0u8; 8];
            le[..out_len].copy_from_slice(&buf[..out_len]);
            emu.notify_mem(out.offset, out.size, true, u64::from_le_bytes(le));
        }
        for page in smc_pages {
            emu.jit_cache.invalidate_page(page_align_down(page));
        }

        match shadow_mode {
            crate::observe::ShadowMode::Taint => {
                emu.apply_taint_to_op_with_snapshot(&op, None, taint_snap.as_ref());
            }
            crate::observe::ShadowMode::Symbolic => {
                apply_shadow_copy_from_snapshot(
                    emu,
                    out.space_id,
                    out.offset,
                    u64::from(out.size),
                    sym_snap.as_deref(),
                    u64::from(src.size),
                    false,
                );
            }
            crate::observe::ShadowMode::Off => {}
        }
        0
    })
}

/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_read_bytes(
    emu_ptr: *mut Emulator,
    space_id: u64,
    offset: u64,
    dst_ptr: *mut u8,
    size: u64,
) {
    if emu_ptr.is_null() || dst_ptr.is_null() || size == 0 {
        return;
    }
    guard_callback_unwind(emu_ptr, (), || {
        // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
        let emu = unsafe { &mut *emu_ptr };
        let Ok(size_usize) = usize::try_from(size) else {
            emu.record_memory_fault(
                "wide read",
                space_id,
                offset,
                MAX_JIT_BULK_BYTES,
                anyhow::anyhow!("wide read size overflow: {size}"),
            );
            return;
        };
        if size_usize > MAX_JIT_BULK_BYTES {
            emu.record_memory_fault(
                "wide read",
                space_id,
                offset,
                MAX_JIT_BULK_BYTES,
                anyhow::anyhow!(
                    "wide read size {size_usize} exceeds bounded JIT buffer ({MAX_JIT_BULK_BYTES})"
                ),
            );
            return;
        }
        // SAFETY: `dst_ptr` is non-null and JIT compiler allocated a stack slot
        // of at least `size_usize <= MAX_JIT_BULK_BYTES` bytes.
        let dst = unsafe { std::slice::from_raw_parts_mut(dst_ptr, size_usize) };
        match emu.state.read_space(space_id, offset, size_usize) {
            Ok(bytes) => {
                let n = bytes.len().min(size_usize);
                dst[..n].copy_from_slice(&bytes[..n]);
                if n < size_usize {
                    dst[n..].fill(0);
                }
            }
            Err(error) => {
                emu.record_memory_fault("wide read", space_id, offset, size_usize, error);
                dst.fill(0);
            }
        }
    });
}

/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_write_bytes(
    emu_ptr: *mut Emulator,
    space_id: u64,
    offset: u64,
    src_ptr: *const u8,
    size: u64,
) {
    if emu_ptr.is_null() || src_ptr.is_null() || size == 0 {
        return;
    }
    guard_callback_unwind(emu_ptr, (), || {
        // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
        let emu = unsafe { &mut *emu_ptr };
        let Ok(size_usize) = usize::try_from(size) else {
            emu.record_memory_fault(
                "wide write",
                space_id,
                offset,
                MAX_JIT_BULK_BYTES,
                anyhow::anyhow!("wide write size overflow: {size}"),
            );
            return;
        };
        if size_usize > MAX_JIT_BULK_BYTES {
            emu.record_memory_fault(
                "wide write",
                space_id,
                offset,
                MAX_JIT_BULK_BYTES,
                anyhow::anyhow!(
                    "wide write size {size_usize} exceeds bounded JIT buffer ({MAX_JIT_BULK_BYTES})"
                ),
            );
            return;
        }
        // SAFETY: `src_ptr` is non-null and points to a readable buffer of
        // `size_usize <= MAX_JIT_BULK_BYTES` bytes in the caller JIT frame.
        let src = unsafe { std::slice::from_raw_parts(src_ptr, size_usize) };

        let smc_pages = if emu.state.spaces_layout.is_ram(space_id) {
            emu.state.page_map.exec_pages_in_range(offset, size_usize)
        } else {
            Vec::new()
        };

        if let Err(error) = emu.state.write_space(space_id, offset, src) {
            emu.record_memory_fault("wide write", space_id, offset, size_usize, error);
            return;
        }

        for page in smc_pages {
            emu.jit_cache.invalidate_page(page_align_down(page));
        }
    });
}

// ── Float callouts ──────────────────────────────────────────────────────────

#[unsafe(no_mangle)]
pub extern "C" fn jit_float_binop(op: u32, size: u32, policy: u32, a: u64, b: u64) -> u64 {
    float_binop_with_policy(op, size, crate::arch::NanPolicy::from_u32(policy), a, b)
}

#[unsafe(no_mangle)]
pub extern "C" fn jit_float_unop(op: u32, in_size: u32, out_size: u32, a: u64) -> u64 {
    float_unop(op, in_size, out_size, a)
}

/// Integer flag ops: kind 0=CARRY, 1=SCARRY, 2=SBORROW.
#[unsafe(no_mangle)]
pub extern "C" fn jit_int_flag(kind: u32, size: u32, a: u64, b: u64) -> u64 {
    crate::jit::float_ops::int_flag_op(kind, size, a, b)
}

// ── Instruction accounting + chaining ───────────────────────────────────────

/// Count one guest instruction inside a multi-instruction TB.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_count_insn(emu_ptr: *mut Emulator, pc: u64, len: u32) {
    if emu_ptr.is_null() {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator` during TB execution.
    let emu = unsafe { &mut *emu_ptr };
    emu.note_guest_instruction(pc, len);
    emu.inst_count = emu.inst_count.saturating_add(1);
    if let Some(m) = emu.max_inst {
        if emu.inst_count >= m && emu.metrics.exit_reason.is_none() {
            emu.metrics.exit_reason = Some("max_inst".into());
        }
    }
}

/// A translation block was entered.
///
/// Emitted at the block's own entry, and only when some observer asked for
/// `block` -- a run nobody watches compiles without this call at all.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_observe_block(emu_ptr: *mut Emulator, pc: u64) {
    if emu_ptr.is_null() {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    emu.notify_block(pc);
}

/// One guest instruction is about to execute.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_observe_insn(emu_ptr: *mut Emulator, pc: u64) {
    if emu_ptr.is_null() {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    emu.notify_insn(pc);
}

/// An indirect call or jump is about to leave the instruction at `site`.
///
/// Emitted only when some observer asked for `indirect`. `kind` is zero for a
/// call and one for a jump.
///
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_observe_indirect(
    emu_ptr: *mut Emulator,
    site: u64,
    site_len: u64,
    target: u64,
    kind: u64,
) {
    // SAFETY: compiled blocks pass the live emulator that entered them, and
    // hold no other borrow of it across the call.
    let emu = unsafe { &mut *emu_ptr };
    let kind = if kind == 0 {
        crate::observe::IndirectKind::Call
    } else {
        crate::observe::IndirectKind::Jump
    };
    emu.notify_indirect(site, site_len as u32, target, kind);
}

/// P-code ops a budgeted run may execute before the livelock fuse trips.
///
/// Generous per guest instruction, because one instruction legitimately can be
/// a loop -- the `REP` string forms, and the bit-scan family's own
/// `<loopbegin>`/`<loopend>` walk.
pub(crate) fn pcode_budget(max_inst: u64) -> u64 {
    max_inst.saturating_mul(2048).max(16_384)
}

/// Count one p-code op (detects infinite relative CBRANCH loops inside a TB).
///
/// Returns 1 when the TB should exit early (guest insn budget or pcode fuse).
/// Does **not** set `halt_requested` for `max_inst` (process exit stays separate).
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_count_pcode(emu_ptr: *mut Emulator) -> u64 {
    if emu_ptr.is_null() {
        return 1;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    if emu.memory_fault.is_some() {
        return 1;
    }
    emu.pcode_ops = emu.pcode_ops.saturating_add(1);
    if emu.halt_requested {
        return 1;
    }
    if let Some(m) = emu.max_inst {
        // `jit_count_insn` counts an instruction as it starts, so the m-th
        // instruction's own ops run with the count already at m. Stopping at
        // `>= m` ended every budgeted block one instruction short.
        if emu.inst_count > m {
            if emu.metrics.exit_reason.is_none() {
                emu.metrics.exit_reason = Some("max_inst".into());
            }
            return 1;
        }
        // Tight fuse: pcode ops under a budgeted run (livelock protection).
        if emu.pcode_ops >= pcode_budget(m) {
            if emu.metrics.exit_reason.is_none() {
                emu.metrics.exit_reason = Some("pcode_budget".into());
            }
            // `emu.pc` is still this block's entry -- it only advances when a
            // block returns -- so this names the block that livelocked, not
            // the one the run happens to reach when it notices.
            emu.pcode_budget_pc.get_or_insert(emu.pc);
            return 1;
        }
    }
    0
}

/// Whether a block exit must return to the dispatcher instead of chaining.
///
/// Not just "is the budget spent": a compiled block runs whole, so entering
/// one with fewer instructions left than it holds overran the budget -- by
/// one in 16-26% of sampled budgets, since most blocks end at a memory access
/// and the p-code fuse there let one more instruction count. Chaining is only
/// safe while at least `MAX_TB_INSNS` remain, which is the same test the
/// dispatcher applies before running a block (`Emulator::run_instruction`);
/// below it, the dispatcher runs exactly what is left.
#[inline]
fn must_return_to_dispatcher(emu: &Emulator) -> bool {
    emu.halt_requested
        || emu.memory_fault.is_some()
        || emu
            .max_inst
            .is_some_and(|m| m.saturating_sub(emu.inst_count) < crate::core::MAX_TB_INSNS as u64)
}

/// Soft direct chaining: if `next_pc` is already compiled, enter it (bounded depth).
/// Returns the final next PC once chaining stops (miss or depth limit).
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_chain(emu_ptr: *mut Emulator, next_pc: u64) -> u64 {
    if emu_ptr.is_null() {
        return next_pc;
    }
    guard_callback_unwind(emu_ptr, next_pc, || {
        // Magic HLE range: never chain into stubs.
        if next_pc >= 0xFFFFFFF0_00000000 {
            return next_pc;
        }
        let host_ptr = {
            // SAFETY: Non-null `emu_ptr` is uniquely borrowed only for this check
            // and dropped before calling the chained TB.
            let emu = unsafe { &mut *emu_ptr };
            if must_return_to_dispatcher(emu) || emu.halt_requested || emu.sym_stop_requested {
                return next_pc;
            }
            if emu.chain_depth >= MAX_CHAIN_DEPTH {
                return next_pc;
            }
            emu.jit_cache.lookup(next_pc).map(|b| b.host_func_ptr)
        };
        let Some(host_ptr) = host_ptr.filter(|p| !p.is_null()) else {
            return next_pc;
        };
        call_chained_host_block(emu_ptr, host_ptr)
    })
}

/// TB exit: hard-chain to `next_pc` if a host entry is published in the
/// global chain table (covers **fallthrough and absolute** branch/call targets).
/// Falls back to soft [`jit_chain`] / return of `next_pc`.
///
/// When TTD is recording, chaining is disabled so the outer run loop can take
/// snapshots at TB boundaries (Phase D: TTD over JIT segments).
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_exit_tb(emu_ptr: *mut Emulator, next_pc: u64) -> u64 {
    if emu_ptr.is_null() {
        return next_pc;
    }
    guard_callback_unwind(emu_ptr, next_pc, || {
        enum ChainAction {
            Return(u64),
            HardChain(*const u8),
            SoftChain(u64),
        }

        let action = {
            // SAFETY: Uniquely borrow `emu_ptr` only inside this scope so NO
            // `&mut Emulator` alias remains live when entering a chained TB.
            let emu = unsafe { &mut *emu_ptr };
            if emu.halt_requested || must_return_to_dispatcher(emu) {
                ChainAction::Return(next_pc)
            } else {
                // Honor PC rewrite from syscalls like rt_sigreturn.
                let next_pc = emu.pc_override.take().unwrap_or(next_pc);
                if std::mem::take(&mut emu.task_switch_requested)
                    || next_pc >= 0xFFFFFFF0_00000000
                    || emu.sym_stop_requested
                    || (emu.ttd_snapshot_interval > 0 && emu.ttd.is_recording())
                    || emu.is_breakpoint(next_pc)
                    || emu.watch_pending()
                    || emu.chain_depth >= MAX_CHAIN_DEPTH
                {
                    ChainAction::Return(next_pc)
                } else if let Some(host) = emu.jit_cache.hard_chain_host(next_pc) {
                    if host.is_null() {
                        ChainAction::Return(next_pc)
                    } else {
                        emu.metrics.hard_chains += 1;
                        ChainAction::HardChain(host)
                    }
                } else {
                    if emu.jit_cache.lookup(next_pc).is_some() {
                        emu.metrics.soft_chains += 1;
                    }
                    ChainAction::SoftChain(next_pc)
                }
            }
        };

        match action {
            ChainAction::Return(pc) => pc,
            ChainAction::HardChain(host) => call_chained_host_block(emu_ptr, host),
            // SAFETY: this callback's own contract covers `emu_ptr`, and no
            // `&mut Emulator` from the scope above is still live.
            ChainAction::SoftChain(pc) => unsafe { jit_chain(emu_ptr, pc) },
        }
    })
}

// Legacy wrappers (register/memory fixed spaces — prefer jit_*_space).
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_read_register(emu_ptr: *mut Emulator, offset: u64, size: u64) -> u64 {
    if emu_ptr.is_null() {
        return 0;
    }
    let space_id = {
        // SAFETY: Short-lived shared borrow dropped before calling `jit_read_space`.
        let emu = unsafe { &*emu_ptr };
        emu.state.register_space()
    };
    // SAFETY: forwards this callback's own contract unchanged.
    unsafe { jit_read_space(emu_ptr, space_id, offset, size) }
}

/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_write_register(
    emu_ptr: *mut Emulator,
    offset: u64,
    size: u64,
    val: u64,
) {
    if emu_ptr.is_null() {
        return;
    }
    let space_id = {
        // SAFETY: Short-lived shared borrow dropped before calling `jit_write_space`.
        let emu = unsafe { &*emu_ptr };
        emu.state.register_space()
    };
    // SAFETY: forwards this callback's own contract unchanged.
    unsafe { jit_write_space(emu_ptr, space_id, offset, size, val) };
}

/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_read_memory(emu_ptr: *mut Emulator, offset: u64, size: u64) -> u64 {
    if emu_ptr.is_null() {
        return 0;
    }
    let space_id = {
        // SAFETY: Short-lived shared borrow dropped before calling `jit_read_space`.
        let emu = unsafe { &*emu_ptr };
        emu.state.ram_space()
    };
    // SAFETY: forwards this callback's own contract unchanged.
    unsafe { jit_read_space(emu_ptr, space_id, offset, size) }
}

/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_write_memory(
    emu_ptr: *mut Emulator,
    offset: u64,
    size: u64,
    val: u64,
) {
    if emu_ptr.is_null() {
        return;
    }
    let space_id = {
        // SAFETY: Short-lived shared borrow dropped before calling `jit_write_space`.
        let emu = unsafe { &*emu_ptr };
        emu.state.ram_space()
    };
    // SAFETY: forwards this callback's own contract unchanged.
    unsafe { jit_write_space(emu_ptr, space_id, offset, size, val) };
}

// ── Host register file (zero-callout loads) ──────────────────────────────────

/// Base pointer of the contiguous host register mirror (`MachineState::host_reg_file`).
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_host_reg_base(emu_ptr: *mut Emulator) -> u64 {
    if emu_ptr.is_null() {
        return 0;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    emu.state.host_reg_file_ptr() as u64
}

// ── Shadow / taint propagation (concolic) ────────────────────────────────────

/// Apply per-byte shadow propagation from a pre-write source snapshot onto `dst`.
///
/// Used identically by both the compiled JIT path and the interpreter so copy,
/// cast, width-extension, overlap, and constant-clearing contracts agree.
pub(crate) fn apply_shadow_copy_from_snapshot(
    emu: &mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    src_snapshot: Option<&[Option<u32>]>,
    src_sz: u64,
    extend_high: bool,
) {
    if dst_sp == 0 {
        return;
    }
    if (dst_sz as usize) > MAX_SHADOW_BYTES
        || (src_snapshot.is_some() && (src_sz as usize) > MAX_SHADOW_BYTES)
    {
        emu.metrics.note_shadow_width_truncation();
    }
    let n = (dst_sz as usize).min(MAX_SHADOW_BYTES);
    match src_snapshot {
        None => {
            for i in 0..n {
                emu.state.clear_shadow_memory(dst_sp, dst_off + i as u64);
            }
        }
        Some(snap) => {
            let first = snap.first().copied().flatten();
            let src_limit = (src_sz as usize).min(n);
            for i in 0..n {
                let node = if i < src_limit {
                    snap.get(i).copied().flatten().or(first)
                } else if extend_high {
                    first
                } else {
                    None
                };
                match node {
                    Some(id) => emu.state.set_shadow_memory(dst_sp, dst_off + i as u64, id),
                    None => emu.state.clear_shadow_memory(dst_sp, dst_off + i as u64),
                }
            }
        }
    }
}

/// Copy shadow from `src` varnode to `dst` (COPY). Clears dst if src is concrete.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_shadow_copy(
    emu_ptr: *mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    src_sp: u64,
    src_off: u64,
) {
    if emu_ptr.is_null() || dst_sp == 0 {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    let n = (dst_sz as usize).min(MAX_SHADOW_BYTES);
    // Taint is per byte: byte `i` of the copy is byte `i` of the source. A
    // byte of the source with no node of its own takes byte 0's, as LOAD does.
    // Read every source byte before writing any, since the two can overlap.
    let snap: Option<Vec<Option<u32>>> = (src_sp != 0).then(|| {
        (0..n)
            .map(|i| emu.state.get_shadow_memory(src_sp, src_off + i as u64))
            .collect()
    });
    apply_shadow_copy_from_snapshot(emu, dst_sp, dst_off, dst_sz, snap.as_deref(), dst_sz, false);
}

/// Propagate per-byte shadow from `src` to `dst` across width extensions
/// (`IntZExt`/`IntSExt`), filling extended high bytes from source byte 0 to match
/// the interpreter. Clears `dst` if `src` is constant/concrete.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_shadow_extend(
    emu_ptr: *mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    src_sp: u64,
    src_off: u64,
    src_sz: u64,
) {
    if emu_ptr.is_null() || dst_sp == 0 {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    let n_src = (src_sz as usize).min(MAX_SHADOW_BYTES);
    let snap: Option<Vec<Option<u32>>> = (src_sp != 0).then(|| {
        (0..n_src)
            .map(|i| emu.state.get_shadow_memory(src_sp, src_off + i as u64))
            .collect()
    });
    apply_shadow_copy_from_snapshot(emu, dst_sp, dst_off, dst_sz, snap.as_deref(), src_sz, true);
}

/// Clear per-byte shadow metadata on `dst` for ops without a symbolic model so
/// stale temporary or register shadows never leak into downstream ops.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_shadow_clear(
    emu_ptr: *mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
) {
    if emu_ptr.is_null() || dst_sp == 0 {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    let n = (dst_sz as usize).min(MAX_SHADOW_BYTES) as u64;
    for i in 0..n {
        emu.state.clear_shadow_memory(dst_sp, dst_off + i);
    }
}

/// After LOAD: propagate memory-value and tainted-address provenance to dst.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_shadow_load(
    emu_ptr: *mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    mem_sp: u64,
    addr: u64,
    addr_sp: u64,
    addr_off: u64,
    addr_size: u64,
) {
    if emu_ptr.is_null() || dst_sp == 0 {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    let n = (dst_sz as usize).min(64) as u64;
    if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
        let pointer_size = (addr_size as usize).min(64) as u64;
        let mut pointer_data = None;
        let mut pointer_control = None;
        for offset in 0..pointer_size {
            let pointer_set = if addr_sp == 0 {
                None
            } else {
                emu.state.get_shadow_memory(addr_sp, addr_off + offset)
            };
            let direct = pointer_set.and_then(|set| emu.taint.data_projection(set));
            pointer_data = emu.taint.union(pointer_data, direct);
            let implicit = pointer_set.and_then(|set| emu.taint.control_projection(set));
            pointer_control = emu.taint.union(pointer_control, implicit);
        }
        let active = emu.taint.active_control_set();
        let control = emu.taint.union(active, pointer_control);
        for i in 0..n {
            let node = emu
                .state
                .get_shadow_memory(mem_sp, addr + i)
                .or_else(|| emu.state.get_shadow_memory(mem_sp, addr));
            let data = node.and_then(|set| emu.taint.data_projection(set));
            let data = emu.taint.union(data, pointer_data);
            let memory_control = node.and_then(|set| emu.taint.control_projection(set));
            let combined = emu.taint.union(control, memory_control);
            let merged = emu.taint.union(data, combined);
            if let Some(set) = merged {
                emu.state.set_shadow_memory(dst_sp, dst_off + i, set);
            } else {
                emu.state.clear_shadow_memory(dst_sp, dst_off + i);
            }
        }
        return;
    }
    let node = emu.state.get_shadow_memory(mem_sp, addr);
    for i in 0..n {
        if let Some(id) = node {
            // Prefer per-byte shadow when present.
            let b = emu.state.get_shadow_memory(mem_sp, addr + i).unwrap_or(id);
            emu.state.set_shadow_memory(dst_sp, dst_off + i, b);
        } else {
            emu.state.clear_shadow_memory(dst_sp, dst_off + i);
        }
    }
}

/// After STORE: propagate value, address, and active-control provenance to memory.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_shadow_store(
    emu_ptr: *mut Emulator,
    mem_sp: u64,
    addr: u64,
    size: u64,
    val_sp: u64,
    val_off: u64,
    ptr_sp: u64,
    ptr_off: u64,
    ptr_size: u64,
) {
    if emu_ptr.is_null() {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    let node = if val_sp == 0 {
        None
    } else {
        emu.state.get_shadow_memory(val_sp, val_off)
    };
    let n = (size as usize).min(64) as u64;
    if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
        let value_control = node.and_then(|set| emu.taint.control_projection(set));
        let pointer_size = (ptr_size as usize).min(64) as u64;
        let mut pointer_data = None;
        let mut pointer_control = None;
        for offset in 0..pointer_size {
            let pointer_set = if ptr_sp == 0 {
                None
            } else {
                emu.state.get_shadow_memory(ptr_sp, ptr_off + offset)
            };
            let direct = pointer_set.and_then(|set| emu.taint.data_projection(set));
            pointer_data = emu.taint.union(pointer_data, direct);
            let implicit = pointer_set.and_then(|set| emu.taint.control_projection(set));
            pointer_control = emu.taint.union(pointer_control, implicit);
        }
        let active = emu.taint.active_control_set();
        let active = emu.taint.union(active, value_control);
        let active = emu.taint.union(active, pointer_control);
        for i in 0..n {
            let value_set = if val_sp == 0 {
                None
            } else {
                emu.state.get_shadow_memory(val_sp, val_off + i)
            };
            let data = value_set.and_then(|set| emu.taint.data_projection(set));
            let data = emu.taint.union(data, pointer_data);
            let value_control = value_set.and_then(|set| emu.taint.control_projection(set));
            let mut byte_control = emu.taint.union(active, value_control);
            byte_control = emu.taint.union(byte_control, pointer_control);
            let merged = emu.taint.union(data, byte_control);
            if let Some(set) = merged {
                emu.state.set_shadow_memory(mem_sp, addr + i, set);
            } else {
                emu.state.clear_shadow_memory(mem_sp, addr + i);
            }
        }
        emu.invalidate_control_reconvergence_for_write(mem_sp, addr, size);
        return;
    }
    for i in 0..n {
        if let Some(id) = node {
            emu.state.set_shadow_memory(mem_sp, addr + i, id);
        } else {
            emu.state.clear_shadow_memory(mem_sp, addr + i);
        }
    }
}

/// Binary ALU op kinds for full symbolic AST construction on the JIT path.
#[repr(u32)]
#[derive(Clone, Copy, Debug)]
pub enum SymBinOpKind {
    Add = 0,
    Sub = 1,
    Mul = 2,
    And = 3,
    Or = 4,
    Xor = 5,
    Eq = 6,
    Neq = 7,
    Ult = 8,
    Ule = 9,
    Slt = 10,
    Sle = 11,
    /// Float binops: mint a fresh symbolic Var (no IEEE theory in solver).
    FloatAdd = 20,
    FloatSub = 21,
    FloatMul = 22,
    FloatDiv = 23,
    FloatEq = 24,
    FloatNeq = 25,
    FloatLt = 26,
    FloatLe = 27,
}

/// Unary / float op kinds for symbolic AST on the JIT path.
#[repr(u32)]
#[derive(Clone, Copy, Debug)]
pub enum SymUnOpKind {
    /// Bitwise not (INT_NEGATE)
    Not = 0,
    /// Two's complement negate (INT_2COMP)
    Neg = 1,
    /// Boolean not (BOOL_NEGATE)
    BoolNot = 2,
    /// Float ops: no IEEE AST in solver yet — mint a fresh symbolic Var leaf.
    FloatNeg = 10,
    FloatAbs = 11,
    FloatSqrt = 12,
    FloatNan = 13,
    FloatCeil = 14,
    FloatFloor = 15,
    FloatRound = 16,
    FloatTrunc = 17,
    FloatInt2Float = 18,
    FloatFloat2Float = 19,
    FloatAdd = 20,
    FloatSub = 21,
    FloatMul = 22,
    FloatDiv = 23,
    FloatEq = 24,
    FloatNeq = 25,
    FloatLt = 26,
    FloatLe = 27,
}

/// Binary ALU: if either input is tainted, build a full [`SymExpr`] AST node
/// (not merely taint-id union) and attach it to the destination varnode.
///
/// Concrete values are supplied so untainted inputs become `Const` leaves.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_shadow_binop(
    emu_ptr: *mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    a_sp: u64,
    a_off: u64,
    a_val: u64,
    a_size: u64,
    b_sp: u64,
    b_off: u64,
    b_val: u64,
    b_size: u64,
    op_kind: u32,
) {
    if emu_ptr.is_null() || dst_sp == 0 {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    let a_node = if a_sp == 0 {
        None
    } else {
        emu.state.get_shadow_memory(a_sp, a_off)
    };
    let b_node = if b_sp == 0 {
        None
    } else {
        emu.state.get_shadow_memory(b_sp, b_off)
    };
    if a_node.is_none() && b_node.is_none() {
        let n = (dst_sz as usize).min(64) as u64;
        for i in 0..n {
            emu.state.clear_shadow_memory(dst_sp, dst_off + i);
        }
        return;
    }

    // Taint asks only which sources a byte derives from, so combining two
    // values is a set union -- no solver, no expression to allocate. The
    // symbolic domain below answers a harder question and pays for it.
    if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
        let merged = emu.taint.union(a_node, b_node);
        let n = (dst_sz as usize).min(64) as u64;
        for i in 0..n {
            match merged {
                Some(id) => {
                    emu.state.set_shadow_memory(dst_sp, dst_off + i, id);
                }
                None => {
                    emu.state.clear_shadow_memory(dst_sp, dst_off + i);
                }
            }
        }
        return;
    }

    use fission_solver::SymExpr;
    let a_width_bits = crate::bit_width_from_byte_size((a_size as u32).clamp(1, 8));
    let b_width_bits = crate::bit_width_from_byte_size((b_size as u32).clamp(1, 8));
    let a_expr = a_node
        .and_then(|id| emu.solver.nodes().get(&id).cloned())
        .unwrap_or_else(|| SymExpr::new_const(a_val, a_width_bits));
    let b_expr = b_node
        .and_then(|id| emu.solver.nodes().get(&id).cloned())
        .unwrap_or_else(|| SymExpr::new_const(b_val, b_width_bits));

    let new_expr = match op_kind {
        x if x == SymBinOpKind::Add as u32 => SymExpr::new_add(a_expr, b_expr),
        x if x == SymBinOpKind::Sub as u32 => SymExpr::new_sub(a_expr, b_expr),
        x if x == SymBinOpKind::Mul as u32 => SymExpr::Mul(Box::new(a_expr), Box::new(b_expr)),
        x if x == SymBinOpKind::And as u32 => SymExpr::new_and(a_expr, b_expr),
        x if x == SymBinOpKind::Or as u32 => SymExpr::Or(Box::new(a_expr), Box::new(b_expr)),
        x if x == SymBinOpKind::Xor as u32 => SymExpr::new_xor(a_expr, b_expr),
        x if x == SymBinOpKind::Eq as u32 => SymExpr::new_eq(a_expr, b_expr),
        x if x == SymBinOpKind::Neq as u32 => SymExpr::new_neq(a_expr, b_expr),
        x if x == SymBinOpKind::Ult as u32 => SymExpr::new_ult(a_expr, b_expr),
        x if x == SymBinOpKind::Ule as u32 => SymExpr::Ule(Box::new(a_expr), Box::new(b_expr)),
        x if x == SymBinOpKind::Slt as u32 => SymExpr::new_slt(a_expr, b_expr),
        x if x == SymBinOpKind::Sle as u32 => SymExpr::new_sle(a_expr, b_expr),
        x if x == SymBinOpKind::FloatAdd as u32 => SymExpr::new_fadd(a_expr, b_expr),
        x if x == SymBinOpKind::FloatSub as u32 => SymExpr::new_fsub(a_expr, b_expr),
        x if x == SymBinOpKind::FloatMul as u32 => SymExpr::new_fmul(a_expr, b_expr),
        x if x == SymBinOpKind::FloatDiv as u32 => SymExpr::new_fdiv(a_expr, b_expr),
        x if x == SymBinOpKind::FloatEq as u32 => SymExpr::new_feq(a_expr, b_expr),
        x if x == SymBinOpKind::FloatNeq as u32 => SymExpr::new_fneq(a_expr, b_expr),
        x if x == SymBinOpKind::FloatLt as u32 => SymExpr::new_flt(a_expr, b_expr),
        x if x == SymBinOpKind::FloatLe as u32 => SymExpr::new_fle(a_expr, b_expr),
        _ => {
            // Unknown op: fall back to first taint id (legacy union).
            let id = a_node.or(b_node).unwrap();
            let n = (dst_sz as usize).min(64) as u64;
            for i in 0..n {
                emu.state.set_shadow_memory(dst_sp, dst_off + i, id);
            }
            return;
        }
    };
    let new_id = emu.solver.register_node(new_expr);
    let n = (dst_sz as usize).min(64) as u64;
    for i in 0..n {
        emu.state.set_shadow_memory(dst_sp, dst_off + i, new_id);
    }
}

/// Unary int / float: build AST when the input is tainted.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_shadow_unop(
    emu_ptr: *mut Emulator,
    dst_sp: u64,
    dst_off: u64,
    dst_sz: u64,
    a_sp: u64,
    a_off: u64,
    a_val: u64,
    a_size: u64,
    op_kind: u32,
) {
    if emu_ptr.is_null() || dst_sp == 0 {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    let a_node = if a_sp == 0 {
        None
    } else {
        emu.state.get_shadow_memory(a_sp, a_off)
    };
    if a_node.is_none() {
        let n = (dst_sz as usize).min(64) as u64;
        for i in 0..n {
            emu.state.clear_shadow_memory(dst_sp, dst_off + i);
        }
        return;
    }
    // A unary op cannot add a source, so under taint the label passes through
    // unchanged -- `~x` derives from whatever `x` derived from.
    if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
        if let Some(id) = a_node {
            let n = (dst_sz as usize).min(64) as u64;
            for i in 0..n {
                emu.state.set_shadow_memory(dst_sp, dst_off + i, id);
            }
        }
        return;
    }
    use fission_solver::SymExpr;
    let a_width_bits = crate::bit_width_from_byte_size((a_size as u32).clamp(1, 8));
    let a_expr = a_node
        .and_then(|id| emu.solver.nodes().get(&id).cloned())
        .unwrap_or_else(|| SymExpr::new_const(a_val, a_width_bits));

    let new_expr = match op_kind {
        x if x == SymUnOpKind::Not as u32 => SymExpr::new_not(a_expr),
        x if x == SymUnOpKind::Neg as u32 => {
            SymExpr::new_sub(SymExpr::new_const(0, a_width_bits), a_expr)
        }
        x if x == SymUnOpKind::BoolNot as u32 => SymExpr::new_eq(a_expr, SymExpr::new_const(0, 1)),
        x if x == SymUnOpKind::FloatNeg as u32 => SymExpr::new_fneg(a_expr),
        x if x == SymUnOpKind::FloatAbs as u32 => SymExpr::new_fabs(a_expr),
        x if x == SymUnOpKind::FloatSqrt as u32 => SymExpr::new_fsqrt(a_expr),
        x if x == SymUnOpKind::FloatNan as u32 => SymExpr::new_fisnan(a_expr),
        // Ceil/Floor/Round/Trunc/casts: keep as float-sorted symbolic leaf for now.
        x if (14..=19).contains(&x) => {
            let name = format!("fsym_{op_kind}_{}", a_node.unwrap_or(0));
            let out_width_bits = crate::bit_width_from_byte_size((dst_sz as u32).clamp(1, 8));
            SymExpr::new_float_var(&name, out_width_bits)
        }
        _ => a_expr,
    };
    let new_id = emu.solver.register_node(new_expr);
    let n = (dst_sz as usize).min(64) as u64;
    for i in 0..n {
        emu.state.set_shadow_memory(dst_sp, dst_off + i, new_id);
    }
}

// ── Symbolic gate (concolic) ─────────────────────────────────────────────────

/// If the condition varnode is tainted (shadow live), record a [`SymBranch`]
/// and request a stop so `SimulationManager` can fork. Returns 1 when stopped.
///
/// Concrete-only conditions return 0 and leave control to normal CBranch IR.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_sym_cbranch_gate(
    emu_ptr: *mut Emulator,
    branch_pc: u64,
    cond_val: u64,
    cond_space: u64,
    cond_offset: u64,
    taken_addr: u64,
    not_taken_addr: u64,
) -> u64 {
    if emu_ptr.is_null() {
        return 0;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    emu.note_tainted_conditional_branch(
        branch_pc,
        cond_space,
        cond_offset,
        taken_addr,
        not_taken_addr,
    );
    if cond_space == 0 {
        return 0;
    }
    let Some(node) = emu.state.get_shadow_memory(cond_space, cond_offset) else {
        return 0;
    };
    let taken = cond_val != 0;
    emu.sym_events.push(crate::core::SymBranch {
        step_index: emu.inst_count,
        pc: branch_pc,
        condition_val_taken: taken,
        condition_node: Some(node),
        alt_rel_idx: None,
        alt_addr: Some(if taken { not_taken_addr } else { taken_addr }),
    });
    // Only stop the run when concolic exploration is enabled; otherwise keep
    // following the concrete path (tainted stdin in normal sandbox).
    if emu.concolic_stop_on_branch {
        emu.sym_stop_requested = true;
        tracing::debug!(
            "Symbolic CBranch gate STOP: node={} taken={} pc=0x{:X}",
            node,
            taken,
            emu.pc
        );
        1
    } else {
        tracing::debug!(
            "Symbolic CBranch gate record-only: node={} taken={} pc=0x{:X}",
            node,
            taken,
            emu.pc
        );
        0
    }
}

/// Rebuild data/control provenance after a p-code output operation. The op is
/// in the emulator's append-only JIT side table, alongside wide evaluator ops.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_taint_output(emu_ptr: *mut Emulator, index: u64) {
    if emu_ptr.is_null() {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    let Some(op) = emu.wide_ops.get(index as usize).cloned() else {
        tracing::error!("jit_taint_output: no op at index {index}");
        return;
    };
    emu.apply_taint_to_op(&op, None);
}

/// An instruction that can fault is about to start: note the registers it
/// writes, so a fault can put them back.
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_insn_checkpoint(emu_ptr: *mut Emulator, index: u64) {
    if emu_ptr.is_null() {
        return;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &mut *emu_ptr };
    let Some(writes) = emu
        .jit
        .as_ref()
        .and_then(|jit| jit.insn_reg_writes.get(index as usize))
        .cloned()
    else {
        tracing::error!("jit_insn_checkpoint: no entry {index}");
        return;
    };
    emu.checkpoint_instruction(&writes);
}

// ── CallOther / HLE ──────────────────────────────────────────────────────────

/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_call_other(
    emu_ptr: *mut Emulator,
    userop_id: u32,
    args_ptr: *const u64,
    argc: u64,
    output_size: u64,
) -> u64 {
    if emu_ptr.is_null() {
        return 1;
    }
    guard_callback_unwind(emu_ptr, 1, || {
        // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
        let emu = unsafe { &mut *emu_ptr };

        let userop_name = emu
            .userop_map
            .get(&userop_id)
            .cloned()
            .unwrap_or_else(|| format!("userop_{userop_id}"));

        tracing::debug!("JIT CallOther: {} (id={})", userop_name, userop_id);
        emu.metrics.note_userop(&userop_name);

        if argc > MAX_JIT_CALLOTHER_ARGS as u64 {
            tracing::error!(
                "jit_call_other: argc {argc} exceeds bounded argument limit ({MAX_JIT_CALLOTHER_ARGS})"
            );
            emu.metrics
                .exit_reason
                .get_or_insert_with(|| "jit_callother_argc_exceeded".to_string());
            emu.halt_requested = true;
            return 1;
        }

        let input_vals: Vec<u64> = if argc > 0 && !args_ptr.is_null() {
            (0..argc as usize)
                .map(|i| {
                    // SAFETY: Caller verified `0..argc <= MAX_JIT_CALLOTHER_ARGS`
                    // in a stack buffer; `read_unaligned` avoids alignment UB.
                    unsafe { std::ptr::read_unaligned(args_ptr.add(i)) }
                })
                .collect()
        } else {
            Vec::new()
        };

        let is_syscall = crate::os::env::is_syscall_userop(&userop_name);

        emu.callother_result = 0;
        let result = if is_syscall {
            let os_ref = std::sync::Arc::clone(&emu.os);
            os_ref.dispatch_hle(emu, "syscall").unwrap_or_else(|e| {
                tracing::warn!("JIT syscall dispatch error: {:?}", e);
                HleResult::Continue
            })
        } else {
            let os_ref = std::sync::Arc::clone(&emu.os);
            match os_ref.dispatch_userop(emu, &userop_name, &input_vals, output_size as u32) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!("JIT CallOther dispatch error: {:?}", e);
                    HleResult::Continue
                }
            }
        };

        match result {
            HleResult::Schedule => {
                emu.task_switch_requested = true;
                1
            }
            HleResult::Deadlock => {
                emu.metrics.exit_reason = Some("guest_deadlock".into());
                emu.halt_requested = true;
                1
            }
            HleResult::Halt(code) => {
                emu.exit_code = Some(code);
                emu.halt_requested = true;
                1
            }
            HleResult::JumpTo(pc) => {
                emu.pc_override = Some(pc);
                0
            }
            HleResult::Continue => 0,
        }
    })
}

/// Data result of the most recent CallOther / userop (e.g. `segment_fs` address).
/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_callother_result(emu_ptr: *mut Emulator) -> u64 {
    if emu_ptr.is_null() {
        return 0;
    }
    // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
    let emu = unsafe { &*emu_ptr };
    emu.callother_result
}

/// # Safety
///
/// See the module-level [callback contract](self#callback-contract).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jit_hle_trap(emu_ptr: *mut Emulator, magic_pc: u64) -> u64 {
    if emu_ptr.is_null() {
        return 1;
    }
    guard_callback_unwind(emu_ptr, 1, || {
        // SAFETY: Non-null `emu_ptr` points to the active `Emulator`.
        let emu = unsafe { &mut *emu_ptr };

        let func_name = {
            let opt = emu.os.resolve_stub(&emu.binary, magic_pc);
            opt.unwrap_or_else(|| format!("Unknown@0x{:X}", magic_pc))
        };

        tracing::debug!("JIT HLE trap: {} at 0x{:X}", func_name, magic_pc);

        let result = emu
            .dispatch_hle_observed(magic_pc, &func_name)
            .unwrap_or_else(|e| {
                tracing::warn!("JIT HLE dispatch error: {:?}", e);
                HleResult::Continue
            });

        match result {
            HleResult::Schedule => {
                emu.task_switch_requested = true;
                1
            }
            HleResult::Deadlock => {
                emu.metrics.exit_reason = Some("guest_deadlock".into());
                emu.halt_requested = true;
                1
            }
            HleResult::Halt(code) => {
                emu.exit_code = Some(code);
                emu.halt_requested = true;
                1
            }
            HleResult::JumpTo(pc) => {
                emu.pc_override = Some(pc);
                0
            }
            HleResult::Continue => {
                let _ = emu.simulate_return_for(&func_name);
                0
            }
        }
    })
}
