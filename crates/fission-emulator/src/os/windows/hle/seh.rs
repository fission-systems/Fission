use super::{SehInvocation, WindowsEnv};
use crate::core::Emulator;
use crate::os::env::HleResult;
use anyhow::Result;

pub(super) const SEH_RETURN_STUB: &str = "FissionSehReturn";
pub(super) const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC000_0096;
pub(super) const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xC000_001D;
/// Handlers tried for one exception; a longer chain is a loop.
const MAX_SEH_CHAIN: u32 = 256;
/// Invocations remembered. A handler may unwind instead of returning, and a
/// guest may raise from inside a handler forever, so the oldest are dropped.
const MAX_PENDING_SEH: usize = 64;
/// The flags a 32-bit `CONTEXT.EFlags` carries, by bit. The register file
/// keeps each on its own.
const EFLAGS_BITS: [(&str, u32); 12] = [
    ("CF", 0),
    ("PF", 2),
    ("AF", 4),
    ("ZF", 6),
    ("SF", 7),
    ("TF", 8),
    ("IF", 9),
    ("DF", 10),
    ("OF", 11),
    ("NT", 14),
    ("AC", 18),
    ("ID", 21),
];

fn read_eflags(emu: &mut Emulator) -> u32 {
    // Bit 1 is always set, and user mode runs with interrupts enabled.
    EFLAGS_BITS.iter().fold(0x202, |flags, &(name, bit)| {
        flags | (u32::from(emu.read_register_u64(name).is_ok_and(|v| v != 0)) << bit)
    })
}

/// Put back what a handler may have edited in `CONTEXT.EFlags`. `IF` is not
/// user mode's to change.
fn write_eflags(emu: &mut Emulator, flags: u32) -> Result<()> {
    for (name, bit) in EFLAGS_BITS {
        if name != "IF" {
            emu.write_register_u64(name, u64::from((flags >> bit) & 1))?;
        }
    }
    Ok(())
}

/// The `{ Next, Handler }` registration record at `at`, or `None` at the end
/// of the chain.
fn read_seh_record(emu: &mut Emulator, at: u32) -> Result<Option<(u32, u32)>> {
    if at == 0 || at == u32::MAX {
        return Ok(None);
    }
    let ram = emu.state.ram_space();
    let rec = emu.state.read_space(ram, u64::from(at), 8)?;
    let next = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
    let handler = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
    Ok((handler != 0).then_some((next, handler)))
}

/// Lay out the `cdecl` call of the handler registered at `record`.
fn call_seh_handler(
    emu: &mut Emulator,
    env: &WindowsEnv,
    invocation: &SehInvocation,
    record: u32,
) -> Result<()> {
    let words = [
        env.import_stub(SEH_RETURN_STUB) as u32,
        invocation.exc_record_ptr as u32,
        record,
        invocation.context_ptr as u32,
        0,
    ];
    let call_args: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    emu.hle_write(invocation.frame_sp, &call_args)?;
    emu.write_register_u64("ESP", invocation.frame_sp)
}

pub(super) fn raise_x86_32_seh(
    emu: &mut Emulator,
    env: &WindowsEnv,
    exception_code: u32,
) -> Result<Option<u64>> {
    let fault_pc = emu.current_instruction_pc();
    raise_x86_32_seh_at(emu, env, exception_code, fault_pc)
}

pub(super) fn raise_x86_32_seh_at(
    emu: &mut Emulator,
    env: &WindowsEnv,
    exception_code: u32,
    fault_pc_u64: u64,
) -> Result<Option<u64>> {
    let fs_base = emu.fs_base;
    if fs_base == 0 {
        return Ok(None);
    }
    let ram = emu.state.ram_space();
    let head_bytes = emu.state.read_space(ram, fs_base, 4)?;
    let seh_head = u32::from_le_bytes([head_bytes[0], head_bytes[1], head_bytes[2], head_bytes[3]]);
    let Some((next_record, handler)) = read_seh_record(emu, seh_head)? else {
        return Ok(None);
    };

    let fault_pc = fault_pc_u64 as u32;
    let esp = emu.read_register_u64("ESP")? as u32;
    let eax = emu.read_register_u64("EAX").unwrap_or(0) as u32;
    let ecx = emu.read_register_u64("ECX").unwrap_or(0) as u32;
    let edx = emu.read_register_u64("EDX").unwrap_or(0) as u32;
    let ebx = emu.read_register_u64("EBX").unwrap_or(0) as u32;
    let ebp = emu.read_register_u64("EBP").unwrap_or(0) as u32;
    let esi = emu.read_register_u64("ESI").unwrap_or(0) as u32;
    let edi = emu.read_register_u64("EDI").unwrap_or(0) as u32;
    let eflags = read_eflags(emu);

    // Reserve space on the guest stack for CONTEXT (0x2CC bytes),
    // EXCEPTION_RECORD (0x50 bytes), and the 4 handler args + return stub.
    let ctx_ptr = esp.wrapping_sub(0x2D0) & !3;
    let exc_ptr = ctx_ptr.wrapping_sub(0x50) & !3;
    let frame_sp = exc_ptr.wrapping_sub(20);

    let mut ctx = vec![0u8; 0x2CC];
    ctx[0x00..0x04].copy_from_slice(&0x0001_003Fu32.to_le_bytes()); // CONTEXT_ALL | CONTEXT_i386
    ctx[0x8C..0x90].copy_from_slice(&0x2Bu32.to_le_bytes()); // SegGs
    ctx[0x90..0x94].copy_from_slice(&0x53u32.to_le_bytes()); // SegFs
    ctx[0x94..0x98].copy_from_slice(&0x2Bu32.to_le_bytes()); // SegEs
    ctx[0x98..0x9C].copy_from_slice(&0x2Bu32.to_le_bytes()); // SegDs
    ctx[0x9C..0xA0].copy_from_slice(&edi.to_le_bytes());
    ctx[0xA0..0xA4].copy_from_slice(&esi.to_le_bytes());
    ctx[0xA4..0xA8].copy_from_slice(&ebx.to_le_bytes());
    ctx[0xA8..0xAC].copy_from_slice(&edx.to_le_bytes());
    ctx[0xAC..0xB0].copy_from_slice(&ecx.to_le_bytes());
    ctx[0xB0..0xB4].copy_from_slice(&eax.to_le_bytes());
    ctx[0xB4..0xB8].copy_from_slice(&ebp.to_le_bytes());
    ctx[0xB8..0xBC].copy_from_slice(&fault_pc.to_le_bytes());
    ctx[0xBC..0xC0].copy_from_slice(&0x23u32.to_le_bytes()); // SegCs
    ctx[0xC0..0xC4].copy_from_slice(&eflags.to_le_bytes());
    ctx[0xC4..0xC8].copy_from_slice(&esp.to_le_bytes());
    ctx[0xC8..0xCC].copy_from_slice(&0x2Bu32.to_le_bytes()); // SegSs

    let mut exc = vec![0u8; 0x50];
    exc[0x00..0x04].copy_from_slice(&exception_code.to_le_bytes());
    exc[0x0C..0x10].copy_from_slice(&fault_pc.to_le_bytes());

    emu.hle_write(u64::from(ctx_ptr), &ctx)?;
    emu.hle_write(u64::from(exc_ptr), &exc)?;
    let invocation = SehInvocation {
        context_ptr: u64::from(ctx_ptr),
        exc_record_ptr: u64::from(exc_ptr),
        frame_sp: u64::from(frame_sp),
        next_record,
        depth: 1,
    };
    call_seh_handler(emu, env, &invocation, seh_head)?;

    let mut pending = env.seh_frames.lock().unwrap_or_else(|e| e.into_inner());
    if pending.len() >= MAX_PENDING_SEH {
        pending.remove(0);
    }
    pending.push(invocation);
    tracing::info!(
        "SEH dispatch code={exception_code:#X} pc={fault_pc:#X} frame={seh_head:#X} handler={handler:#X} ctx={ctx_ptr:#X}"
    );
    Ok(Some(u64::from(handler)))
}

pub(super) fn handle_seh_return(emu: &mut Emulator, env: &WindowsEnv) -> Result<HleResult> {
    let disposition = emu.read_register_u64("EAX").unwrap_or(1) as u32;
    let frame = env
        .seh_frames
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pop();
    let Some(mut frame) = frame else {
        anyhow::bail!("FissionSehReturn reached with no active SEH invocation");
    };
    if disposition == 0 {
        // ExceptionContinueExecution: restore modified CONTEXT and resume at EIP.
        let ram = emu.state.ram_space();
        let ctx = emu.state.read_space(ram, frame.context_ptr, 0xCC)?;
        let u32_at = |off: usize| -> u64 {
            u64::from(u32::from_le_bytes([
                ctx[off],
                ctx[off + 1],
                ctx[off + 2],
                ctx[off + 3],
            ]))
        };
        emu.write_register_u64("EDI", u32_at(0x9C))?;
        emu.write_register_u64("ESI", u32_at(0xA0))?;
        emu.write_register_u64("EBX", u32_at(0xA4))?;
        emu.write_register_u64("EDX", u32_at(0xA8))?;
        emu.write_register_u64("ECX", u32_at(0xAC))?;
        emu.write_register_u64("EAX", u32_at(0xB0))?;
        emu.write_register_u64("EBP", u32_at(0xB4))?;
        let new_eip = u32_at(0xB8);
        let new_esp = u32_at(0xC4);
        write_eflags(emu, u32_at(0xC0) as u32)?;
        emu.write_register_u64("ESP", new_esp)?;
        return Ok(HleResult::JumpTo(new_eip));
    }
    // ExceptionContinueSearch: the next record's handler gets the same
    // exception and CONTEXT.
    const CONTINUE_SEARCH: u32 = 1;
    if disposition == CONTINUE_SEARCH && frame.depth < MAX_SEH_CHAIN {
        let record = frame.next_record;
        if let Some((next_record, handler)) = read_seh_record(emu, record)? {
            frame.next_record = next_record;
            frame.depth += 1;
            call_seh_handler(emu, env, &frame, record)?;
            env.seh_frames
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(frame);
            return Ok(HleResult::JumpTo(u64::from(handler)));
        }
    }
    anyhow::bail!("unhandled 32-bit SEH exception (disposition {disposition})");
}
