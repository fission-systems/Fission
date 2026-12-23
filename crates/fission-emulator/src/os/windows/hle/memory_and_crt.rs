use super::{FILETIME_UNIX_OFFSET_SECONDS, InitTermCall, WindowsEnv};
use crate::core::Emulator;
use crate::os::env::HleResult;
use crate::os::windows::crt_data::CrtGlobals;
use anyhow::Result;

pub(super) fn handle_virtual_alloc(emu: &mut Emulator) -> Result<()> {
    use crate::pcode::page_map::prot;
    let lp_address = emu.read_arg(0)?;
    let dw_size = emu.read_arg(1)?;
    let alloc_type = emu.read_arg(2)?;
    let protect = emu.read_arg(3)?;
    // Map PAGE_* protect bits loosely onto page_map prot.
    let mut page_prot = prot::VALID | prot::READ;
    if protect & 0x04 != 0 || protect & 0x40 != 0 {
        // PAGE_READWRITE / EXECUTE_READWRITE
        page_prot |= prot::WRITE;
    }
    if protect & 0x10 != 0 || protect & 0x20 != 0 || protect & 0x40 != 0 {
        page_prot |= prot::EXEC;
    }
    if protect & 0x02 != 0 {
        page_prot |= prot::READ;
    }
    let size = dw_size.max(0x1000);
    // The pages this call brings into being, which are the ones that start
    // out zero. At an address the caller names, pages already there keep
    // what they hold: committing committed memory changes nothing.
    let fresh = if lp_address == 0 {
        None
    } else {
        Some(emu.state.page_map.unmapped_ranges(lp_address, size))
    };
    let base = if lp_address == 0 {
        emu.state.page_map.mmap_anon(size, page_prot)
    } else {
        emu.state
            .page_map
            .map_region(lp_address, size, page_prot, true);
        lp_address
    };
    if base == 0 {
        // No free hole: VirtualAlloc fails with NULL / ERROR_NOT_ENOUGH_MEMORY.
        tracing::warn!("VirtualAlloc(size=0x{size:X}) -> NULL");
        emu.win_last_error = 8; // ERROR_NOT_ENOUGH_MEMORY
        emu.write_return_val(0)?;
        return Ok(());
    }
    // New pages are zero: all of them, whatever protection was asked for and
    // whatever an earlier mapping left behind at these addresses. This wrote
    // zeros over the first megabyte only, through the guest's own write
    // check, and over pages that were already committed.
    emu.block_cache.invalidate_range(base, size);
    for (start, len) in fresh.unwrap_or_else(|| vec![(base, size)]) {
        emu.state.zero_range(start, len);
    }
    tracing::info!(
        "VirtualAlloc(0x{:X}, 0x{:X}, type=0x{:X}, prot=0x{:X}) -> 0x{:X}",
        lp_address,
        dw_size,
        alloc_type,
        protect,
        base
    );
    emu.win_last_error = 0;
    emu.write_return_val(base)?;
    Ok(())
}

pub(super) fn handle_virtual_protect(emu: &mut Emulator) -> Result<()> {
    use crate::pcode::page_map::prot;
    let addr = emu.read_arg(0)?;
    let size = emu.read_arg(1)?;
    let new_prot = emu.read_arg(2)? as u8;
    let old_ptr = emu.read_arg(3)?;
    if old_ptr != 0 {
        let _ = emu.hle_write(old_ptr, &4u32.to_le_bytes());
    }
    let mut p = prot::VALID | prot::READ;
    if new_prot & 0x04 != 0 || new_prot & 0x40 != 0 {
        p |= prot::WRITE;
    }
    if new_prot & 0x10 != 0 || new_prot & 0x20 != 0 || new_prot & 0x40 != 0 {
        p |= prot::EXEC;
    }
    emu.state.page_map.mprotect(addr, size.max(1), p);
    // SMC
    emu.block_cache.invalidate_range(addr, size.max(1));
    emu.write_return_val(1)?;
    Ok(())
}

pub(super) fn handle_virtual_query(emu: &mut Emulator) -> Result<()> {
    use crate::pcode::page_map::prot;
    let addr = emu.read_arg(0)?;
    let buf = emu.read_arg(1)?;
    let len = emu.read_arg(2)?;
    if buf == 0 || len == 0 {
        emu.write_return_val(0)?;
        return Ok(());
    }

    let page_addr = addr & !0xFFFu64;
    let mapping = emu
        .state
        .page_map
        .mappings()
        .iter()
        .find(|m| m.contains(page_addr) || m.start == page_addr);

    let (base_address, alloc_base, alloc_protect, region_size, state, protect, mem_type) =
        if let Some(m) = mapping {
            let prot_val = if (m.prot & prot::EXEC != 0) && (m.prot & prot::WRITE != 0) {
                0x40u32 // PAGE_EXECUTE_READWRITE
            } else if m.prot & prot::EXEC != 0 {
                0x20u32 // PAGE_EXECUTE_READ
            } else if m.prot & prot::WRITE != 0 {
                0x04u32 // PAGE_READWRITE
            } else if m.prot & prot::READ != 0 {
                0x02u32 // PAGE_READONLY
            } else {
                0x01u32 // PAGE_NOACCESS
            };
            let reg_sz = m.end.saturating_sub(page_addr).max(0x1000);
            let type_val = if m.anon {
                0x20000u32 // MEM_PRIVATE
            } else {
                0x1000000u32 // MEM_IMAGE
            };
            (
                page_addr, m.start, prot_val, reg_sz, 0x1000u32, // MEM_COMMIT
                prot_val, type_val,
            )
        } else {
            // Unmapped region
            (
                page_addr, 0u64, 0u32, 0x1000u64, 0x10000u32, // MEM_FREE
                0x01u32,    // PAGE_NOACCESS
                0u32,
            )
        };

    let mbi = if emu.arch.pointer_size == 4 {
        let mut data = vec![0u8; 28];
        data[0..4].copy_from_slice(&(base_address as u32).to_le_bytes());
        data[4..8].copy_from_slice(&(alloc_base as u32).to_le_bytes());
        data[8..12].copy_from_slice(&alloc_protect.to_le_bytes());
        data[12..16].copy_from_slice(&(region_size as u32).to_le_bytes());
        data[16..20].copy_from_slice(&state.to_le_bytes());
        data[20..24].copy_from_slice(&protect.to_le_bytes());
        data[24..28].copy_from_slice(&mem_type.to_le_bytes());
        data
    } else {
        let mut data = vec![0u8; 48];
        data[0..8].copy_from_slice(&base_address.to_le_bytes());
        data[8..16].copy_from_slice(&alloc_base.to_le_bytes());
        data[16..20].copy_from_slice(&alloc_protect.to_le_bytes());
        data[20..24].copy_from_slice(&0u32.to_le_bytes()); // padding
        data[24..32].copy_from_slice(&region_size.to_le_bytes());
        data[32..36].copy_from_slice(&state.to_le_bytes());
        data[36..40].copy_from_slice(&protect.to_le_bytes());
        data[40..44].copy_from_slice(&mem_type.to_le_bytes());
        data[44..48].copy_from_slice(&0u32.to_le_bytes()); // padding
        data
    };

    let write_len = (len as usize).min(mbi.len());
    let _ = emu.hle_write(buf, &mbi[..write_len]);
    emu.write_return_val(write_len as u64)?;
    Ok(())
}

pub(super) fn handle_rtl_zero_memory(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0)?;
    let len = emu.read_arg(1)?;
    // The whole length, a bounded piece at a time: this stopped at the first
    // megabyte and reported the rest as done.
    let zeros = [0u8; 0x1000];
    let mut done = 0u64;
    while done < len {
        let n = (len - done).min(zeros.len() as u64) as usize;
        emu.hle_write(dst.wrapping_add(done), &zeros[..n])?;
        done += n as u64;
    }
    emu.write_return_val(0)?;
    Ok(())
}

/// Allocate on the emulated heap **and make the pages exist**.
///
/// `DummyHeap` only hands out addresses; nothing mapped them. That went
/// unnoticed for as long as every caller merely returned the pointer to the
/// guest -- `HeapAlloc` writes only when asked to zero -- and surfaced the
/// moment something built a structure there: "page not mapped at 0x20000000".
/// A pointer the guest cannot write to is not an allocation.
pub(in crate::os::windows) fn heap_alloc_mapped(
    emu: &mut Emulator,
    env: &WindowsEnv,
    bytes: usize,
) -> u64 {
    use crate::pcode::page_map::prot;
    let _ = env.sync_heap_base(emu);
    let addr = env
        .heap
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .alloc(bytes);
    if addr == 0 {
        return 0;
    }
    let len = (bytes as u64).max(1);
    emu.state.page_map.map_region(
        addr & !0xFFF,
        (len + (addr & 0xFFF)).div_ceil(0x1000) * 0x1000,
        prot::VALID | prot::READ | prot::WRITE,
        true,
    );
    addr
}

/// The CRT variables, which `patch_imports` built.
pub(super) fn crt_globals(_emu: &mut Emulator, env: &WindowsEnv) -> Result<CrtGlobals> {
    env.crt_globals
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .ok_or_else(|| anyhow::anyhow!("the CRT data page was never built"))
}

/// `__getmainargs(&argc, &argv, &env, doWildCard, startupinfo)` -- mingw's CRT
/// asks msvcrt for the command line before it calls `main`.
///
/// The vectors live in the CRT data page, which is the same storage
/// `__p___argv` hands out and the same storage the IAT's `__argv` slot points
/// at -- there is one argv, and this is a third window onto it.
pub(super) fn handle_getmainargs(emu: &mut Emulator, env: &WindowsEnv, wide: bool) -> Result<()> {
    let ptr = u64::from(emu.arch.pointer_size);
    let argc_out = emu.read_arg(0)?;
    let argv_out = emu.read_arg(1)?;
    let envp_out = emu.read_arg(2)?;
    let g = crt_globals(emu, env)?;

    if argc_out != 0 {
        emu.hle_write(argc_out, &1u32.to_le_bytes())?;
    }
    let (argv, envp) = if wide {
        (g.wargv_vector, g.wenviron_vector)
    } else {
        (g.argv_vector, g.environ_vector)
    };
    if argv_out != 0 {
        write_ptr(emu, argv_out, argv, ptr)?;
    }
    if envp_out != 0 {
        write_ptr(emu, envp_out, envp, ptr)?;
    }
    emu.write_return_val(0)?;
    Ok(())
}

/// `_initterm(start, end)` -- call every non-null function pointer in
/// `[start, end)`.
///
/// This is the one stub that has to run *guest* code, so it cannot answer in
/// one step. It works as a trampoline: overwrite the return slot with this
/// stub's own address, jump to the constructor, and get re-entered when the
/// constructor returns. `emu.pc` is that address -- the HLE trap fires on the
/// magic PC and leaves it in place -- so the stub does not need to look itself
/// up.
///
/// Stack bookkeeping, which is the part that has to be exactly right:
///
/// ```text
/// entry            SP = S,   [S] = caller's return address
/// call ctor[i]     [S] = this stub; jump to ctor        SP = S
/// ctor returns     ret pops our address                 SP = S+8
/// call ctor[i+1]   push our address again               SP = S
/// finished         push the caller's address, Continue  SP = S+8 after the pop
/// ```
///
/// which is the same net effect as the guest's own `call`/`ret` pair.
pub(super) fn handle_initterm(
    emu: &mut Emulator,
    env: &WindowsEnv,
    func_name: &str,
) -> Result<HleResult> {
    let ptr = u64::from(emu.arch.pointer_size);
    let sp_reg = emu.arch.sp_reg;
    let sp = emu.read_register_u64(sp_reg)?;
    let stub = emu.pc;

    let mut stack = env.initterm.lock().unwrap_or_else(|e| e.into_inner());

    // A re-entry leaves SP one slot above where this call started, because the
    // constructor popped the address we planted. Anything else is a new call --
    // including a genuinely nested `_initterm`, which is why this is a stack.
    let resuming = matches!(stack.last(), Some(top) if sp == top.entry_sp + ptr);
    if !resuming {
        let caller_return = read_ptr(emu, sp, ptr)?;
        let start = emu.read_arg(0)?;
        let end = emu.read_arg(1)?;
        tracing::debug!("{func_name}(0x{start:X}, 0x{end:X})");
        stack.push(InitTermCall {
            cursor: start,
            end,
            caller_return,
            entry_sp: sp,
        });
    }

    let call = stack.last_mut().expect("pushed above");

    // Skip null slots -- the tables are padded with them.
    let mut target = 0u64;
    while call.cursor < call.end {
        let slot = call.cursor;
        call.cursor = call.cursor.saturating_add(ptr);
        let value = read_ptr(emu, slot, ptr).unwrap_or(0);
        if value != 0 {
            target = value;
            break;
        }
    }

    if target != 0 {
        let entry_sp = call.entry_sp;
        drop(stack);
        // Plant our own address as the constructor's return address.
        write_ptr(emu, entry_sp, stub, ptr)?;
        emu.write_register_u64(sp_reg, entry_sp)?;
        return Ok(HleResult::JumpTo(target));
    }

    // Table exhausted: put the caller's address back where a `ret` will find
    // it, and return the ordinary way.
    let finished = stack.pop().expect("pushed above");
    drop(stack);
    write_ptr(emu, finished.entry_sp, finished.caller_return, ptr)?;
    emu.write_register_u64(sp_reg, finished.entry_sp)?;
    // `_initterm_e` reports the first failing initialiser; nothing here can
    // fail, so it reports none.
    emu.write_return_val(0)?;
    Ok(HleResult::Continue)
}

/// Which segment base a `segment*` userop meant, and the offset into it.
///
/// The bare `segment` form carries the selector as its first input, so a small
/// first value is a selector and not an address -- the same reading the Linux
/// side takes, because it is the same SLEIGH.
pub(super) fn segment_base(emu: &Emulator, userop_name: &str, inputs: &[u64]) -> (u64, u64) {
    let default_base = if emu.arch.pointer_size >= 8 {
        emu.gs_base
    } else {
        emu.fs_base
    };
    match userop_name {
        "segment_fs" => (emu.fs_base, inputs.last().copied().unwrap_or(0)),
        "segment_gs" => (emu.gs_base, inputs.last().copied().unwrap_or(0)),
        _ => match inputs {
            [] => (default_base, 0),
            [offset] => (default_base, *offset),
            [selector, offset, ..] if *selector <= 0x100 => (default_base, *offset),
            [base, offset, ..] => (*base, *offset),
        },
    }
}

fn read_ptr(emu: &mut Emulator, addr: u64, ptr: u64) -> Result<u64> {
    let ram = emu.state.ram_space();
    let bytes = emu.state.read_space(ram, addr, ptr as usize)?;
    Ok(crate::arch::calling_convention::le_bytes_to_u64(&bytes))
}

pub(super) fn write_ptr(emu: &mut Emulator, addr: u64, value: u64, ptr: u64) -> Result<()> {
    let bytes = value.to_le_bytes();
    emu.hle_write(addr, &bytes[..ptr as usize])?;
    Ok(())
}

pub(super) fn handle_heap_alloc(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let _h_heap = emu.read_arg(0)?;
    let flags = emu.read_arg(1)?;
    let bytes = emu.read_arg(2)? as usize;
    let addr = heap_alloc_mapped(emu, env, bytes);
    if addr != 0 && (flags & 8) != 0 {
        // HEAP_ZERO_MEMORY. Only for a block that exists -- this zeroed
        // through a host buffer of the requested size before looking, so a
        // request the heap refuses took the host down instead of being NULL.
        emu.state.zero_range(addr, bytes as u64);
    }
    tracing::info!("HeapAlloc(size: {}) -> 0x{:X}", bytes, addr);
    emu.write_return_val(addr)?;
    Ok(())
}

pub(super) fn handle_heap_free(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let _h_heap = emu.read_arg(0)?;
    let _flags = emu.read_arg(1)?;
    let addr = emu.read_arg(2)?;
    let success = env
        .heap
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .free(addr);
    tracing::info!("HeapFree(0x{:X}) -> {}", addr, success);
    emu.write_return_val(if success { 1 } else { 0 })?;
    Ok(())
}

pub(super) fn handle_heap_realloc(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let _h_heap = emu.read_arg(0)?;
    let flags = emu.read_arg(1)?;
    let addr = emu.read_arg(2)?;
    let bytes = emu.read_arg(3)? as usize;
    // An address the heap never handed out is an invalid pointer: NULL.
    let old_size = env
        .heap
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allocations
        .get(&addr)
        .copied();
    let Some(old_size) = old_size else {
        emu.write_return_val(0)?;
        return Ok(());
    };
    // A new, mapped block (the old `realloc` returned an address nobody had
    // mapped), then the old contents carried over: a reallocation that returns
    // a zeroed or unmapped block loses the caller's data.
    let new_addr = heap_alloc_mapped(emu, env, bytes);
    if new_addr == 0 {
        emu.write_return_val(0)?;
        return Ok(());
    }
    let keep = old_size.min(bytes);
    if keep > 0 {
        let ram = emu.state.ram_space();
        let data = emu.state.read_space(ram, addr, keep)?;
        emu.hle_write(new_addr, &data)?;
    }
    if (flags & 8) != 0 && bytes > keep {
        // HEAP_ZERO_MEMORY: the part past the old contents.
        emu.state
            .zero_range(new_addr + keep as u64, (bytes - keep) as u64);
    }
    env.heap
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .free(addr);
    tracing::info!("HeapReAlloc(0x{:X}, {}) -> 0x{:X}", addr, bytes, new_addr);
    emu.write_return_val(new_addr)?;
    Ok(())
}

pub(super) fn handle_rtl_move_memory(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0)?;
    let src = emu.read_arg(1)?;
    let len = emu.read_arg(2)? as usize;
    let data = emu.state.read_space(emu.state.ram_space(), src, len)?;
    emu.hle_write(dst, &data)?;
    emu.write_return_val(0)?; // void
    Ok(())
}

/// `memcmp(a, b, n)`.
pub(super) fn handle_memcmp(emu: &mut Emulator) -> Result<()> {
    let a = emu.read_arg(0).unwrap_or(0);
    let b = emu.read_arg(1).unwrap_or(0);
    let n = emu.read_arg(2).unwrap_or(0).min(0x100_0000) as usize;
    let space = emu.state.ram_space();

    let left = emu.state.read_space(space, a, n).unwrap_or_default();
    let right = emu.state.read_space(space, b, n).unwrap_or_default();
    let result = left
        .iter()
        .zip(right.iter())
        .find_map(|(l, r)| (l != r).then(|| *l as i64 - *r as i64))
        .unwrap_or(0);
    let symbolic = crate::os::linux::libc::symbolic_compare(emu, a, b, Some(n as u64), false);
    crate::os::linux::libc::write_symbolic_or_concrete_return(emu, result as u64, symbolic)
}

/// `memset(dst, c, n)` -- which is not `RtlZeroMemory(dst, len)`.
///
/// It shared that handler, so the fill byte was read as the *length* and the
/// real length ignored: `memset(table, 0xFF, n)` wrote 255 zeros and returned
/// null. duktape initialises an open-addressing hash table that way, marking
/// every slot empty with -1, and then probed a table with no empty slot for
/// sixty million instructions.
pub(super) fn handle_memset(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0)?;
    let fill = emu.read_arg(1)? as u8;
    let len = emu.read_arg(2)? as usize;
    if len > 0 && dst != 0 {
        let bytes = vec![fill; len.min(0x100_0000)];
        emu.hle_write(dst, &bytes)?;
    }
    emu.write_return_val(dst)?;
    Ok(())
}

/// `SystemTimeToFileTime(&system_time, &file_time)`.
///
/// SYSTEMTIME is eight `u16`s: year, month, day-of-week (ignored, as Windows
/// ignores it), day, hour, minute, second, millisecond. A field out of range
/// fails the call, which is the documented behaviour and the one a caller's
/// error path is written for.
pub(super) fn handle_system_time_to_file_time(emu: &mut Emulator) -> Result<()> {
    let system_at = emu.read_arg(0).unwrap_or(0);
    let file_at = emu.read_arg(1).unwrap_or(0);
    if system_at == 0 || file_at == 0 {
        return emu.write_return_val(0);
    }
    let raw = emu.state.read_space(emu.state.ram_space(), system_at, 16)?;
    let field = |i: usize| u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]) as i64;
    let (year, month, day) = (field(0), field(1), field(3));
    let (hour, minute, second, milli) = (field(4), field(5), field(6), field(7));
    let valid = (1601..=30827).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60
        && milli < 1000;
    if !valid {
        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
        return emu.write_return_val(0);
    }
    let days = days_from_civil(year, month, day) + (FILETIME_UNIX_OFFSET_SECONDS / 86_400) as i64;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    let file_time = (seconds as u64) * 10_000_000 + (milli as u64) * 10_000;
    emu.hle_write(file_at, &file_time.to_le_bytes())?;
    emu.write_return_val(1)
}

/// Days from 1970-01-01 to a proleptic Gregorian date (Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The callee-saved state of the x64 ABI, in `_JUMP_BUFFER` order.
///
/// `Frame` sits at 0 and `Rip` at 80, `MxCsr` at 88 and `Xmm6`..`Xmm15` from
/// 96, sixteen bytes each: 256 in all, the size of mingw's `jmp_buf`. Both
/// halves of the buffer are written and read here, so only self-consistency
/// is strictly required -- the real layout is kept so a debugger reading the
/// buffer sees what it expects.
const JMP_GP_SLOTS: [(u64, &str); 8] = [
    (8, "RBX"),
    (24, "RBP"),
    (32, "RSI"),
    (40, "RDI"),
    (48, "R12"),
    (56, "R13"),
    (64, "R14"),
    (72, "R15"),
];
const JMP_RSP: u64 = 16;
const JMP_RIP: u64 = 80;
const JMP_MXCSR: u64 = 88;
const JMP_XMM_BASE: u64 = 96;

/// `setjmp(buf)`: the stub was entered by a `call`, so `[RSP]` is where
/// `setjmp` returns to and `RSP + 8` is the stack pointer after it does.
pub(super) fn handle_setjmp(emu: &mut Emulator) -> Result<()> {
    let buf = emu.read_arg(0)?;
    if emu.arch.pointer_size != 8 || buf == 0 {
        // The 32-bit buffer is laid out differently and not written here;
        // saying so beats a zero that pretends to have saved something.
        emu.metrics.note_hle_miss("setjmp (32-bit or null buffer)");
        return emu.write_return_val(0);
    }
    let space = emu.state.ram_space();
    let sp = emu.read_register_u64("RSP")?;
    let rip = u64::from_le_bytes(emu.state.read_space(space, sp, 8)?[..8].try_into()?);

    let mut bytes = vec![0u8; 256];
    let mut put = |at: u64, value: u64| {
        bytes[at as usize..at as usize + 8].copy_from_slice(&value.to_le_bytes());
    };
    put(0, sp + 8); // Frame
    for (at, register) in JMP_GP_SLOTS {
        put(at, emu.read_register_u64(register)?);
    }
    put(JMP_RSP, sp + 8);
    put(JMP_RIP, rip);
    let mxcsr = emu.read_register_u64("MXCSR").unwrap_or(0x1F80) as u32;
    bytes[JMP_MXCSR as usize..JMP_MXCSR as usize + 4].copy_from_slice(&mxcsr.to_le_bytes());
    for n in 0..10u64 {
        let at = (JMP_XMM_BASE + n * 16) as usize;
        let low = emu.read_register_u64(&format!("XMM{}_Qa", n + 6))?;
        let high = emu.read_register_u64(&format!("XMM{}_Qb", n + 6))?;
        bytes[at..at + 8].copy_from_slice(&low.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&high.to_le_bytes());
    }
    emu.hle_write(buf, &bytes)?;
    emu.write_return_val(0)
}

/// `longjmp(buf, value)`: restore what `setjmp` saved and return from that
/// `setjmp` again, with `value` -- or 1, since a `setjmp` that returns zero
/// means "first time" and C forbids `longjmp` from saying that.
pub(super) fn handle_longjmp(emu: &mut Emulator) -> Result<HleResult> {
    let buf = emu.read_arg(0)?;
    let value = emu.read_arg(1)? as u32;
    if emu.arch.pointer_size != 8 || buf == 0 {
        emu.metrics.note_hle_miss("longjmp (32-bit or null buffer)");
        anyhow::bail!("longjmp through an unsupported jump buffer at 0x{buf:x}");
    }
    let space = emu.state.ram_space();
    let bytes = emu.state.read_space(space, buf, 256)?;
    let get = |at: u64| -> Result<u64> {
        let off = at as usize;
        let slice = bytes
            .get(off..off + 8)
            .ok_or_else(|| anyhow::anyhow!("longjmp buffer truncated"))?;
        Ok(u64::from_le_bytes(slice.try_into()?))
    };

    for (at, register) in JMP_GP_SLOTS {
        emu.write_register_u64(register, get(at)?)?;
    }
    emu.write_register_u64("RSP", get(JMP_RSP)?)?;
    let mxcsr = u32::from_le_bytes(bytes[88..92].try_into()?) as u64;
    let _ = emu.write_register_u64("MXCSR", mxcsr);
    for n in 0..10u64 {
        let at = JMP_XMM_BASE + n * 16;
        emu.write_register_u64(&format!("XMM{}_Qa", n + 6), get(at)?)?;
        emu.write_register_u64(&format!("XMM{}_Qb", n + 6), get(at + 8)?)?;
    }
    emu.write_return_val(if value == 0 { 1 } else { value as u64 })?;
    // No `simulate_return`: the stack pointer was just restored to the one
    // `setjmp`'s caller had, and control goes straight to where `setjmp`
    // returned the first time.
    Ok(HleResult::JumpTo(get(JMP_RIP)?))
}
