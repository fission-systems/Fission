use super::WindowsEnv;
use super::console_io::{read_string, read_string_bytes, read_wide_string};
use super::memory_and_crt::{heap_alloc_mapped, write_ptr};
use crate::core::Emulator;
use anyhow::Result;

pub(super) const ERROR_MOD_NOT_FOUND: u32 = 126;
pub(super) const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u64 = 0x4;

pub(super) fn resolve_module_handle(env: &WindowsEnv, name: Option<&str>, is_64bit: bool) -> u64 {
    let image = env.image.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(raw) = name else {
        return image.map_or(0, |(base, _, _, _)| base);
    };
    let trimmed = raw.rsplit(['\\', '/']).next().unwrap_or(raw).trim();
    if trimmed.is_empty() {
        return 0;
    }
    if let Some((base, _, _, ref exe_name)) = image {
        let exe_stem = crate::os::windows::ldr::strip_suffix_ignore_ascii_case(exe_name, ".exe")
            .unwrap_or(exe_name);
        let req_stem = crate::os::windows::ldr::strip_suffix_ignore_ascii_case(trimmed, ".exe")
            .filter(|stem| !stem.is_empty())
            .unwrap_or(trimmed);
        if trimmed.eq_ignore_ascii_case(exe_name) || req_stem.eq_ignore_ascii_case(exe_stem) {
            return base;
        }
    }
    env.dlls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .base_of(raw, is_64bit)
        .unwrap_or(0)
}

/// The bytes the loader maps for an image whose last section ends at `size`:
/// whole pages, so the tail of the last page still belongs to the image.
fn mapped_image_span(size: u64) -> u64 {
    const PAGE: u64 = 0x1000;
    size.max(PAGE).saturating_add(PAGE - 1) & !(PAGE - 1)
}

pub(super) fn resolve_module_from_address(env: &WindowsEnv, address: u64, is_64bit: bool) -> u64 {
    if let Some((base, size, _, _)) = *env.image.lock().unwrap_or_else(|e| e.into_inner())
        && address >= base
        && address < base.saturating_add(mapped_image_span(size))
    {
        return base;
    }
    env.dlls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .containing(address, is_64bit)
        .unwrap_or(0)
}

pub(super) fn handle_get_module_handle_a(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let addr = emu.read_arg(0)?;
    let name = if addr == 0 {
        None
    } else {
        Some(read_string(emu, addr)?)
    };
    let is_64bit = emu.arch.pointer_size >= 8;
    let h_mod = resolve_module_handle(env, name.as_deref(), is_64bit);
    emu.win_last_error = if h_mod == 0 { ERROR_MOD_NOT_FOUND } else { 0 };
    tracing::info!("GetModuleHandleA({:?}) -> {:#X}", name, h_mod);
    emu.write_return_val(h_mod)?;
    Ok(())
}

pub(super) fn handle_get_module_handle_w(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let addr = emu.read_arg(0)?;
    let name = if addr == 0 {
        None
    } else {
        Some(read_wide_string(emu, addr)?)
    };
    let is_64bit = emu.arch.pointer_size >= 8;
    let h_mod = resolve_module_handle(env, name.as_deref(), is_64bit);
    emu.win_last_error = if h_mod == 0 { ERROR_MOD_NOT_FOUND } else { 0 };
    tracing::info!("GetModuleHandleW({:?}) -> {:#X}", name, h_mod);
    emu.write_return_val(h_mod)?;
    Ok(())
}

pub(super) fn handle_get_module_handle_ex(
    emu: &mut Emulator,
    env: &WindowsEnv,
    wide: bool,
) -> Result<()> {
    let flags = emu.read_arg(0)?;
    let arg1 = emu.read_arg(1)?;
    let out_ptr = emu.read_arg(2)?;
    let is_64bit = emu.arch.pointer_size >= 8;
    let h_mod = if (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) != 0 {
        resolve_module_from_address(env, arg1, is_64bit)
    } else if arg1 == 0 {
        resolve_module_handle(env, None, is_64bit)
    } else {
        let name = if wide {
            read_wide_string(emu, arg1)?
        } else {
            read_string(emu, arg1)?
        };
        resolve_module_handle(env, Some(&name), is_64bit)
    };
    if out_ptr != 0 {
        if is_64bit {
            emu.hle_write(out_ptr, &h_mod.to_le_bytes())?;
        } else {
            emu.hle_write(out_ptr, &(h_mod as u32).to_le_bytes())?;
        }
    }
    emu.win_last_error = if h_mod == 0 { ERROR_MOD_NOT_FOUND } else { 0 };
    emu.write_return_val(u64::from(h_mod != 0))?;
    Ok(())
}

pub(super) fn handle_load_library_a(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let addr = emu.read_arg(0)?;
    let name = if addr == 0 {
        None
    } else {
        Some(read_string(emu, addr)?)
    };
    let is_64bit = emu.arch.pointer_size >= 8;
    let h_mod = resolve_module_handle(env, name.as_deref(), is_64bit);
    emu.win_last_error = if h_mod == 0 { ERROR_MOD_NOT_FOUND } else { 0 };
    tracing::info!(
        "LoadLibraryA(\"{}\") -> {:#X}",
        name.as_deref().unwrap_or("<null>"),
        h_mod
    );
    emu.write_return_val(h_mod)?;
    Ok(())
}

pub(super) fn handle_load_library_w(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let addr = emu.read_arg(0)?;
    let name = if addr == 0 {
        None
    } else {
        Some(read_wide_string(emu, addr)?)
    };
    let is_64bit = emu.arch.pointer_size >= 8;
    let h_mod = resolve_module_handle(env, name.as_deref(), is_64bit);
    emu.win_last_error = if h_mod == 0 { ERROR_MOD_NOT_FOUND } else { 0 };
    tracing::info!(
        "LoadLibraryW(\"{}\") -> {:#X}",
        name.as_deref().unwrap_or("<null>"),
        h_mod
    );
    emu.write_return_val(h_mod)?;
    Ok(())
}

pub(super) fn handle_get_proc_address(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let h_module = emu.read_arg(0)?;
    let name_ptr = emu.read_arg(1)?;
    let proc_name = if name_ptr < 0xFFFF {
        format!("Ordinal_{}", name_ptr)
    } else {
        read_string(emu, name_ptr)?
    };
    // The handle may come from `LoadLibrary*`, `GetModuleHandle*` or a walk
    // of the loader's module list.
    let module = env
        .dlls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .name_at(h_module, emu.arch.pointer_size >= 8)
        .map(str::to_string);
    let magic = env
        .imports
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .alloc_stub_with_module(&proc_name, module);
    tracing::info!(
        "GetProcAddress(0x{:X}, \"{}\") -> trampoline 0x{:X}",
        h_module,
        proc_name,
        magic
    );
    emu.win_last_error = 0;
    emu.write_return_val(magic)?;
    Ok(())
}

pub(super) fn handle_get_module_file_name_w(emu: &mut Emulator) -> Result<()> {
    let _h = emu.read_arg(0)?;
    let buf = emu.read_arg(1)?;
    let size = emu.read_arg(2)? as usize;
    let path: Vec<u16> = "C:\\sandbox\\test.exe"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let n = path.len().min(size.max(1));
    let mut bytes = Vec::with_capacity(n * 2);
    for &c in &path[..n] {
        bytes.extend_from_slice(&c.to_le_bytes());
    }
    if buf != 0 {
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val((n.saturating_sub(1)) as u64)?;
    Ok(())
}

pub(super) fn handle_get_command_line_a(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let block = guest_block(emu, env, b"test.exe\0")?;
    emu.write_return_val(block)?;
    Ok(())
}

pub(super) fn handle_get_command_line_w(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let bytes: Vec<u8> = "test.exe\0"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let block = guest_block(emu, env, &bytes)?;
    emu.write_return_val(block)?;
    Ok(())
}

/// Put `bytes` somewhere the guest can read them and answer with the address.
///
/// These answers used to go to fixed addresses (`0x2100_0000` and up) that
/// nothing mapped, so the write failed -- silently, for the environment block
/// -- and the guest got a pointer to an unmapped page. The Go runtime reads
/// its environment through one before `main`.
pub(super) fn guest_block(emu: &mut Emulator, env: &WindowsEnv, bytes: &[u8]) -> Result<u64> {
    let addr = heap_alloc_mapped(emu, env, bytes.len());
    if addr == 0 {
        anyhow::bail!("guest heap exhausted");
    }
    emu.hle_write(addr, bytes)?;
    Ok(addr)
}

/// `DuplicateHandle(srcProcess, srcHandle, dstProcess, &dstHandle, ...)`.
///
/// Nothing here owns kernel objects, so the duplicate is the handle itself --
/// except for the pseudo-handles of the current process and thread, which a
/// duplicate exists to turn into real ones; those get the identifiers the
/// rest of the HLE already answers with. Zero is failure, and the Go runtime
/// stops on it ("runtime.minit: duplicatehandle failed") before `main`.
pub(super) fn handle_duplicate_handle(emu: &mut Emulator, current_thread: u64) -> Result<()> {
    let ptr = u64::from(emu.arch.pointer_size);
    let source = emu.read_arg(1)?;
    let target = emu.read_arg(3)?;
    let mask = if ptr >= 8 {
        u64::MAX
    } else {
        (1u64 << (ptr * 8)) - 1
    };
    let duplicate = match source & mask {
        // GetCurrentThread() is -2: the duplicate names the running thread.
        h if h == mask - 1 => current_thread,
        // GetCurrentProcess() is -1.
        h if h == mask => DUPLICATED_SELF_HANDLE,
        h => h,
    };
    if target != 0 {
        write_ptr(emu, target, duplicate, ptr)?;
    }
    emu.write_return_val(1)?;
    Ok(())
}

/// A real handle for the current process or thread, once duplicated.
pub(crate) const DUPLICATED_SELF_HANDLE: u64 = 0x3E8;

pub(super) fn handle_get_module_file_name_a(emu: &mut Emulator) -> Result<()> {
    let _h_module = emu.read_arg(0)?;
    let buf = emu.read_arg(1)?;
    let size = emu.read_arg(2)? as usize;

    let (bytes, ret) = module_file_name_reply("C:\\sandbox\\test.exe", size);
    if !bytes.is_empty() {
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val(ret)?;
    Ok(())
}

/// What `GetModuleFileNameA` writes and returns for a buffer of `size` bytes.
/// A buffer of zero bytes gets nothing and `0` (the old code computed
/// `copied - 1` on `0`, which wraps). One that is too small gets the string
/// truncated *and* NUL-terminated, and the return value is `size`.
pub(crate) fn module_file_name_reply(path: &str, size: usize) -> (Vec<u8>, u64) {
    if size == 0 {
        return (Vec::new(), 0);
    }
    let mut bytes = path.as_bytes().to_vec();
    if bytes.len() < size {
        let len = bytes.len() as u64;
        bytes.push(0);
        return (bytes, len);
    }
    bytes.truncate(size - 1);
    bytes.push(0);
    (bytes, size as u64)
}

/// The directories the guest is told it has. The same `System32` the
/// environment block's `PATH` already names.
pub(super) const SYSTEM_DIRECTORY: &str = "C:\\Windows\\System32";
pub(super) const WINDOWS_DIRECTORY: &str = "C:\\Windows";

/// What `GetSystemDirectory`/`GetWindowsDirectory` write and return for a
/// buffer of `size` characters. Unlike `GetModuleFileName`, a buffer that is
/// too small gets nothing, and the return value is the size it needs
/// *including* the terminator; one that fits gets the path and its NUL, and
/// the return value excludes the terminator.
pub(crate) fn directory_reply<T: Copy + Default>(path: &[T], size: usize) -> (Vec<T>, u64) {
    if size > path.len() {
        let mut units = path.to_vec();
        units.push(T::default());
        return (units, path.len() as u64);
    }
    (Vec::new(), path.len() as u64 + 1)
}

pub(super) fn handle_directory_a(emu: &mut Emulator, path: &str) -> Result<()> {
    let buf = emu.read_arg(0)?;
    let size = emu.read_arg(1)? as u32 as usize;
    let (bytes, ret) = directory_reply(path.as_bytes(), size);
    if buf != 0 && !bytes.is_empty() {
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val(ret)?;
    Ok(())
}

pub(super) fn handle_current_directory_a(emu: &mut Emulator, path: &[u8]) -> Result<()> {
    let size = emu.read_arg(0)? as u32 as usize;
    let buf = emu.read_arg(1)?;
    let (bytes, ret) = directory_reply(path, size);
    if buf != 0 && !bytes.is_empty() {
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val(ret)?;
    Ok(())
}

pub(super) fn handle_current_directory_w(emu: &mut Emulator, path: &str) -> Result<()> {
    let size = emu.read_arg(0)? as u32 as usize;
    let buf = emu.read_arg(1)?;
    let wide: Vec<u16> = path.encode_utf16().collect();
    let (units, ret) = directory_reply(&wide, size);
    if buf != 0 && !units.is_empty() {
        let bytes: Vec<u8> = units.iter().flat_map(|c| c.to_le_bytes()).collect();
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val(ret)?;
    Ok(())
}

/// `SetCurrentDirectory*(path)`: only an absolute path is stored; a relative
/// one is refused rather than reported as a change that did not happen.
pub(super) fn handle_set_current_directory(
    emu: &mut Emulator,
    env: &WindowsEnv,
    wide: bool,
) -> Result<()> {
    const ERROR_PATH_NOT_FOUND: u32 = 3;
    const ERROR_FILENAME_EXCED_RANGE: u32 = 206;
    const MAX_PATH: usize = 260;
    let addr = emu.read_arg(0)?;
    let path = if addr == 0 {
        Vec::new()
    } else if wide {
        read_wide_string(emu, addr)?.into_bytes()
    } else {
        read_string_bytes(emu, addr, 4097)?
    };
    let drive_absolute = path.len() >= 3
        && path[0].is_ascii_alphabetic()
        && path[1] == b':'
        && matches!(path[2], b'\\' | b'/');
    if !drive_absolute && !path.starts_with(b"\\\\") {
        emu.win_last_error = ERROR_PATH_NOT_FOUND;
        return emu.write_return_val(0);
    }
    // ANSI paths are counted in bytes, wide ones in UTF-16 units.
    let chars = if wide {
        String::from_utf8_lossy(&path).encode_utf16().count()
    } else {
        path.len()
    };
    if chars >= MAX_PATH {
        emu.win_last_error = ERROR_FILENAME_EXCED_RANGE;
        return emu.write_return_val(0);
    }
    let end = path
        .iter()
        .rposition(|&b| b != b'\\' && b != b'/')
        .map_or(0, |at| at + 1);
    let mut stored = path[..end].to_vec();
    if stored.len() == 2 {
        stored.push(b'\\');
    }
    *env.current_dir.lock().unwrap_or_else(|e| e.into_inner()) = stored;
    emu.win_last_error = 0;
    emu.write_return_val(1)
}

pub(super) fn handle_directory_w(emu: &mut Emulator, path: &str) -> Result<()> {
    let buf = emu.read_arg(0)?;
    let size = emu.read_arg(1)? as u32 as usize;
    let wide: Vec<u16> = path.encode_utf16().collect();
    let (units, ret) = directory_reply(&wide, size);
    if buf != 0 && !units.is_empty() {
        let bytes: Vec<u8> = units.iter().flat_map(|c| c.to_le_bytes()).collect();
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val(ret)?;
    Ok(())
}

/// `GetSystemInfo(&info)` -- one processor, four-kilobyte pages.
pub(super) fn handle_get_system_info(emu: &mut Emulator) -> Result<()> {
    let pointer = emu.read_arg(0).unwrap_or(0);
    if pointer == 0 {
        return emu.write_return_val(0);
    }
    // SYSTEM_INFO has three pointer-sized members, so it is 48 bytes on a
    // 64-bit guest and 36 on a 32-bit one -- which got the 48-byte layout,
    // its fields at the wrong offsets and 12 bytes past the structure.
    let info = if emu.arch.pointer_size == 4 {
        let mut info = vec![0u8; 36];
        // wProcessorArchitecture = PROCESSOR_ARCHITECTURE_INTEL (0)
        info[4..8].copy_from_slice(&0x1000u32.to_le_bytes()); // dwPageSize
        info[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes()); // lpMinimumApplicationAddress
        info[12..16].copy_from_slice(&0x7FFE_FFFFu32.to_le_bytes()); // lpMaximum...
        info[16..20].copy_from_slice(&1u32.to_le_bytes()); // dwActiveProcessorMask
        info[20..24].copy_from_slice(&1u32.to_le_bytes()); // dwNumberOfProcessors
        info[24..28].copy_from_slice(&586u32.to_le_bytes()); // PROCESSOR_INTEL_PENTIUM
        info[28..32].copy_from_slice(&0x1_0000u32.to_le_bytes()); // dwAllocationGranularity
        info
    } else {
        let mut info = vec![0u8; 48];
        info[0..4].copy_from_slice(&9u32.to_le_bytes()); // PROCESSOR_ARCHITECTURE_AMD64
        info[4..8].copy_from_slice(&0x1000u32.to_le_bytes()); // dwPageSize
        info[8..16].copy_from_slice(&0x1_0000u64.to_le_bytes()); // lpMinimumApplicationAddress
        info[16..24].copy_from_slice(&0x7FFF_FFFE_0000u64.to_le_bytes()); // lpMaximum...
        info[24..32].copy_from_slice(&1u64.to_le_bytes()); // dwActiveProcessorMask
        info[32..36].copy_from_slice(&1u32.to_le_bytes()); // dwNumberOfProcessors
        info[36..40].copy_from_slice(&8664u32.to_le_bytes()); // dwProcessorType
        info[40..44].copy_from_slice(&0x1_0000u32.to_le_bytes()); // dwAllocationGranularity
        info
    };
    emu.hle_write(pointer, &info)?;
    emu.write_return_val(0)
}

pub(super) fn handle_nt_query_system_information(emu: &mut Emulator) -> Result<()> {
    const SYSTEM_MODULE_INFORMATION: u32 = 11;
    const STATUS_SUCCESS: u64 = 0;
    const STATUS_NOT_IMPLEMENTED: u64 = 0xC000_0002;
    const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xC000_0004;

    let class = emu.read_arg(0)? as u32;
    let buf = emu.read_arg(1)?;
    let len = emu.read_arg(2)? as u32;
    let ret_len_ptr = emu.read_arg(3)?;
    let is_64 = emu.arch.pointer_size >= 8;

    match class {
        SYSTEM_MODULE_INFORMATION => {
            // RTL_PROCESS_MODULES { ULONG NumberOfModules; RTL_PROCESS_MODULE_INFORMATION Modules[1]; }
            // Align Modules[0] to pointer size (offset 8 on 64-bit, 4 on 32-bit).
            let hdr_size = if is_64 { 8usize } else { 4 };
            let entry_size = if is_64 { 296usize } else { 284 };
            let total = hdr_size + entry_size;
            if ret_len_ptr != 0 {
                let _ = emu.hle_write(ret_len_ptr, &(total as u32).to_le_bytes());
            }
            if buf == 0 || (len as usize) < total {
                emu.write_return_val(STATUS_INFO_LENGTH_MISMATCH)?;
                return Ok(());
            }
            let mut out = vec![0u8; total];
            out[0..4].copy_from_slice(&1u32.to_le_bytes()); // NumberOfModules = 1
            let e = &mut out[hdr_size..];
            let (base_off, size_off, meta_off, name_off): (usize, usize, usize, usize) = if is_64 {
                e[16..24].copy_from_slice(&0xFFFF_F800_0000_0000u64.to_le_bytes());
                (16, 24, 32, 40)
            } else {
                e[8..12].copy_from_slice(&0x8040_0000u32.to_le_bytes());
                (8, 12, 20, 28)
            };
            let _ = base_off;
            e[size_off..size_off + 4].copy_from_slice(&0x0020_0000u32.to_le_bytes());
            let path = b"\\SystemRoot\\system32\\ntoskrnl.exe\0";
            let file_off: u16 = 21; // offset of "ntoskrnl.exe"
            e[meta_off + 6..meta_off + 8].copy_from_slice(&file_off.to_le_bytes());
            e[name_off..name_off + path.len()].copy_from_slice(path);
            emu.hle_write(buf, &out)?;
            emu.write_return_val(STATUS_SUCCESS)?;
        }
        _ => {
            if ret_len_ptr != 0 {
                let _ = emu.hle_write(ret_len_ptr, &0u32.to_le_bytes());
            }
            emu.write_return_val(STATUS_NOT_IMPLEMENTED)?;
        }
    }
    Ok(())
}

/// Fill the caller's `OSVERSIONINFO[EX]`. `false`, with the call answered as
/// failed, when there is no structure or its declared size is neither one.
pub(super) fn handle_get_version_ex(emu: &mut Emulator, wide: bool) -> Result<bool> {
    let ptr = emu.read_arg(0)?;
    if ptr == 0 {
        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
        emu.write_return_val(0)?;
        return Ok(false);
    }
    let sz_bytes = emu.state.read_space(emu.state.ram_space(), ptr, 4)?;
    let cb_size = u32::from_le_bytes([sz_bytes[0], sz_bytes[1], sz_bytes[2], sz_bytes[3]]);
    let info_len = if wide { 276usize } else { 148 };
    let ex_len = if wide { 284usize } else { 156 };
    let total = cb_size as usize;
    if total != info_len && total != ex_len {
        emu.win_last_error = 122; // ERROR_INSUFFICIENT_BUFFER
        emu.write_return_val(0)?;
        return Ok(false);
    }
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&cb_size.to_le_bytes());
    buf[4..8].copy_from_slice(&10u32.to_le_bytes()); // dwMajorVersion = 10
    buf[8..12].copy_from_slice(&0u32.to_le_bytes()); // dwMinorVersion = 0
    buf[12..16].copy_from_slice(&19045u32.to_le_bytes()); // dwBuildNumber = 19045 (matches KUSER_SHARED_DATA)
    buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // VER_PLATFORM_WIN32_NT
    if total >= ex_len {
        // wProductType = VER_NT_WORKSTATION (1) at offset ex_len - 2.
        buf[ex_len - 2] = 1;
    }
    emu.hle_write(ptr, &buf)?;
    emu.win_last_error = 0;
    emu.write_return_val(1)?;
    Ok(true)
}
