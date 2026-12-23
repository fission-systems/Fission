use super::{LEGACY_STDOUT, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
use crate::core::Emulator;
use crate::os::windows::files;
use anyhow::Result;

// ── helpers ──────────────────────────────────────────────────────────────────

/// How far a string that is copied or rewritten in guest memory is followed.
pub(super) const STRING_BYTES_MAX: usize = 0x10_0000;

/// The NUL-terminated string at `addr` as the guest stores it, without the
/// NUL and cut at `limit` bytes. What is written back to the guest is taken
/// from this: decoding it first would change its length.
pub(super) fn read_string_bytes(emu: &mut Emulator, addr: u64, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut cur = addr;
    while bytes.len() < limit {
        let b = emu.state.read_space(emu.state.ram_space(), cur, 1)?[0];
        if b == 0 {
            break;
        }
        bytes.push(b);
        cur = cur.wrapping_add(1);
    }
    Ok(bytes)
}

pub(in crate::os::windows) fn read_string(emu: &mut Emulator, addr: u64) -> Result<String> {
    Ok(String::from_utf8_lossy(&read_string_bytes(emu, addr, 4097)?).into_owned())
}

pub(in crate::os::windows) fn read_wide_string(emu: &mut Emulator, addr: u64) -> Result<String> {
    let mut chars = Vec::new();
    let mut cur = addr;
    loop {
        let pair = emu.state.read_space(emu.state.ram_space(), cur, 2)?;
        let wc = pair[0] as u16 | ((pair[1] as u16) << 8);
        if wc == 0 {
            break;
        }
        chars.push(wc);
        cur += 2;
        if chars.len() > 4096 {
            break;
        }
    }
    Ok(String::from_utf16_lossy(&chars))
}

// ── Win32 API handlers ────────────────────────────────────────────────────────

pub(super) fn handle_get_std_handle(emu: &mut Emulator) -> Result<()> {
    // nStdHandle: -10 stdin, -11 stdout, -12 stderr (as unsigned 32/64).
    let n = emu.read_arg(0)? as i32;
    let h = match n {
        -10 => STD_INPUT_HANDLE,
        -11 => STD_OUTPUT_HANDLE,
        -12 => STD_ERROR_HANDLE,
        _ => 0xFFFF_FFFF_FFFF_FFFF, // INVALID_HANDLE_VALUE
    };
    if h == 0xFFFF_FFFF_FFFF_FFFF {
        emu.win_last_error = 6; // ERROR_INVALID_HANDLE
    } else {
        emu.win_last_error = 0;
    }
    emu.write_return_val(h)?;
    Ok(())
}

pub(super) fn handle_get_console_mode(emu: &mut Emulator) -> Result<()> {
    let _h = emu.read_arg(0)?;
    let mode_ptr = emu.read_arg(1)?;
    if mode_ptr != 0 {
        // ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT
        let mode: u32 = 0x3;
        let _ = emu.hle_write(mode_ptr, &mode.to_le_bytes());
    }
    emu.write_return_val(1)?;
    Ok(())
}

/// `GetStartupInfoA/W(lpStartupInfo)`: a zeroed `STARTUPINFO` with `cb` set.
/// The structure holds pointers and handles, so it is 68 bytes on a 32-bit
/// guest and 104 on a 64-bit one, for both variants. The ANSI one was
/// written at 68 bytes everywhere and the wide one at 104, so a 64-bit
/// guest's `STARTUPINFOA` came back with its handles never written and a
/// 32-bit guest's `STARTUPINFOW` was overrun by 36 bytes.
fn write_startup_info(emu: &mut Emulator) -> Result<()> {
    let ptr = emu.read_arg(0)?;
    if ptr != 0 {
        let size: u32 = if emu.arch.pointer_size == 4 { 68 } else { 104 };
        let mut buf = vec![0u8; size as usize];
        buf[0..4].copy_from_slice(&size.to_le_bytes());
        let _ = emu.hle_write(ptr, &buf);
    }
    Ok(())
}

pub(super) fn handle_get_startup_info_a(emu: &mut Emulator) -> Result<()> {
    write_startup_info(emu)
}

pub(super) fn handle_get_startup_info_w(emu: &mut Emulator) -> Result<()> {
    write_startup_info(emu)
}

pub(super) fn is_console_or_stdout_handle(h: u64) -> bool {
    matches!(
        h,
        STD_INPUT_HANDLE | STD_OUTPUT_HANDLE | STD_ERROR_HANDLE | LEGACY_STDOUT
    )
}

/// WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped)
pub(super) fn handle_write_file(emu: &mut Emulator) -> Result<()> {
    let h = emu.read_arg(0)?;
    let buf_ptr = emu.read_arg(1)?;
    let n = emu.read_arg(2)? as usize;
    let p_written = emu.read_arg(3)?;
    let _overlapped = emu.read_arg(4).unwrap_or(0);

    if !is_console_or_stdout_handle(h) {
        // Unknown disk handle — still attempt a best-effort write to host for debugging.
        tracing::debug!(
            "WriteFile: non-std handle 0x{:X}, treating as console-like",
            h
        );
    }

    let raw = if n == 0 || buf_ptr == 0 {
        Vec::new()
    } else {
        emu.state
            .read_space(emu.state.ram_space(), buf_ptr, n.min(0x10_0000))?
    };
    if !is_console_or_stdout_handle(h) && h != LEGACY_STDOUT {
        tracing::debug!(
            "WriteFile(disk-ish): {} bytes: {:?}",
            raw.len(),
            String::from_utf8_lossy(&raw)
                .chars()
                .take(64)
                .collect::<String>()
        );
    }
    emu.guest_stdout(&raw);

    if p_written != 0 {
        emu.hle_write(p_written, &(raw.len() as u32).to_le_bytes())?;
    }
    emu.win_last_error = 0;
    emu.write_return_val(1)?;
    Ok(())
}

pub(super) fn handle_create_file_a(emu: &mut Emulator) -> Result<()> {
    let name_ptr = emu.read_arg(0)?;
    let name = if name_ptr == 0 {
        "<null>".into()
    } else {
        read_string(emu, name_ptr)?
    };
    files::create_file(emu, &name, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE)
}

pub(super) fn handle_create_file_w(emu: &mut Emulator) -> Result<()> {
    let name_ptr = emu.read_arg(0)?;
    let name = if name_ptr == 0 {
        "<null>".into()
    } else {
        read_wide_string(emu, name_ptr)?
    };
    files::create_file(emu, &name, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE)
}

/// An `int` argument: the low 32 bits of its slot, sign-extended. A caller
/// that passes -1 in a 64-bit register sets only the low half (`mov r9d,
/// -1`), and on a 32-bit guest the slot is 32 bits wide to begin with, so
/// reading the whole slot as a 64-bit number made -1 four billion.
fn read_int_arg(emu: &mut Emulator, index: usize) -> Result<i32> {
    Ok(emu.read_arg(index)? as u32 as i32)
}

/// The text of a conversion's input: `len` units of `unit` bytes at `addr`,
/// or -- for a length of -1 -- up to and including its terminating NUL.
/// `None`, with the call already answered as failed, when the arguments are
/// invalid or the bytes are not readable.
fn conversion_input(
    emu: &mut Emulator,
    addr: u64,
    len: i32,
    unit: usize,
) -> Result<Option<Vec<u8>>> {
    if addr == 0 || len == 0 || len < -1 {
        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
        emu.write_return_val(0)?;
        return Ok(None);
    }
    if len == -1 {
        let mut bytes = if unit == 2 {
            read_wide_string(emu, addr)?
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        } else {
            read_string(emu, addr)?.into_bytes()
        };
        bytes.extend(std::iter::repeat_n(0, unit));
        return Ok(Some(bytes));
    }
    let size = len as usize * unit;
    if emu.state.readable_len(addr, size) < size {
        emu.win_last_error = 998; // ERROR_NOACCESS
        emu.write_return_val(0)?;
        return Ok(None);
    }
    Ok(Some(emu.state.read_space(
        emu.state.ram_space(),
        addr,
        size,
    )?))
}

/// Store a conversion's output, or report its size. `capacity` is in units;
/// 0 asks for the size needed. A buffer too small is an error, as it is on
/// Windows -- not a silently truncated result.
fn conversion_output(
    emu: &mut Emulator,
    dst: u64,
    capacity: i32,
    out: &[u8],
    unit: usize,
) -> Result<()> {
    let units = out.len() / unit;
    if capacity == 0 {
        return emu.write_return_val(units as u64);
    }
    if capacity < 0 || dst == 0 {
        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
        return emu.write_return_val(0);
    }
    if (capacity as usize) < units {
        emu.win_last_error = 122; // ERROR_INSUFFICIENT_BUFFER
        return emu.write_return_val(0);
    }
    emu.hle_write(dst, out)?;
    emu.write_return_val(units as u64)
}

/// `MultiByteToWideChar(CodePage, dwFlags, lpMultiByteStr, cbMultiByte,
/// lpWideCharStr, cchWideChar)`. The code page is taken to be UTF-8 (which
/// covers ASCII); the lengths are `int`s, -1 meaning "NUL-terminated, NUL
/// included", and an explicit length converts exactly that many bytes with
/// no NUL added.
pub(super) fn handle_multi_byte_to_wide_char(emu: &mut Emulator) -> Result<()> {
    let src = emu.read_arg(2)?;
    let cb = read_int_arg(emu, 3)?;
    let dst = emu.read_arg(4)?;
    let cch = read_int_arg(emu, 5)?;
    let Some(raw) = conversion_input(emu, src, cb, 1)? else {
        return Ok(());
    };
    let wide: Vec<u8> = String::from_utf8_lossy(&raw)
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    conversion_output(emu, dst, cch, &wide, 2)
}

/// `WideCharToMultiByte(CodePage, dwFlags, lpWideCharStr, cchWideChar,
/// lpMultiByteStr, cbMultiByte, ...)`, the converse. `cchWideChar` used to be
/// read and dropped: the input was taken to its first NUL whatever length
/// the caller gave.
pub(super) fn handle_wide_char_to_multi_byte(emu: &mut Emulator) -> Result<()> {
    let src = emu.read_arg(2)?;
    let cch = read_int_arg(emu, 3)?;
    let dst = emu.read_arg(4)?;
    let cb = read_int_arg(emu, 5)?;
    let Some(raw) = conversion_input(emu, src, cch, 2)? else {
        return Ok(());
    };
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let narrow = String::from_utf16_lossy(&units).into_bytes();
    conversion_output(emu, dst, cb, &narrow, 1)
}

/// The `len` bytes of a console write's buffer, or `None` when the guest
/// does not have that many readable bytes there -- for which the call
/// answers `FALSE` and `ERROR_NOACCESS`, as Windows does, rather than
/// stopping the run or (as it used to, for a length that overflowed or that
/// no buffer could have) the host.
fn console_buffer(emu: &mut Emulator, addr: u64, len: Option<usize>) -> Result<Option<Vec<u8>>> {
    let ram = emu.state.ram_space();
    let raw = len
        .filter(|len| emu.state.readable_len(addr, *len) == *len)
        .and_then(|len| emu.state.read_space(ram, addr, len).ok());
    if raw.is_none() {
        emu.win_last_error = 998; // ERROR_NOACCESS
        emu.write_return_val(0)?;
    }
    Ok(raw)
}

pub(super) fn handle_write_console_a(emu: &mut Emulator) -> Result<()> {
    let _h_console = emu.read_arg(0)?;
    let buf_ptr = emu.read_arg(1)?;
    // A DWORD: the upper half of the register is not part of the argument.
    let n_chars = (emu.read_arg(2)? & 0xFFFF_FFFF) as usize;
    let p_written = emu.read_arg(3)?;

    let Some(raw) = console_buffer(emu, buf_ptr, Some(n_chars))? else {
        return Ok(());
    };
    emu.guest_stdout(&raw);

    if p_written != 0 {
        emu.hle_write(p_written, &(n_chars as u32).to_le_bytes())?;
    }
    emu.write_return_val(1)?;
    Ok(())
}

pub(super) fn handle_write_console_w(emu: &mut Emulator) -> Result<()> {
    let _h_console = emu.read_arg(0)?;
    let buf_ptr = emu.read_arg(1)?;
    // A DWORD: the upper half of the register is not part of the argument.
    let n_chars = (emu.read_arg(2)? & 0xFFFF_FFFF) as usize;
    let p_written = emu.read_arg(3)?;

    let Some(raw) = console_buffer(emu, buf_ptr, n_chars.checked_mul(2))? else {
        return Ok(());
    };
    let chars: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    emu.guest_stdout(String::from_utf16_lossy(&chars).as_bytes());

    if p_written != 0 {
        emu.hle_write(p_written, &(n_chars as u32).to_le_bytes())?;
    }
    emu.write_return_val(1)?;
    Ok(())
}

pub(super) fn handle_read_console_a(emu: &mut Emulator) -> Result<()> {
    let _h_console = emu.read_arg(0)?;
    let buf = emu.read_arg(1)?;
    let chars_to_read = emu.read_arg(2)? as usize;
    let p_chars_read = emu.read_arg(3)?;
    let _p_input_ctrl = emu.read_arg(4)?;

    let mut data = emu.guest_stdin(chars_to_read);
    let bytes_read = data.len();

    if bytes_read > 0 {
        emu.override_symbolic_stdin(0, &mut data);
        emu.hle_write(buf, &data)?;
        emu.mark_symbolic_stdin_range(buf, bytes_read, "stdin_console");
    }
    if p_chars_read != 0 {
        emu.hle_write(p_chars_read, &(bytes_read as u32).to_le_bytes())?;
    }

    emu.write_return_val(1)?; // non-zero on success
    Ok(())
}

pub(super) fn handle_read_console_w(emu: &mut Emulator) -> Result<()> {
    let _h_console = emu.read_arg(0)?;
    let buf = emu.read_arg(1)?;
    let chars_to_read = emu.read_arg(2)? as usize;
    let p_chars_read = emu.read_arg(3)?;
    let _p_input_ctrl = emu.read_arg(4)?;

    // Bytes read as ASCII and widened below, which is enough for the
    // console input a crackme asks for.
    let data = emu.guest_stdin(chars_to_read);
    let chars_read = data.len();

    if chars_read > 0 {
        // Expand ASCII to UTF-16
        let mut wdata = Vec::with_capacity(chars_read * 2);
        for &b in &data[..chars_read] {
            wdata.push(b);
            wdata.push(0);
        }
        emu.hle_write(buf, &wdata)?;
    }
    if p_chars_read != 0 {
        emu.hle_write(p_chars_read, &(chars_read as u32).to_le_bytes())?;
    }

    emu.write_return_val(1)?;
    Ok(())
}

/// `GetConsoleScreenBufferInfo(handle, &info)` -- an eighty-column console,
/// which is what a program formats its output for.
pub(super) fn handle_console_screen_buffer_info(emu: &mut Emulator) -> Result<()> {
    let pointer = emu.read_arg(1).unwrap_or(0);
    if pointer == 0 {
        return emu.write_return_val(0);
    }
    let mut info = [0u8; 22];
    info[0..2].copy_from_slice(&80u16.to_le_bytes()); // dwSize.X
    info[2..4].copy_from_slice(&300u16.to_le_bytes()); // dwSize.Y
    // dwCursorPosition stays at the origin.
    info[8..10].copy_from_slice(&7u16.to_le_bytes()); // wAttributes: grey on black
    info[14..16].copy_from_slice(&79u16.to_le_bytes()); // srWindow.Right
    info[16..18].copy_from_slice(&24u16.to_le_bytes()); // srWindow.Bottom
    info[18..20].copy_from_slice(&80u16.to_le_bytes()); // dwMaximumWindowSize.X
    info[20..22].copy_from_slice(&25u16.to_le_bytes());
    emu.hle_write(pointer, &info)?;
    emu.write_return_val(1)
}
