use super::console_io::{STRING_BYTES_MAX, read_string, read_string_bytes};
use crate::core::Emulator;
use anyhow::Result;

pub(super) fn handle_lstrcpy_a(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0)?;
    let src = emu.read_arg(1)?;
    let mut bytes = read_string_bytes(emu, src, STRING_BYTES_MAX)?;
    bytes.push(0);
    emu.hle_write(dst, &bytes)?;
    emu.write_return_val(dst)?;
    Ok(())
}

pub(super) fn handle_lstrcat_a(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0)?;
    let src = emu.read_arg(1)?;
    let end = read_string_bytes(emu, dst, STRING_BYTES_MAX)?.len() as u64;
    let mut bytes = read_string_bytes(emu, src, STRING_BYTES_MAX)?;
    bytes.push(0);
    emu.hle_write(dst.wrapping_add(end), &bytes)?;
    emu.write_return_val(dst)?;
    Ok(())
}

pub(super) fn handle_lstrlen_a(emu: &mut Emulator) -> Result<()> {
    let src = emu.read_arg(0)?;
    let s = read_string(emu, src)?;
    let symbolic = crate::os::linux::libc::symbolic_strlen(emu, src);
    crate::os::linux::libc::write_symbolic_or_concrete_return(emu, s.len() as u64, symbolic)?;
    Ok(())
}

/// `strcmp(a, b)` and, with a limit, `strncmp(a, b, n)`.
pub(super) fn handle_strcmp(emu: &mut Emulator, limit: Option<u64>) -> Result<()> {
    let a = emu.read_arg(0).unwrap_or(0);
    let b = emu.read_arg(1).unwrap_or(0);
    let limit = limit.unwrap_or(u64::MAX);

    let space = emu.state.ram_space();
    let mut result: i64 = 0;
    let mut i = 0u64;
    while i < limit {
        let left = emu
            .state
            .read_space(space, a.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0);
        let right = emu
            .state
            .read_space(space, b.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0);
        if left != right {
            result = left as i64 - right as i64;
            break;
        }
        if left == 0 {
            break;
        }
        i += 1;
        if i > 0x10_0000 {
            break;
        }
    }
    let limit = (limit != u64::MAX).then_some(limit);
    let symbolic = crate::os::linux::libc::symbolic_compare(emu, a, b, limit, true);
    crate::os::linux::libc::write_symbolic_or_concrete_return(emu, result as u64, symbolic)
}

/// `lstrcmpiA(a, b)` / `_stricmp(a, b)`: ASCII case-insensitive compare.
pub(super) fn handle_stricmp(emu: &mut Emulator) -> Result<()> {
    let a = emu.read_arg(0).unwrap_or(0);
    let b = emu.read_arg(1).unwrap_or(0);
    let space = emu.state.ram_space();
    let mut result: i64 = 0;
    let mut i = 0u64;
    while i <= 0x10_0000 {
        let left = emu
            .state
            .read_space(space, a.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0)
            .to_ascii_lowercase();
        let right = emu
            .state
            .read_space(space, b.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0)
            .to_ascii_lowercase();
        if left != right {
            result = left as i64 - right as i64;
            break;
        }
        if left == 0 {
            break;
        }
        i += 1;
    }
    emu.write_return_val(result as u64)
}

/// `strrchr(s, c)` -- the *last* occurrence, which is what a path split uses.
pub(super) fn handle_strrchr(emu: &mut Emulator) -> Result<()> {
    let s = emu.read_arg(0).unwrap_or(0);
    let needle = emu.read_arg(1).unwrap_or(0) as u8;

    let space = emu.state.ram_space();
    let mut found = 0u64;
    let mut i = 0u64;
    loop {
        let byte = emu
            .state
            .read_space(space, s.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0);
        if byte == needle {
            found = s.wrapping_add(i);
        }
        if byte == 0 || i > 0x10_0000 {
            break;
        }
        i += 1;
    }
    emu.write_return_val(found)
}

/// `strchr(s, c)` -- the first occurrence. The NUL counts, which is how
/// `strchr(s, 0)` finds the end of a string.
pub(super) fn handle_strchr(emu: &mut Emulator) -> Result<()> {
    let s = emu.read_arg(0).unwrap_or(0);
    let needle = emu.read_arg(1).unwrap_or(0) as u8;
    let space = emu.state.ram_space();
    let mut i = 0u64;
    loop {
        let byte = emu
            .state
            .read_space(space, s.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0);
        if byte == needle {
            return emu.write_return_val(s.wrapping_add(i));
        }
        if byte == 0 || i > 0x10_0000 {
            return emu.write_return_val(0);
        }
        i += 1;
    }
}

/// `strstr(haystack, needle)`.
pub(super) fn handle_strstr(emu: &mut Emulator) -> Result<()> {
    let haystack_at = emu.read_arg(0).unwrap_or(0);
    let needle_at = emu.read_arg(1).unwrap_or(0);
    let haystack = read_string(emu, haystack_at).unwrap_or_default();
    let needle = read_string(emu, needle_at).unwrap_or_default();
    match haystack.find(&needle) {
        Some(at) => emu.write_return_val(haystack_at + at as u64),
        None => emu.write_return_val(0),
    }
}

/// `strncpy(dst, src, n)` -- and the padding, which is the part programs
/// depend on: the destination is filled to `n` with NULs, and is *not*
/// terminated if the source was longer.
pub(super) fn handle_strncpy(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0).unwrap_or(0);
    let src = emu.read_arg(1).unwrap_or(0);
    let n = emu.read_arg(2).unwrap_or(0).min(0x10_0000) as usize;
    let space = emu.state.ram_space();

    let mut bytes = Vec::with_capacity(n);
    let mut ended = false;
    for i in 0..n {
        let byte = if ended {
            0
        } else {
            emu.state
                .read_space(space, src.wrapping_add(i as u64), 1)
                .map(|v| v[0])
                .unwrap_or(0)
        };
        if byte == 0 {
            ended = true;
        }
        bytes.push(byte);
    }
    if !bytes.is_empty() && dst != 0 {
        emu.hle_write(dst, &bytes)?;
    }
    emu.write_return_val(dst)
}

/// The UTF-16 units of a wide string, stopping at the NUL.
fn read_wide(emu: &mut Emulator, address: u64) -> Vec<u16> {
    let space = emu.state.ram_space();
    let mut units = Vec::new();
    let mut cursor = address;
    while units.len() < 0x10000 {
        let Ok(pair) = emu.state.read_space(space, cursor, 2) else {
            break;
        };
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
        cursor = cursor.wrapping_add(2);
    }
    units
}

/// `wcslen(s)` -- in characters, not bytes, which is the mistake this would
/// otherwise make.
pub(super) fn handle_wcslen(emu: &mut Emulator) -> Result<()> {
    let s = emu.read_arg(0).unwrap_or(0);
    let length = read_wide(emu, s).len() as u64;
    emu.write_return_val(length)
}

/// `wcsrchr(s, c)`.
pub(super) fn handle_wcsrchr(emu: &mut Emulator) -> Result<()> {
    let s = emu.read_arg(0).unwrap_or(0);
    let needle = emu.read_arg(1).unwrap_or(0) as u16;
    let units = read_wide(emu, s);
    match units.iter().rposition(|unit| *unit == needle) {
        Some(at) => emu.write_return_val(s + at as u64 * 2),
        None => emu.write_return_val(0),
    }
}

/// `wcscmp(a, b)`, and case-insensitively for `_wcsicmp`.
pub(super) fn handle_wcscmp(emu: &mut Emulator, fold_case: bool) -> Result<()> {
    let a = emu.read_arg(0).unwrap_or(0);
    let b = emu.read_arg(1).unwrap_or(0);
    let fold = |units: Vec<u16>| -> Vec<u16> {
        if fold_case {
            units
                .into_iter()
                .map(|unit| match u8::try_from(unit) {
                    Ok(byte) => byte.to_ascii_lowercase() as u16,
                    Err(_) => unit,
                })
                .collect()
        } else {
            units
        }
    };
    let left = fold(read_wide(emu, a));
    let right = fold(read_wide(emu, b));
    let result = match left.cmp(&right) {
        std::cmp::Ordering::Less => -1i64,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    };
    emu.write_return_val(result as u64)
}

fn read_c_bytes(emu: &mut Emulator, at: u64) -> Vec<u8> {
    let space = emu.state.ram_space();
    let mut bytes = Vec::new();
    let mut cursor = at;
    while at != 0 && bytes.len() < 0x10_0000 {
        match emu.state.read_space(space, cursor, 1) {
            Ok(b) if !b.is_empty() && b[0] != 0 => bytes.push(b[0]),
            _ => break,
        }
        cursor += 1;
    }
    bytes
}

/// `strpbrk(s, accept)` -- the first byte of `s` that is in `accept`.
/// Lua's number parser asks it for `"nN"` to refuse "inf" and "nan"; answered
/// with null it believed every string had one.
pub(super) fn handle_strpbrk(emu: &mut Emulator) -> Result<()> {
    let s = emu.read_arg(0)?;
    let accept_at = emu.read_arg(1)?;
    let text = read_c_bytes(emu, s);
    let accept = read_c_bytes(emu, accept_at);
    match text.iter().position(|b| accept.contains(b)) {
        Some(at) => emu.write_return_val(s + at as u64),
        None => emu.write_return_val(0),
    }
}

/// `strspn(s, set)` -- the length of the prefix made of bytes in `set` --
/// and, with `inside` false, `strcspn`: the prefix made of bytes *not* in it.
pub(super) fn handle_strspn(emu: &mut Emulator, inside: bool) -> Result<()> {
    let s = emu.read_arg(0)?;
    let set_at = emu.read_arg(1)?;
    let text = read_c_bytes(emu, s);
    let set = read_c_bytes(emu, set_at);
    let length = text
        .iter()
        .position(|b| set.contains(b) != inside)
        .unwrap_or(text.len());
    emu.write_return_val(length as u64)
}

/// A character class in the C locale, which is the only one this process
/// has: nothing here calls `setlocale`.
///
/// The argument is an `int` that is either `EOF` (-1) or an `unsigned char`
/// value; anything outside that range is in no class. The answer is non-zero
/// for "yes", and the value does not matter -- the UCRT returns the class
/// bit, callers only test it.
pub(super) fn handle_ctype(emu: &mut Emulator, name: &str) -> Result<()> {
    let value = emu.read_arg(0)? as i32;
    let Ok(byte) = u8::try_from(value) else {
        return emu.write_return_val(0);
    };
    let c = byte as char;
    let yes = match name {
        "isalpha" => c.is_ascii_alphabetic(),
        "isdigit" => c.is_ascii_digit(),
        // C's isspace includes vertical tab (0x0B); Rust's is_ascii_whitespace
        // does not, so it is spelled out.
        "isspace" => matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r'),
        "isalnum" => c.is_ascii_alphanumeric(),
        "isxdigit" => c.is_ascii_hexdigit(),
        "isupper" => c.is_ascii_uppercase(),
        "islower" => c.is_ascii_lowercase(),
        "ispunct" => c.is_ascii_punctuation(),
        "iscntrl" => c.is_ascii_control(),
        "isprint" => (0x20..=0x7E).contains(&byte),
        "isgraph" => c.is_ascii_graphic(),
        "isblank" => matches!(byte, b' ' | b'\t'),
        // `_isctype(c, mask)`: the UCRT's bit layout.
        _ => {
            let mask = emu.read_arg(1)? as u32;
            let mut bits = 0u32;
            if c.is_ascii_uppercase() {
                bits |= 0x1;
            }
            if c.is_ascii_lowercase() {
                bits |= 0x2;
            }
            if c.is_ascii_digit() {
                bits |= 0x4;
            }
            if matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r') {
                bits |= 0x8;
            }
            if c.is_ascii_punctuation() {
                bits |= 0x10;
            }
            if c.is_ascii_control() {
                bits |= 0x20;
            }
            if byte == b' ' {
                bits |= 0x40;
            }
            if c.is_ascii_hexdigit() {
                bits |= 0x80;
            }
            if c.is_ascii_alphabetic() {
                bits |= 0x100;
            }
            bits & mask != 0
        }
    };
    emu.write_return_val(u64::from(yes))
}

/// `toupper`/`tolower`: ASCII letters change, everything else -- `EOF`
/// included -- comes back as it went in.
pub(super) fn handle_case(emu: &mut Emulator, name: &str) -> Result<()> {
    let value = emu.read_arg(0)? as i32;
    let converted = match u8::try_from(value) {
        Ok(byte) if name.ends_with("upper") => byte.to_ascii_uppercase() as i32,
        Ok(byte) => byte.to_ascii_lowercase() as i32,
        Err(_) => value,
    };
    emu.write_return_val(converted as i64 as u64)
}
