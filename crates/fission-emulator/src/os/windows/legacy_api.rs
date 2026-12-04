//! The kernel32/user32 "legacy" surface: the Win16-era memory, file, INI,
//! string-resource and formatting calls that old closed-source filters and
//! installers still make.
//!
//! * `LocalAlloc` / `GlobalAlloc` families (the same heap `HeapAlloc` uses).
//! * `OpenFile`, `_lopen`, `_lread`, `_llseek`, `_lclose`, over files the
//!   embedder registered with [`WindowsEnv::add_file`]. The emulator has no
//!   host file system behind it, by design: a guest sees exactly the files it
//!   was given, read-only.
//! * `GetPrivateProfileStringA` / `GetPrivateProfileIntA`, over the same files.
//! * `LoadStringA`, read from the `RT_STRING` resources of the guest's own
//!   mapped image.
//! * `wsprintfA` and `MulDiv`.
//!
//! Everything reads its arguments through `Emulator::read_arg` and answers
//! through `write_return_val`, so it holds for any pointer width and calling
//! convention. How many bytes a 32-bit `stdcall` callee pops is not decided
//! here: it is `win32_stdcall_pop_known` in `arch/calling_convention.rs`, and
//! every name this file answers is listed there.

use std::collections::BTreeMap;

use anyhow::{Result, bail};

use crate::core::Emulator;
use crate::os::windows::hle::{WindowsEnv, heap_alloc_mapped, read_string, read_wide_string};

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOT_LOCKED: u32 = 158;
const ERROR_RESOURCE_NAME_NOT_FOUND: u32 = 1814;

/// `LMEM_ZEROINIT` / `GMEM_ZEROINIT`.
const MEM_ZEROINIT: u64 = 0x40;
/// `LMEM_MODIFY` / `GMEM_MODIFY`: change the block's flags, not its size.
const MEM_MODIFY: u64 = 0x80;

const OF_WRITE: u64 = 0x1;
const OF_READWRITE: u64 = 0x2;
const OF_CREATE: u64 = 0x1000;
const OF_DELETE: u64 = 0x200;
const OF_EXIST: u64 = 0x4000;
/// `HFILE_ERROR`, as the 32-bit value a guest compares against.
const HFILE_ERROR: u32 = u32::MAX;
/// The first handle `_lopen` hands out. Nothing else in this environment uses
/// this range, so a handle that is not in the table is not ours.
const FIRST_FILE_HANDLE: u64 = 0x0000_4000;

/// `wsprintf` never writes more than this many bytes, terminator included.
const WSPRINTF_LIMIT: usize = 1024;
/// RT_STRING, the resource type of a string table.
const RT_STRING: u32 = 6;

/// What the legacy calls remember between calls.
#[derive(Default)]
pub(super) struct LegacyState {
    /// Files the embedder registered, by lower-cased final path component.
    files: BTreeMap<String, Vec<u8>>,
    /// Open `_lopen`/`OpenFile` handles: file key and read position.
    open: BTreeMap<u64, (String, u64)>,
    next_handle: u64,
    /// `GlobalLock`/`LocalLock` counts, by block address.
    locks: BTreeMap<u64, u32>,
}

impl LegacyState {
    /// The key a guest path maps to: `C:\Data\Input.BIN` and `input.bin` are
    /// the same file, as they are on Windows.
    fn key(path: &str) -> String {
        path.rsplit(['\\', '/'])
            .next()
            .unwrap_or(path)
            .to_ascii_lowercase()
    }

    pub(super) fn add_file(&mut self, name: &str, bytes: Vec<u8>) {
        self.files.insert(Self::key(name), bytes);
    }

    fn open(&mut self, path: &str) -> Option<u64> {
        let key = Self::key(path);
        if !self.files.contains_key(&key) {
            return None;
        }
        let handle = FIRST_FILE_HANDLE + self.next_handle * 4;
        self.next_handle += 1;
        self.open.insert(handle, (key, 0));
        Some(handle)
    }
}

/// Answer `name` if it is one of these APIs. `Ok(false)` means it is not.
pub(super) fn dispatch(emu: &mut Emulator, env: &WindowsEnv, name: &str) -> Result<bool> {
    match name {
        "LocalAlloc" | "GlobalAlloc" => alloc(emu, env)?,
        "LocalFree" | "GlobalFree" => free(emu, env)?,
        "LocalLock" | "GlobalLock" => lock(emu, env)?,
        "LocalUnlock" | "GlobalUnlock" => unlock(emu, env)?,
        "LocalSize" | "GlobalSize" => size(emu, env)?,
        "LocalHandle" | "GlobalHandle" => handle(emu, env)?,
        "LocalReAlloc" | "GlobalReAlloc" => realloc(emu, env)?,
        "OpenFile" => open_file(emu, env)?,
        "_lopen" => lopen(emu, env)?,
        "_lread" => lread(emu, env)?,
        "_llseek" => llseek(emu, env)?,
        "_lclose" => lclose(emu, env)?,
        "GetPrivateProfileStringA" => profile_string(emu, env)?,
        "GetPrivateProfileIntA" => profile_int(emu, env)?,
        "LoadStringA" => load_string_a(emu)?,
        "wsprintfA" => wsprintf_a(emu)?,
        "MulDiv" => mul_div(emu)?,
        _ => return Ok(false),
    }
    Ok(true)
}

fn fail(emu: &mut Emulator, code: u32, value: u64) -> Result<()> {
    emu.win_last_error = code;
    emu.write_return_val(value)
}

// ── Local* / Global* ─────────────────────────────────────────────────────────
//
// Both families allocate from the process heap and hand out the block's
// address as its handle, locked or not: a `GMEM_MOVEABLE` block is never moved
// while locked, and this one never moves at all. A program that only uses the
// handle through `GlobalLock`/`GlobalHandle`/`GlobalFree`, as the API
// requires, cannot tell. `Local*` and `Global*` share one implementation,
// as they do in Windows.

fn block_size(env: &WindowsEnv, ptr: u64) -> Option<usize> {
    env.heap
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allocations
        .get(&ptr)
        .copied()
}

/// `LocalAlloc(uFlags, uBytes)`.
fn alloc(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let flags = emu.read_arg(0)?;
    let bytes = emu.read_arg(1)? as usize;
    let addr = heap_alloc_mapped(emu, env, bytes);
    if addr == 0 {
        return fail(emu, ERROR_NOT_ENOUGH_MEMORY, 0);
    }
    // The heap never hands out a block twice, so it is zero already; saying
    // so keeps that from becoming something this depends on.
    if flags & MEM_ZEROINIT != 0 {
        emu.state.zero_range(addr, bytes as u64);
    }
    emu.win_last_error = 0;
    emu.write_return_val(addr)
}

/// `LocalFree(hMem)`: NULL on success, the handle back on failure.
fn free(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let ptr = emu.read_arg(0)?;
    let freed = env.heap.lock().unwrap_or_else(|e| e.into_inner()).free(ptr);
    if !freed {
        return fail(emu, ERROR_INVALID_HANDLE, ptr);
    }
    env.legacy
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .locks
        .remove(&ptr);
    emu.win_last_error = 0;
    emu.write_return_val(0)
}

/// `GlobalLock(hMem)`: the block's address, and one more lock on it.
fn lock(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let ptr = emu.read_arg(0)?;
    if block_size(env, ptr).is_none() {
        return fail(emu, ERROR_INVALID_HANDLE, 0);
    }
    *env.legacy
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .locks
        .entry(ptr)
        .or_insert(0) += 1;
    emu.win_last_error = 0;
    emu.write_return_val(ptr)
}

/// `GlobalUnlock(hMem)`: the locks still held. Zero with `NO_ERROR` is
/// "now unlocked"; zero with `ERROR_NOT_LOCKED` is "it was not locked".
fn unlock(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let ptr = emu.read_arg(0)?;
    if block_size(env, ptr).is_none() {
        return fail(emu, ERROR_INVALID_HANDLE, 0);
    }
    let remaining = {
        let mut legacy = env.legacy.lock().unwrap_or_else(|e| e.into_inner());
        match legacy.locks.get_mut(&ptr) {
            Some(count) if *count > 0 => {
                *count -= 1;
                Some(*count)
            }
            _ => None,
        }
    };
    match remaining {
        Some(count) => {
            emu.win_last_error = 0;
            emu.write_return_val(u64::from(count))
        }
        None => fail(emu, ERROR_NOT_LOCKED, 0),
    }
}

/// `GlobalSize(hMem)`: the size it was allocated or last resized to.
fn size(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let ptr = emu.read_arg(0)?;
    match block_size(env, ptr) {
        Some(size) => {
            emu.win_last_error = 0;
            emu.write_return_val(size as u64)
        }
        None => fail(emu, ERROR_INVALID_HANDLE, 0),
    }
}

/// `GlobalHandle(pMem)`: the handle of the block that contains `pMem`.
fn handle(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let ptr = emu.read_arg(0)?;
    let owner = env
        .heap
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allocations
        .range(..=ptr)
        .next_back()
        .filter(|(base, size)| ptr < **base + (**size as u64).max(1))
        .map(|(base, _)| *base);
    match owner {
        Some(base) => {
            emu.win_last_error = 0;
            emu.write_return_val(base)
        }
        None => fail(emu, ERROR_INVALID_HANDLE, 0),
    }
}

/// `LocalReAlloc(hMem, uBytes, uFlags)`. A smaller or equal size stays where
/// it is; a larger one moves, which the API allows, and the caller is told
/// by the new handle. On failure the old block is untouched.
fn realloc(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let ptr = emu.read_arg(0)?;
    let bytes = emu.read_arg(1)? as usize;
    let flags = emu.read_arg(2)?;
    let Some(old) = block_size(env, ptr) else {
        return fail(emu, ERROR_INVALID_HANDLE, 0);
    };
    if flags & MEM_MODIFY != 0 {
        // Only flags change, and a block here has no flags to change.
        emu.win_last_error = 0;
        return emu.write_return_val(ptr);
    }
    if bytes <= old {
        env.heap
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allocations
            .insert(ptr, bytes);
        emu.win_last_error = 0;
        return emu.write_return_val(ptr);
    }
    let new = heap_alloc_mapped(emu, env, bytes);
    if new == 0 {
        return fail(emu, ERROR_NOT_ENOUGH_MEMORY, 0);
    }
    let ram = emu.state.ram_space();
    let data = emu.state.read_space(ram, ptr, old)?;
    emu.state.write_space(ram, new, &data)?;
    if flags & MEM_ZEROINIT != 0 {
        emu.state.zero_range(new + old as u64, (bytes - old) as u64);
    }
    env.heap.lock().unwrap_or_else(|e| e.into_inner()).free(ptr);
    {
        let mut legacy = env.legacy.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = legacy.locks.remove(&ptr) {
            legacy.locks.insert(new, count);
        }
    }
    emu.win_last_error = 0;
    emu.write_return_val(new)
}

// ── Win16 file calls ─────────────────────────────────────────────────────────

fn write_hfile(emu: &mut Emulator, handle: Option<u64>) -> Result<()> {
    match handle {
        Some(handle) => {
            emu.win_last_error = 0;
            emu.write_return_val(handle)
        }
        None => fail(emu, ERROR_FILE_NOT_FOUND, u64::from(HFILE_ERROR)),
    }
}

/// `_lopen(lpPathName, iReadWrite)`. The files are read-only, so a request to
/// write is refused the way a read-only file refuses it.
fn lopen(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let path = string_arg(emu, 0)?;
    let access = emu.read_arg(1)?;
    if access & (OF_WRITE | OF_READWRITE) != 0 {
        return fail(emu, ERROR_ACCESS_DENIED, u64::from(HFILE_ERROR));
    }
    let handle = env
        .legacy
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .open(&path);
    write_hfile(emu, handle)
}

/// `OpenFile(lpFileName, lpReOpenBuff, uStyle)`: `OF_READ` opens,
/// `OF_EXIST` opens and closes (and answers 1), and the `OFSTRUCT`'s
/// `nErrCode` and `szPathName` are filled in as Windows does.
fn open_file(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let path = string_arg(emu, 0)?;
    let ofstruct = emu.read_arg(1)?;
    let style = emu.read_arg(2)?;
    if style & (OF_WRITE | OF_READWRITE | OF_CREATE | OF_DELETE) != 0 {
        return fail(emu, ERROR_ACCESS_DENIED, u64::from(HFILE_ERROR));
    }
    let handle = env
        .legacy
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .open(&path);
    if ofstruct != 0 {
        // OFSTRUCT: cBytes u8, fFixedDisk u8, nErrCode u16, 4 reserved, then
        // szPathName[128].
        let mut record = vec![0u8; 8 + 128];
        record[0] = record.len().min(255) as u8;
        let error = if handle.is_some() {
            0
        } else {
            ERROR_FILE_NOT_FOUND as u16
        };
        record[2..4].copy_from_slice(&error.to_le_bytes());
        let name = path.as_bytes();
        let len = name.len().min(127);
        record[8..8 + len].copy_from_slice(&name[..len]);
        let ram = emu.state.ram_space();
        emu.state.write_space(ram, ofstruct, &record)?;
    }
    match handle {
        Some(handle) if style & OF_EXIST != 0 => {
            env.legacy
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .open
                .remove(&handle);
            emu.win_last_error = 0;
            emu.write_return_val(1)
        }
        other => write_hfile(emu, other),
    }
}

/// `_lread(hFile, lpBuffer, uBytes)`: bytes read, 0 at end of file.
fn lread(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let handle = emu.read_arg(0)?;
    let buffer = emu.read_arg(1)?;
    let want = emu.read_arg(2)? as u32 as usize;
    let chunk = {
        let mut legacy = env.legacy.lock().unwrap_or_else(|e| e.into_inner());
        let Some((key, pos)) = legacy.open.get(&handle).cloned() else {
            drop(legacy);
            return fail(emu, ERROR_INVALID_HANDLE, u64::from(HFILE_ERROR));
        };
        let data = legacy.files.get(&key).map(Vec::as_slice).unwrap_or(&[]);
        let start = (pos as usize).min(data.len());
        let end = start.saturating_add(want).min(data.len());
        let chunk = data[start..end].to_vec();
        if let Some(entry) = legacy.open.get_mut(&handle) {
            entry.1 = end as u64;
        }
        chunk
    };
    if !chunk.is_empty() {
        let ram = emu.state.ram_space();
        emu.state.write_space(ram, buffer, &chunk)?;
    }
    emu.win_last_error = 0;
    emu.write_return_val(chunk.len() as u64)
}

/// `_llseek(hFile, lOffset, iOrigin)`: the new position. A position before
/// the start of the file is an error, as it is on Windows.
fn llseek(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let handle = emu.read_arg(0)?;
    let offset = i64::from(emu.read_arg(1)? as u32 as i32);
    let origin = emu.read_arg(2)? as u32;
    let outcome = {
        let mut legacy = env.legacy.lock().unwrap_or_else(|e| e.into_inner());
        match legacy.open.get(&handle).cloned() {
            None => Err(ERROR_INVALID_HANDLE),
            Some((key, pos)) => {
                let len = legacy.files.get(&key).map_or(0, Vec::len) as i64;
                let base = match origin {
                    0 => Some(0),
                    1 => Some(pos as i64),
                    2 => Some(len),
                    _ => None,
                };
                match base
                    .and_then(|base| base.checked_add(offset))
                    .filter(|p| (0..=i64::from(u32::MAX)).contains(p))
                {
                    Some(target) => {
                        if let Some(entry) = legacy.open.get_mut(&handle) {
                            entry.1 = target as u64;
                        }
                        Ok(target as u64)
                    }
                    None => Err(ERROR_INVALID_PARAMETER),
                }
            }
        }
    };
    match outcome {
        Ok(position) => {
            emu.win_last_error = 0;
            emu.write_return_val(position)
        }
        Err(code) => fail(emu, code, u64::from(HFILE_ERROR)),
    }
}

/// `_lclose(hFile)`: 0, or `HFILE_ERROR` for a handle that is not open.
fn lclose(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let handle = emu.read_arg(0)?;
    let closed = env
        .legacy
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .open
        .remove(&handle)
        .is_some();
    if closed {
        emu.win_last_error = 0;
        emu.write_return_val(0)
    } else {
        fail(emu, ERROR_INVALID_HANDLE, u64::from(HFILE_ERROR))
    }
}

// ── INI files ────────────────────────────────────────────────────────────────

/// A parsed INI file: sections in file order, each with its `key=value`
/// pairs in file order. Names compare without regard to case.
struct Ini {
    sections: Vec<(String, Vec<(String, String)>)>,
}

impl Ini {
    fn parse(bytes: &[u8]) -> Self {
        let mut sections: Vec<(String, Vec<(String, String)>)> = Vec::new();
        for line in String::from_utf8_lossy(bytes).lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            if let Some(name) = line.strip_prefix('[') {
                let name = name.split(']').next().unwrap_or("").trim();
                sections.push((name.to_string(), Vec::new()));
            } else if let (Some((key, value)), Some((_, pairs))) =
                (line.split_once('='), sections.last_mut())
            {
                // A value in matching quotes is read without them.
                let value = value.trim();
                let value = value
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
                    .unwrap_or(value);
                pairs.push((key.trim().to_string(), value.to_string()));
            }
        }
        Self { sections }
    }

    fn section(&self, name: &str) -> Option<&Vec<(String, String)>> {
        self.sections
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, pairs)| pairs)
    }

    fn value(&self, section: &str, key: &str) -> Option<&str> {
        self.section(section)?
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }
}

/// The parsed file a profile call names, or `None` when the embedder gave the
/// guest no such file (the call then answers with its default).
fn read_ini(env: &WindowsEnv, file: &str) -> Option<Ini> {
    let legacy = env.legacy.lock().unwrap_or_else(|e| e.into_inner());
    legacy
        .files
        .get(&LegacyState::key(file))
        .map(|bytes| Ini::parse(bytes))
}

/// The string argument `index` points at.
fn string_arg(emu: &mut Emulator, index: usize) -> Result<String> {
    let pointer = emu.read_arg(index)?;
    read_string(emu, pointer)
}

/// A string argument that may be NULL.
fn optional_string_arg(emu: &mut Emulator, index: usize) -> Result<Option<String>> {
    let pointer = emu.read_arg(index)?;
    if pointer == 0 {
        Ok(None)
    } else {
        Ok(Some(read_string(emu, pointer)?))
    }
}

/// Copy `text` into the guest's `buffer` of `capacity` bytes, cut so that a
/// terminator fits; returns the length written, terminator excluded.
fn write_truncated(emu: &mut Emulator, buffer: u64, capacity: usize, text: &[u8]) -> Result<usize> {
    if capacity == 0 {
        return Ok(0);
    }
    let len = text.len().min(capacity - 1);
    let mut bytes = text[..len].to_vec();
    bytes.push(0);
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, buffer, &bytes)?;
    Ok(len)
}

/// `GetPrivateProfileStringA(section, key, default, buffer, size, file)`.
///
/// A NULL section lists the section names and a NULL key lists the section's
/// keys, each followed by a NUL and the list by a second one, which is why
/// those two answer `size - 2` characters at most.
fn profile_string(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let section = optional_string_arg(emu, 0)?;
    let key = optional_string_arg(emu, 1)?;
    let default = optional_string_arg(emu, 2)?.unwrap_or_default();
    let buffer = emu.read_arg(3)?;
    let capacity = emu.read_arg(4)? as u32 as usize;
    let file = optional_string_arg(emu, 5)?.unwrap_or_default();
    let ini = read_ini(env, &file);

    let listing: Option<Vec<String>> = match (&section, &key, &ini) {
        (None, _, Some(ini)) => Some(ini.sections.iter().map(|(n, _)| n.clone()).collect()),
        (Some(section), None, Some(ini)) => ini
            .section(section)
            .map(|pairs| pairs.iter().map(|(k, _)| k.clone()).collect()),
        (None, _, None) | (Some(_), None, None) => Some(Vec::new()),
        _ => None,
    };
    if let Some(names) = listing {
        let mut bytes = Vec::new();
        for name in &names {
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
        }
        if capacity == 0 {
            emu.win_last_error = 0;
            return emu.write_return_val(0);
        }
        let len = bytes.len().min(capacity.saturating_sub(2));
        let mut out = bytes[..len].to_vec();
        out.extend_from_slice(&[0, 0][..(capacity - len).min(2)]);
        let ram = emu.state.ram_space();
        emu.state.write_space(ram, buffer, &out)?;
        emu.win_last_error = 0;
        return emu.write_return_val(len as u64);
    }

    let found = match (&section, &key, &ini) {
        (Some(section), Some(key), Some(ini)) => ini.value(section, key),
        _ => None,
    };
    let text = found.unwrap_or(default.as_str()).as_bytes().to_vec();
    let written = write_truncated(emu, buffer, capacity, &text)?;
    emu.win_last_error = 0;
    emu.write_return_val(written as u64)
}

/// `GetPrivateProfileIntA(section, key, default, file)`: the value's leading
/// integer (0 if it has none), or `default` when the key is absent. A negative
/// number comes back as its `UINT` two's complement, as on Windows.
fn profile_int(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let section = string_arg(emu, 0)?;
    let key = string_arg(emu, 1)?;
    let default = emu.read_arg(2)? as u32;
    let file = string_arg(emu, 3)?;
    let value = read_ini(env, &file)
        .and_then(|ini| ini.value(&section, &key).map(parse_leading_int))
        .map_or(default, |v| v as u32);
    emu.win_last_error = 0;
    emu.write_return_val(u64::from(value))
}

fn parse_leading_int(text: &str) -> i64 {
    let text = text.trim_start();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let mut value: i64 = 0;
    for c in digits.chars().take_while(char::is_ascii_digit) {
        value = value
            .wrapping_mul(10)
            .wrapping_add(i64::from(c.to_digit(10).unwrap_or(0)));
    }
    if negative {
        value.wrapping_neg()
    } else {
        value
    }
}

// ── String resources ─────────────────────────────────────────────────────────

/// `LoadStringA(hInstance, uID, lpBuffer, cchBufferMax)`: the string's
/// length, 0 if there is no such string. Only the process's own image has
/// resources here; a handle for any other module finds none.
fn load_string_a(emu: &mut Emulator) -> Result<()> {
    let instance = emu.read_arg(0)?;
    let id = emu.read_arg(1)? as u32;
    let buffer = emu.read_arg(2)?;
    let capacity = emu.read_arg(3)? as u32 as usize;
    if capacity == 0 {
        // The form that hands back a pointer into the resource itself.
        bail!("LoadStringA with cchBufferMax == 0 (a pointer into the resource) is not modelled");
    }
    let image = emu.pe_image_info.as_ref().map(|info| info.image_base);
    let text = match image {
        Some(base) if instance == 0 || instance == base => string_resource(emu, base, id),
        _ => None,
    };
    let Some(text) = text else {
        return fail(emu, ERROR_RESOURCE_NAME_NOT_FOUND, 0);
    };
    let written = write_truncated(emu, buffer, capacity, &text)?;
    emu.win_last_error = 0;
    emu.write_return_val(written as u64)
}

fn read_u16(emu: &mut Emulator, addr: u64) -> Option<u16> {
    let ram = emu.state.ram_space();
    let bytes = emu.state.read_space(ram, addr, 2).ok()?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(emu: &mut Emulator, addr: u64) -> Option<u32> {
    let ram = emu.state.ram_space();
    let bytes = emu.state.read_space(ram, addr, 4).ok()?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// The ANSI text of string `id` in the `RT_STRING` resources of the image
/// mapped at `base`, walked out of the guest's own memory.
///
/// String tables are bundles of sixteen: bundle `id / 16 + 1` holds ids
/// `16 * (n - 1)` to `16 * n - 1`, each a 16-bit length then that many UTF-16
/// units. A unit outside ASCII reads as `?`; there is no code page here.
fn string_resource(emu: &mut Emulator, base: u64, id: u32) -> Option<Vec<u8>> {
    let lfanew = u64::from(read_u32(emu, base + 0x3C)?);
    let optional = base + lfanew + 24;
    // The data directories follow the 96 (PE32) or 112 (PE32+) bytes of
    // fixed optional-header fields; the resource table is the third.
    let directories = match read_u16(emu, optional)? {
        0x10B => 96,
        0x20B => 112,
        _ => return None,
    };
    let resource_rva = u64::from(read_u32(emu, optional + directories + 2 * 8)?);
    if resource_rva == 0 {
        return None;
    }
    let root = base + resource_rva;

    // The `IMAGE_RESOURCE_DIRECTORY` at `dir`: the offset field of the entry
    // whose id is `want` (any entry if `None`). Named entries come first.
    let find = |emu: &mut Emulator, dir: u64, want: Option<u32>| -> Option<u32> {
        let named = u32::from(read_u16(emu, dir + 12)?);
        let ids = u32::from(read_u16(emu, dir + 14)?);
        for index in named..named + ids {
            let entry = dir + 16 + 8 * u64::from(index);
            if want.is_none_or(|w| w == read_u32(emu, entry).unwrap_or(u32::MAX)) {
                return read_u32(emu, entry + 4);
            }
        }
        None
    };
    let by_type = find(emu, root, Some(RT_STRING))? & 0x7FFF_FFFF;
    let by_bundle = find(emu, root + u64::from(by_type), Some(id / 16 + 1))? & 0x7FFF_FFFF;
    let leaf = find(emu, root + u64::from(by_bundle), None)?;
    let data = root + u64::from(leaf);
    let rva = u64::from(read_u32(emu, data)?);
    let end = base + rva + u64::from(read_u32(emu, data + 4)?);

    let mut at = base + rva;
    for slot in 0..16 {
        if at + 2 > end {
            return None;
        }
        let len = u64::from(read_u16(emu, at)?);
        at += 2;
        if slot == id % 16 {
            if len == 0 {
                return None; // an empty slot is not a string
            }
            let ram = emu.state.ram_space();
            let raw = emu.state.read_space(ram, at, (len * 2) as usize).ok()?;
            return Some(
                raw.chunks_exact(2)
                    .map(|unit| {
                        let unit = u16::from_le_bytes([unit[0], unit[1]]);
                        if unit < 0x80 { unit as u8 } else { b'?' }
                    })
                    .collect(),
            );
        }
        at += len * 2;
    }
    None
}

// ── wsprintfA, MulDiv ────────────────────────────────────────────────────────

/// `wsprintfA(buffer, format, ...)`: `cdecl`, so the caller pops the
/// arguments and nothing here may.
fn wsprintf_a(emu: &mut Emulator) -> Result<()> {
    let buffer = emu.read_arg(0)?;
    let format = string_arg(emu, 1)?;
    let text = format_wsprintf(emu, &format, 2)?;
    let bytes = text.as_bytes();
    let len = bytes.len().min(WSPRINTF_LIMIT - 1);
    let mut out = bytes[..len].to_vec();
    out.push(0);
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, buffer, &out)?;
    emu.win_last_error = 0;
    emu.write_return_val(len as u64)
}

/// A width or precision: digits, or `*` for the next argument.
fn format_number(
    emu: &mut Emulator,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    next: &mut usize,
) -> Result<Option<usize>> {
    if chars.peek() == Some(&'*') {
        chars.next();
        let value = emu.read_arg(*next)? as u32 as i32;
        *next += 1;
        return Ok(Some(value.max(0) as usize));
    }
    let mut value: Option<usize> = None;
    while let Some(digit) = chars.peek().and_then(|d| d.to_digit(10)) {
        value = Some(
            value
                .unwrap_or(0)
                .saturating_mul(10)
                .saturating_add(digit as usize),
        );
        chars.next();
    }
    Ok(value)
}

/// The formatting `wsprintf` supports: `%d %i %u %x %X %c %s %p %%`, the
/// `l`/`h` size marks (`%ls`, `%S`, `%lc`, `%C` take wide characters), the
/// flags `-`, `+`, a space, `0`, `#`, a width and a precision, either of them
/// `*`. Anything else would print differently here from there, so it stops.
/// `first` is the index of the first variadic argument.
fn format_wsprintf(emu: &mut Emulator, format: &str, first: usize) -> Result<String> {
    let mut out = String::new();
    let mut next = first;
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let (mut left, mut plus, mut space, mut zero, mut alt) =
            (false, false, false, false, false);
        while let Some(&flag) = chars.peek() {
            match flag {
                '-' => left = true,
                '+' => plus = true,
                ' ' => space = true,
                '0' => zero = true,
                '#' => alt = true,
                _ => break,
            }
            chars.next();
        }
        let width = format_number(emu, &mut chars, &mut next)?.unwrap_or(0);
        let precision = if chars.peek() == Some(&'.') {
            chars.next();
            Some(format_number(emu, &mut chars, &mut next)?.unwrap_or(0))
        } else {
            None
        };
        let mut long = false;
        while let Some(&mark) = chars.peek() {
            match mark {
                'l' => long = true,
                'h' => long = false,
                _ => break,
            }
            chars.next();
        }
        let Some(conversion) = chars.next() else {
            break;
        };
        let signed = |value: i64| -> String {
            let digits = value.unsigned_abs().to_string();
            match (value < 0, plus, space) {
                (true, _, _) => format!("-{digits}"),
                (false, true, _) => format!("+{digits}"),
                (false, false, true) => format!(" {digits}"),
                _ => digits,
            }
        };
        let mut body = match conversion {
            '%' => "%".to_string(),
            'd' | 'i' => {
                let value = i64::from(emu.read_arg(next)? as u32 as i32);
                next += 1;
                signed(value)
            }
            'u' => {
                let value = emu.read_arg(next)? as u32;
                next += 1;
                value.to_string()
            }
            'x' | 'X' => {
                let value = emu.read_arg(next)? as u32;
                next += 1;
                let digits = if conversion == 'x' {
                    format!("{value:x}")
                } else {
                    format!("{value:X}")
                };
                match (alt && value != 0, conversion) {
                    (true, 'x') => format!("0x{digits}"),
                    (true, _) => format!("0X{digits}"),
                    _ => digits,
                }
            }
            'p' => {
                let value = emu.read_arg(next)?;
                next += 1;
                let width = usize::from(emu.arch.pointer_size) * 2;
                format!("{value:0width$X}")
            }
            'c' | 'C' => {
                let value = emu.read_arg(next)? as u32;
                next += 1;
                let wide = long || conversion == 'C';
                let unit = if wide { value & 0xFFFF } else { value & 0xFF };
                char::from_u32(unit)
                    .filter(|ch| ch.is_ascii())
                    .unwrap_or('?')
                    .to_string()
            }
            's' | 'S' => {
                let pointer = emu.read_arg(next)?;
                next += 1;
                let text = if pointer == 0 {
                    "(null)".to_string()
                } else if long || conversion == 'S' {
                    read_wide_string(emu, pointer)?
                } else {
                    read_string(emu, pointer)?
                };
                match precision {
                    Some(max) => text.chars().take(max).collect(),
                    None => text,
                }
            }
            other => bail!("wsprintfA conversion `%{other}` is not modelled"),
        };
        // A precision on an integer is a minimum number of digits.
        if let (Some(min), 'd' | 'i' | 'u' | 'x' | 'X') = (precision, conversion) {
            let sign = body.chars().next().filter(|c| matches!(c, '-' | '+' | ' '));
            let digits = body.trim_start_matches(['-', '+', ' ']).to_string();
            if digits.len() < min {
                let padded = format!("{digits:0>min$}");
                body = sign.map_or(padded.clone(), |s| format!("{s}{padded}"));
            }
        }
        let pad = width.saturating_sub(body.chars().count());
        if left {
            out.push_str(&body);
            out.extend(std::iter::repeat_n(' ', pad));
        } else if zero && !matches!(conversion, 's' | 'S' | 'c' | 'C' | '%') && precision.is_none()
        {
            // Zero padding goes between the sign and the digits.
            let sign_len = body
                .chars()
                .next()
                .filter(|c| matches!(c, '-' | '+' | ' '))
                .map_or(0, char::len_utf8);
            out.push_str(&body[..sign_len]);
            out.extend(std::iter::repeat_n('0', pad));
            out.push_str(&body[sign_len..]);
        } else {
            out.extend(std::iter::repeat_n(' ', pad));
            out.push_str(&body);
        }
    }
    Ok(out)
}

/// `MulDiv(a, b, c)`: `a * b / c` in 64 bits, rounded to nearest with halves
/// away from zero; -1 for a zero divisor or a result that does not fit.
fn mul_div(emu: &mut Emulator) -> Result<()> {
    let a = i64::from(emu.read_arg(0)? as u32 as i32);
    let b = i64::from(emu.read_arg(1)? as u32 as i32);
    let c = i64::from(emu.read_arg(2)? as u32 as i32);
    let value = if c == 0 {
        -1
    } else {
        let product = a * b;
        let negative = (product < 0) != (c < 0);
        let magnitude = (product.unsigned_abs() + c.unsigned_abs() / 2) / c.unsigned_abs();
        let signed = if negative {
            -(magnitude as i128)
        } else {
            magnitude as i128
        };
        i32::try_from(signed).unwrap_or(-1)
    };
    emu.win_last_error = 0;
    emu.write_return_val(u64::from(value as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_map_to_one_key_whatever_the_directory_or_case() {
        assert_eq!(LegacyState::key("C:\\Data\\Input.BIN"), "input.bin");
        assert_eq!(LegacyState::key("a/b/input.bin"), "input.bin");
        assert_eq!(LegacyState::key("input.bin"), "input.bin");
    }

    #[test]
    fn ini_lookup_ignores_case_comments_and_quotes() {
        let ini = Ini::parse(b"; comment\n[Net]\nHost = \"example\"\nport=8080 \n[Other]\nk=v\n");
        assert_eq!(ini.value("net", "HOST"), Some("example"));
        assert_eq!(ini.value("NET", "port"), Some("8080"));
        assert_eq!(ini.value("net", "missing"), None);
        assert_eq!(ini.value("absent", "k"), None);
    }

    #[test]
    fn profile_ints_read_the_leading_number() {
        assert_eq!(parse_leading_int(" 42abc"), 42);
        assert_eq!(parse_leading_int("-7"), -7);
        assert_eq!(parse_leading_int("abc"), 0);
    }
}
