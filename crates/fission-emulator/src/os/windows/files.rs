//! Win32 file handles over the emulator's VFS.
//!
//! `CreateFileA`/`CreateFileW` open a path in [`crate::os::vfs::SimVFS`] and
//! hand back a handle that names the descriptor; `ReadFile`, `WriteFile`,
//! `CloseHandle`, `GetFileSize(Ex)` and `SetFilePointer(Ex)` act on that
//! descriptor. The handle is computed from the descriptor rather than kept in
//! a table of its own, so whatever captures and restores the VFS (a
//! checkpoint) restores the handles with it.
//!
//! What a path holds is decided the way the CRT's `fopen` decides it: a path
//! the VFS was seeded with, or aliased to a host file, exists; anything else
//! does not. Nothing is executed on the host; a host file is only read.

use crate::core::Emulator;
use crate::os::vfs::VfsOpenAccess;
use anyhow::Result;

/// The first handle `CreateFile` gives out. Clear of the standard-handle
/// cookies (`0x50..=0x52`, `0x7777_7777`) and the thread handles (from
/// `0x1_0000`, a handful), and below 2^32 so a 32-bit guest holds it whole.
const FILE_HANDLE_BASE: u64 = 0x5800_0000;
/// Handles are multiples of four on Windows; callers are entitled to use the
/// low two bits as tags.
const FILE_HANDLE_STRIDE: u64 = 4;

/// `INVALID_HANDLE_VALUE`, `(HANDLE)-1`; truncated to the guest's width by
/// the return register.
const INVALID_HANDLE_VALUE: u64 = u64::MAX;
/// What `GetFileSize` and `SetFilePointer` return on failure.
const INVALID_DWORD: u64 = 0xFFFF_FFFF;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_FILE_EXISTS: u32 = 80;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_DISK_FULL: u32 = 112;
const ERROR_NEGATIVE_SEEK: u32 = 131;
const ERROR_ALREADY_EXISTS: u32 = 183;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const FILE_READ_DATA: u32 = 0x1;
const FILE_WRITE_DATA: u32 = 0x2;
const FILE_APPEND_DATA: u32 = 0x4;

const CREATE_NEW: u32 = 1;
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;
const TRUNCATE_EXISTING: u32 = 5;

const FILE_BEGIN: u32 = 0;
const FILE_CURRENT: u32 = 1;
const FILE_END: u32 = 2;

/// Largest single `ReadFile`/`WriteFile` transfer copied at once.
pub(super) const MAX_TRANSFER: usize = 0x10_0000;

/// The VFS name a Win32 path refers to, or `None` if it names no file.
///
/// The path as written comes first. Failing that, Windows compares names
/// without regard to case and a program may spell a directory the embedder
/// never saw, so a seeded or aliased file is also found by its last path
/// component. The smallest matching key wins, so the answer does not depend on
/// the map's order.
#[must_use]
pub fn guest_file_name(emu: &Emulator, path: &str) -> Option<String> {
    if emu.vfs.path_known(path) {
        return Some(path.to_string());
    }
    let last = |name: &str| {
        name.rsplit(['\\', '/'])
            .next()
            .unwrap_or(name)
            .to_ascii_lowercase()
    };
    let wanted = last(path);
    emu.vfs
        .path_seeds
        .keys()
        .chain(emu.vfs.host_aliases.keys())
        .filter(|key| last(key) == wanted)
        .min()
        .cloned()
}

/// The handle that names VFS descriptor `fd`.
#[must_use]
pub fn handle_for_descriptor(fd: u64) -> u64 {
    FILE_HANDLE_BASE + fd * FILE_HANDLE_STRIDE
}

/// The open VFS descriptor `handle` names, if it names one.
#[must_use]
pub fn descriptor_for_handle(emu: &Emulator, handle: u64) -> Option<u64> {
    let offset = handle.checked_sub(FILE_HANDLE_BASE)?;
    if offset % FILE_HANDLE_STRIDE != 0 {
        return None;
    }
    let fd = offset / FILE_HANDLE_STRIDE;
    emu.vfs.contains_fd(fd).then_some(fd)
}

/// The open VFS descriptor the call's first argument names, if any.
pub fn file_argument(emu: &mut Emulator) -> Result<Option<u64>> {
    let handle = emu.read_arg(0)?;
    Ok(descriptor_for_handle(emu, handle))
}

fn access_from_mask(mask: u32) -> VfsOpenAccess {
    let read = mask & (GENERIC_READ | GENERIC_ALL | FILE_READ_DATA) != 0;
    let write = mask & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA) != 0;
    match (read, write) {
        (true, true) => VfsOpenAccess::ReadWrite,
        (false, true) => VfsOpenAccess::WriteOnly,
        // Read, or neither (an attributes-only open): the VFS has no
        // no-access mode, and reading is the narrower grant.
        _ => VfsOpenAccess::ReadOnly,
    }
}

fn fail(emu: &mut Emulator, error: u32, value: u64) -> Result<()> {
    emu.win_last_error = error;
    emu.write_return_val(value)
}

fn write_u32(emu: &mut Emulator, at: u64, value: u32) -> Result<()> {
    let space = emu.state.ram_space();
    emu.state.write_space(space, at, &value.to_le_bytes())
}

/// `CreateFileA/W(name, access, share, security, disposition, flags,
/// template)`, with `name` already read from the guest.
pub fn create_file(
    emu: &mut Emulator,
    name: &str,
    console_input: u64,
    console_output: u64,
) -> Result<()> {
    let access = emu.read_arg(1)? as u32;
    let disposition = emu.read_arg(4)? as u32;
    // The console device names open the console, not a file called that.
    if name.eq_ignore_ascii_case("CONIN$") {
        emu.win_last_error = 0;
        return emu.write_return_val(console_input);
    }
    if name.eq_ignore_ascii_case("CONOUT$") {
        emu.win_last_error = 0;
        return emu.write_return_val(console_output);
    }

    // Only a request to open may match loosely (`guest_file_name`): a file
    // about to be created is the one at the path as written.
    let known = if matches!(disposition, CREATE_NEW | CREATE_ALWAYS) {
        emu.vfs.path_known(name).then(|| name.to_string())
    } else {
        guest_file_name(emu, name)
    };
    let exists = known.is_some();
    let name = known.as_deref().unwrap_or(name);
    let (truncate, last_error) = match disposition {
        CREATE_NEW if exists => return fail(emu, ERROR_FILE_EXISTS, INVALID_HANDLE_VALUE),
        CREATE_NEW => (true, 0),
        CREATE_ALWAYS => (true, if exists { ERROR_ALREADY_EXISTS } else { 0 }),
        OPEN_EXISTING | TRUNCATE_EXISTING if !exists => {
            return fail(emu, ERROR_FILE_NOT_FOUND, INVALID_HANDLE_VALUE);
        }
        OPEN_EXISTING => (false, 0),
        TRUNCATE_EXISTING => (true, 0),
        OPEN_ALWAYS => (false, if exists { ERROR_ALREADY_EXISTS } else { 0 }),
        _ => return fail(emu, ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE),
    };

    let fd = emu
        .vfs
        .open_with_access(name, Vec::new(), access_from_mask(access));
    if truncate {
        if let Some(file) = emu.vfs.files.get_mut(&fd) {
            std::sync::Arc::make_mut(&mut file.content).clear();
        }
    }
    tracing::debug!("CreateFile({name}, access {access:#x}, disposition {disposition}) -> fd {fd}");
    emu.win_last_error = last_error;
    emu.write_return_val(handle_for_descriptor(fd))
}

/// `ReadFile(handle, buffer, count, read, overlapped)` on a file handle.
pub fn read_file(emu: &mut Emulator, fd: u64) -> Result<()> {
    let buffer = emu.read_arg(1)?;
    let count = (emu.read_arg(2)? & 0xFFFF_FFFF) as usize;
    let read_out = emu.read_arg(3)?;
    if !emu
        .vfs
        .file_access(fd)
        .is_ok_and(VfsOpenAccess::allows_read)
    {
        return fail(emu, ERROR_ACCESS_DENIED, 0);
    }
    let bytes = emu
        .vfs
        .read(fd, count.min(MAX_TRANSFER))
        .unwrap_or_default();
    if !bytes.is_empty() {
        let space = emu.state.ram_space();
        emu.state.write_space(space, buffer, &bytes)?;
        // A file's bytes come from outside the program, as `read(2)`'s do
        // on Linux; marked only when taint tracking is already on, since
        // marking turns it on.
        if matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
            emu.taint_range(buffer, bytes.len() as u64, "ReadFile");
        }
    }
    if read_out != 0 {
        write_u32(emu, read_out, bytes.len() as u32)?;
    }
    // At end of file a synchronous read succeeds and reads nothing.
    emu.win_last_error = 0;
    emu.write_return_val(1)
}

/// `WriteFile(handle, buffer, count, written, overlapped)` on a file handle.
pub fn write_file(emu: &mut Emulator, fd: u64) -> Result<()> {
    let buffer = emu.read_arg(1)?;
    let count = (emu.read_arg(2)? & 0xFFFF_FFFF) as usize;
    let written_out = emu.read_arg(3)?;
    if !emu
        .vfs
        .file_access(fd)
        .is_ok_and(VfsOpenAccess::allows_write)
    {
        return fail(emu, ERROR_ACCESS_DENIED, 0);
    }
    let data = if count == 0 {
        Vec::new()
    } else {
        let space = emu.state.ram_space();
        emu.state
            .read_space(space, buffer, count.min(MAX_TRANSFER))?
    };
    let Ok(written) = emu.vfs.write(fd, &data) else {
        return fail(emu, ERROR_DISK_FULL, 0);
    };
    if written_out != 0 {
        write_u32(emu, written_out, written as u32)?;
    }
    emu.win_last_error = 0;
    emu.write_return_val(1)
}

/// `CloseHandle` on a file handle.
pub fn close_file(emu: &mut Emulator, fd: u64) -> Result<()> {
    let _ = emu.vfs.close(fd);
    emu.win_last_error = 0;
    emu.write_return_val(1)
}

/// `GetFileSize(handle, high)`: the low 32 bits, the high ones through
/// `high` when it is not null.
pub fn get_file_size(emu: &mut Emulator, fd: u64) -> Result<()> {
    let high_out = emu.read_arg(1)?;
    let size = emu.vfs.file_size(fd).unwrap_or(0) as u64;
    if high_out != 0 {
        write_u32(emu, high_out, (size >> 32) as u32)?;
    }
    emu.win_last_error = 0;
    emu.write_return_val(size & 0xFFFF_FFFF)
}

/// `GetFileSizeEx(handle, PLARGE_INTEGER size)`.
pub fn get_file_size_ex(emu: &mut Emulator, fd: u64) -> Result<()> {
    let size_out = emu.read_arg(1)?;
    let size = emu.vfs.file_size(fd).unwrap_or(0) as u64;
    if size_out == 0 {
        return fail(emu, ERROR_INVALID_PARAMETER, 0);
    }
    let space = emu.state.ram_space();
    emu.state
        .write_space(space, size_out, &size.to_le_bytes())?;
    emu.win_last_error = 0;
    emu.write_return_val(1)
}

/// Move `fd`'s cursor `distance` bytes from `method`'s origin. `Err` holds
/// the Win32 error.
pub(super) fn move_pointer(
    emu: &mut Emulator,
    fd: u64,
    distance: i64,
    method: u32,
) -> Result<u64, u32> {
    let file = emu.vfs.files.get(&fd).ok_or(ERROR_INVALID_HANDLE)?;
    let origin = match method {
        FILE_BEGIN => 0,
        FILE_CURRENT => file.cursor as i64,
        FILE_END => file.content.len() as i64,
        _ => return Err(ERROR_INVALID_PARAMETER),
    };
    let target = origin
        .checked_add(distance)
        .filter(|target| *target >= 0)
        .ok_or(ERROR_NEGATIVE_SEEK)?;
    // Past the end is allowed, as on Windows: a later write fills the gap.
    let target = usize::try_from(target).map_err(|_| ERROR_INVALID_PARAMETER)?;
    emu.vfs.seek(fd, target).map_err(|_| ERROR_INVALID_HANDLE)?;
    Ok(target as u64)
}

/// `SetFilePointer(handle, low, PLONG high, method)`. Without `high` the
/// distance is the signed 32-bit `low`; with it, `high:low` is one signed
/// 64-bit distance and the new position's high half goes back through it.
pub fn set_file_pointer(emu: &mut Emulator, fd: u64) -> Result<()> {
    let low = emu.read_arg(1)? as u32;
    let high_io = emu.read_arg(2)?;
    let method = emu.read_arg(3)? as u32;
    let distance = if high_io == 0 {
        i64::from(low as i32)
    } else {
        let space = emu.state.ram_space();
        let high = emu.state.read_space(space, high_io, 4)?;
        let high = u32::from_le_bytes([high[0], high[1], high[2], high[3]]);
        ((u64::from(high) << 32) | u64::from(low)) as i64
    };
    match move_pointer(emu, fd, distance, method) {
        Ok(position) => {
            if high_io != 0 {
                write_u32(emu, high_io, (position >> 32) as u32)?;
            }
            emu.win_last_error = 0;
            emu.write_return_val(position & 0xFFFF_FFFF)
        }
        Err(error) => fail(emu, error, INVALID_DWORD),
    }
}

/// `SetFilePointerEx(handle, LARGE_INTEGER distance, PLARGE_INTEGER new,
/// method)`. The distance is passed by value: one 64-bit argument on a
/// 64-bit guest, two 32-bit stack slots (low, then high) on a 32-bit one.
pub fn set_file_pointer_ex(emu: &mut Emulator, fd: u64) -> Result<()> {
    let (distance, new_out, method) = if emu.arch.pointer_size >= 8 {
        (
            emu.read_arg(1)? as i64,
            emu.read_arg(2)?,
            emu.read_arg(3)? as u32,
        )
    } else {
        let low = emu.read_arg(1)? & 0xFFFF_FFFF;
        let high = emu.read_arg(2)? & 0xFFFF_FFFF;
        (
            ((high << 32) | low) as i64,
            emu.read_arg(3)?,
            emu.read_arg(4)? as u32,
        )
    };
    match move_pointer(emu, fd, distance, method) {
        Ok(position) => {
            if new_out != 0 {
                let space = emu.state.ram_space();
                emu.state
                    .write_space(space, new_out, &position.to_le_bytes())?;
            }
            emu.win_last_error = 0;
            emu.write_return_val(1)
        }
        Err(error) => fail(emu, error, 0),
    }
}

/// `SetFilePointer(Ex)` on a handle that names no open file.
pub fn set_file_pointer_bad_handle(emu: &mut Emulator, extended: bool) -> Result<()> {
    fail(
        emu,
        ERROR_INVALID_HANDLE,
        if extended { 0 } else { INVALID_DWORD },
    )
}

/// `ReadFile`/`WriteFile` on a handle that names nothing this HLE opened.
pub fn bad_handle(emu: &mut Emulator) -> Result<()> {
    fail(emu, ERROR_INVALID_HANDLE, 0)
}
