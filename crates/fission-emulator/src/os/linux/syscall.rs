//! Linux syscall HLE (user-mode).
//!
//! Coverage is intentionally pragmatic: enough for static musl/glibc startup
//! stubs and simple utilities. Expand by adding `SimProcedure`s and registering
//! numbers in `LinuxEnv::new`. QEMU linux-user is a structural reference only.
//!
//! Handlers reach arguments through [`Emulator::syscall_arg`] and answer
//! through [`Emulator::set_syscall_return`], never by register name. They used
//! to name `RDI`/`RSI`/`RDX`/`RAX` directly, which made every one of them
//! x86-64-only -- an aarch64 image could not make a single syscall no matter
//! what else worked. See [`super::syscall_conv`] for which registers each
//! architecture actually uses, and for the fact that the numbering differs too.

use crate::core::Emulator;
use crate::os::env::HleResult;
use crate::os::linux::abi::{StatLayout, TargetStat};
use crate::os::linux::libc::read_string;
use crate::os::procedure::SimProcedure;
use crate::os::vfs::VfsOpenAccess;
use crate::pcode::page_map::{MmapPlacementError, PAGE_SIZE, guest_addr_span, page_align_up, prot};
use anyhow::Result;

fn ram_write(emu: &mut Emulator, addr: u64, data: &[u8]) -> Result<()> {
    emu.hle_write(addr, data)
}

/// Lay `stat` out the way the `stat`-family syscall in progress reports it
/// on this guest, and store it.
fn write_stat(emu: &mut Emulator, statbuf: u64, stat: &TargetStat) -> Result<()> {
    let number = emu.raw_syscall_number();
    let layout = StatLayout::for_syscall(&emu.arch, number);
    let big_endian = emu.state.spaces_layout.big_endian;
    ram_write(emu, statbuf, &stat.to_bytes(layout, big_endian))
}

/// A pointer-sized word of guest memory in the guest's byte order, or 0
/// where it cannot be read.
fn read_word(emu: &mut Emulator, addr: u64) -> u64 {
    let width = usize::from(emu.arch.pointer_size).min(8);
    match ram_read(emu, addr, width) {
        Ok(bytes) => super::guest_load(emu, &bytes),
        Err(_) => 0,
    }
}

fn ram_read(emu: &mut Emulator, addr: u64, size: usize) -> Result<Vec<u8>> {
    let ram = emu.state.ram_space();
    emu.state.read_space(ram, addr, size)
}

/// The most one `read` or `write` transfers, as on Linux (`MAX_RW_COUNT`): a
/// larger count is not an error, it is simply not all honoured.
const MAX_RW_COUNT: u64 = 0x7FFF_F000;

/// How much of a guest buffer is held on the host at a time while it is
/// being transferred.
const IO_CHUNK: usize = 1 << 20;

const EFAULT: i64 = 14;
const EINVAL: i64 = 22;

/// Copy exactly `len` readable bytes from guest RAM, returning `-errno` (`EFAULT`)
/// rather than substituting zero bytes or leaking a host error.
fn copy_from_guest_exact(
    emu: &mut Emulator,
    addr: u64,
    len: usize,
) -> std::result::Result<Vec<u8>, i64> {
    if emu.state.readable_len(addr, len) < len {
        return Err(EFAULT);
    }
    ram_read(emu, addr, len).map_err(|_| EFAULT)
}

/// Copy `data` into writable guest RAM only if the entire `[addr, addr + data.len())`
/// range is writable without wrapping past the guest address space.
fn copy_to_guest_exact(emu: &mut Emulator, addr: u64, data: &[u8]) -> std::result::Result<(), i64> {
    if emu.state.writable_len(addr, data.len()) < data.len() {
        return Err(EFAULT);
    }
    ram_write(emu, addr, data).map_err(|_| EFAULT)
}

/// `write(fd, buf, count)` for whatever of `buf` the guest can read.
///
/// The count is the guest's. Linux transfers what is readable from `buf` on
/// and stops at the first page that is not -- `EFAULT` only when that is the
/// very first -- so a count of `(size_t)-1` over a five-byte buffer writes
/// five bytes. Reading `count` bytes into one host buffer first is neither
/// that nor safe.
pub(crate) fn write_from_guest(emu: &mut Emulator, fd: u64, buf: u64, count: u64) -> i64 {
    let count = count.min(MAX_RW_COUNT) as usize;
    let readable = emu.state.readable_len(buf, count);
    if count > 0 && readable == 0 {
        return -EFAULT;
    }
    let mut written = 0usize;
    while written < readable {
        let want = (readable - written).min(IO_CHUNK);
        let Ok(data) = ram_read(emu, buf.wrapping_add(written as u64), want) else {
            break;
        };
        match emu.guest_write(fd, &data) {
            Ok(n) => {
                written += n;
                if n < want {
                    break;
                }
            }
            // Nothing transferred yet: the error is the answer. Otherwise the
            // bytes that went are, and the error is the next call's.
            Err(error) if written == 0 => return -error.errno(),
            Err(_) => break,
        }
    }
    written as i64
}

// ── File I/O ─────────────────────────────────────────────────────────────────

/// Copy up to `count` bytes from open descriptor `fd` into guest buffer `buf`.
///
/// Mirrors Linux regular-file `read(2)` copy-out semantics across VFS descriptors
/// (while noting that real Linux pipes/chardevs may roll back buffered data on a
/// partial-page `EFAULT` rather than committing the writable prefix):
/// 1. Bad descriptor -> `-EBADF` (`-9`) before inspecting `buf` or `count`.
/// 2. `count == 0` -> `0` without faulting on `buf` or advancing cursor/EOF.
/// 3. `count` clamped to [`MAX_RW_COUNT`] and copied out in [`IO_CHUNK`] slices
///    after verifying contiguous guest-width writability (`writable_len`).
/// 4. Unwritable/unmapped/wrapping first byte (when bytes remain) -> `-EFAULT`
///    (`-14`) with cursor, `eof`, `stdin_buffer`, RAM, and shadow memory intact.
/// 5. Partial writable prefix before a fault page -> commits only the
///    transferred prefix, leaves `eof` unset, returns committed byte count, and
///    restricts symbolic stdin tracking to transferred bytes under aggregate
///    runtime caps.
/// 6. Host stdin (fd 0 with no mock, [`Emulator::host_stdin`] on) is read once,
///    offered at most the writable prefix (and at most [`IO_CHUNK`]). A host
///    failure is never end-of-file: it is `-EINTR`, `-EAGAIN` or `-EIO` per
///    [`crate::core::HostStdinError`], with nothing committed.
pub(crate) fn read_to_guest(emu: &mut Emulator, fd: u64, buf: u64, count: u64) -> i64 {
    enum ReadSource {
        Vfs(usize),
        StdinBuffer,
        HostStdin,
    }

    let is_64bit = emu.state.page_map.is_64bit;
    let source = match emu.vfs.remaining(fd) {
        Ok(vfs_rem) => {
            if count == 0 {
                return 0;
            }
            if vfs_rem > 0 {
                ReadSource::Vfs(vfs_rem)
            } else if fd == 0 && emu.stdin_buffer.as_ref().is_some_and(|b| !b.is_empty()) {
                ReadSource::StdinBuffer
            } else if fd == 0 && emu.host_stdin {
                ReadSource::HostStdin
            } else {
                if guest_addr_span(buf, is_64bit) == 0 {
                    return -EFAULT;
                }
                let _ = emu.vfs.commit_read(fd, 0, true);
                return 0;
            }
        }
        Err(error) => {
            if fd == 0 && emu.stdin_buffer.as_ref().is_some_and(|b| !b.is_empty()) {
                if count == 0 {
                    return 0;
                }
                ReadSource::StdinBuffer
            } else if fd == 0 && emu.host_stdin {
                if count == 0 {
                    return 0;
                }
                ReadSource::HostStdin
            } else {
                return -error.errno();
            }
        }
    };

    let capped = count.min(MAX_RW_COUNT) as usize;
    let writable = emu.state.writable_len(buf, capped);
    if writable == 0 {
        return -EFAULT;
    }

    let mut committed = 0usize;

    match source {
        ReadSource::Vfs(vfs_rem) => {
            let target = vfs_rem.min(writable);
            while committed < target {
                let want = (target - committed).min(IO_CHUNK);
                let Some(dst) = buf.checked_add(committed as u64) else {
                    break;
                };
                if guest_addr_span(dst, is_64bit) < want as u64 {
                    break;
                }
                // Owned: the write below needs the whole emulator.
                let Ok(mut chunk) = emu.vfs.peek_read(fd, want).map(<[u8]>::to_vec) else {
                    break;
                };
                if chunk.is_empty() {
                    break;
                }
                if fd == 0 {
                    emu.override_symbolic_stdin(committed, &mut chunk);
                }
                let chunk_len = chunk.len();
                if emu.hle_write(dst, &chunk).is_err() {
                    break;
                }
                let _ = emu.vfs.commit_read(fd, chunk_len, false);
                if fd == 0 {
                    if let Some(ref mut mock_buf) = emu.stdin_buffer {
                        let drop = chunk_len.min(mock_buf.len());
                        mock_buf.drain(..drop);
                    }
                }
                committed += chunk_len;
            }
            if committed == 0 {
                return -EFAULT;
            }
            if committed < capped && emu.vfs.remaining(fd).unwrap_or(0) == 0 {
                let _ = emu.vfs.commit_read(fd, 0, true);
            }
        }
        ReadSource::StdinBuffer => {
            let avail = emu.stdin_buffer.as_ref().map_or(0, Vec::len);
            let target = avail.min(writable);
            while committed < target {
                let want = (target - committed).min(IO_CHUNK);
                let Some(dst) = buf.checked_add(committed as u64) else {
                    break;
                };
                if guest_addr_span(dst, is_64bit) < want as u64 {
                    break;
                }
                let Some(mut chunk) = emu
                    .stdin_buffer
                    .as_deref()
                    .and_then(|b| b.get(committed..committed + want))
                    .map(<[u8]>::to_vec)
                else {
                    break;
                };
                emu.override_symbolic_stdin(committed, &mut chunk);
                if emu.hle_write(dst, &chunk).is_err() {
                    break;
                }
                committed += want;
            }
            if let Some(ref mut mock_buf) = emu.stdin_buffer {
                let drop = committed.min(mock_buf.len());
                mock_buf.drain(..drop);
            }
            if committed == 0 {
                return -EFAULT;
            }
        }
        ReadSource::HostStdin => {
            // One host read, offered no more than the guest can receive, so
            // nothing is taken from the host that cannot land.
            let want = writable.min(IO_CHUNK);
            let mut tmp = vec![0u8; want];
            let n = match emu.read_host_stdin(&mut tmp) {
                Ok(n) => n,
                // Nothing was transferred, so nothing is committed: guest
                // memory, shadow memory and the stdin mock stay as they were.
                Err(error) => return -error.linux_errno(),
            };
            if n == 0 {
                return 0;
            }
            emu.override_symbolic_stdin(0, &mut tmp[..n]);
            if emu.hle_write(buf, &tmp[..n]).is_err() {
                // Unreachable while `writable_len` holds, but the host has
                // already given these bytes up: keep them for the next read
                // rather than lose them.
                emu.stdin_buffer = Some(tmp[..n].to_vec());
                return -EFAULT;
            }
            committed = n;
        }
    }

    if committed > 0 && fd == 0 {
        emu.mark_symbolic_stdin_range(buf, committed, "stdin");
    }

    committed as i64
}

pub struct SysRead;
impl SimProcedure for SysRead {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = emu.syscall_arg(0);
        let buf = emu.syscall_arg(1);
        let count = emu.syscall_arg(2);

        let result = read_to_guest(emu, fd, buf, count);
        tracing::info!("sys_read({}, 0x{:X}, {}) -> {}", fd, buf, count, result);
        emu.set_syscall_return(result as u64)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysWrite;
impl SimProcedure for SysWrite {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = emu.syscall_arg(0);
        let buf = emu.syscall_arg(1);
        let count = emu.syscall_arg(2);

        tracing::info!("sys_write({}, 0x{:X}, {})", fd, buf, count);

        let result = write_from_guest(emu, fd, buf, count);
        emu.set_syscall_return(result as u64)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysOpen;
impl SimProcedure for SysOpen {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let filename_ptr = emu.syscall_arg(0);
        let flags = emu.syscall_arg(1);
        let filename = read_string(emu, filename_ptr).unwrap_or_else(|_| "unknown".into());
        tracing::info!("sys_open(\"{}\", flags=0x{:X})", filename, flags);
        let fd = emu.vfs.open_with_access(
            &filename,
            Vec::new(),
            VfsOpenAccess::from_linux_open_flags(flags),
        );
        emu.set_syscall_return(fd)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysOpenat;
impl SimProcedure for SysOpenat {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // openat(dirfd, pathname, flags, mode) — x86-64: rdi, rsi, rdx, r10
        let _dirfd = emu.syscall_arg(0) as i64;
        let pathname = emu.syscall_arg(1);
        let flags = emu.syscall_arg(2);
        let filename = read_string(emu, pathname).unwrap_or_else(|_| "unknown".into());
        tracing::info!(
            "sys_openat(dirfd={}, \"{}\", flags=0x{:X})",
            _dirfd,
            filename,
            flags
        );
        // O_DIRECTORY / missing file: still return a seed fd when path is registered.
        let fd = emu.vfs.open_with_access(
            &filename,
            Vec::new(),
            VfsOpenAccess::from_linux_open_flags(flags),
        );
        // If open produced an empty never-seeded file and path is absolute missing, return -ENOENT.
        if let Some(sz) = emu.vfs.file_size(fd) {
            if sz == 0
                && !emu.vfs.path_seeds.contains_key(&filename)
                && !emu.vfs.host_path_exists(&filename)
                && !filename.is_empty()
                && filename.starts_with('/')
            {
                let _ = emu.vfs.close(fd);
                // ENOENT = 2
                emu.set_syscall_return((-2i64) as u64)?;
                return Ok(HleResult::Continue);
            }
        }
        emu.set_syscall_return(fd)?;
        Ok(HleResult::Continue)
    }
}

/// Read only symlinks explicitly present in the guest VFS; never follow a host path.
pub struct SysReadlinkat;
impl SimProcedure for SysReadlinkat {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let _dirfd = emu.syscall_arg(0) as i64;
        let path_ptr = emu.syscall_arg(1);
        let buf = emu.syscall_arg(2);
        let bufsiz = emu.syscall_arg(3) as usize;
        run_readlink(emu, path_ptr, buf, bufsiz)
    }
}

/// `readlink(path, buf, bufsiz)` — shares VFS symlink handling with `readlinkat`.
pub struct SysReadlink;
impl SimProcedure for SysReadlink {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let path_ptr = emu.syscall_arg(0);
        let buf = emu.syscall_arg(1);
        let bufsiz = emu.syscall_arg(2) as usize;
        run_readlink(emu, path_ptr, buf, bufsiz)
    }
}

fn run_readlink(emu: &mut Emulator, path_ptr: u64, buf: u64, bufsiz: usize) -> Result<HleResult> {
    let path = match read_string(emu, path_ptr) {
        Ok(path) => path,
        Err(_) => {
            emu.set_syscall_return((-14i64) as u64)?; // EFAULT
            return Ok(HleResult::Continue);
        }
    };
    let Some(target) = emu.vfs.readlink(&path) else {
        emu.set_syscall_return((-2i64) as u64)?; // ENOENT
        return Ok(HleResult::Continue);
    };
    let bytes = target.as_bytes();
    let count = bytes.len().min(bufsiz);
    if count > 0 {
        ram_write(emu, buf, &bytes[..count])?;
    }
    emu.set_syscall_return(count as u64)?;
    Ok(HleResult::Continue)
}

pub struct SysClose;
impl SimProcedure for SysClose {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = emu.syscall_arg(0);
        tracing::info!("sys_close({})", fd);
        if emu.vfs.close(fd).is_ok() {
            emu.set_syscall_return(0)?;
        } else {
            emu.set_syscall_return((-1i64) as u64)?;
        }
        Ok(HleResult::Continue)
    }
}

pub struct SysFstat;
impl SimProcedure for SysFstat {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = emu.syscall_arg(0);
        let statbuf = emu.syscall_arg(1);
        tracing::info!("sys_fstat({}, 0x{:X})", fd, statbuf);

        if let Some(file) = emu.vfs.files.get(&fd) {
            let mut target_st = TargetStat::default();
            target_st.st_size = file.content.len() as i64;
            target_st.st_mode = 0x81B4;
            write_stat(emu, statbuf, &target_st)?;
            emu.set_syscall_return(0)?;
        } else if fd <= 2 {
            let mut target_st = TargetStat::default();
            target_st.st_mode = 0x2180; // char device-ish for stdio
            write_stat(emu, statbuf, &target_st)?;
            emu.set_syscall_return(0)?;
        } else {
            emu.set_syscall_return((-1i64) as u64)?;
        }
        Ok(HleResult::Continue)
    }
}

pub struct SysNewfstatat;
impl SimProcedure for SysNewfstatat {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // newfstatat(dirfd, pathname, statbuf, flags)
        let pathname = emu.syscall_arg(1);
        let statbuf = emu.syscall_arg(2);
        let name = read_string(emu, pathname).unwrap_or_default();
        tracing::info!("sys_newfstatat(\"{}\")", name);
        let mut target_st = TargetStat::default();
        target_st.st_mode = 0x81B4;
        target_st.st_nlink = 1;
        target_st.st_blksize = 4096;
        if let Some(content) = emu.vfs.path_seeds.get(&name).cloned().or_else(|| {
            std::path::Path::new(&name)
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|b| emu.vfs.path_seeds.get(b).cloned())
        }) {
            target_st.st_size = content.len() as i64;
            target_st.st_blocks = (content.len() as i64 + 511) / 512;
        }
        write_stat(emu, statbuf, &target_st)?;
        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

/// Where an `lseek` lands. `offset` is a signed `off_t`: a negative `SEEK_CUR`
/// or `SEEK_END` offset moves backwards, and a result before the start of the
/// file (or an unknown `whence`) is an error. Read as an unsigned `usize`, `-1`
/// was `usize::MAX` and sent the cursor to the end of the address space.
pub(crate) fn lseek_target(cursor: usize, len: usize, offset: i64, whence: u64) -> Option<usize> {
    let base: i128 = match whence {
        0 => 0,              // SEEK_SET
        1 => cursor as i128, // SEEK_CUR
        2 => len as i128,    // SEEK_END
        _ => return None,
    };
    usize::try_from(base + i128::from(offset)).ok()
}

pub struct SysLseek;
impl SimProcedure for SysLseek {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = emu.syscall_arg(0);
        let offset = emu.syscall_arg(1) as i64;
        let whence = emu.syscall_arg(2);
        tracing::info!("sys_lseek({}, {}, {})", fd, offset, whence);
        if let Some(file) = emu.vfs.files.get_mut(&fd) {
            let Some(new) = lseek_target(file.cursor, file.content.len(), offset, whence) else {
                emu.set_syscall_return((-1i64) as u64)?;
                return Ok(HleResult::Continue);
            };
            file.seek(new);
            emu.set_syscall_return(new as u64)?;
        } else {
            emu.set_syscall_return((-1i64) as u64)?;
        }
        Ok(HleResult::Continue)
    }
}

pub struct SysWritev;
impl SimProcedure for SysWritev {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // writev(fd, iov, iovcnt). `struct iovec` is two pointer-sized words,
        // `{ void *base; size_t len; }`: 16 bytes on a 64-bit guest and 8 on
        // a 32-bit one. It was read as 16 everywhere, which on a 32-bit guest
        // turns each pair of entries into one whose pointer is a pointer and
        // a length glued together.
        let fd = emu.syscall_arg(0);
        let iov = emu.syscall_arg(1);
        let iovcnt = emu.syscall_arg(2);
        // Linux: more than IOV_MAX entries is EINVAL.
        const IOV_MAX: u64 = 1024;
        if iovcnt > IOV_MAX {
            emu.set_syscall_return((-22i64) as u64)?;
            return Ok(HleResult::Continue);
        }
        let word = u64::from(emu.arch.pointer_size);
        let mut total = 0i64;
        for i in 0..iovcnt {
            let entry = iov.wrapping_add(i * 2 * word);
            let base = read_word(emu, entry);
            let len = read_word(emu, entry.wrapping_add(word));
            if len == 0 {
                continue;
            }
            let written = write_from_guest(emu, fd, base, len);
            if written < 0 {
                // An error before anything was written is the result;
                // after, what was written is.
                if total == 0 {
                    total = written;
                }
                break;
            }
            total += written;
            if (written as u64) < len {
                break;
            }
        }
        tracing::info!("sys_writev({}, iovcnt={}) -> {}", fd, iovcnt, total);
        emu.set_syscall_return(total as u64)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysAccess;
impl SimProcedure for SysAccess {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let path = emu.syscall_arg(0);
        let name = read_string(emu, path).unwrap_or_default();
        tracing::info!("sys_access(\"{}\") -> 0 (ok)", name);
        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

// ── Memory ───────────────────────────────────────────────────────────────────

/// What a new mapping at `base` holds: zeros, then -- for a file-backed one
/// -- the file's bytes from `offset` on.
///
/// The whole of it, whatever was there before and whatever it may now be
/// used for. This wrote zeros into the first megabyte only, and through the
/// guest's own protection check: a mapping longer than that kept the bytes
/// of whatever had been mapped there earlier (a `malloc` that trusts fresh
/// pages to be zero then returns somebody else's data), and one made without
/// `PROT_WRITE` was not filled at all -- not even with its file.
const MAP_TYPE_MASK: u64 = 0x0f;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_SHARED_VALIDATE: u64 = 0x03;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_GROWSDOWN: u64 = 0x0100;
const MAP_DENYWRITE: u64 = 0x0800;
const MAP_EXECUTABLE: u64 = 0x1000;
const MAP_LOCKED: u64 = 0x2000;
const MAP_NORESERVE: u64 = 0x4000;
const MAP_POPULATE: u64 = 0x8000;
const MAP_NONBLOCK: u64 = 0x10000;
const MAP_STACK: u64 = 0x20000;
const MAP_HUGETLB: u64 = 0x40000;
const MAP_SYNC: u64 = 0x80000;
const MAP_FIXED_NOREPLACE: u64 = 0x100000;

const SUPPORTED_PRIVATE_FLAGS: u64 = MAP_TYPE_MASK
    | MAP_FIXED
    | MAP_FIXED_NOREPLACE
    | MAP_ANONYMOUS
    | MAP_GROWSDOWN
    | MAP_DENYWRITE
    | MAP_EXECUTABLE
    | MAP_LOCKED
    | MAP_NORESERVE
    | MAP_POPULATE
    | MAP_NONBLOCK
    | MAP_STACK
    | MAP_HUGETLB
    | MAP_SYNC;

/// Validated guest `mmap` parameters (shared by syscall and libc HLE).
#[derive(Clone, Copy, Debug)]
pub(crate) struct MmapRequest {
    pub addr: u64,
    pub length: u64,
    pub prot: u64,
    pub flags: u64,
    pub fd: i64,
    pub offset_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MmapError {
    BadFd,
    NoMemory,
    AccessDenied,
    Exists,
    NoDevice,
    InvalidArgument,
    Unsupported,
}

impl MmapError {
    pub(crate) const fn linux_errno(self) -> i64 {
        match self {
            Self::BadFd => 9,            // EBADF
            Self::NoMemory => 12,        // ENOMEM
            Self::AccessDenied => 13,    // EACCES
            Self::Exists => 17,          // EEXIST
            Self::NoDevice => 19,        // ENODEV
            Self::InvalidArgument => 22, // EINVAL
            Self::Unsupported => 95,     // EOPNOTSUPP
        }
    }
}

/// Shared canonical Linux `mmap` implementation used by both [`SysMmap`] and
/// [`super::libc::Mmap`].
///
/// Validates request geometry, protection bits, flags, descriptor mappability
/// and access, and EOF bounds, and stages file bytes *before* mutating
/// `PageMap` or guest RAM so rejected calls leave guest state untouched.
pub(crate) fn execute_mmap(
    emu: &mut Emulator,
    req: MmapRequest,
) -> std::result::Result<u64, MmapError> {
    if req.length == 0 || (req.prot & !0x07) != 0 {
        return Err(MmapError::InvalidArgument);
    }

    let map_type = req.flags & MAP_TYPE_MASK;
    let map_anon = (req.flags & MAP_ANONYMOUS) != 0;
    // `MAP_SHARED_VALIDATE` asks for unknown-flag validation before anything
    // else, whichever memory type follows.
    if map_type == MAP_SHARED_VALIDATE && (req.flags & !SUPPORTED_PRIVATE_FLAGS) != 0 {
        return Err(MmapError::InvalidArgument);
    }
    match map_type {
        MAP_PRIVATE => {}
        // Shared anonymous pages have no second mapper to share with in a
        // single-process model, so modeling them as private anonymous pages
        // preserves the bytes the guest observes. File-backed MAP_SHARED does
        // change semantics (writes must reach the file and other mappers), so
        // it stays an explicit refusal instead of a silently wrong mapping.
        MAP_SHARED | MAP_SHARED_VALIDATE if map_anon => {}
        MAP_SHARED | MAP_SHARED_VALIDATE => return Err(MmapError::Unsupported),
        _ => return Err(MmapError::InvalidArgument),
    }

    if (req.flags & (MAP_HUGETLB | MAP_SYNC)) != 0 {
        return Err(MmapError::Unsupported);
    }

    let map_fixed = (req.flags & MAP_FIXED) != 0;
    // `MAP_FIXED_NOREPLACE` without `MAP_FIXED` keeps `addr` as a hint, so
    // `addr == 0` means "anywhere" rather than an invalid fixed address.
    let map_fixed_noreplace = !map_fixed && (req.flags & MAP_FIXED_NOREPLACE) != 0;
    let noreplace_at_hint = map_fixed_noreplace && req.addr == 0;

    let max_addr = emu.state.page_map.max_address();
    if req.length > max_addr {
        return Err(MmapError::NoMemory);
    }
    let aligned_len = req
        .length
        .checked_add(PAGE_SIZE - 1)
        .map(|end| end & !(PAGE_SIZE - 1))
        .filter(|&len| len > 0 && len <= max_addr)
        .ok_or(MmapError::NoMemory)?;

    if map_fixed && (req.addr == 0 || req.addr % PAGE_SIZE != 0) {
        return Err(MmapError::InvalidArgument);
    }
    if map_fixed_noreplace && !noreplace_at_hint && req.addr % PAGE_SIZE != 0 {
        return Err(MmapError::InvalidArgument);
    }
    if (map_fixed || (map_fixed_noreplace && !noreplace_at_hint))
        && req
            .addr
            .checked_add(aligned_len)
            .is_none_or(|end| end > max_addr)
    {
        return Err(MmapError::NoMemory);
    }

    let staged_bytes = if !map_anon {
        if req.fd < 0 {
            return Err(MmapError::BadFd);
        }
        let fd = req.fd as u64;
        let mappable = emu.vfs.is_mappable(fd).map_err(|_| MmapError::BadFd)?;
        if !mappable {
            return Err(MmapError::NoDevice);
        }
        let access = emu.vfs.file_access(fd).map_err(|_| MmapError::BadFd)?;
        if !access.allows_read() {
            return Err(MmapError::AccessDenied);
        }
        if req.offset_bytes % PAGE_SIZE != 0 {
            return Err(MmapError::InvalidArgument);
        }
        let map_file_end = req
            .offset_bytes
            .checked_add(aligned_len)
            .ok_or(MmapError::InvalidArgument)?;
        let file_size = emu.vfs.file_size(fd).ok_or(MmapError::BadFd)? as u64;
        let eof_page_end = page_align_up(file_size);
        if map_file_end > eof_page_end {
            // Unmodeled beyond-EOF SIGBUS pages are explicitly refused rather
            // than fabricated as zero-filled mapped memory.
            return Err(MmapError::Unsupported);
        }
        let offset = usize::try_from(req.offset_bytes).map_err(|_| MmapError::InvalidArgument)?;
        let want = usize::try_from(req.length).unwrap_or(usize::MAX);
        Some(
            emu.vfs
                .file_bytes(fd, offset, want)
                .map_err(|_| MmapError::BadFd)?
                .to_vec(),
        )
    } else {
        None
    };

    let page_prot = ((req.prot as u8) & 0x07) | prot::VALID;
    // Only a file-backed copy can fail after placement, so only that path needs
    // a layout snapshot. Cloning every mapping on every anonymous mmap made a
    // program with many mappings quadratic.
    let saved_layout = staged_bytes
        .as_ref()
        .map(|_| emu.state.page_map.snapshot_layout());
    let placed = if noreplace_at_hint {
        emu.state
            .page_map
            .try_map_hint_or_any(0, aligned_len, page_prot, map_anon)
    } else if map_fixed_noreplace {
        emu.state
            .page_map
            .try_map_fixed_noreplace(req.addr, aligned_len, page_prot, map_anon)
    } else if map_fixed {
        emu.state
            .page_map
            .try_map_fixed_replace(req.addr, aligned_len, page_prot, map_anon)
    } else {
        emu.state
            .page_map
            .try_map_hint_or_any(req.addr, aligned_len, page_prot, map_anon)
    };
    let base = match placed {
        Ok(base) => base,
        Err(MmapPlacementError::Exists) => return Err(MmapError::Exists),
        Err(MmapPlacementError::InvalidRange) => return Err(MmapError::InvalidArgument),
        Err(MmapPlacementError::NoMemory) => return Err(MmapError::NoMemory),
    };

    emu.block_cache.invalidate_range(base, aligned_len);
    emu.state.zero_range(base, aligned_len);
    if let Some(data) = staged_bytes
        && !data.is_empty()
        && emu.state.write_ram_unprotected(base, &data).is_err()
    {
        if let Some(saved_layout) = saved_layout {
            emu.state.page_map.restore_layout(saved_layout);
        }
        return Err(MmapError::NoMemory);
    }

    Ok(base)
}

pub struct SysMmap;
impl SimProcedure for SysMmap {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // mmap(addr, length, prot, flags, fd, offset)
        // x86-64 syscall ABI: rdi, rsi, rdx, r10, r8, r9
        let addr = emu.syscall_arg(0);
        let length = emu.syscall_arg(1);
        let prot = emu.syscall_arg(2);
        let raw_flags = emu.syscall_arg(3);
        let fd = emu.syscall_arg(4) as i64;
        let raw_offset = emu.syscall_arg(5);
        let abi = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&emu.arch);
        // The guest's flag numbering is not always the generic one (MIPS).
        let Some(flags) = abi
            .map(|abi| abi.mmap_flags_to_generic(raw_flags))
            .unwrap_or(Some(raw_flags))
        else {
            emu.set_syscall_return((-MmapError::Unsupported.linux_errno()) as u64)?;
            return Ok(HleResult::Continue);
        };
        // `mmap2` passes page-shifted offsets, and which syscall number that is
        // depends on the architecture.
        let raw_number = emu.raw_syscall_number();
        let offset_bytes = if abi.is_some_and(|abi| abi.is_mmap2(raw_number)) {
            match raw_offset.checked_mul(PAGE_SIZE) {
                Some(v) => v,
                None => {
                    emu.set_syscall_return((-MmapError::InvalidArgument.linux_errno()) as u64)?;
                    return Ok(HleResult::Continue);
                }
            }
        } else {
            raw_offset
        };

        let req = MmapRequest {
            addr,
            length,
            prot,
            flags,
            fd,
            offset_bytes,
        };
        match execute_mmap(emu, req) {
            Ok(base) => {
                emu.set_syscall_return(base)?;
                tracing::info!(
                    "sys_mmap(addr=0x{:X}, len={}, prot=0x{:X}, flags=0x{:X}, fd={}, off=0x{:X}) -> 0x{:X}",
                    addr,
                    length,
                    prot,
                    flags,
                    fd,
                    offset_bytes,
                    base
                );
            }
            Err(err) => {
                let errno = err.linux_errno();
                tracing::warn!(
                    "sys_mmap(addr=0x{:X}, len={}, prot=0x{:X}, flags=0x{:X}, fd={}, off=0x{:X}) -> -errno {}",
                    addr,
                    length,
                    prot,
                    flags,
                    fd,
                    offset_bytes,
                    errno
                );
                emu.set_syscall_return((-errno) as u64)?;
            }
        }
        Ok(HleResult::Continue)
    }
}

pub struct SysMprotect;
impl SimProcedure for SysMprotect {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let addr = emu.syscall_arg(0);
        let len = emu.syscall_arg(1);
        let prot_bits = emu.syscall_arg(2) as u8;
        // Linux: mprotect on a fully/partially unmapped range returns -ENOMEM.
        // Returning success for unmapped pages made musl mallocng treat a huge
        // corrupted page-count as infinite free pages (silent write failures).
        let ok =
            emu.state
                .page_map
                .mprotect_checked(addr, len.max(1), prot_bits & 0x07 | prot::VALID);
        if ok {
            emu.block_cache.invalidate_range(addr, len.max(1));
            tracing::info!(
                "sys_mprotect(0x{:X}, {}, 0x{:X}) -> 0",
                addr,
                len,
                prot_bits
            );
            emu.set_syscall_return(0)?;
        } else {
            // -ENOMEM
            tracing::info!(
                "sys_mprotect(0x{:X}, {}, 0x{:X}) -> -ENOMEM",
                addr,
                len,
                prot_bits
            );
            emu.set_syscall_return((-12i64) as u64)?;
        }
        Ok(HleResult::Continue)
    }
}

pub struct SysMunmap;
impl SimProcedure for SysMunmap {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let addr = emu.syscall_arg(0);
        let len = emu.syscall_arg(1);
        emu.state.page_map.unmap_region(addr, len);
        emu.block_cache.invalidate_range(addr, len.max(1));
        tracing::info!("sys_munmap(0x{:X}, {})", addr, len);
        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysBrk;
impl SimProcedure for SysBrk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let brk = emu.syscall_arg(0);
        let new_brk = emu.state.page_map.set_brk(brk);
        emu.set_syscall_return(new_brk)?;
        tracing::info!("sys_brk(0x{:X}) -> 0x{:X}", brk, new_brk);
        Ok(HleResult::Continue)
    }
}

// ── Process / identity ───────────────────────────────────────────────────────

pub struct SysExit;
impl SimProcedure for SysExit {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // POSIX exit status is 8 bits (see `libc::Exit`'s matching comment;
        // this is the raw-syscall path `exit(2)`/`exit_group(2)` reach for a
        // statically linked binary's own inline `syscall`, and it needs the
        // same mask so both paths agree).
        let code = (emu.syscall_arg(0) as u32) & 0xFF;
        tracing::info!("sys_exit({}). Emulation finished.", code);
        Ok(HleResult::Halt(code))
    }
}

pub struct SysGettid;
impl SimProcedure for SysGettid {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.set_syscall_return(emu.current_tid)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysGetuid;
impl SimProcedure for SysGetuid {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.set_syscall_return(1000)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysGeteuid;
impl SimProcedure for SysGeteuid {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.set_syscall_return(1000)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysGetgid;
impl SimProcedure for SysGetgid {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.set_syscall_return(1000)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysGetegid;
impl SimProcedure for SysGetegid {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.set_syscall_return(1000)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysUname;
impl SimProcedure for SysUname {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // struct utsname — 6 fields of 65 bytes each on Linux
        let buf = emu.syscall_arg(0);
        let field = |s: &str| {
            let mut b = [0u8; 65];
            let bytes = s.as_bytes();
            let n = bytes.len().min(64);
            b[..n].copy_from_slice(&bytes[..n]);
            b
        };
        let mut blob = Vec::with_capacity(65 * 6);
        for s in ["Linux", "fission", "6.0.0-fission", "Fission", "x86_64", ""] {
            blob.extend_from_slice(&field(s));
        }
        ram_write(emu, buf, &blob)?;
        tracing::info!("sys_uname(0x{:X})", buf);
        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysArchPrctl;
impl SimProcedure for SysArchPrctl {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let raw = emu.raw_syscall_number();
        if emu.arch.name.starts_with("ARM") && raw == 0x0f0005 {
            // ARM private `__ARM_NR_set_tls`: r0 is the new thread pointer.
            let pointer = emu.syscall_arg(0);
            emu.set_fs_base(pointer);
            emu.set_syscall_return(0)?;
            tracing::info!("sys_set_tls(0x{pointer:X})");
            return Ok(HleResult::Continue);
        }
        if emu.arch.name.starts_with("x86:LE:32") && matches!(raw, 243 | 244) {
            let ptr = emu.syscall_arg(0);
            if ptr == 0 {
                emu.set_syscall_return((-EFAULT) as u64)?;
                return Ok(HleResult::Continue);
            }
            let mut user_desc = match copy_from_guest_exact(emu, ptr, 16) {
                Ok(bytes) => bytes,
                Err(errno) => {
                    emu.set_syscall_return((-errno) as u64)?;
                    return Ok(HleResult::Continue);
                }
            };
            if raw == 243 {
                // set_thread_area(struct user_desc *): allocate entry 6 when
                // asked, and make its base the guest GS/thread-pointer base.
                let mut entry = (super::guest_load(emu, &user_desc[0..4]) & 0xffff_ffff) as u32;
                if entry == 0 || entry == u32::MAX {
                    entry = 6;
                } else if entry >= 32 {
                    emu.set_syscall_return((-EINVAL) as u64)?;
                    return Ok(HleResult::Continue);
                }
                let base = super::guest_load(emu, &user_desc[4..8]) & 0xffff_ffff;
                let entry_bytes = super::guest_bytes(emu, u64::from(entry), 4);
                user_desc[0..4].copy_from_slice(&entry_bytes);
                if let Err(errno) = copy_to_guest_exact(emu, ptr, &user_desc[0..4]) {
                    emu.set_syscall_return((-errno) as u64)?;
                    return Ok(HleResult::Continue);
                }
                emu.set_gs_base(base);
                emu.set_syscall_return(0)?;
                tracing::info!("sys_set_thread_area(entry={entry}, base=0x{base:X})");
            } else {
                // get_thread_area(struct user_desc *): report the current base.
                let base = super::guest_bytes(emu, emu.gs_base, 4);
                user_desc[4..8].copy_from_slice(&base);
                if let Err(errno) = copy_to_guest_exact(emu, ptr, &user_desc) {
                    emu.set_syscall_return((-errno) as u64)?;
                    return Ok(HleResult::Continue);
                }
                emu.set_syscall_return(0)?;
            }
            return Ok(HleResult::Continue);
        }
        // ARCH_SET_GS=0x1001, ARCH_SET_FS=0x1002, ARCH_GET_FS=0x1003, ARCH_GET_GS=0x1004
        let code = emu.syscall_arg(0);
        let addr = emu.syscall_arg(1);
        tracing::info!("sys_arch_prctl(code=0x{:X}, addr=0x{:X})", code, addr);
        match code {
            0x1001 => {
                // ARCH_SET_GS
                emu.set_gs_base(addr);
                emu.set_syscall_return(0)?;
            }
            0x1002 => {
                // ARCH_SET_FS — TLS thread pointer
                emu.set_fs_base(addr);
                emu.set_syscall_return(0)?;
            }
            0x1003 => {
                // ARCH_GET_FS
                if addr != 0 {
                    let bytes = super::guest_word(emu, emu.fs_base);
                    let _ = ram_write(emu, addr, &bytes);
                }
                emu.set_syscall_return(0)?;
            }
            0x1004 => {
                // ARCH_GET_GS
                if addr != 0 {
                    let bytes = super::guest_word(emu, emu.gs_base);
                    let _ = ram_write(emu, addr, &bytes);
                }
                emu.set_syscall_return(0)?;
            }
            _ => {
                // Unknown subcode: success no-op (some probes).
                emu.set_syscall_return(0)?;
            }
        }
        Ok(HleResult::Continue)
    }
}

// ── Time / signals (stubs) ───────────────────────────────────────────────────

pub struct SysClockGettime;
impl SimProcedure for SysClockGettime {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let tp = emu.syscall_arg(1);
        // timespec { time_t tv_sec; long tv_nsec; }: two guest words.
        let sec: i64 = 1_700_000_000;
        let nsec: i64 = 0;
        let mut buf = Vec::with_capacity(16);
        buf.extend_from_slice(&super::guest_word(emu, sec as u64));
        buf.extend_from_slice(&super::guest_word(emu, nsec as u64));
        ram_write(emu, tp, &buf)?;
        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysGettimeofday;
impl SimProcedure for SysGettimeofday {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let tv = emu.syscall_arg(0);
        if tv != 0 {
            let sec: i64 = 1_700_000_000;
            let usec: i64 = 0;
            let mut buf = Vec::with_capacity(16);
            buf.extend_from_slice(&super::guest_word(emu, sec as u64));
            buf.extend_from_slice(&super::guest_word(emu, usec as u64));
            ram_write(emu, tv, &buf)?;
        }
        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysTime;
impl SimProcedure for SysTime {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let tloc = emu.syscall_arg(0);
        let t: i64 = 1_700_000_000;
        if tloc != 0 {
            let bytes = super::guest_word(emu, t as u64);
            ram_write(emu, tloc, &bytes)?;
        }
        emu.set_syscall_return(t as u64)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysRtSigaction;
impl SimProcedure for SysRtSigaction {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // rt_sigaction(signum, act, oldact, sigsetsize)
        use crate::os::linux::signal::SigAction;
        let signum = emu.syscall_arg(0) as i32;
        let act = emu.syscall_arg(1);
        let oldact = emu.syscall_arg(2);
        let sigsetsize = emu.syscall_arg(3);

        // The kernel `sigaction` struct is pointer-width dependent. On 64-bit
        // guests every field is 8 bytes (32 total); on 32-bit x86/ARM the
        // handler, flags and restorer are 4 bytes and the 8-byte mask starts
        // at offset 12 (20 total). Writing 32 bytes into a 20-byte 32-bit
        // guest struct overwrote the four bytes after it, and reading the
        // old layout read the mask and flags from the wrong fields.
        let ptr = usize::from(emu.arch.pointer_size).min(8);
        let (struct_size, flags_off, mask_off) = if ptr == 4 {
            (20usize, 4usize, 12usize)
        } else {
            (32usize, 8usize, 24usize)
        };
        if sigsetsize != 8 {
            emu.set_syscall_return((-EINVAL) as u64)?;
            return Ok(HleResult::Continue);
        }

        // Linux SYSCALL_DEFINE4(rt_sigaction): copy_from_user(&new_sa, act) runs
        // before do_sigaction / copy_to_user(oldact). Rejecting invalid act first
        // avoids mutating signal state or writing oldact on EFAULT.
        let new_action = if act != 0 {
            let raw = match copy_from_guest_exact(emu, act, struct_size) {
                Ok(raw) => raw,
                Err(errno) => {
                    emu.set_syscall_return((-errno) as u64)?;
                    return Ok(HleResult::Continue);
                }
            };
            let handler = super::guest_load(emu, &raw[0..ptr]);
            let flags = super::guest_load(emu, &raw[flags_off..flags_off + ptr]);
            let mask = super::guest_load(emu, &raw[mask_off..mask_off + 8]);
            let action = match handler {
                0 => SigAction::Default,
                1 => SigAction::Ignore,
                h => SigAction::Handler(h),
            };
            Some((action, flags, mask, handler))
        } else {
            None
        };

        let Some((prev_action, prev_flags, prev_mask)) = emu.signals.action_entry(signum) else {
            emu.set_syscall_return((-EINVAL) as u64)?;
            return Ok(HleResult::Continue);
        };

        if let Some((action, flags, mask, handler)) = new_action {
            if !emu
                .signals
                .set_action_with_mask(signum, action, flags, mask)
            {
                emu.set_syscall_return((-EINVAL) as u64)?;
                return Ok(HleResult::Continue);
            }
            tracing::info!(
                "sys_rt_sigaction(sig={}, handler=0x{:X}, flags=0x{:X}, mask=0x{:X})",
                signum,
                handler,
                flags,
                mask
            );
        }

        if oldact != 0 {
            // sa_handler @0, sa_flags @ptr, sa_restorer @2*ptr, sa_mask @mask_off.
            let mut buf = vec![0u8; struct_size];
            let handler = match prev_action {
                SigAction::Default => 0u64,
                SigAction::Ignore => 1u64,
                SigAction::Handler(h) => h,
            };
            buf[0..ptr].copy_from_slice(&super::guest_bytes(emu, handler, ptr));
            buf[flags_off..flags_off + ptr]
                .copy_from_slice(&super::guest_bytes(emu, prev_flags, ptr));
            buf[mask_off..mask_off + 8].copy_from_slice(&super::guest_bytes(emu, prev_mask, 8));
            if let Err(errno) = copy_to_guest_exact(emu, oldact, &buf) {
                emu.set_syscall_return((-errno) as u64)?;
                return Ok(HleResult::Continue);
            }
        }

        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysRtSigprocmask;
impl SimProcedure for SysRtSigprocmask {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // rt_sigprocmask(how, set, oldset, sigsetsize)
        let how = emu.syscall_arg(0) as i32;
        let set = emu.syscall_arg(1);
        let oldset = emu.syscall_arg(2);
        let sigsetsize = emu.syscall_arg(3);

        if sigsetsize != 8 {
            emu.set_syscall_return((-EINVAL) as u64)?;
            return Ok(HleResult::Continue);
        }

        let old_mask = emu.signals.blocked_mask();

        if set != 0 {
            let raw = match copy_from_guest_exact(emu, set, 8) {
                Ok(raw) => raw,
                Err(errno) => {
                    emu.set_syscall_return((-errno) as u64)?;
                    return Ok(HleResult::Continue);
                }
            };
            let new_mask = super::guest_load(emu, &raw[0..8]);
            let next = match how {
                0 => old_mask | new_mask,  // SIG_BLOCK
                1 => old_mask & !new_mask, // SIG_UNBLOCK
                2 => new_mask,             // SIG_SETMASK
                _ => {
                    emu.set_syscall_return((-EINVAL) as u64)?;
                    return Ok(HleResult::Continue);
                }
            };
            emu.signals.set_blocked_mask(next);
            tracing::debug!("sys_rt_sigprocmask how={} mask=0x{:X}", how, next);
        }

        if oldset != 0 {
            let old_bytes = super::guest_bytes(emu, old_mask, 8);
            if let Err(errno) = copy_to_guest_exact(emu, oldset, &old_bytes) {
                emu.set_syscall_return((-errno) as u64)?;
                return Ok(HleResult::Continue);
            }
        }

        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

/// Standalone `kill(2)` fallback. The guest task scheduler intercepts syscall 62
/// with the configured process identity first, so this only models the default
/// identity when invoked directly.
pub struct SysKill;
impl SimProcedure for SysKill {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let pid = emu.syscall_arg(0) as i32;
        let sig = emu.syscall_arg(1) as i32;
        tracing::info!("sys_kill(pid={}, sig={})", pid, sig);
        if !(0..=64).contains(&sig) {
            emu.set_syscall_return((-22i64) as u64)?; // EINVAL
            return Ok(HleResult::Continue);
        }
        if pid == 0 || pid == -1 || pid == -super::task::GuestProcessIdentity::default().pgid {
            emu.set_syscall_return((-38i64) as u64)?; // ENOSYS (unmodeled group/broadcast)
            return Ok(HleResult::Continue);
        }
        if pid == super::task::GuestProcessIdentity::default().pid {
            if sig != 0 {
                emu.signals.queue_shared(sig);
            }
            emu.set_syscall_return(0)?;
        } else {
            emu.set_syscall_return((-3i64) as u64)?; // ESRCH
        }
        Ok(HleResult::Continue)
    }
}

pub struct SysTkill;
impl SimProcedure for SysTkill {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        tracing::warn!("sys_tkill bypassed the Linux guest-task scheduler");
        emu.set_syscall_return((-38i64) as u64)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysRtSigreturn;
impl SimProcedure for SysRtSigreturn {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        if let Some(frame) = emu.signals.pop_frame() {
            let pc = frame.return_pc;
            tracing::info!("sys_rt_sigreturn → PC 0x{:X}", pc);
            if let Some(saved_regs) = frame.saved_registers {
                emu.restore_thread_register_state(&saved_regs)?;
            } else {
                // Best-effort: pop the minimal frame we pushed at delivery.
                let sp_reg = emu.arch.sp_reg;
                if let Ok(sp) = emu.read_register_u64(sp_reg) {
                    let _ = emu
                        .write_register_u64(sp_reg, sp.wrapping_add(emu.arch.pointer_size as u64));
                }
                emu.set_syscall_return(0)?;
            }
            emu.pc = pc;
            emu.pc_override = Some(pc);
        } else {
            tracing::warn!("sys_rt_sigreturn with no saved frame");
            emu.set_syscall_return(0)?;
        }
        Ok(HleResult::Continue)
    }
}

pub struct SysIoctl;
impl SimProcedure for SysIoctl {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = emu.syscall_arg(0) as i32;
        let cmd = emu.syscall_arg(1);
        tracing::debug!("sys_ioctl(fd={}, cmd=0x{:X})", fd, cmd);
        // TCGETS (0x5401) and TIOCGWINSZ (0x5413) query terminal properties.
        // Returning -ENOTTY (-25) ensures isatty() reports false for simulated pipes/files
        // and tools do not divide by zero on uninitialized terminal dimensions.
        const TCGETS: u64 = 0x5401;
        const TIOCGWINSZ: u64 = 0x5413;
        const TCSETS: u64 = 0x5402;
        const TCSETSW: u64 = 0x5403;
        const TCSETSF: u64 = 0x5404;
        const TIOCGPGRP: u64 = 0x540f;
        const TIOCSPGRP: u64 = 0x5410;
        const TIOCSWINSZ: u64 = 0x5414;

        if matches!(
            cmd,
            TCGETS | TIOCGWINSZ | TCSETS | TCSETSW | TCSETSF | TIOCGPGRP | TIOCSPGRP | TIOCSWINSZ
        ) {
            emu.set_syscall_return((-25i64) as u64)?; // -ENOTTY
            return Ok(HleResult::Continue);
        }

        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysFutex;
impl SimProcedure for SysFutex {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let uaddr = emu.syscall_arg(0);
        let op = emu.syscall_arg(1) & 0x7f;
        let val = emu.syscall_arg(2);
        // Support FUTEX_WAIT (0) and FUTEX_WAIT_BITSET (9) value check
        if (op == 0 || op == 9) && uaddr != 0 {
            if let Ok(bytes) = emu.state.read_space(emu.state.ram_space(), uaddr, 4) {
                let current = super::guest_load(emu, &bytes) as u32;
                if current as u64 != (val & 0xffff_ffff) {
                    emu.set_syscall_return((-11i64) as u64)?; // -EAGAIN
                    return Ok(HleResult::Continue);
                }
            }
        }
        tracing::warn!("sys_futex bypassed the Linux guest-task scheduler");
        emu.set_syscall_return((-38i64) as u64)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysGetrandom;
impl SimProcedure for SysGetrandom {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let buf = emu.syscall_arg(0);
        let buflen = emu.syscall_arg(1) as usize;
        let mut data = vec![0u8; buflen.min(4096)];
        // Deterministic pseudo-random for reproducibility.
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8;
        }
        ram_write(emu, buf, &data)?;
        emu.set_syscall_return(data.len() as u64)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysSchedYield;
impl SimProcedure for SysSchedYield {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        tracing::warn!("sys_sched_yield bypassed the Linux guest-task scheduler");
        emu.set_syscall_return((-38i64) as u64)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysSetTidAddress;
impl SimProcedure for SysSetTidAddress {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // set_tid_address(tidptr) — store clear_child_tid; return tid.
        let tidptr = emu.syscall_arg(0);
        emu.clear_child_tid = tidptr;
        tracing::info!(
            "sys_set_tid_address(0x{:X}) -> tid={}",
            tidptr,
            emu.current_tid
        );
        emu.set_syscall_return(emu.current_tid)?;
        Ok(HleResult::Continue)
    }
}

pub struct SysPrlimit64;
impl SimProcedure for SysPrlimit64 {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let pid = emu.syscall_arg(0) as i32;
        let resource = emu.syscall_arg(1) as u32;
        let _new_limit = emu.syscall_arg(2);
        let old_limit = emu.syscall_arg(3);

        if pid != 0 && pid != 1000 && pid != emu.current_tid as i32 {
            emu.set_syscall_return((-3i64) as u64)?; // -ESRCH
            return Ok(HleResult::Continue);
        }
        if resource >= 16 {
            emu.set_syscall_return((-22i64) as u64)?; // -EINVAL
            return Ok(HleResult::Continue);
        }

        if old_limit != 0 {
            let (cur, max) = match resource {
                3 => (8 * 1024 * 1024, u64::MAX), // RLIMIT_STACK (8 MiB)
                7 => (1024, 1048576),             // RLIMIT_NOFILE
                _ => (u64::MAX, u64::MAX),
            };
            let mut buf = [0u8; 16];
            buf[..8].copy_from_slice(&super::guest_bytes(emu, cur, 8));
            buf[8..].copy_from_slice(&super::guest_bytes(emu, max, 8));
            ram_write(emu, old_limit, &buf)?;
        }
        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLNVAL: i16 = 0x0020;

fn fd_ready_events(emu: &Emulator, fd: u64, events: i16) -> i16 {
    let is_std_out = fd == 1 || fd == 2;
    let is_open = fd <= 2 || emu.vfs.files.contains_key(&fd);
    if !is_open {
        return POLLNVAL;
    }
    let mut revents = 0i16;
    if events & POLLIN != 0 && !is_std_out {
        revents |= POLLIN;
    }
    if events & POLLOUT != 0 && fd != 0 {
        revents |= POLLOUT;
    }
    revents
}

/// `poll(fds, nfds, timeout)` and `ppoll(fds, nfds, tmo_p, sigmask, sigsetsize)`.
pub struct SysPoll;
impl SimProcedure for SysPoll {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fds = emu.syscall_arg(0);
        let nfds = emu.syscall_arg(1);
        const MAX_POLL_FDS: u64 = 65_536;
        if nfds > MAX_POLL_FDS {
            emu.set_syscall_return((-22i64) as u64)?; // EINVAL
            return Ok(HleResult::Continue);
        }
        if nfds == 0 {
            emu.set_syscall_return(0)?;
            return Ok(HleResult::Continue);
        }
        if fds == 0 {
            emu.set_syscall_return((-14i64) as u64)?; // EFAULT
            return Ok(HleResult::Continue);
        }
        let ram = emu.state.ram_space();
        let mut ready = 0u64;
        for i in 0..nfds {
            let entry = fds.wrapping_add(i.saturating_mul(8));
            let Ok(raw) = emu.state.read_space(ram, entry, 8) else {
                emu.set_syscall_return((-14i64) as u64)?; // EFAULT
                return Ok(HleResult::Continue);
            };
            let fd = super::guest_load(emu, &raw[0..4]) as u32 as i32;
            let events = super::guest_load(emu, &raw[4..6]) as u16 as i16;
            let revents = if fd < 0 {
                0
            } else {
                fd_ready_events(emu, fd as u64, events)
            };
            if revents != 0 {
                ready += 1;
            }
            let out = super::guest_bytes(emu, revents as u16 as u64, 2);
            ram_write(emu, entry.wrapping_add(6), &out)?;
        }
        emu.set_syscall_return(ready)?;
        Ok(HleResult::Continue)
    }
}

/// `select(nfds, readfds, writefds, exceptfds, timeout)`.
pub struct SysSelect;
impl SimProcedure for SysSelect {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let nfds = emu.syscall_arg(0) as u32 as i32;
        let readfds = emu.syscall_arg(1);
        let writefds = emu.syscall_arg(2);
        let exceptfds = emu.syscall_arg(3);
        if !(0..=1024).contains(&nfds) {
            emu.set_syscall_return((-22i64) as u64)?; // EINVAL
            return Ok(HleResult::Continue);
        }
        let nbytes = (nfds as usize).div_ceil(8);
        if nbytes == 0 {
            emu.set_syscall_return(0)?;
            return Ok(HleResult::Continue);
        }
        let ram = emu.state.ram_space();
        let mut ready = 0u64;
        if readfds != 0 {
            let Ok(mut bits) = emu.state.read_space(ram, readfds, nbytes) else {
                emu.set_syscall_return((-14i64) as u64)?;
                return Ok(HleResult::Continue);
            };
            for fd in 0..(nfds as usize) {
                let byte = fd / 8;
                let mask = 1u8 << (fd % 8);
                if bits[byte] & mask != 0 {
                    if fd_ready_events(emu, fd as u64, POLLIN) & POLLIN != 0 {
                        ready += 1;
                    } else {
                        bits[byte] &= !mask;
                    }
                }
            }
            ram_write(emu, readfds, &bits)?;
        }
        if writefds != 0 {
            let Ok(mut bits) = emu.state.read_space(ram, writefds, nbytes) else {
                emu.set_syscall_return((-14i64) as u64)?;
                return Ok(HleResult::Continue);
            };
            for fd in 0..(nfds as usize) {
                let byte = fd / 8;
                let mask = 1u8 << (fd % 8);
                if bits[byte] & mask != 0 {
                    if fd_ready_events(emu, fd as u64, POLLOUT) & POLLOUT != 0 {
                        ready += 1;
                    } else {
                        bits[byte] &= !mask;
                    }
                }
            }
            ram_write(emu, writefds, &bits)?;
        }
        if exceptfds != 0 {
            let zeros = vec![0u8; nbytes];
            ram_write(emu, exceptfds, &zeros)?;
        }
        emu.set_syscall_return(ready)?;
        Ok(HleResult::Continue)
    }
}

/// `madvise(addr, length, advice)` — advice hint, safe no-op returning 0.
pub struct SysMadvise;
impl SimProcedure for SysMadvise {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

fn validate_and_zero_rem(emu: &mut Emulator, req: u64, rem: u64) -> Result<i64> {
    if req == 0 {
        return Ok(-14); // EFAULT
    }
    let word = usize::from(emu.arch.pointer_size);
    let ram = emu.state.ram_space();
    let Ok(bytes) = emu.state.read_space(ram, req, word * 2) else {
        return Ok(-14); // EFAULT
    };
    let sec = super::guest_load(emu, &bytes[..word]) as i64;
    let nsec = super::guest_load(emu, &bytes[word..word * 2]) as i64;
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Ok(-22); // EINVAL
    }
    if rem != 0 {
        let zeros = vec![0u8; word * 2];
        let _ = ram_write(emu, rem, &zeros);
    }
    Ok(0)
}

/// `nanosleep(req, rem)`.
pub struct SysNanosleep;
impl SimProcedure for SysNanosleep {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let req = emu.syscall_arg(0);
        let rem = emu.syscall_arg(1);
        let rc = validate_and_zero_rem(emu, req, rem)?;
        emu.set_syscall_return(rc as u64)?;
        Ok(HleResult::Continue)
    }
}

/// `clock_nanosleep(clockid, flags, request, remain)`.
pub struct SysClockNanosleep;
impl SimProcedure for SysClockNanosleep {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let req = emu.syscall_arg(2);
        let rem = emu.syscall_arg(3);
        let rc = validate_and_zero_rem(emu, req, rem)?;
        // Linux `clock_nanosleep` returns a positive errno directly.
        let ret = if rc < 0 { (-rc) as u64 } else { 0 };
        emu.set_syscall_return(ret)?;
        Ok(HleResult::Continue)
    }
}

/// `sched_getaffinity(pid, cpusetsize, mask)` — single emulated CPU (bit 0).
pub struct SysSchedGetaffinity;
impl SimProcedure for SysSchedGetaffinity {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let size = emu.syscall_arg(1) as usize;
        let mask_ptr = emu.syscall_arg(2);
        if size == 0 {
            emu.set_syscall_return((-22i64) as u64)?; // EINVAL
            return Ok(HleResult::Continue);
        }
        if mask_ptr == 0 {
            emu.set_syscall_return((-14i64) as u64)?; // EFAULT
            return Ok(HleResult::Continue);
        }
        let write_len = size.min(1024);
        let mut mask = vec![0u8; write_len];
        mask[0] = 0x01;
        ram_write(emu, mask_ptr, &mask)?;
        let ret = write_len.min(usize::from(emu.arch.pointer_size));
        emu.set_syscall_return(ret as u64)?;
        Ok(HleResult::Continue)
    }
}

/// `sysinfo(info)` — reports a synthetic 256 MiB / 1-proc Linux host.
pub struct SysSysinfo;
impl SimProcedure for SysSysinfo {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let info = emu.syscall_arg(0);
        if info == 0 {
            emu.set_syscall_return((-14i64) as u64)?; // EFAULT
            return Ok(HleResult::Continue);
        }
        let word = usize::from(emu.arch.pointer_size);
        let struct_size = if word == 8 { 112 } else { 64 };
        let mut buf = vec![0u8; struct_size];
        // totalram at 4*word, freeram at 5*word, procs at 10*word (u16), mem_unit at end-4 (u32) on 64-bit / end-4 on 32-bit
        let total = 256u64 * 1024 * 1024;
        let free = 128u64 * 1024 * 1024;
        buf[4 * word..5 * word].copy_from_slice(&super::guest_bytes(emu, total, word));
        buf[5 * word..6 * word].copy_from_slice(&super::guest_bytes(emu, free, word));
        let procs_off = if word == 8 { 80 } else { 40 };
        buf[procs_off..procs_off + 2].copy_from_slice(&super::guest_bytes(emu, 1, 2));
        let mem_unit_off = if word == 8 { 104 } else { 60 };
        buf[mem_unit_off..mem_unit_off + 4].copy_from_slice(&super::guest_bytes(emu, 1, 4));
        ram_write(emu, info, &buf)?;
        emu.set_syscall_return(0)?;
        Ok(HleResult::Continue)
    }
}

#[cfg(test)]
mod lseek_tests {
    use super::lseek_target;

    #[test]
    fn a_negative_relative_seek_moves_backwards() {
        assert_eq!(lseek_target(10, 100, -4, 1), Some(6));
        assert_eq!(lseek_target(10, 100, -1, 2), Some(99));
        assert_eq!(lseek_target(10, 100, 5, 1), Some(15));
        assert_eq!(lseek_target(10, 100, 0, 0), Some(0));
    }

    #[test]
    fn a_seek_before_the_start_or_with_a_bad_whence_is_an_error() {
        assert_eq!(lseek_target(3, 100, -4, 1), None);
        assert_eq!(lseek_target(0, 100, -1, 0), None);
        assert_eq!(lseek_target(0, 100, 0, 9), None);
    }
}

#[cfg(test)]
mod common_syscall_tests {
    use super::*;

    fn tiny_emu() -> Emulator {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/linux_x64_hello_sys.elf");
        let binary = fission_loader::loader::LoadedBinary::from_file(&path).expect("fixture");
        let mut state = crate::MachineState::new();
        crate::os::linux::loader::load_elf(&mut state, &binary).unwrap();
        let spec = binary.load_spec().expect("load_spec").clone();
        let sleigh =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
                &spec,
            )
            .unwrap()
            .remove(0);
        let arch =
            crate::arch::ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary))
                .unwrap();
        let mut emu = Emulator::new(
            state,
            binary,
            sleigh,
            arch,
            Box::new(crate::os::LinuxEnv::new()),
        )
        .unwrap();
        emu.set_host_stdout_echo(false);
        emu
    }

    #[test]
    fn poll_reports_ready_std_fds_and_pollnval_for_closed_fd() {
        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x1000, crate::pcode::page_map::prot::RW, true);

        let mut fds = [0u8; 24];
        // fd 1, POLLOUT
        fds[0..4].copy_from_slice(&1i32.to_le_bytes());
        fds[4..6].copy_from_slice(&POLLOUT.to_le_bytes());
        // fd 99, POLLIN (not open -> POLLNVAL)
        fds[8..12].copy_from_slice(&99i32.to_le_bytes());
        fds[12..14].copy_from_slice(&POLLIN.to_le_bytes());
        // fd -1 (ignored -> revents 0)
        fds[16..20].copy_from_slice(&(-1i32).to_le_bytes());
        fds[20..22].copy_from_slice(&POLLIN.to_le_bytes());
        emu.state.write_ram_unwatched(base, &fds).unwrap();

        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", 3).unwrap();
        SysPoll.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 2);

        let ram = emu.state.ram_space();
        let out = emu.state.read_space(ram, base, 24).unwrap();
        assert_eq!(i16::from_le_bytes([out[6], out[7]]), POLLOUT);
        assert_eq!(i16::from_le_bytes([out[14], out[15]]), POLLNVAL);
        assert_eq!(i16::from_le_bytes([out[22], out[23]]), 0);
    }

    #[test]
    fn nanosleep_validates_timespec_and_sysinfo_writes_memory_unit() {
        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x1000, crate::pcode::page_map::prot::RW, true);

        // Valid {2, 0}
        let mut ts = [0u8; 16];
        ts[0..8].copy_from_slice(&2i64.to_le_bytes());
        emu.state.write_ram_unwatched(base, &ts).unwrap();
        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", base + 0x20).unwrap();
        SysNanosleep.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 0);

        // Invalid nsec >= 1e9 -> EINVAL (-22)
        ts[8..16].copy_from_slice(&1_000_000_000i64.to_le_bytes());
        emu.state.write_ram_unwatched(base, &ts).unwrap();
        SysNanosleep.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap() as i64, -22);

        // sched_getaffinity writes bit 0
        emu.write_register_u64("RDI", 0).unwrap();
        emu.write_register_u64("RSI", 8).unwrap();
        emu.write_register_u64("RDX", base + 0x40).unwrap();
        SysSchedGetaffinity.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 8);
        let ram = emu.state.ram_space();
        assert_eq!(emu.state.read_space(ram, base + 0x40, 1).unwrap(), [0x01]);

        // sysinfo populates mem_unit = 1 and procs = 1
        emu.write_register_u64("RDI", base + 0x80).unwrap();
        SysSysinfo.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 0);
        let si = emu.state.read_space(ram, base + 0x80, 112).unwrap();
        assert_eq!(u32::from_le_bytes(si[104..108].try_into().unwrap()), 1);
        assert_eq!(u16::from_le_bytes(si[80..82].try_into().unwrap()), 1);
    }
}
